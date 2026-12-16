using System.Net;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed record RouteQuery(string ProcessName = "", string ProcessPath = "", string Host = "",
    string DestinationIp = "", string Network = "", string DestinationPort = "")
{
    internal static RouteQuery From(MihomoConnectionMetadata m) =>
        new(m.Process, m.ProcessPath, m.Host, m.DestinationIP, m.Network, m.DestinationPort);
}

public sealed record RoutePrediction(int Priority, string Source, string Kind, string Value,
    string? TunnelId, string Target, string Fallback, string Dns, string? Missing, string? Reason);
public sealed record RouteConflict(int Earlier, int Later, string Reason, string Condition,
    string Source, string? Winner, string? Loser);
public sealed record RouteImpact(string Process, string Host, string From, string To);
public sealed record RouteReport(RoutePrediction? Prediction, List<RouteConflict> Conflicts,
    List<RouteImpact> Affected, bool Unavailable);

/// <summary>Pure analysis of the exact rules surviving size/Guard filtering. Never
/// resolve hosts, inspect files, probe servers or switch selectors for a simulation.</summary>
internal sealed class RouteAnalyzer(RoutePlan plan)
{
    private readonly Dictionary<string, HashSet<string>> _lists = new();

    private bool SmartMatch(string name, string host)
    {
        if (!_lists.TryGetValue(name, out var set))
            _lists[name] = set = new(plan.SmartDomains[name], StringComparer.OrdinalIgnoreCase);
        if (set.Contains(host)) return true;
        while (!set.Contains("+." + host))
        {
            int dot = host.IndexOf('.');
            if (dot < 0) return false;
            host = host[(dot + 1)..];
        }
        return true;
    }

    private static bool Same(string a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
    private static bool Suffix(string host, string domain) =>
        Same(host, domain) || host.EndsWith("." + domain, StringComparison.OrdinalIgnoreCase);

    private (PlannedRoute Rule, string? Missing, string Host) Match(RouteQuery q, bool observed, List<PlannedRoute>? competing = null)
    {
        string path = CoreConfigSchema.NormalizeProcessPath(q.ProcessPath);
        string proc = CoreConfigSchema.NormalizeProcessName(path.Length > 0 ? path : q.ProcessName);
        string host = CoreConfigSchema.NormalizeDomain(q.Host);
        if (IPAddress.TryParse(q.Host, out var ip)) host = "";
        else _ = IPAddress.TryParse(q.DestinationIp, out ip);
        string? missing = null;

        bool? Test(string kind, string value) => kind switch
        {
            "MATCH" => true,
            "PROCESS-NAME" => proc == "" ? null : Same(proc, value),
            "PROCESS-PATH" => path != "" ? Same(path, value) :
                proc != "" && !Same(proc, Path.GetFileName(value)) ? false : null,
            "DOMAIN" => host == "" && ip == null ? null : Same(host, value),
            "DOMAIN-SUFFIX" => host == "" && ip == null ? null : Suffix(host, value),
            "DOMAIN-KEYWORD" => host == "" && ip == null ? null : host.Contains(value, StringComparison.OrdinalIgnoreCase),
            "IP-CIDR" or "IP-CIDR6" => ip == null ? null : RoutingEngine.IsIpInCidr(ip, value),
            "NETWORK" => string.IsNullOrEmpty(q.Network) ? null : Same(q.Network, value),
            "DST-PORT" => string.IsNullOrEmpty(q.DestinationPort) ? null : q.DestinationPort == value,
            "RULE-SET" => host == "" && ip == null ? null : SmartMatch(value, host),
            _ => null
        };

        PlannedRoute? winner = null;
        foreach (var rule in plan.Rules)
        {
            if (winner != null && rule.Source != RouteSource.Tunnel) continue;
            string? unknown = null;
            bool? hit;
            if (rule.Kind == "AND")
            {
                hit = true;
                foreach (var part in rule.Value[2..^2].Split("),("))
                {
                    var fields = part.Split(',');
                    bool? match = Test(fields[0], fields[1]);
                    if (match == false) { hit = false; break; }
                    if (match is null) { unknown ??= fields[0]; hit = null; }
                }
            }
            else hit = Test(rule.Kind, rule.Value);

            if (hit == true)
            {
                if (competing == null) return (rule, missing, host);
                if (winner == null) winner = rule;
                else if (winner.Group != rule.Group) competing.Add(rule);
            }
            if (winner != null) continue;
            if (hit != null) continue;
            // System and LAN no-resolve rules never trigger a lookup. Missing
            // metadata on an observed socket means the core skipped that condition.
            if (observed || (rule.Kind.StartsWith("IP-", StringComparison.Ordinal) &&
                rule.Source is RouteSource.System or RouteSource.Local)) continue;
            missing ??= unknown ?? rule.Kind;
        }
        return (winner ?? throw new InvalidOperationException(), missing, host);
    }

    public RoutePrediction Predict(RouteQuery query, List<RouteConflict>? conflicts = null)
    {
        List<PlannedRoute> competing = [];
        var (rule, missing, host) = Match(query, false, competing);
        if (conflicts != null)
        {
            foreach (var other in competing)
                if (!conflicts.Any(c => c.Earlier == rule.Priority && c.Later == other.Priority))
                    conflicts.Add(new(rule.Priority, other.Priority, "competing", other.Value,
                        rule.Source.ToString(), rule.TunnelId, other.TunnelId));
        }
        string dns = "default";
        if (host != "")
        {
            object? resolvers = plan.DnsPolicy.GetValueOrDefault(host);
            while (resolvers == null)
            {
                resolvers = plan.DnsPolicy.GetValueOrDefault("+." + host);
                int dot = host.IndexOf('.');
                if (dot < 0) break;
                host = host[(dot + 1)..];
            }
            if (resolvers is List<string> list) dns = (rule with { Dns = list }).DnsMode;
        }
        return new(rule.Priority, rule.Source.ToString(), rule.Kind, rule.Value, rule.TunnelId,
            rule.Target, rule.Fallback, dns, missing, rule.Reason);
    }

    public IEnumerable<(string Id, RouteImpact Impact)> Changes(RouteAnalyzer next, IEnumerable<MihomoConnectionItem> sockets)
    {
        foreach (var c in sockets)
        {
            if (string.IsNullOrEmpty(c.Id) || c.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup)) continue;
            var query = RouteQuery.From(c.Metadata);
            var prior = Match(query, true).Rule;
            var after = next.Match(query, true).Rule;
            // Stale observations, unrelated routes and moves between equivalent exits
            // cannot justify closing a socket. Only consider IDs sampled before reload.
            if (prior.Target == after.Target || !c.Chains.Contains(prior.Group) ||
                c.Chains.Contains(after.Target) || (prior.TunnelId == null && after.TunnelId == null)) continue;
            yield return (c.Id, new(query.ProcessName, query.Host.Length > 0 ? query.Host : query.DestinationIp,
                prior.Target, after.Target));
        }
    }

    private static bool Covers(PlannedRoute a, PlannedRoute b)
    {
        if (a.Kind == b.Kind && Same(a.Value, b.Value)) return true;
        if (a.Kind == "DOMAIN-SUFFIX" && b.Kind is "DOMAIN-SUFFIX" or "DOMAIN") return Suffix(b.Value, a.Value);
        if (a.Kind == "PROCESS-NAME" && b.Kind == "PROCESS-PATH") return Same(a.Value, Path.GetFileName(b.Value));
        if (a.Kind == b.Kind && a.Kind is "IP-CIDR" or "IP-CIDR6" &&
            IPNetwork.TryParse(a.Value, out var first) && IPNetwork.TryParse(b.Value, out var second))
            return first.PrefixLength <= second.PrefixLength && first.Contains(second.BaseAddress);
        return false;
    }

    public string[] GeminiConflicts()
    {
        var preset = plan.Rules.Where(r => r.Source == RouteSource.Gemini).ToList();
        if (preset.Count == 0) return [];
        return [.. plan.Rules.Where(r => r.TunnelId != null && preset.Any(p => Covers(p, r) || Covers(r, p)))
            .Select(r => r.TunnelId!).Distinct()];
    }

    public List<RouteConflict> Conflicts()
    {
        List<RouteConflict> result = [];
        foreach (var later in plan.Rules.Where(r => r.Source == RouteSource.Tunnel))
        {
            foreach (var earlier in plan.Rules)
            {
                if (earlier.Priority >= later.Priority) break;
                bool shadow = Covers(earlier, later);
                bool competing = earlier.Kind == "AND" && later.Kind is "PROCESS-NAME" or "PROCESS-PATH" &&
                    earlier.Value.Contains($"(PROCESS-NAME,{Path.GetFileName(later.Value)})", StringComparison.OrdinalIgnoreCase);
                if (!shadow && !competing && !Covers(later, earlier)) continue;
                string reason = earlier.Source is RouteSource.Gemini or RouteSource.Faceit ? "preset" :
                    !shadow ? "overlap" : earlier.Kind == later.Kind && Same(earlier.Value, later.Value)
                    ? "duplicate" : "shadow";
                result.Add(new(earlier.Priority, later.Priority, reason, later.Value,
                    earlier.Source.ToString(), earlier.TunnelId, later.TunnelId));
                if (shadow) break;
            }
        }
        return result;
    }
}
