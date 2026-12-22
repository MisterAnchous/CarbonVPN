using System.Net;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed record RouteQuery(string ProcessName = "", string ProcessPath = "", string Host = "",
    string DestinationIp = "", string Network = "", string DestinationPort = "")
{
    internal static RouteQuery From(MihomoConnectionMetadata m) =>
        new(m.Process, m.ProcessPath, string.IsNullOrEmpty(m.Host) ? m.SniffHost : m.Host, m.DestinationIP, m.Network, m.DestinationPort);
}

public sealed record RoutePrediction(int Priority, string Source, string Kind, string Value,
    string? TunnelId, string Target, string Fallback, string Dns, string? Missing, string? Reason);
public sealed record RouteConflict(int Earlier, int Later, string Reason, string Condition,
    string Source, string? Winner, string? Loser);
public sealed record RouteImpact(string Process, string Host, string From, string To);
public sealed record RouteReport(RoutePrediction? Prediction, List<RouteConflict> Conflicts,
    List<RouteImpact> Affected, bool Unavailable, RoutePrediction? Before = null, bool Overridden = false);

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

    internal bool HasDomainPolicy(string host) => plan.Rules.Any(rule => rule.Kind switch
    {
        "DOMAIN" => Same(host, rule.Value),
        "DOMAIN-SUFFIX" => Suffix(host, rule.Value),
        "DOMAIN-KEYWORD" => host.Contains(rule.Value, StringComparison.OrdinalIgnoreCase),
        "RULE-SET" => SmartMatch(rule.Value, host),
        _ => false
    });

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
                foreach (var (kind, value) in rule.Conditions())
                {
                    bool? match = Test(kind, value);
                    if (match == false) { hit = false; break; }
                    if (match is null) { unknown ??= kind; hit = null; }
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
                        rule.SourceName, rule.TunnelId, other.TunnelId));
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
        // Carbon's core rejects unsupported UDP instead of trying the next rule.
        // Leave mixed groups unresolved until a particular exit is known.
        bool udpBlocked = Same(query.Network, "udp") && plan.TcpOnly.Contains(rule.Target);
        return new(rule.Priority, rule.SourceName, rule.Kind, rule.Value, rule.TunnelId,
            udpBlocked ? "REJECT" : rule.Target, udpBlocked ? "REJECT" : rule.Fallback, dns, missing,
            udpBlocked ? "udpUnsupported" : rule.Reason);
    }

    private bool Prohibits(PlannedRoute rule, MihomoConnectionItem socket)
    {
        // Mihomo appends selectors to the outbound name, from inner to outer.
        // Another occurrence of a permitted name cannot authorize the actual exit.
        string? exit = socket.Chains.FirstOrDefault();
        if (exit == "REJECT") return false;
        // A service already on a reserve does not contain MAIN-VPN in its
        // chain. Enforce revocation even when the gate name has not changed.
        if (GoogleService.All.Any(s => socket.Chains.Contains(s.Gate) && socket.Chains.Contains(s.Reserve)) &&
            (exit == null || plan.GoogleExits?.Contains(exit) != true)) return true;
        // Any removed or overridden DIRECT exception (regional, Clash/Happ, or Zapret)
        // no longer permits an existing DIRECT socket.
        if (exit == "DIRECT" && rule.Target != "DIRECT" &&
            (socket.RulePayload == "carbon-ru" || !string.IsNullOrEmpty(socket.Rule) || rule.EnforceExit))
            return true;
        // A socket tied to a provider group (cvpn-group-*) must not survive once the
        // destination no longer resolves to that group.
        if (socket.Chains.Any(c => c.StartsWith("cvpn-group-", StringComparison.Ordinal)) &&
            !socket.Chains.Contains(rule.Group)) return true;
        bool followsMain = socket.Chains.Contains("MAIN-VPN") && GoogleService.All.Any(s => s.Gate == rule.Group);
        string target = followsMain ? plan.MainTarget : rule.Target;
        bool required = rule.EnforceExit || plan.StrictGroups.Contains(rule.Group) ||
            plan.EnforceMainExit && (followsMain || rule.Group == "MAIN-VPN" && socket.Chains.Contains("MAIN-VPN"));
        // An automatic group can keep its name while the permitted provider or
        // actual members change. Check the exit of matching sockets, including UDP.
        if (plan.AutoGroupMembers.TryGetValue(target, out var allowed) &&
            (required || socket.Chains.Contains(rule.Group)))
            return exit == null || !allowed.Contains(exit);
        return required && exit != target;
    }

    public string[] Prohibited(IEnumerable<MihomoConnectionItem> sockets) =>
        [.. sockets.Where(c => !string.IsNullOrEmpty(c.Id) && !c.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup) &&
            Prohibits(Match(RouteQuery.From(c.Metadata), true).Rule, c)).Select(c => c.Id).Distinct()];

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
            // The game rule uses a bare exit, with no group identifying its
            // owner. Preview only flows attributed to the old pin. A fresh
            // post-reload snapshot independently enforces every active block.
            if (prior.Feature == RouteChange.Game && after.Feature == RouteChange.Game &&
                !c.Chains.Contains(prior.Target)) continue;
            bool prohibited = next.Prohibits(after, c);
            if (!prohibited && (prior.Target == after.Target || !c.Chains.Contains(prior.Group) ||
                c.Chains.Contains(after.Target) || !prior.Editable && !after.Editable)) continue;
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
                    earlier.SourceName, earlier.TunnelId, later.TunnelId));
                if (shadow) break;
            }
        }
        return result;
    }
}
