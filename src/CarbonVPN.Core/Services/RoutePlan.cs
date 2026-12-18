namespace CarbonVPN.Core.Services;

internal enum RouteSource { System, Faceit, Gemini, Tunnel, Local, Smart, Subscription, Default }

internal enum RouteChange { Tunnels, Zapret, Game }

internal sealed record PlannedRoute(
    int Priority, RouteSource Source, string Kind, string Value, string Group,
    string Target, string Fallback, string Expression, string? Reason, IReadOnlyList<string>? Dns = null)
{
    internal RouteChange? Feature { get; init; }
    internal bool Editable => Source == RouteSource.Tunnel || Feature != null;
    internal string SourceName => Feature?.ToString() ?? Source.ToString();
    public bool Blocked => Target == "REJECT";
    public string? TunnelId => Source == RouteSource.Tunnel ? Group["TUNNEL_".Length..] : null;
    public string DnsMode => Dns is null ? "default" :
        Dns[0].Contains('#') && !Dns[0].EndsWith("#DIRECT", StringComparison.Ordinal) ? "vpn" : "direct";
}

/// <summary>Ordered, first-match rules. DNS uses longest match, so omit suffixes already
/// covered by an earlier rule (including one without its own resolver, e.g. REJECT).</summary>
internal sealed class RoutePlan
{
    private readonly List<PlannedRoute> _rules = [];
    private readonly Dictionary<string, (string Target, string Fallback, string? Reason)> _targets = new(StringComparer.Ordinal);
    private readonly Dictionary<(RouteSource, string), List<string>> _presetDns = [];
    private readonly Dictionary<string, List<string>> _tunnelDns = [];
    public Dictionary<string, string[]> SmartDomains { get; } = new();
    public IReadOnlyList<PlannedRoute> Rules => _rules;
    internal string? GameTarget => _rules.FindLast(rule => rule.Feature == RouteChange.Game)?.Target;
    public Dictionary<string, object?> DnsPolicy { get; } = new(StringComparer.OrdinalIgnoreCase);
    public List<string> DirectDomains { get; } = [];
    public int Count => _rules.Count;
    public RouteSource Source { get; set; }
    public void Select(string group, string target, string fallback, string? reason = null) =>
        _targets[group] = (target, fallback, reason);
    public void PresetDns(RouteSource source, string domain, List<string> servers) => _presetDns[(source, domain)] = servers;
    public void TunnelDns(string group, List<string> servers) => _tunnelDns[group] = servers;

    public void Add(string expression, RouteChange? feature = null)
    {
        // Only schema-approved expressions reach serialization. AND has nested commas.
        string body = expression.EndsWith(",no-resolve", StringComparison.Ordinal) ? expression[..^11] : expression;
        int first = body.IndexOf(','), last = body.LastIndexOf(',');
        string group = body[(last + 1)..];
        var (target, fallback, reason) = _targets.GetValueOrDefault(group, (group, "none", (string?)null));
        if (target == "MAIN-VPN") (target, fallback, reason) = _targets["MAIN-VPN"];
        if (target == "REJECT") reason ??= Source is RouteSource.Faceit or RouteSource.Gemini or RouteSource.Default
            ? "reasonUnavailable" : "reasonBlock";
        _rules.Add(new(Count + 1, Source, body[..first], first == last ? "" : body[(first + 1)..last],
            group, target, fallback, expression, reason) { Feature = feature });
    }

    public void Truncate(int count) => _rules.RemoveRange(count, Count - count);

    public void CompileDns(IEnumerable<string> regional, List<string> direct, List<string> defaults)
    {
        List<string> blocked = [];
        HashSet<string> claimed = new(StringComparer.OrdinalIgnoreCase);
        bool Covered(string domain)
        {
            while (!claimed.Contains(domain))
            {
                int dot = domain.IndexOf('.');
                if (dot < 0) return false;
                domain = domain[(dot + 1)..];
            }
            return true;
        }

        for (int i = 0; i < Count; ++i)
        {
            var rule = _rules[i];
            if (rule.Kind is not ("DOMAIN-SUFFIX" or "DOMAIN")) continue;
            // Keep explicit Gemini aliases even when the preset lists a parent first.
            if (Covered(rule.Value) && rule.Source != RouteSource.Gemini) continue;
            bool suffix = rule.Kind == "DOMAIN-SUFFIX";
            if (suffix) claimed.Add(rule.Value);
            var servers = rule.Source switch
            {
                RouteSource.System => direct,
                RouteSource.Tunnel => _tunnelDns.GetValueOrDefault(rule.Group),
                _ => _presetDns.GetValueOrDefault((rule.Source, rule.Value))
            };
            if (servers is null)
            {
                if (suffix && rule.Blocked) blocked.Add(rule.Value);
                continue;
            }
            _rules[i] = rule with { Dns = servers };
            DnsPolicy[suffix ? "+." + rule.Value : rule.Value] = servers;
            if (rule.Source == RouteSource.Tunnel && rule.Target == "DIRECT") DirectDomains.Add(rule.Value);
        }

        foreach (var key in regional)
            if (!string.IsNullOrWhiteSpace(key) && !Covered(key.TrimStart('+', '.')))
                DnsPolicy.TryAdd(key, direct);

        // A later broad suffix must not give an earlier blocked child its resolver.
        foreach (var domain in blocked)
        {
            string parent = domain;
            for (int dot = parent.IndexOf('.'); dot >= 0; dot = parent.IndexOf('.'))
            {
                parent = parent[(dot + 1)..];
                if (!DnsPolicy.ContainsKey("+." + parent)) continue;
                DnsPolicy.TryAdd("+." + domain, defaults);
                break;
            }
        }
    }
}
