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

    // AND expressions are generated locally from the allowed, non-nested schema.
    internal IEnumerable<(string Kind, string Value)> Conditions()
    {
        foreach (var part in Value[2..^2].Split("),("))
        {
            string[] fields = part.Split(',');
            yield return (fields[0], fields[1]);
        }
    }

    // The core reports both IP families as IPCIDR, and renders logical rules
    // using the API type names, without the optional no-resolve parameter.
    private static string ApiKind(string kind) => kind switch
    {
        "IP-CIDR" or "IP-CIDR6" => "IPCIDR",
        "PROCESS-NAME" => "ProcessName",
        "PROCESS-PATH" => "ProcessPath",
        "DOMAIN-SUFFIX" => "DomainSuffix",
        "DOMAIN-KEYWORD" => "DomainKeyword",
        "RULE-SET" => "RuleSet",
        "DST-PORT" => "DstPort",
        _ => kind
    };

    internal bool Matches(MihomoRuleInfo live)
    {
        if (live.Proxy != Group || !live.Type.Equals(ApiKind(Kind), StringComparison.OrdinalIgnoreCase)) return false;
        string expected = Kind == "AND"
            ? "(" + string.Join(" && ", Conditions().Select(p => $"({ApiKind(p.Kind)},{p.Value})")) + ")"
            : Value;
        return string.Equals(live.Payload, expected, StringComparison.OrdinalIgnoreCase);
    }
    internal bool EnforceExit => Blocked && (Source != RouteSource.Default || Feature != null) ||
        Source is RouteSource.Gemini or RouteSource.Faceit && Target != "DIRECT";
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
    public HashSet<string> StrictGroups { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, HashSet<string>> AutoGroupMembers { get; } = new(StringComparer.Ordinal);
    public HashSet<string> TcpOnly { get; } = new(StringComparer.Ordinal);
    internal string MainTarget => _targets["MAIN-VPN"].Target;
    public HashSet<string>? GoogleExits { get; set; }
    public bool EnforceMainExit { get; set; }
    public bool RequiresSocketCheck => GoogleExits != null || EnforceMainExit || StrictGroups.Count > 0 || AutoGroupMembers.Count > 0 ||
        _rules.Any(r => r.EnforceExit);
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

    internal bool MatchesLiveRules(IReadOnlyList<MihomoRuleInfo> actual)
    {
        if (actual.Count != _rules.Count) return false;
        for (int i = 0; i < actual.Count; i++)
            if (!_rules[i].Matches(actual[i])) return false;
        return true;
    }

    public void Truncate(int count) => _rules.RemoveRange(count, Count - count);

    public void CompileDns(IEnumerable<string> regional, List<string> direct, List<string> defaults)
    {
        List<(string Domain, bool Suffix)> blocked = [];
        Dictionary<string, RouteSource> claimed = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> exact = new(StringComparer.OrdinalIgnoreCase);
        RouteSource? Covering(string domain)
        {
            while (true)
            {
                if (claimed.TryGetValue(domain, out var source)) return source;
                int dot = domain.IndexOf('.');
                if (dot < 0) return null;
                domain = domain[(dot + 1)..];
            }
        }

        for (int i = 0; i < Count; ++i)
        {
            var rule = _rules[i];
            if (rule.Kind is not ("DOMAIN-SUFFIX" or "DOMAIN")) continue;
            // Keep explicit Gemini aliases even when the preset lists a parent first.
            if (Covering(rule.Value) is { } source && (rule.Source != RouteSource.Gemini || source != RouteSource.Gemini)) continue;
            bool suffix = rule.Kind == "DOMAIN-SUFFIX";
            if (suffix) claimed.TryAdd(rule.Value, rule.Source);
            else if (!exact.Add(rule.Value)) continue;
            var servers = rule.Source switch
            {
                RouteSource.System => direct,
                RouteSource.Tunnel => _tunnelDns.GetValueOrDefault(rule.Group),
                _ => _presetDns.GetValueOrDefault((rule.Source, rule.Value))
            };
            if (servers is null)
            {
                if (rule.Blocked) blocked.Add((rule.Value, suffix));
                continue;
            }
            _rules[i] = rule with { Dns = servers };
            DnsPolicy[suffix ? "+." + rule.Value : rule.Value] = servers;
            if (rule.Source == RouteSource.Tunnel && rule.Target == "DIRECT") DirectDomains.Add(suffix ? "+." + rule.Value : rule.Value);
        }

        foreach (var key in regional)
            if (!string.IsNullOrWhiteSpace(key) && Covering(key.TrimStart('+', '.')) == null)
                DnsPolicy.TryAdd(key, direct);

        // A later broad suffix must not give an earlier blocked child its resolver.
        foreach (var (domain, suffix) in blocked)
        {
            if (!suffix)
            {
                DnsPolicy.TryAdd(domain, defaults);
                continue;
            }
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
