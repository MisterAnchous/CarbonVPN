using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Core.Services;

// A subscription is a source of local references, never a partial mihomo configuration.
// Parse once, then bind again when the catalog assigns stable, provider-specific node IDs.
internal sealed class ClashRouting
{
    private sealed record Group(string Name, string Type, string[] Members);
    private sealed record Rule(string Type, string Value, string Target);
    private readonly Dictionary<string, string> _dialers = new(StringComparer.Ordinal);
    private readonly List<Group> _groups = [];
    private readonly List<(string Name, string[] Dependencies)> _ordered = [];
    private readonly HashSet<string> _direct = new(StringComparer.Ordinal) { "DIRECT" };
    private readonly HashSet<string> _required = new(StringComparer.Ordinal);
    private readonly List<Rule> _rules = [];
    private readonly Dictionary<string, string> _keys = new(StringComparer.Ordinal);
    private int _brokenChains;
    private int _skippedRules;

    internal static void Parse(List<ServerNode> nodes, YamlSequenceNode? groups, YamlSequenceNode? rules)
    {
        if (nodes.Count == 0) return;
        var plan = new ClashRouting();
        // Built-in actions must never double as provider nodes in the dependency graph.
        nodes.RemoveAll(n => n.Name is "DIRECT" or "REJECT");
        var names = nodes.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var candidates = ReadGroups(groups, names);
        var resolved = new HashSet<string>(StringComparer.Ordinal) { "DIRECT", "REJECT" };
        foreach (var node in nodes)
        {
            var raw = node.RawProxy;
            var fields = raw.Keys.Where(k => k.Equals("dialer-proxy", StringComparison.OrdinalIgnoreCase)).ToArray();
            if (fields.Length == 0)
                resolved.Add(node.Name);
            else if (fields.Length == 1 && raw.Remove(fields[0], out var value) &&
                     value is string via && ValidName(via.Trim()))
                plan._dialers[node.Name] = via.Trim();
            else
                plan._dialers[node.Name] = ""; // Invalid is different from absent.
        }

        // Resolve both kinds of edge together, bottom up. A cycle through a group and
        // a proxy is invisible to mihomo's group-only cycle check. Never drop a hop
        // or silently replace a missing group member with DIRECT.
        for (int depth = 0; depth < 16; depth++)
        {
            var ready = candidates.Where(g => !resolved.Contains(g.Name) && g.Members.All(resolved.Contains)).ToList();
            var chained = plan._dialers.Where(d => !resolved.Contains(d.Key) && resolved.Contains(d.Value)).ToList();
            if (ready.Count + chained.Count == 0) break;
            plan._groups.AddRange(ready);
            foreach (var group in ready)
            {
                resolved.Add(group.Name);
                plan._ordered.Add((group.Name, group.Members));
                if (group.Members.Any(plan._direct.Contains)) plan._direct.Add(group.Name);
            }
            foreach (var (name, via) in chained)
            {
                resolved.Add(name);
                plan._ordered.Add((name, [via]));
                plan._required.Add(via);
            }
        }

        // Groups are topologically ordered, so one reverse pass includes all dependencies.
        foreach (var group in plan._groups.AsEnumerable().Reverse())
            if (plan._required.Contains(group.Name)) plan._required.UnionWith(group.Members);
        plan._brokenChains = nodes.RemoveAll(n => !resolved.Contains(n.Name));
        if (rules != null)
        {
            foreach (var item in rules.Children.Take(10_000))
                if (item is YamlScalarNode scalar && ParseRule(scalar.Value, resolved) is { } rule)
                    plan._rules.Add(rule);
            plan._skippedRules = rules.Children.Count - plan._rules.Count;
        }
        plan.Bind(nodes, "");
    }

    private static bool ValidName(string name) =>
        name.Length is > 0 and <= 512 && !name.Any(char.IsControl);

    private static List<Group> ReadGroups(YamlSequenceNode? groups, HashSet<string> names)
    {
        if (groups == null) return [];
        var result = new Dictionary<string, Group>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int remaining = 16_384;
        foreach (var map in groups.Children.Take(256).OfType<YamlMappingNode>())
        {
            YamlNode? Field(string key) => map.Children.TryGetValue(key, out var value) ? value : null;
            bool Dynamic(string key) => Field(key) is { } field &&
                !(field is YamlScalarNode scalar && bool.TryParse(scalar.Value, out bool enabled) && !enabled);
            string? name = (Field("name") as YamlScalarNode)?.Value?.Trim();
            if (name == null || !ValidName(name) || name is "DIRECT" or "REJECT" || names.Contains(name)) continue;
            if (!seen.Add(name)) { result.Remove(name); continue; }
            string? type = (Field("type") as YamlScalarNode)?.Value?.Trim().ToLowerInvariant();
            if (type is not ("select" or "url-test" or "fallback" or "load-balance") ||
                Field("use") != null || Field("dialer-proxy") != null ||
                Dynamic("include-all") || Dynamic("include-all-proxies") || Dynamic("include-all-providers") ||
                Field("proxies") is not YamlSequenceNode list ||
                list.Children.Count == 0 || list.Children.Count > remaining) continue;

            remaining -= list.Children.Count;
            var members = list.Children.OfType<YamlScalarNode>().Select(s => s.Value?.Trim() ?? "").ToArray();
            if (members.Length != list.Children.Count || !members.All(ValidName)) continue;
            result.Add(name, new(name, type, [.. members.Distinct(StringComparer.Ordinal)]));
        }
        return [.. result.Values];
    }

    private static Rule? ParseRule(string? line, HashSet<string> resolved)
    {
        if (line is null || line.Length > 1024 || line.Any(char.IsControl)) return null;
        var fields = line.Split(',', StringSplitOptions.TrimEntries);
        if (fields.Length is not (3 or 4) || !resolved.Contains(fields[2])) return null;
        string type = fields[0].ToUpperInvariant(), value = fields[1];
        bool cidr = type is "IP-CIDR" or "IP-CIDR6";
        if (fields.Length == 4 && (!cidr || fields[3] != "no-resolve")) return null;
        if (value.Length is 0 or > 253) return null;
        if (cidr)
        {
            if (!IPNetwork.TryParse(value, out var subnet) || subnet.PrefixLength == 0 ||
                value.Contains('%') || (subnet.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6) != (type == "IP-CIDR6") ||
                type == "IP-CIDR" && !value.StartsWith(subnet.BaseAddress + "/", StringComparison.Ordinal))
                return null;
            value = subnet.ToString();
        }
        else
        {
            // No MATCH, logical/regex rules, geo databases, external rule sets or arbitrary params.
            if (type is not ("DOMAIN" or "DOMAIN-SUFFIX" or "DOMAIN-KEYWORD" or "PROCESS-NAME") ||
                !value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') ||
                !value.Any(char.IsAsciiLetterOrDigit)) return null;
            if (type is "DOMAIN" or "DOMAIN-SUFFIX" && Uri.CheckHostName(value) != UriHostNameType.Dns) return null;
        }
        return new(type, value, fields[2]);
    }

    internal void Bind(List<ServerNode> nodes, string providerId)
    {
        _keys.Clear();
        foreach (var node in nodes) _keys[node.DisplayName] = node.Name;
        foreach (var group in _groups) _keys[group.Name] = SubscriptionCatalog.Key("group-" + providerId, group.Name);
        _keys["DIRECT"] = "DIRECT";
        _keys["REJECT"] = "REJECT";
        foreach (var node in nodes)
        {
            node.Routing = this;
            if (_dialers.TryGetValue(node.DisplayName, out var via)) node.RawProxy["dialer-proxy"] = _keys[via];
        }
    }

    // The local API may select a member of a group, but Guard must never bootstrap
    // an unrelated endpoint, even if it belongs to the same subscription.
    internal bool CanStartAt(ServerNode exit, ServerNode endpoint)
    {
        if (endpoint.Routing != this) return false;
        if (_dialers.TryGetValue(endpoint.DisplayName, out var next) && !_direct.Contains(next)) return false;

        var reachable = new HashSet<string>(StringComparer.Ordinal) { endpoint.DisplayName };
        foreach (var (name, dependencies) in _ordered)
            if (dependencies.Any(reachable.Contains)) reachable.Add(name);
        return reachable.Contains(exit.DisplayName);
    }

    internal void Append(bool enabled, bool guard, List<Dictionary<string, object?>> groups,
        List<string> rules, List<string> warnings)
    {
        if (_brokenChains > 0)
            warnings.Add(AppLocalization.F("clash.brokenChains", _brokenChains));
        foreach (var group in _groups)
        {
            if (!_required.Contains(group.Name) && (!enabled || guard && _direct.Contains(group.Name))) continue;
            var entry = new Dictionary<string, object?>
            {
                ["name"] = _keys[group.Name], ["type"] = group.Type,
                ["proxies"] = group.Members.Select(m => _keys[m]).ToList(), ["hidden"] = true
            };
            // Never use a subscription-supplied test URL, regex, external provider or fallback.
            if (group.Type != "select")
            {
                entry["url"] = "https://www.gstatic.com/generate_204";
                entry["interval"] = 120;
                entry["timeout"] = 3000;
                entry["lazy"] = true;
            }
            groups.Add(entry);
        }
        if (!enabled) return;
        int skipped = _skippedRules;
        foreach (var rule in _rules)
        {
            string target = _keys[rule.Target];
            if ((guard && _direct.Contains(rule.Target)) || target.Contains(',') || target.Any(char.IsControl))
            {
                skipped++;
                continue;
            }
            string suffix = rule.Type is "IP-CIDR" or "IP-CIDR6" ? ",no-resolve" : "";
            rules.Add($"{rule.Type},{rule.Value},{target}{suffix}");
        }
        if (skipped > 0) warnings.Add(AppLocalization.F("clash.unsupportedRules", skipped));
    }
}
