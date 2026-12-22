using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Core.Services;

internal sealed record StaticProxyGroupInput(string Name, string Type, IReadOnlyList<string> Members);

// A subscription is a source of local references, never a partial mihomo configuration.
// Parse once, then bind again when the catalog assigns stable, provider-specific node IDs.
public sealed record ProviderRuleRow(string Type, string Value, string Action, string? Target);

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
    private List<ProviderRoutingRule> _routingHeaderRules = [];
    private bool _routingHeaderApproved;
    private int _brokenChains;
    private int _skippedRules;
    internal ProviderRoutingOffer? Offer { get; private set; }

    internal ProviderRuleRow[] Preview(int offset) =>
        [.. _rules.Skip(offset).Take(100).Select(r =>
            new ProviderRuleRow(r.Type, r.Value, r.Target == "REJECT" ? "block" :
                _direct.Contains(r.Target) ? "direct" : "vpn", r.Target is "DIRECT" or "REJECT" ? null : r.Target))];

    internal bool Approved(AppConfig config) => Offer == null ||
        config.ProviderRuleApprovals?.Contains(Offer.Fingerprint, StringComparer.Ordinal) == true;

    internal static ClashRouting? ParseStatic(
        List<ServerNode> nodes,
        IReadOnlyList<StaticProxyGroupInput>? staticGroups,
        SubscriptionValidationReport? report = null,
        List<ServerNode>? removedBrokenNodes = null)
    {
        if (nodes.Count == 0) return null;
        var plan = new ClashRouting();
        int reservedNamesRemoved = nodes.RemoveAll(n => n.Name is "DIRECT" or "REJECT");
        if (reservedNamesRemoved > 0) report?.RecordInvalidNode(reservedNamesRemoved);
        var names = nodes.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var candidates = ReadStaticGroups(staticGroups, names, out int invalidGroups);
        if (invalidGroups > 0) report?.RecordInvalidGroups(invalidGroups);
        ResolveGraph(plan, nodes, candidates, report, removedBrokenNodes);
        plan.Bind(nodes, "");
        return plan;
    }

    internal static ClashRouting? Parse(
        List<ServerNode> nodes,
        YamlSequenceNode? groups,
        YamlSequenceNode? rules,
        SubscriptionValidationReport? report = null)
    {
        if (nodes.Count == 0) return null;
        var plan = new ClashRouting();
        // Built-in actions must never double as provider nodes in the dependency graph.
        int reservedNamesRemoved = nodes.RemoveAll(n => n.Name is "DIRECT" or "REJECT");
        if (reservedNamesRemoved > 0) report?.RecordInvalidNode(reservedNamesRemoved);
        var names = nodes.Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        var candidates = ReadGroups(groups, names, out int invalidGroups);
        if (invalidGroups > 0) report?.RecordInvalidGroups(invalidGroups);
        HashSet<string> resolved = ResolveGraph(plan, nodes, candidates, report, removedBrokenNodes: null);
        if (rules != null)
        {
            foreach (var item in rules.Children.Take(10_000))
                if (item is YamlScalarNode scalar && ParseRule(scalar.Value, resolved) is { } rule)
                    plan._rules.Add(rule);
            plan._skippedRules = rules.Children.Count - plan._rules.Count;
            report?.RecordRules(plan._rules.Count, plan._skippedRules);
        }
        plan.Bind(nodes, "");
        return plan;
    }

    private static HashSet<string> ResolveGraph(
        ClashRouting plan,
        List<ServerNode> nodes,
        List<Group> candidates,
        SubscriptionValidationReport? report,
        List<ServerNode>? removedBrokenNodes)
    {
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
                if (plan._direct.Contains(via)) plan._direct.Add(name);
            }
        }

        // A provider can put the billing label on an intermediate relay.
        // Include all possible first hops, even behind nested fallback groups.
        var metered = nodes.Where(n => n.IsLte).Select(n => n.Name).ToHashSet(StringComparer.Ordinal);
        if (metered.Count > 0)
        {
            foreach (var (name, dependencies) in plan._ordered)
                if (dependencies.Any(metered.Contains)) metered.Add(name);
            foreach (var node in nodes)
                if (metered.Contains(node.Name)) node.IsLte = true;
        }

        // Groups are topologically ordered, so one reverse pass includes all dependencies.
        foreach (var group in plan._groups.AsEnumerable().Reverse())
            if (plan._required.Contains(group.Name)) plan._required.UnionWith(group.Members);
        if (removedBrokenNodes is not null)
        {
            foreach (var node in nodes)
            {
                if (!resolved.Contains(node.Name))
                {
                    removedBrokenNodes.Add(node);
                }
            }
        }
        plan._brokenChains = nodes.RemoveAll(n => !resolved.Contains(n.Name));
        if (plan._brokenChains > 0) report?.RecordBrokenChains(plan._brokenChains);
        int unresolvedGroups = candidates.Count - plan._groups.Count;
        if (unresolvedGroups > 0) report?.RecordInvalidGroups(unresolvedGroups);
        return resolved;
    }

    private static List<Group> ReadStaticGroups(
        IReadOnlyList<StaticProxyGroupInput>? groups,
        HashSet<string> names,
        out int invalidCount)
    {
        invalidCount = 0;
        if (groups is null || groups.Count == 0) return [];
        var result = new Dictionary<string, Group>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int remaining = 16_384;
        if (groups.Count > 256) invalidCount += groups.Count - 256;
        foreach (StaticProxyGroupInput item in groups.Take(256))
        {
            string name = item.Name?.Trim() ?? string.Empty;
            if (!ValidName(name) || name is "DIRECT" or "REJECT" || names.Contains(name))
            {
                invalidCount++;
                continue;
            }
            if (!seen.Add(name))
            {
                if (result.Remove(name)) invalidCount++;
                invalidCount++;
                continue;
            }
            string type = item.Type?.Trim().ToLowerInvariant() ?? string.Empty;
            if (type is not ("select" or "url-test" or "fallback" or "load-balance") ||
                item.Members is null || item.Members.Count == 0 || item.Members.Count > remaining)
            {
                invalidCount++;
                continue;
            }
            remaining -= item.Members.Count;
            string[] members = item.Members.Select(m => m?.Trim() ?? "").ToArray();
            if (!members.All(ValidName))
            {
                invalidCount++;
                continue;
            }
            result.Add(name, new(name, type, [.. members.Distinct(StringComparer.Ordinal)]));
        }
        return [.. result.Values];
    }

    private static bool ValidName(string name) =>
        name.Length is > 0 and <= 512 && !name.Any(char.IsControl);

    private static List<Group> ReadGroups(YamlSequenceNode? groups, HashSet<string> names, out int invalidCount)
    {
        invalidCount = 0;
        if (groups == null) return [];
        var result = new Dictionary<string, Group>(StringComparer.Ordinal);
        var seen = new HashSet<string>(StringComparer.Ordinal);
        int remaining = 16_384;
        int totalChildren = groups.Children.Count;
        if (totalChildren > 256) invalidCount += totalChildren - 256;
        foreach (var child in groups.Children.Take(256))
        {
            if (child is not YamlMappingNode map)
            {
                invalidCount++;
                continue;
            }
            YamlNode? Field(string key) => map.Children.TryGetValue(key, out var value) ? value : null;
            bool Dynamic(string key) => Field(key) is { } field &&
                !(field is YamlScalarNode scalar && bool.TryParse(scalar.Value, out bool enabled) && !enabled);
            string? name = (Field("name") as YamlScalarNode)?.Value?.Trim();
            if (name == null || !ValidName(name) || name is "DIRECT" or "REJECT" || names.Contains(name))
            {
                invalidCount++;
                continue;
            }
            if (!seen.Add(name))
            {
                if (result.Remove(name)) invalidCount++;
                invalidCount++;
                continue;
            }
            string? type = (Field("type") as YamlScalarNode)?.Value?.Trim().ToLowerInvariant();
            if (type is not ("select" or "url-test" or "fallback" or "load-balance") ||
                Field("use") != null || Field("dialer-proxy") != null ||
                Dynamic("include-all") || Dynamic("include-all-proxies") || Dynamic("include-all-providers") ||
                Field("proxies") is not YamlSequenceNode list ||
                list.Children.Count == 0 || list.Children.Count > remaining)
            {
                invalidCount++;
                continue;
            }

            remaining -= list.Children.Count;
            var members = list.Children.OfType<YamlScalarNode>().Select(s => s.Value?.Trim() ?? "").ToArray();
            if (members.Length != list.Children.Count || !members.All(ValidName))
            {
                invalidCount++;
                continue;
            }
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
        if (!CoreConfigSchema.ValidateRule($"{type},{value},REJECT", null, null, out _)) return null;
        return new(type, value, fields[2]);
    }

    internal void Bind(List<ServerNode> nodes, string providerId)
    {
        _keys.Clear();
        if (_rules.Count > 0)
        {
            // Include nested groups, their order and the source in the reviewed permissions.
            // Raw domains, apps and server names must not enter the manifest or the IPC summary.
            int direct = _rules.Count(r => _direct.Contains(r.Target));
            int blocked = _rules.Count(r => r.Target == "REJECT");
            // Bind consent to the actual endpoints, including credentials, scope
            // metadata (LTE/country/bridge) and canonicalized transport options.
            var endpoints = nodes.OrderBy(n => n.DisplayName, StringComparer.Ordinal).Select(n => new
            {
                n.DisplayName,
                Scope = new { n.CountryCode, n.IsLte, n.LteMultiplier, n.IsBridge, n.IsPersonalServer },
                Proxy = n.RawProxy.Where(kv => kv.Key is not ("name" or "dialer-proxy"))
                    .OrderBy(kv => kv.Key, StringComparer.Ordinal)
                    .ToDictionary(kv => kv.Key, kv => CatalogIdentity.Canonical(kv.Value), StringComparer.Ordinal)
            });
            Offer = new ProviderRoutingOffer
            {
                Fingerprint = Convert.ToHexStringLower(SHA256.HashData(
                    JsonSerializer.SerializeToUtf8Bytes(new { providerId, _rules, _groups, _dialers, endpoints }))),
                TotalRules = _rules.Count, DirectCount = direct, BlockCount = blocked,
                ProxyCount = _rules.Count - direct - blocked, IgnoredCount = _skippedRules
            };
        }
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

    internal void IncludeDependencies(HashSet<string> active)
    {
        for (int i = _ordered.Count - 1; i >= 0; i--)
        {
            var (name, dependencies) = _ordered[i];
            if (active.Contains(_keys[name]))
                foreach (var dependency in dependencies) active.Add(_keys[dependency]);
        }
    }

    // The local API may select a member of a group, but Guard must never bootstrap
    // an unrelated endpoint, even if it belongs to the same subscription.
    internal bool CanStartAt(ServerNode exit, ServerNode endpoint)
    {
        if (endpoint.Routing != this) return false;
        // Guard replaces DIRECT hops with REJECT. A chained node is never
        // itself a first hop, even if a nested group used to allow DIRECT.
        if (_dialers.ContainsKey(endpoint.DisplayName)) return false;

        var reachable = new HashSet<string>(StringComparer.Ordinal) { endpoint.DisplayName };
        foreach (var (name, dependencies) in _ordered)
            if (dependencies.Any(reachable.Contains)) reachable.Add(name);
        return reachable.Contains(exit.DisplayName);
    }

    internal void AttachRoutingHeader(ParsedHappRouting routing, bool approved)
    {
        _routingHeaderRules = [.. routing.Rules];
        _routingHeaderApproved = approved;
    }

    internal void Append(bool enabled, bool guard, List<Dictionary<string, object?>> groups,
        List<string> rules, List<string> warnings) =>
        Append(enabled, applyApprovedRoutingHeader: true, guard, groups, rules, warnings);

    internal void Append(bool enabled, bool applyApprovedRoutingHeader, bool guard, List<Dictionary<string, object?>> groups,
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
                ["proxies"] = group.Members.Select(m => guard && m == "DIRECT" ? "REJECT" : _keys[m])
                    .Distinct(StringComparer.Ordinal).ToList(), ["hidden"] = true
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
        int skipped = 0;
        if (enabled)
        {
            skipped += _skippedRules;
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
        }
        if (applyApprovedRoutingHeader && _routingHeaderApproved && _routingHeaderRules.Count > 0)
        {
            foreach (ProviderRoutingRule rule in _routingHeaderRules)
            {
                if (guard && string.Equals(rule.Target, "DIRECT", StringComparison.Ordinal))
                {
                    skipped++;
                    continue;
                }

                rules.Add(rule.ToMihomoExpression());
            }
        }
        if (skipped > 0) warnings.Add(AppLocalization.F("clash.unsupportedRules", skipped));
    }

    internal List<Dictionary<string, object?>> ExportStaticGroups()
    {
        List<Dictionary<string, object?>> result = [];
        foreach (Group group in _groups)
        {
            if (!_keys.TryGetValue(group.Name, out string? boundName)) continue;
            List<string> boundMembers = [];
            foreach (string m in group.Members)
            {
                if (_keys.TryGetValue(m, out string? bm)) boundMembers.Add(bm);
            }
            if (boundMembers.Count == 0) continue;

            Dictionary<string, object?> entry = new(StringComparer.Ordinal)
            {
                ["name"] = boundName,
                ["type"] = group.Type,
                ["proxies"] = boundMembers,
                ["hidden"] = true
            };
            if (group.Type != "select")
            {
                entry["url"] = "https://www.gstatic.com/generate_204";
                entry["interval"] = 120;
                entry["timeout"] = 3000;
                entry["lazy"] = true;
            }
            result.Add(entry);
        }
        return result;
    }

    internal bool TryResolveFirstGroupHop(
        string boundGroupName,
        Dictionary<string, ServerNode> byName,
        out ServerNode hop)
    {
        hop = null!;
        foreach (Group group in _groups)
        {
            if (_keys.TryGetValue(group.Name, out string? key) &&
                string.Equals(key, boundGroupName, StringComparison.Ordinal))
            {
                foreach (string member in group.Members)
                {
                    if (_keys.TryGetValue(member, out string? memberKey) &&
                        byName.TryGetValue(memberKey, out ServerNode? found))
                    {
                        hop = found;
                        return true;
                    }
                }
            }
        }
        return false;
    }
}
