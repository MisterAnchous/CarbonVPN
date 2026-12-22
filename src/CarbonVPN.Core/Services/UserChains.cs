using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

internal static partial class UserChains
{
    // Keep the exit's provider prefix for /carbon/traffic. The suffix cannot collide with a name hash.
    [GeneratedRegex(@"^cvpn-[a-f0-9]{32}-[a-f0-9]{24}\z")]
    private static partial Regex LeafKey();
    [GeneratedRegex(@"^cvpn-[a-f0-9]{32}-chain-[a-f0-9]{32}\z")]
    private static partial Regex ChainKey();

    internal static bool IsChain(string? id) => id != null && ChainKey().IsMatch(id);
    internal static bool RequiresHop(ServerNode node) => node.Chain != null || node.RawProxy.ContainsKey("dialer-proxy");
    // A managed pin no longer present in the catalog may have required a
    // provider hop. An old display label cannot prove it was an ordinary exit.
    internal static bool RequiresPinnedPath(AppConfig config, string? key, ServerNode? node) =>
        node != null ? RequiresHop(node) : config.Profiles != null || key?.StartsWith("cvpn-", StringComparison.Ordinal) == true;
    internal static bool MainRequiresHop(AppConfig config, IEnumerable<ServerNode> nodes) =>
        string.Equals(config.MainSelectionMode, "PinnedServer", StringComparison.OrdinalIgnoreCase) &&
        RequiresPinnedPath(config, config.MainPinnedServer, nodes.FirstOrDefault(n => n.Name == config.MainPinnedServer));
    internal static bool IsLeaf(string? id) => id != null && LeafKey().IsMatch(id);
    internal static bool ValidReferences(UserChain chain) =>
        IsChain(chain.Id) && LeafKey().IsMatch(chain.FirstId ?? "") && LeafKey().IsMatch(chain.ExitId ?? "") &&
        chain.FirstId != chain.ExitId && chain.Id.AsSpan(0, 38).SequenceEqual(chain.ExitId.AsSpan(0, 38));

    internal static bool Eligible(ServerNode node) =>
        !RequiresHop(node) && SingleEndpoint(node) &&
        LeafKey().IsMatch(node.Name) && node.Name.StartsWith($"cvpn-{node.ProviderId}-", StringComparison.Ordinal);

    private static bool SingleEndpoint(ServerNode node) =>
        !node.RawProxy.TryGetValue("peers", out var peers) ||
        peers is List<object?> { Count: 1 } list && list[0] is Dictionary<string, object?> peer &&
        peer.GetValueOrDefault("server") as string == node.Server && peer.GetValueOrDefault("port") as int? == node.Port &&
        node.RawProxy.ContainsKey("server");

    internal static bool CarriesUdp(ServerNode node, ProtocolCapabilities caps) =>
        caps.SupportsUdp && node.RawProxy.GetValueOrDefault("udp") is true &&
        !(node.Protocol == "masque" && node.RawProxy.GetValueOrDefault("network") is "h3-l4proxy");

    // This is the outer transport to the exit, not the payload protocol.
    internal static bool RequiresUdp(ServerNode node) => GuardClient.ResolveTransportProtocol(node) == 17 ||
        node.RawProxy.GetValueOrDefault("network") is "quic" or "kcp" or "mkcp" ||
        node.RawProxy.GetValueOrDefault("plugin") is "kcptun" ||
        node.RawProxy.GetValueOrDefault("network") is "xhttp" or "splithttp" && GuardClient.ResolveTransportProtocol(node) == 0;

    // mihomo skips a rule whose target cannot handle UDP. Requiring a UDP-capable
    // exit prevents application traffic from matching a later direct rule.
    internal static bool Compatible(ServerNode first, ServerNode exit) =>
        first.Name != exit.Name && Eligible(first) && Eligible(exit) &&
        CarriesUdp(exit, ProtocolCapabilities.Inspect(exit)) &&
        (!RequiresUdp(exit) || CarriesUdp(first, ProtocolCapabilities.Inspect(first)));

    internal static void Expand(List<ServerNode> nodes, List<UserChain> chains)
    {
        if (chains.Count == 0) return;
        var leaves = nodes.ToDictionary(n => n.Name, StringComparer.Ordinal);
        foreach (var group in chains.Where(c => c != null && ValidReferences(c)).GroupBy(c => c.Id))
        {
            var chain = group.First();
            if (group.Count() != 1 || !leaves.TryGetValue(chain.FirstId, out var first) ||
                !leaves.TryGetValue(chain.ExitId, out var exit) || !Compatible(first, exit)) continue;
            nodes.Add(new ServerNode
            {
                Chain = chain, Name = chain.Id, ProviderId = exit.ProviderId,
                IsLte = first.IsLte || exit.IsLte,
                OriginalName = $"{first.DisplayName} → {exit.DisplayName}",
                CountryCode = exit.CountryCode, CountryNameRu = exit.CountryNameRu,
                Server = exit.Server, Port = exit.Port, Protocol = exit.Protocol,
                SubscriptionIndex = nodes.Count,
                RawProxy = new(exit.RawProxy, StringComparer.Ordinal)
                {
                    ["name"] = chain.Id,
                    ["dialer-proxy"] = first.Name
                }
            });
        }
    }

    internal static bool Matches(ServerNode route, ServerNode first, IReadOnlyDictionary<string, ServerNode> catalog) =>
        route.Chain is { } chain && ValidReferences(chain) && route.Name == chain.Id && first.Name == chain.FirstId &&
        route.RawProxy.GetValueOrDefault("dialer-proxy") as string == chain.FirstId &&
        catalog.TryGetValue(chain.ExitId, out var exit) && Compatible(first, exit) &&
        exit.ProviderId == route.ProviderId && exit.Protocol == route.Protocol &&
        exit.Server == route.Server && exit.Port == route.Port;
}
