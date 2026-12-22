using System.Text.Json.Serialization;

namespace CarbonVPN.Core.Models;

public sealed class ServerNode
{
    // Name is the stable key used by mihomo and all routing operations.
    public string ProviderId { get; set; } = "";
    public string? OriginalName { get; set; }
    public string DisplayName => OriginalName ?? Name;
    public string Name { get; set; } = string.Empty;
    public string CountryCode { get; set; } = "OTHER";
    public string CountryNameRu { get; set; } = "Другие";
    public string? SourceFormat { get; set; }
    public string Protocol { get; set; } = string.Empty;
    public string Server { get; set; } = string.Empty;
    public int Port { get; set; }
    public bool IsGaming { get; set; }
    public bool IsAiReady { get; set; }
    public bool IsAdFreeYt { get; set; }
    public bool IsLte { get; set; }
    public string? LteMultiplier { get; set; }
    public bool IsAuto { get; set; }
    public bool IsBridge { get; set; }
    public bool IsTorrentFriendly { get; set; }
    public int SubscriptionIndex { get; set; }
    public string? Section { get; set; }

    internal ServerNode ForProbe(int? latency)
    {
        var copy = (ServerNode)MemberwiseClone();
        copy.PingMs = latency;
        return copy;
    }

    private int _pingMsRaw = int.MinValue;

    public int? PingMs
    {
        get
        {
            int raw = Volatile.Read(ref _pingMsRaw);
            return raw == int.MinValue ? null : raw;
        }
        set => Volatile.Write(ref _pingMsRaw, value ?? int.MinValue);
    }

    [JsonIgnore]
    public Dictionary<string, object?> RawProxy { get; set; } = new(StringComparer.Ordinal);

    // Shared by one parsed response. Never stored in config.json or sent to the UI.
    internal UserChain? Chain { get; init; }
    internal Services.ClashRouting? Routing { get; set; }
    internal bool IsPersonalServer { get; set; }
}

public sealed class ServerNodeDto
{
    public string Id { get; set; } = "";
    public string ProviderId { get; set; } = "";
    public string? ProviderTitle { get; set; }
    public string Name { get; set; } = string.Empty;
    public string CountryCode { get; set; } = "OTHER";
    public string CountryNameRu { get; set; } = "Другие";
    public string? SourceFormat { get; set; }
    public string Protocol { get; set; } = string.Empty;
    public int Port { get; set; }
    public bool IsGaming { get; set; }
    public bool IsAiReady { get; set; }
    public bool IsAdFreeYt { get; set; }
    public bool IsLte { get; set; }
    public string? LteMultiplier { get; set; }
    public bool IsAuto { get; set; }
    public bool IsBridge { get; set; }
    public bool IsTorrentFriendly { get; set; }
    public int SubscriptionIndex { get; set; }
    public string? Section { get; set; }
    public int? PingMs { get; set; }

    public bool CanChain { get; set; }
    public bool RequiresHop { get; set; }
    public bool IsPersonalServer { get; set; }
    public bool CarriesUdp { get; set; }
    public bool RequiresUdp { get; set; }
    public string? Transport { get; set; }
    public string? Security { get; set; }
    public bool HasTlsFragment { get; set; }
    public bool HasEch { get; set; }
    public bool HasSmux { get; set; }
    public ProtocolCapabilitiesDto Capabilities { get; set; } = new();
    public string? CompatibilityModeId { get; set; }

    // Only public, recognised labels cross IPC. Never expose the proxy dictionary.
    public static ServerNodeDto FromNode(ServerNode node) => FromNode(node, compatOverride: null);

    public static ServerNodeDto FromNode(ServerNode node, NodeCompatibilityOverride? compatOverride)
    {
        Services.ProtocolCapabilities caps = Services.ProtocolCapabilities.Inspect(node);
        return new()
        {
            Id = node.Name,
            ProviderId = node.ProviderId,
            Name = node.DisplayName,
            CountryCode = node.CountryCode,
            CountryNameRu = node.CountryNameRu,
            Protocol = node.Protocol,
            CanChain = Services.UserChains.Eligible(node),
            RequiresHop = Services.UserChains.RequiresHop(node),
            IsPersonalServer = node.IsPersonalServer,
            CarriesUdp = Services.UserChains.CarriesUdp(node, caps),
            RequiresUdp = Services.UserChains.RequiresUdp(node),
            Transport = caps.Transport,
            Security = caps.Security,
            HasTlsFragment = compatOverride?.TlsFragmentEnabled ?? caps.HasTlsFragment,
            HasEch = compatOverride?.EchEnabled ?? caps.HasEch,
            HasSmux = compatOverride?.SmuxEnabled ?? caps.HasSmux,
            Capabilities = caps.ToDto(),
            CompatibilityModeId = compatOverride is { HasAnyEffect: true } && !string.IsNullOrWhiteSpace(compatOverride.ModeId)
                ? compatOverride.ModeId
                : null,
            SourceFormat = node.SourceFormat is "YAML" or "URI" or "XRAY-JSON" or "SINGBOX-JSON" or "WG" ? node.SourceFormat : null,
            Port = node.Port,
            IsGaming = node.IsGaming,
            IsAiReady = node.IsAiReady,
            IsAdFreeYt = node.IsAdFreeYt,
            IsLte = node.IsLte,
            LteMultiplier = node.LteMultiplier,
            IsAuto = node.IsAuto,
            IsBridge = node.IsBridge,
            IsTorrentFriendly = node.IsTorrentFriendly,
            SubscriptionIndex = node.SubscriptionIndex,
            Section = node.Section,
            PingMs = node.PingMs
        };
    }
}

public sealed class CountrySummary
{
    public string CountryCode { get; set; } = "OTHER";
    public string CountryNameRu { get; set; } = "Другие";
    public int NodeCount { get; set; }
    public int LteNodeCount { get; set; }
    public int? BestPingMs { get; set; }
    public bool HasAiReady { get; set; }
    public bool HasGaming { get; set; }
    public bool HasAdFreeYt { get; set; }
    public string RecommendedServer { get; set; } = string.Empty;
    public string? RecommendedLteServer { get; set; }
}
