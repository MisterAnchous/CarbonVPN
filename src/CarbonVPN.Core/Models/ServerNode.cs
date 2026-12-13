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
    public int? PingMs { get; set; }

    [JsonIgnore]
    public Dictionary<string, object?> RawProxy { get; set; } = new(StringComparer.Ordinal);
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

    public string? Transport { get; set; }
    public string? Security { get; set; }

    // Only public, recognised labels cross IPC. Never expose the proxy dictionary.
    private static string? TransportOf(ServerNode node)
    {
        if (node.Protocol is "hysteria2" or "hy2" or "tuic") return "QUIC";
        return node.RawProxy.GetValueOrDefault("network")?.ToString()?.ToLowerInvariant() switch
        {
            "grpc" => "gRPC", "ws" => "WS", "http" => "HTTP", "h2" => "H2",
            "tcp" => "TCP", "quic" => "QUIC", "httpupgrade" => "HTTPUpgrade",
            null or "" when node.Protocol is "vless" or "vmess" or "trojan" => "TCP",
            _ => null
        };
    }

    private static string? SecurityOf(ServerNode node)
    {
        if (node.RawProxy.GetValueOrDefault("reality-opts") is not null) return "REALITY";
        if (node.Protocol is "hysteria2" or "hy2" or "tuic" or "trojan" ||
            bool.TryParse(node.RawProxy.GetValueOrDefault("tls")?.ToString(), out var tls) && tls) return "TLS";
        return null;
    }

    public static ServerNodeDto FromNode(ServerNode node) => new()
    {
        Id = node.Name,
        ProviderId = node.ProviderId,
        Name = node.DisplayName,
        CountryCode = node.CountryCode,
        CountryNameRu = node.CountryNameRu,
        Protocol = node.Protocol,
        Transport = TransportOf(node),
        Security = SecurityOf(node),
        SourceFormat = node.SourceFormat is "YAML" or "URI" ? node.SourceFormat : null,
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
