using System.Text.Json.Serialization;

namespace CarbonVPN.Core.Models;

public sealed class ServerNode
{
    public string Name { get; set; } = string.Empty;
    public string CountryCode { get; set; } = "OTHER";
    public string CountryNameRu { get; set; } = "Другие";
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
    public string Name { get; set; } = string.Empty;
    public string CountryCode { get; set; } = "OTHER";
    public string CountryNameRu { get; set; } = "Другие";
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

    public static ServerNodeDto FromNode(ServerNode node) => new()
    {
        Name = node.Name,
        CountryCode = node.CountryCode,
        CountryNameRu = node.CountryNameRu,
        Protocol = node.Protocol,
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
