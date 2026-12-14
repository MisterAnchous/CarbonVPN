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

    // Shared by one parsed response. Never stored in config.json or sent to the UI.
    internal Services.ClashRouting? Routing { get; set; }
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
    public bool HasTlsFragment { get; set; }
    public bool HasEch { get; set; }
    public bool HasSmux { get; set; }

    // Only public, recognised labels cross IPC. Never expose the proxy dictionary.
    private static Dictionary<string, object?>? MapOf(Dictionary<string, object?> dict, string key) =>
        dict.GetValueOrDefault(key) as Dictionary<string, object?>;

    private static string? TextOf(Dictionary<string, object?>? dict, string key) =>
        dict?.GetValueOrDefault(key)?.ToString()?.Trim();

    private static bool IsEnabled(object? value) => value switch
    {
        bool b => b,
        int i => i != 0,
        long l => l != 0,
        string s => s.Equals("true", StringComparison.OrdinalIgnoreCase) || s == "1",
        _ => false
    };

    private static string? TransportOf(ServerNode node)
    {
        string proto = node.Protocol.ToLowerInvariant();
        switch (proto)
        {
            case "hysteria2":
            case "hy2":
            case "hysteria":
            case "tuic":
            case "shadowquic":
                return "QUIC";
            case "wireguard":
                return node.RawProxy.GetValueOrDefault("amnezia-wg-option") is not null ? "AWG" : "UDP";
            case "masque":
                return string.Equals(TextOf(node.RawProxy, "network"), "h2", StringComparison.OrdinalIgnoreCase)
                    ? "H2"
                    : "QUIC";
            case "mieru":
            {
                string? tr = TextOf(node.RawProxy, "transport")?.ToUpperInvariant();
                return tr is "TCP" or "UDP" ? tr : "TCP";
            }
            case "anytls":
            case "ssh":
            case "gost-relay":
                return "TCP";
            case "trusttunnel":
                return IsEnabled(node.RawProxy.GetValueOrDefault("quic")) ? "QUIC" : "H2";
            case "openvpn":
                return TextOf(node.RawProxy, "proto")?.StartsWith("tcp", StringComparison.OrdinalIgnoreCase) == true
                    ? "TCP"
                    : "UDP";
            case "ss":
            case "shadowsocks":
            {
                string? plugin = TextOf(node.RawProxy, "plugin")?.ToLowerInvariant();
                Dictionary<string, object?>? pluginOpts = MapOf(node.RawProxy, "plugin-opts");
                return plugin switch
                {
                    "v2ray-plugin" or "gost-plugin" =>
                        IsEnabled(pluginOpts?.GetValueOrDefault("v2ray-http-upgrade")) ? "HTTPUpgrade" : "WS",
                    "obfs" => "obfs",
                    "kcptun" => "KCP",
                    "shadow-tls" or "restls" or "jls" => "TCP",
                    _ => null
                };
            }
            case "snell":
            {
                string? mode = TextOf(MapOf(node.RawProxy, "obfs-opts"), "mode")?.ToLowerInvariant();
                return mode is "http" or "tls" ? "obfs" : "TCP";
            }
            case "sudoku":
            {
                Dictionary<string, object?>? maskOpts = MapOf(node.RawProxy, "httpmask");
                string? maskMode = (TextOf(maskOpts, "mode") ?? TextOf(node.RawProxy, "http-mask-mode"))?.ToLowerInvariant();
                if (maskMode == "ws") return "WS";
                if (IsEnabled(node.RawProxy.GetValueOrDefault("http-mask")) ||
                    (maskOpts is not null && !IsEnabled(maskOpts.GetValueOrDefault("disable"))))
                    return "HTTP";
                return "TCP";
            }
        }

        string? network = TextOf(node.RawProxy, "network")?.ToLowerInvariant();
        if (network == "ws" && IsEnabled(MapOf(node.RawProxy, "ws-opts")?.GetValueOrDefault("v2ray-http-upgrade")))
        {
            return "HTTPUpgrade";
        }

        return network switch
        {
            "xhttp" or "splithttp" => "XHTTP",
            "grpc" => "gRPC",
            "ws" => "WS",
            "http" => "HTTP",
            "h2" => "H2",
            "tcp" => "TCP",
            "quic" => "QUIC",
            "httpupgrade" => "HTTPUpgrade",
            null or "" when proto is "vless" or "vmess" or "trojan" => "TCP",
            _ => null
        };
    }

    private static string? SecurityOf(ServerNode node)
    {
        if (node.RawProxy.GetValueOrDefault("reality-opts") is not null) return "REALITY";

        string proto = node.Protocol.ToLowerInvariant();
        string? plugin = proto is "ss" or "shadowsocks" ? TextOf(node.RawProxy, "plugin")?.ToLowerInvariant() : null;
        string? snellObfs = proto == "snell" ? TextOf(MapOf(node.RawProxy, "obfs-opts"), "mode")?.ToLowerInvariant() : null;

        if (node.RawProxy.GetValueOrDefault("shadow-tls-opts") is not null || plugin == "shadow-tls" || snellObfs == "shadow-tls")
            return "ShadowTLS";
        if (node.RawProxy.GetValueOrDefault("restls-opts") is not null || plugin == "restls" || snellObfs == "restls")
            return "Restls";
        if (node.RawProxy.GetValueOrDefault("jls-opts") is not null || plugin == "jls" || snellObfs == "jls")
            return "JLS";

        if (proto is "hysteria2" or "hy2" or "hysteria" or "tuic" or "trojan" or "anytls" or "masque" or "trusttunnel" or "shadowquic" ||
            IsEnabled(node.RawProxy.GetValueOrDefault("tls")))
            return "TLS";

        if (plugin is "v2ray-plugin" or "gost-plugin" &&
            IsEnabled(MapOf(node.RawProxy, "plugin-opts")?.GetValueOrDefault("tls")))
            return "TLS";

        if (proto == "sudoku" &&
            (IsEnabled(node.RawProxy.GetValueOrDefault("http-mask-tls")) ||
             IsEnabled(MapOf(node.RawProxy, "httpmask")?.GetValueOrDefault("tls"))))
            return "TLS";

        return null;
    }

    private static bool HasEchOf(ServerNode node)
    {
        if (IsEnabled(MapOf(node.RawProxy, "ech-opts")?.GetValueOrDefault("enable")))
        {
            return true;
        }

        Dictionary<string, object?>? pluginOpts = MapOf(node.RawProxy, "plugin-opts");
        return IsEnabled(MapOf(pluginOpts ?? new Dictionary<string, object?>(), "ech-opts")?.GetValueOrDefault("enable"));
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
        HasTlsFragment = IsEnabled(MapOf(node.RawProxy, "tls-fragment")?.GetValueOrDefault("enabled")),
        HasEch = HasEchOf(node),
        HasSmux = IsEnabled(MapOf(node.RawProxy, "smux")?.GetValueOrDefault("enabled")),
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
