using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Single source of truth describing the capabilities and active features of a
/// protocol + transport + security combination in CarbonVPN's pinned mihomo core.
/// Used across import validation, Anti-DPI / compatibility config generation,
/// UI metadata projection, and connection compatibility diagnostics.
/// </summary>
public sealed record ProtocolCapabilities
{
    public string Protocol { get; init; } = string.Empty;
    public string? Transport { get; init; }
    public string? Security { get; init; }

    // Core capability flags (separately accounting for all 9 dimensions)
    public bool SupportsTlsFragment { get; init; }
    public bool SupportsEch { get; init; }
    public bool EchInPluginOpts { get; init; }
    public bool SupportsSmux { get; init; }
    public bool SupportsVision { get; init; }
    public bool SupportsReality { get; init; }
    public bool SupportsXhttp { get; init; }
    public bool SupportsHttp3 { get; init; }
    public bool SupportsUdp { get; init; }
    public bool SupportsChains { get; init; }

    // Configured state on the inspected node
    public bool HasTlsFragment { get; init; }
    public bool HasEch { get; init; }
    public bool HasSmux { get; init; }
    public bool HasVision { get; init; }
    public bool HasReality { get; init; }
    public bool HasXhttp { get; init; }
    public bool HasChain { get; init; }
    public bool UsesTls { get; init; }
    public bool UsesUdp { get; init; }
    public bool UsesQuic { get; init; }
    public bool AllowsInsecureTls { get; init; }

    public ProtocolCapabilitiesDto ToDto() => new()
    {
        TlsFragment = SupportsTlsFragment,
        Ech = SupportsEch,
        Smux = SupportsSmux,
        Vision = SupportsVision,
        Reality = SupportsReality,
        Xhttp = SupportsXhttp,
        Http3 = SupportsHttp3,
        Udp = SupportsUdp,
        Chains = SupportsChains
    };

    internal string? Incompatibility => this switch
    {
        { HasVision: true, SupportsVision: false } => "incompatible_vision_transport",
        { HasXhttp: true, SupportsXhttp: false } => "unsupported_transport:xhttp",
        { HasReality: true, SupportsReality: false } => "unsupported_reality",
        { HasSmux: true, SupportsSmux: false } => "incompatible_multiplex",
        { HasEch: true, SupportsEch: false } => "unsupported_ech",
        { HasTlsFragment: true, SupportsTlsFragment: false } => "unsupported_tls_fragment",
        _ => null
    };

    public static ProtocolCapabilities Inspect(ServerNode node)
    {
        ArgumentNullException.ThrowIfNull(node);
        return Inspect(node.Protocol, node.RawProxy);
    }

    public static ProtocolCapabilities Inspect(string? protocol, Dictionary<string, object?>? proxy)
    {
        Dictionary<string, object?> map = proxy ?? new Dictionary<string, object?>(StringComparer.Ordinal);
        string proto = NormalizeProtocol(protocol ?? TextOf(map, "type"));
        string? rawNetwork = TextOf(map, "network")?.ToLowerInvariant();
        string? transport = ResolveTransport(proto, map, rawNetwork);
        string? security = ResolveSecurity(proto, map);

        bool hasReality = map.GetValueOrDefault("reality-opts") is not null;
        bool hasCustomTlsWrapper = hasReality ||
                                   map.GetValueOrDefault("shadow-tls-opts") is not null ||
                                   map.GetValueOrDefault("restls-opts") is not null ||
                                   map.GetValueOrDefault("jls-opts") is not null;
        string flow = TextOf(map, "flow")?.ToLowerInvariant() ?? string.Empty;
        bool hasVision = proto == "vless" && flow.Contains("vision", StringComparison.Ordinal);
        bool hasXhttp = proto == "vless" && rawNetwork is "xhttp" or "splithttp";
        bool hasChain = !string.IsNullOrWhiteSpace(TextOf(map, "dialer-proxy"));
        bool hasTlsFragment = IsTruthy(MapOf(map, "tls-fragment")?.GetValueOrDefault("enabled"));
        bool hasEch = HasEchConfigured(map);
        bool hasSmux = IsTruthy(MapOf(map, "smux")?.GetValueOrDefault("enabled"));
        bool allowsInsecureTls = IsTruthy(map.GetValueOrDefault("skip-cert-verify")) ||
                                 IsTruthy(MapOf(map, "plugin-opts")?.GetValueOrDefault("skip-cert-verify"));

        bool usesQuic = string.Equals(transport, "QUIC", StringComparison.OrdinalIgnoreCase);
        bool usesTls = !string.IsNullOrEmpty(security);
        bool isSupportedProtocol = IsKnownProtocol(proto);

        bool supportsTlsFragment = ComputeSupportsTlsFragment(proto, map, rawNetwork, hasReality);
        bool supportsEch = ComputeSupportsEch(proto, map, hasCustomTlsWrapper, out bool echInPluginOpts);
        bool supportsSmux = ComputeSupportsSmux(proto, map, rawNetwork, hasVision);
        bool supportsVision = proto == "vless" &&
                              usesTls &&
                              string.Equals(transport, "TCP", StringComparison.OrdinalIgnoreCase);
        bool supportsReality = proto is "vless" or "vmess" or "trojan" &&
                               rawNetwork is not ("quic" or "mkcp" or "kcp");
        bool supportsXhttp = proto == "vless";
        bool supportsHttp3 = ComputeSupportsHttp3(proto, map, usesQuic);
        bool supportsUdp = isSupportedProtocol && proto is not ("http" or "ssh");
        bool supportsChains = isSupportedProtocol;

        bool usesUdp = supportsUdp && (
            usesQuic ||
            proto is "wireguard" or "hysteria" or "hysteria2" or "tuic" or "shadowquic" ||
            (proto == "openvpn" && !string.Equals(transport, "TCP", StringComparison.OrdinalIgnoreCase)) ||
            (proto == "mieru" && string.Equals(transport, "UDP", StringComparison.OrdinalIgnoreCase)) ||
            (proto == "masque" && !string.Equals(transport, "H2", StringComparison.OrdinalIgnoreCase)) ||
            IsTruthy(map.GetValueOrDefault("udp")) ||
            IsTruthy(map.GetValueOrDefault("udp-over-tcp")));

        return new ProtocolCapabilities
        {
            Protocol = proto,
            Transport = transport,
            Security = security,
            SupportsTlsFragment = supportsTlsFragment,
            SupportsEch = supportsEch,
            EchInPluginOpts = echInPluginOpts,
            SupportsSmux = supportsSmux,
            SupportsVision = supportsVision,
            SupportsReality = supportsReality,
            SupportsXhttp = supportsXhttp,
            SupportsHttp3 = supportsHttp3,
            SupportsUdp = supportsUdp,
            SupportsChains = supportsChains,
            HasTlsFragment = hasTlsFragment,
            HasEch = hasEch,
            HasSmux = hasSmux,
            HasVision = hasVision,
            HasReality = hasReality,
            HasXhttp = hasXhttp,
            HasChain = hasChain,
            UsesTls = usesTls,
            UsesUdp = usesUdp,
            UsesQuic = usesQuic,
            AllowsInsecureTls = allowsInsecureTls
        };
    }

    public static string NormalizeProtocol(string? protocol)
    {
        string raw = (protocol ?? string.Empty).Trim().ToLowerInvariant();
        return raw switch
        {
            "shadowsocks" => "ss",
            "hy2" => "hysteria2",
            "wg" => "wireguard",
            "socks" => "socks5",
            _ => raw
        };
    }

    /// <summary>
    /// Validates whether a given protocol + transport combination is supported by CarbonVPN's mihomo core.
    /// Used by JSON/URI converters so transport support rules remain centralized.
    /// </summary>
    public static bool IsTransportSupported(string? protocol, string? transport)
    {
        string proto = NormalizeProtocol(protocol);
        string tr = (transport ?? string.Empty).Trim().ToLowerInvariant();
        if (tr.Length == 0 || tr is "tcp" or "raw")
        {
            return proto is "vless" or "vmess" or "trojan" or "ss" or "ssr" or "socks5" or "http"
                or "anytls" or "mieru" or "ssh" or "snell" or "sudoku" or "gost-relay" or "openvpn";
        }

        return (proto, tr) switch
        {
            ("vless", "ws" or "httpupgrade" or "grpc" or "h2" or "http" or "xhttp" or "splithttp") => true,
            ("vmess", "ws" or "httpupgrade" or "grpc" or "h2" or "http" or "kcp" or "mkcp") => true,
            ("trojan", "ws" or "httpupgrade" or "grpc") => true,
            ("ss", "ws" or "httpupgrade" or "obfs" or "kcptun" or "shadow-tls" or "restls" or "jls") => true,
            ("hysteria" or "hysteria2" or "tuic" or "shadowquic", "quic" or "udp") => true,
            ("wireguard", "udp" or "awg") => true,
            ("masque", "quic" or "h2") => true,
            ("trusttunnel", "h2" or "quic") => true,
            ("mieru", "udp") => true,
            ("openvpn", "udp") => true,
            ("sudoku", "ws" or "http") => true,
            ("snell", "obfs") => true,
            _ => false
        };
    }

    // Predict the pinned core's actual adapter after per-node settings.
    // Game and chain eligibility still requires the source to opt in to UDP.
    internal static bool TcpOnlyAdapter(Dictionary<string, object?> proxy)
    {
        if (MapOf(proxy, "smux") is { } mux && IsTruthy(mux.GetValueOrDefault("enabled")) &&
            !IsTruthy(mux.GetValueOrDefault("only-tcp"))) return false;
        return proxy.GetValueOrDefault("type") switch
        {
            "http" or "ssh" => true,
            "hysteria" or "hysteria2" or "tuic" or "openvpn" or "shadowquic" or "sudoku" => false,
            "masque" when proxy.GetValueOrDefault("network") is "h3-l4proxy" => true,
            _ => !IsTruthy(proxy.GetValueOrDefault("udp"))
        };
    }

    private static bool IsKnownProtocol(string proto) => proto is
        "vless" or "vmess" or "trojan" or "ss" or "ssr" or
        "hysteria" or "hysteria2" or "tuic" or "wireguard" or
        "socks5" or "http" or "anytls" or "mieru" or "masque" or
        "ssh" or "snell" or "shadowquic" or "sudoku" or
        "trusttunnel" or "gost-relay" or "openvpn";

    private static bool ComputeSupportsTlsFragment(
        string proto,
        Dictionary<string, object?> proxy,
        string? rawNetwork,
        bool hasReality)
    {
        switch (proto)
        {
            case "vless":
            case "vmess":
                return (IsTruthy(proxy.GetValueOrDefault("tls")) || hasReality) &&
                       rawNetwork is not ("quic" or "kcp" or "mkcp");
            case "trojan":
            case "anytls":
                return rawNetwork is not ("quic" or "kcp" or "mkcp");
            case "trusttunnel":
                return !IsTruthy(proxy.GetValueOrDefault("quic"));
            case "gost-relay":
            case "http":
            case "socks5":
                return IsTruthy(proxy.GetValueOrDefault("tls"));
            case "masque":
                return string.Equals(rawNetwork, "h2", StringComparison.OrdinalIgnoreCase);
            case "ss":
                return IsShadowsocksTlsPlugin(proxy, includeAllTlsPlugins: true) ||
                       proxy.GetValueOrDefault("shadow-tls-opts") is not null ||
                       proxy.GetValueOrDefault("restls-opts") is not null ||
                       proxy.GetValueOrDefault("jls-opts") is not null;
            case "snell":
            {
                string? mode = TextOf(MapOf(proxy, "obfs-opts"), "mode")?.ToLowerInvariant();
                return mode is "tls" or "shadow-tls" or "restls" or "jls";
            }
            case "sudoku":
                return IsTruthy(proxy.GetValueOrDefault("http-mask-tls")) ||
                       IsTruthy(MapOf(proxy, "httpmask")?.GetValueOrDefault("tls"));
            default:
                return false;
        }
    }

    private static bool ComputeSupportsEch(
        string proto,
        Dictionary<string, object?> proxy,
        bool hasCustomTlsWrapper,
        out bool insidePluginOpts)
    {
        insidePluginOpts = false;
        if (hasCustomTlsWrapper)
        {
            return false;
        }

        switch (proto)
        {
            case "vless":
            case "vmess":
                return IsTruthy(proxy.GetValueOrDefault("tls"));
            case "trojan":
            case "anytls":
            case "hysteria":
            case "hysteria2":
            case "tuic":
            case "trusttunnel":
                return true;
            case "ss":
                if (IsShadowsocksTlsPlugin(proxy, includeAllTlsPlugins: false))
                {
                    insidePluginOpts = true;
                    return true;
                }
                return false;
            default:
                return false;
        }
    }

    private static bool ComputeSupportsSmux(
        string proto,
        Dictionary<string, object?> proxy,
        string? rawNetwork,
        bool hasVision)
    {
        switch (proto)
        {
            case "vless":
                if (hasVision)
                {
                    return false;
                }
                return rawNetwork is not ("xhttp" or "splithttp" or "grpc" or "quic" or "kcp" or "mkcp");
            case "vmess":
            case "trojan":
                return rawNetwork is not ("grpc" or "quic" or "kcp" or "mkcp");
            case "ss":
            {
                string plugin = TextOf(proxy, "plugin")?.ToLowerInvariant() ?? string.Empty;
                return plugin != "kcptun";
            }
            default:
                return false;
        }
    }

    private static bool ComputeSupportsHttp3(string proto, Dictionary<string, object?> proxy, bool usesQuic)
    {
        if (usesQuic || proto is "hysteria" or "hysteria2" or "tuic" or "shadowquic")
        {
            return true;
        }

        if (proto == "masque")
        {
            return !string.Equals(TextOf(proxy, "network"), "h2", StringComparison.OrdinalIgnoreCase);
        }

        if (proto == "trusttunnel")
        {
            return IsTruthy(proxy.GetValueOrDefault("quic"));
        }

        return false;
    }

    private static string? ResolveTransport(string proto, Dictionary<string, object?> proxy, string? rawNetwork)
    {
        switch (proto)
        {
            case "hysteria2":
            case "hysteria":
            case "tuic":
            case "shadowquic":
                return "QUIC";
            case "wireguard":
                return proxy.GetValueOrDefault("amnezia-wg-option") is not null ? "AWG" : "UDP";
            case "masque":
                return string.Equals(rawNetwork, "h2", StringComparison.OrdinalIgnoreCase)
                    ? "H2"
                    : "QUIC";
            case "mieru":
            {
                string? tr = TextOf(proxy, "transport")?.ToUpperInvariant();
                return tr is "TCP" or "UDP" ? tr : "TCP";
            }
            case "anytls":
            case "ssh":
            case "gost-relay":
                return "TCP";
            case "trusttunnel":
                return IsTruthy(proxy.GetValueOrDefault("quic")) ? "QUIC" : "H2";
            case "openvpn":
                return TextOf(proxy, "proto")?.StartsWith("tcp", StringComparison.OrdinalIgnoreCase) == true
                    ? "TCP"
                    : "UDP";
            case "ss":
            {
                string? plugin = TextOf(proxy, "plugin")?.ToLowerInvariant();
                Dictionary<string, object?>? pluginOpts = MapOf(proxy, "plugin-opts");
                return plugin switch
                {
                    "v2ray-plugin" or "gost-plugin" =>
                        IsTruthy(pluginOpts?.GetValueOrDefault("v2ray-http-upgrade")) ? "HTTPUpgrade" : "WS",
                    "obfs" => "obfs",
                    "kcptun" => "KCP",
                    "shadow-tls" or "restls" or "jls" => "TCP",
                    _ => null
                };
            }
            case "snell":
            {
                string? mode = TextOf(MapOf(proxy, "obfs-opts"), "mode")?.ToLowerInvariant();
                return mode is "http" or "tls" ? "obfs" : "TCP";
            }
            case "sudoku":
            {
                Dictionary<string, object?>? maskOpts = MapOf(proxy, "httpmask");
                string? maskMode = (TextOf(maskOpts, "mode") ?? TextOf(proxy, "http-mask-mode"))?.ToLowerInvariant();
                if (maskMode == "ws") return "WS";
                if (IsTruthy(proxy.GetValueOrDefault("http-mask")) ||
                    (maskOpts is not null && !IsTruthy(maskOpts.GetValueOrDefault("disable"))))
                    return "HTTP";
                return "TCP";
            }
        }

        if (rawNetwork == "ws" && IsTruthy(MapOf(proxy, "ws-opts")?.GetValueOrDefault("v2ray-http-upgrade")))
        {
            return "HTTPUpgrade";
        }

        return rawNetwork switch
        {
            "xhttp" or "splithttp" => "XHTTP",
            "grpc" => "gRPC",
            "ws" => "WS",
            "http" => "HTTP",
            "h2" => "H2",
            "tcp" => "TCP",
            "quic" => "QUIC",
            "kcp" or "mkcp" => "KCP",
            "httpupgrade" => "HTTPUpgrade",
            null or "" when proto is "vless" or "vmess" or "trojan" => "TCP",
            _ => null
        };
    }

    private static string? ResolveSecurity(string proto, Dictionary<string, object?> proxy)
    {
        if (proxy.GetValueOrDefault("reality-opts") is not null) return "REALITY";

        string? plugin = proto == "ss" ? TextOf(proxy, "plugin")?.ToLowerInvariant() : null;
        string? snellObfs = proto == "snell" ? TextOf(MapOf(proxy, "obfs-opts"), "mode")?.ToLowerInvariant() : null;

        if (proxy.GetValueOrDefault("shadow-tls-opts") is not null || plugin == "shadow-tls" || snellObfs == "shadow-tls")
            return "ShadowTLS";
        if (proxy.GetValueOrDefault("restls-opts") is not null || plugin == "restls" || snellObfs == "restls")
            return "Restls";
        if (proxy.GetValueOrDefault("jls-opts") is not null || plugin == "jls" || snellObfs == "jls")
            return "JLS";

        if (proto is "hysteria2" or "hysteria" or "tuic" or "trojan" or "anytls" or "masque" or "trusttunnel" or "shadowquic" ||
            IsTruthy(proxy.GetValueOrDefault("tls")))
            return "TLS";

        if (plugin is "v2ray-plugin" or "gost-plugin" &&
            IsTruthy(MapOf(proxy, "plugin-opts")?.GetValueOrDefault("tls")))
            return "TLS";

        if (proto == "sudoku" &&
            (IsTruthy(proxy.GetValueOrDefault("http-mask-tls")) ||
             IsTruthy(MapOf(proxy, "httpmask")?.GetValueOrDefault("tls"))))
            return "TLS";

        return null;
    }

    private static bool HasEchConfigured(Dictionary<string, object?> proxy)
    {
        if (IsTruthy(MapOf(proxy, "ech-opts")?.GetValueOrDefault("enable")))
        {
            return true;
        }

        Dictionary<string, object?>? pluginOpts = MapOf(proxy, "plugin-opts");
        return IsTruthy(MapOf(pluginOpts, "ech-opts")?.GetValueOrDefault("enable"));
    }

    private static bool IsShadowsocksTlsPlugin(Dictionary<string, object?> proxy, bool includeAllTlsPlugins)
    {
        string plugin = TextOf(proxy, "plugin")?.ToLowerInvariant() ?? string.Empty;
        if (includeAllTlsPlugins && plugin is "shadow-tls" or "restls" or "jls")
        {
            return true;
        }

        if (plugin is "v2ray-plugin" or "gost-plugin" &&
            proxy.GetValueOrDefault("plugin-opts") is Dictionary<string, object?> pluginOpts)
        {
            return IsTruthy(pluginOpts.GetValueOrDefault("tls"));
        }

        return false;
    }

    private static Dictionary<string, object?>? MapOf(Dictionary<string, object?>? dict, string key) =>
        dict?.GetValueOrDefault(key) as Dictionary<string, object?>;

    private static string? TextOf(Dictionary<string, object?>? dict, string key) =>
        dict?.GetValueOrDefault(key)?.ToString()?.Trim();

    internal static bool IsTruthy(object? value) => value switch
    {
        System.Text.Json.JsonElement element => IsTruthy(element.ToString()),
        bool b => b,
        int i => i != 0,
        long l => l != 0,
        string s => s.Equals("true", StringComparison.OrdinalIgnoreCase) || s == "1",
        _ => false
    };
}
