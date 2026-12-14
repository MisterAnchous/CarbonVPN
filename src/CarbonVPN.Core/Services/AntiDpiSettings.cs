using System.Globalization;
using System.Net;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Validates, normalizes, and safely projects Anti-DPI 2026 settings
/// (TLS ClientHello fragmentation, ECH, and sing-mux/smux) onto compatible proxy nodes
/// without mutating cached subscription nodes or breaking incompatible protocols.
/// </summary>
public static class AntiDpiSettings
{
    public const string FragmentPresetBalanced = "balanced";
    public const string FragmentPresetAggressive = "aggressive";
    public const string FragmentPresetFast = "fast";
    public const string FragmentPresetCustom = "custom";

    public const string DefaultFragmentLength = "10-30";
    public const string DefaultFragmentInterval = "5-15";

    public const string SmuxProtocolH2Mux = "h2mux";
    public const string SmuxProtocolYamux = "yamux";
    public const string SmuxProtocolSmux = "smux";

    public const int DefaultSmuxMaxConnections = 4;
    public const int MinSmuxMaxConnections = 1;
    public const int MaxSmuxMaxConnections = 16;

    public const int MinFragmentLength = 1;
    public const int MaxFragmentLength = 16384;
    public const int MinFragmentIntervalMs = 0;
    public const int MaxFragmentIntervalMs = 500;
    public const int MaxEchConfigLength = 4096;

    public static bool IsValidTlsFragmentPreset(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        return raw.Trim().ToLowerInvariant() is FragmentPresetBalanced
            or FragmentPresetAggressive
            or FragmentPresetFast
            or FragmentPresetCustom;
    }

    public static string NormalizeTlsFragmentPreset(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return FragmentPresetBalanced;
        }

        return raw.Trim().ToLowerInvariant() switch
        {
            FragmentPresetAggressive => FragmentPresetAggressive,
            FragmentPresetFast => FragmentPresetFast,
            FragmentPresetCustom => FragmentPresetCustom,
            _ => FragmentPresetBalanced
        };
    }

    public static (string Length, string Interval) GetPresetFragmentRanges(string? preset) =>
        NormalizeTlsFragmentPreset(preset) switch
        {
            FragmentPresetAggressive => ("5-15", "10-25"),
            FragmentPresetFast => ("40-80", "2-8"),
            _ => (DefaultFragmentLength, DefaultFragmentInterval)
        };

    public static void ResolveEffectiveTlsFragment(AppConfig config, out string length, out string interval)
    {
        string preset = NormalizeTlsFragmentPreset(config.TlsFragmentPreset);
        if (preset != FragmentPresetCustom)
        {
            (length, interval) = GetPresetFragmentRanges(preset);
            return;
        }

        length = TryNormalizeRange(config.TlsFragmentLength, MinFragmentLength, MaxFragmentLength, out string normLen, out _)
            ? normLen
            : DefaultFragmentLength;
        interval = TryNormalizeRange(config.TlsFragmentInterval, MinFragmentIntervalMs, MaxFragmentIntervalMs, out string normInt, out _)
            ? normInt
            : DefaultFragmentInterval;
    }

    public static bool TryNormalizeRange(
        string? raw,
        int hardMin,
        int hardMax,
        out string normalized,
        out string? error)
    {
        normalized = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = AppLocalization.T("antidpi.rangeEmpty");
            return false;
        }

        string s = raw.Trim();
        if (s.Length > 32 || s.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            error = AppLocalization.T("antidpi.rangeFormat");
            return false;
        }

        int dash = s.IndexOf('-');
        if (dash >= 0)
        {
            if (dash == 0 || dash == s.Length - 1 || s.IndexOf('-', dash + 1) >= 0)
            {
                error = AppLocalization.T("antidpi.rangeTwoNumbers");
                return false;
            }

            if (!int.TryParse(s[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out int lo) ||
                !int.TryParse(s[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int hi))
            {
                error = AppLocalization.T("antidpi.rangeIntegersOnly");
                return false;
            }

            if (lo > hi)
            {
                (lo, hi) = (hi, lo);
            }

            if (lo < hardMin || hi > hardMax)
            {
                error = AppLocalization.F("antidpi.rangeBounds", hardMin, hardMax);
                return false;
            }

            normalized = lo == hi
                ? lo.ToString(CultureInfo.InvariantCulture)
                : $"{lo.ToString(CultureInfo.InvariantCulture)}-{hi.ToString(CultureInfo.InvariantCulture)}";
            return true;
        }

        if (!int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int single))
        {
            error = AppLocalization.T("antidpi.valueIntOrRange");
            return false;
        }

        if (single < hardMin || single > hardMax)
        {
            error = AppLocalization.F("antidpi.rangeBounds", hardMin, hardMax);
            return false;
        }

        normalized = single.ToString(CultureInfo.InvariantCulture);
        return true;
    }

    public static bool TryNormalizeEchQueryServerName(string? raw, out string normalized, out string? error)
    {
        normalized = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        string host = raw.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length > 253 ||
            host.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
            host.Contains("://", StringComparison.Ordinal) ||
            host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            IPAddress.TryParse(host, out _) ||
            !host.Contains('.', StringComparison.Ordinal))
        {
            error = AppLocalization.T("antidpi.echDomainInvalid");
            return false;
        }

        foreach (string label in host.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                error = AppLocalization.T("antidpi.echDomainMalformed");
                return false;
            }

            foreach (char c in label)
            {
                if (c is not ((>= 'a' and <= 'z') or (>= '0' and <= '9') or '-'))
                {
                    error = AppLocalization.T("antidpi.echDomainChars");
                    return false;
                }
            }
        }

        normalized = host;
        return true;
    }

    public static bool TryNormalizeEchConfig(string? raw, out string normalized, out string? error)
    {
        normalized = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            return true;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > MaxEchConfigLength || trimmed.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            error = AppLocalization.T("antidpi.echConfigBase64");
            return false;
        }

        try
        {
            byte[] decoded = Convert.FromBase64String(trimmed);
            if (decoded.Length < 4)
            {
                error = AppLocalization.T("antidpi.echConfigShort");
                return false;
            }

            normalized = Convert.ToBase64String(decoded);
            return true;
        }
        catch (FormatException)
        {
            error = AppLocalization.T("antidpi.echConfigInvalid");
            return false;
        }
    }

    public static bool IsValidSmuxProtocol(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        return raw.Trim().ToLowerInvariant() is SmuxProtocolH2Mux or SmuxProtocolYamux or SmuxProtocolSmux;
    }

    public static string NormalizeSmuxProtocol(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return SmuxProtocolH2Mux;
        }

        return raw.Trim().ToLowerInvariant() switch
        {
            SmuxProtocolYamux => SmuxProtocolYamux,
            SmuxProtocolSmux => SmuxProtocolSmux,
            _ => SmuxProtocolH2Mux
        };
    }

    public static int NormalizeSmuxMaxConnections(int value)
    {
        if (value <= 0)
        {
            return DefaultSmuxMaxConnections;
        }

        return Math.Clamp(value, MinSmuxMaxConnections, MaxSmuxMaxConnections);
    }

    public static List<Dictionary<string, object?>> BuildProxiesForMihomo(
        AppConfig config,
        IReadOnlyList<ServerNode> nodes)
    {
        bool anyOverride = config.TlsFragmentEnabled || config.EchEnabled || config.SmuxEnabled;
        if (!anyOverride)
        {
            return [.. nodes.Select(n => n.RawProxy)];
        }

        ResolveEffectiveTlsFragment(config, out string fragLen, out string fragInterval);
        string echQuery = TryNormalizeEchQueryServerName(config.EchQueryServerName, out string normQuery, out _)
            ? normQuery
            : string.Empty;
        string echConfig = TryNormalizeEchConfig(config.EchConfig, out string normEchCfg, out _)
            ? normEchCfg
            : string.Empty;
        string smuxProto = NormalizeSmuxProtocol(config.SmuxProtocol);
        int smuxMaxConn = NormalizeSmuxMaxConnections(config.SmuxMaxConnections);

        List<Dictionary<string, object?>> result = new(nodes.Count);
        foreach (ServerNode node in nodes)
        {
            Dictionary<string, object?> clone = new(node.RawProxy, StringComparer.Ordinal);

            if (config.TlsFragmentEnabled &&
                !clone.ContainsKey("tls-fragment") &&
                SupportsTlsFragment(node.Protocol, clone))
            {
                clone["tls-fragment"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["enabled"] = true,
                    ["length"] = fragLen,
                    ["interval"] = fragInterval
                };
            }

            if (config.EchEnabled && SupportsEch(node.Protocol, clone, out bool insidePluginOpts))
            {
                Dictionary<string, object?> echOpts = new(StringComparer.Ordinal)
                {
                    ["enable"] = true
                };
                if (!string.IsNullOrEmpty(echConfig))
                {
                    echOpts["config"] = echConfig;
                }
                else if (!string.IsNullOrEmpty(echQuery))
                {
                    echOpts["query-server-name"] = echQuery;
                }

                if (insidePluginOpts)
                {
                    if (clone.GetValueOrDefault("plugin-opts") is Dictionary<string, object?> existingPluginOpts &&
                        !existingPluginOpts.ContainsKey("ech-opts"))
                    {
                        Dictionary<string, object?> pluginOptsCopy = new(existingPluginOpts, StringComparer.Ordinal)
                        {
                            ["ech-opts"] = echOpts
                        };
                        clone["plugin-opts"] = pluginOptsCopy;
                    }
                }
                else if (!clone.ContainsKey("ech-opts"))
                {
                    clone["ech-opts"] = echOpts;
                }
            }

            if (config.SmuxEnabled &&
                !clone.ContainsKey("smux") &&
                SupportsSmux(node.Protocol, clone))
            {
                clone["smux"] = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["enabled"] = true,
                    ["protocol"] = smuxProto,
                    ["max-connections"] = smuxMaxConn,
                    ["min-streams"] = 4,
                    ["padding"] = config.SmuxPadding,
                    ["only-tcp"] = config.SmuxOnlyTcp
                };
            }

            result.Add(clone);
        }

        return result;
    }

    public static bool SupportsTlsFragment(string? protocol, Dictionary<string, object?> proxy)
    {
        string proto = (protocol ?? string.Empty).Trim().ToLowerInvariant();
        string network = TextOf(proxy, "network")?.ToLowerInvariant() ?? string.Empty;

        return proto switch
        {
            "vless" or "vmess" => IsTruthy(proxy.GetValueOrDefault("tls")) && network != "quic",
            "trojan" or "anytls" => true,
            "trusttunnel" => !IsTruthy(proxy.GetValueOrDefault("quic")),
            "ss" or "shadowsocks" => IsShadowsocksTlsPlugin(proxy, includeAllTlsPlugins: true),
            _ => false
        };
    }

    public static bool SupportsEch(string? protocol, Dictionary<string, object?> proxy, out bool insidePluginOpts)
    {
        insidePluginOpts = false;
        if (proxy.GetValueOrDefault("reality-opts") is not null ||
            proxy.GetValueOrDefault("shadow-tls-opts") is not null ||
            proxy.GetValueOrDefault("restls-opts") is not null ||
            proxy.GetValueOrDefault("jls-opts") is not null)
        {
            return false;
        }

        string proto = (protocol ?? string.Empty).Trim().ToLowerInvariant();
        switch (proto)
        {
            case "vless":
            case "vmess":
                return IsTruthy(proxy.GetValueOrDefault("tls"));
            case "trojan":
            case "anytls":
            case "hysteria":
            case "hysteria2":
            case "hy2":
            case "tuic":
            case "trusttunnel":
                return true;
            case "ss":
            case "shadowsocks":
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

    public static bool SupportsSmux(string? protocol, Dictionary<string, object?> proxy)
    {
        string proto = (protocol ?? string.Empty).Trim().ToLowerInvariant();
        string network = TextOf(proxy, "network")?.ToLowerInvariant() ?? string.Empty;

        switch (proto)
        {
            case "vless":
            {
                string flow = TextOf(proxy, "flow")?.ToLowerInvariant() ?? string.Empty;
                if (flow.Contains("vision", StringComparison.Ordinal))
                {
                    return false;
                }

                return network is not ("xhttp" or "splithttp" or "grpc" or "quic");
            }
            case "vmess":
            case "trojan":
                return network is not ("grpc" or "quic");
            case "ss":
            case "shadowsocks":
            {
                string plugin = TextOf(proxy, "plugin")?.ToLowerInvariant() ?? string.Empty;
                return plugin != "kcptun";
            }
            default:
                return false;
        }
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

    private static string? TextOf(Dictionary<string, object?> dict, string key) =>
        dict.GetValueOrDefault(key)?.ToString()?.Trim();

    private static bool IsTruthy(object? value) => value switch
    {
        bool b => b,
        int i => i != 0,
        long l => l != 0,
        string s => s.Equals("true", StringComparison.OrdinalIgnoreCase) || s == "1",
        _ => false
    };
}
