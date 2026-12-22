using System.Net;
using CarbonVPN.Core.Localization;
using System.Net.Sockets;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Validates and normalizes built-in and custom DNS resolvers (DoH, DoT, DoQ, and IP literals)
/// without permitting YAML/policy injection or local loopback recursion.
/// </summary>
public static class DnsSettings
{
    public const int MaxCustomServers = 6;
    public const int MaxServerLength = 200;

    public static bool IsValidPresetId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        return string.Equals(trimmed, DnsPresetsCatalog.CustomProfileId, StringComparison.OrdinalIgnoreCase) ||
               PresetCatalog.Dns.TryGetDnsProfile(trimmed, out _);
    }

    public static string NormalizePresetId(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return DnsPresetsCatalog.AutoProfileId;
        }

        string trimmed = raw.Trim();
        if (string.Equals(trimmed, DnsPresetsCatalog.CustomProfileId, StringComparison.OrdinalIgnoreCase))
        {
            return DnsPresetsCatalog.CustomProfileId;
        }

        return PresetCatalog.Dns.TryGetDnsProfile(trimmed, out DnsProfilePreset profile)
            ? profile.Id
            : DnsPresetsCatalog.AutoProfileId;
    }

    public static bool TryNormalizeCustomServer(string? raw, out string normalized, out string? error)
    {
        normalized = string.Empty;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = AppLocalization.T("dns.emptyAddress");
            return false;
        }

        string s = raw.Trim();
        if (s.Length > MaxServerLength)
        {
            error = AppLocalization.F("dns.tooLong", MaxServerLength);
            return false;
        }

        foreach (char c in s)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c) ||
                c is '#' or '@' or ',' or ';' or '\'' or '"' or '\\')
            {
                error = AppLocalization.F("dns.invalidChar", s);
                return false;
            }
        }

        int schemeIdx = s.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx >= 0)
        {
            string scheme = s[..schemeIdx].ToLowerInvariant();
            if (scheme is not ("https" or "tls" or "quic"))
            {
                error = AppLocalization.T("dns.unsupportedScheme");
                return false;
            }

            if (!Uri.TryCreate(s, UriKind.Absolute, out Uri? uri))
            {
                error = AppLocalization.F("dns.invalidAddress", s);
                return false;
            }

            if (!string.IsNullOrEmpty(uri.UserInfo) || !string.IsNullOrEmpty(uri.Fragment))
            {
                error = AppLocalization.F("dns.invalidFormat", s);
                return false;
            }

            string host = uri.Host.Trim('[', ']');
            if (!IsValidRemoteDnsHost(host))
            {
                error = AppLocalization.F("dns.invalidHost", host);
                return false;
            }

            if (uri.Port is < 1 or > 65535 && !uri.IsDefaultPort)
            {
                error = AppLocalization.F("dns.invalidPort", s);
                return false;
            }

            if (scheme == "https")
            {
                string authorityHost = uri.HostNameType == UriHostNameType.IPv6 ? $"[{host}]" : host.ToLowerInvariant();
                string portPart = uri.IsDefaultPort ? string.Empty : $":{uri.Port}";
                string path = string.IsNullOrEmpty(uri.AbsolutePath) || uri.AbsolutePath == "/"
                    ? "/dns-query"
                    : uri.AbsolutePath;
                normalized = $"https://{authorityHost}{portPart}{path}{uri.Query}";
                return true;
            }

            if ((!string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/") || !string.IsNullOrEmpty(uri.Query))
            {
                error = AppLocalization.F("dns.hostPortOnly", scheme);
                return false;
            }

            int port = uri.Port > 0 ? uri.Port : 853;
            string formattedHost = uri.HostNameType == UriHostNameType.IPv6 ? $"[{host}]" : host.ToLowerInvariant();
            normalized = $"{scheme}://{formattedHost}:{port}";
            return true;
        }

        // Plain IPv4 or IPv6 literal with optional :port.
        if (TryParseRemoteIpEndpoint(s, out string normalizedIp))
        {
            normalized = normalizedIp;
            return true;
        }

        error = AppLocalization.F("dns.invalidEntry", s);
        return false;
    }

    public static bool TryNormalizeCustomServerList(
        IEnumerable<string>? rawServers,
        out List<string> normalized,
        out string? error)
    {
        normalized = [];
        error = null;

        if (rawServers is null)
        {
            return true;
        }

        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string entry in rawServers)
        {
            if (string.IsNullOrWhiteSpace(entry))
            {
                continue;
            }

            string[] tokens = entry.Split(['\r', '\n', ',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            foreach (string token in tokens)
            {
                if (!TryNormalizeCustomServer(token, out string clean, out error))
                {
                    normalized.Clear();
                    return false;
                }

                if (seen.Add(clean))
                {
                    if (normalized.Count >= MaxCustomServers)
                    {
                        error = AppLocalization.F("dns.tooManyServers", MaxCustomServers);
                        normalized.Clear();
                        return false;
                    }

                    normalized.Add(clean);
                }
            }
        }

        return true;
    }

    public static List<string> SanitizeStoredCustomServers(IEnumerable<string>? rawServers)
    {
        List<string> result = [];
        if (rawServers is null)
        {
            return result;
        }

        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string item in rawServers)
        {
            if (TryNormalizeCustomServer(item, out string clean, out _) && seen.Add(clean))
            {
                result.Add(clean);
                if (result.Count >= MaxCustomServers)
                {
                    break;
                }
            }
        }

        return result;
    }

    public static void ResolveEffectiveVpnDns(
        AppConfig config,
        out List<string> vpnServers,
        out List<string> bootstrapIps)
    {
        DnsPresetsCatalog catalog = PresetCatalog.Dns;
        string presetId = NormalizePresetId(config.DnsPreset);

        if (string.Equals(presetId, DnsPresetsCatalog.CustomProfileId, StringComparison.OrdinalIgnoreCase))
        {
            List<string> validCustom = SanitizeStoredCustomServers(config.CustomDnsServers);
            if (validCustom.Count > 0)
            {
                vpnServers = validCustom;
                bootstrapIps = [.. catalog.DefaultBootstrap];
                foreach (string server in validCustom)
                {
                    if (TryExtractBootstrapIp(server, out string ip) &&
                        !bootstrapIps.Contains(ip, StringComparer.OrdinalIgnoreCase))
                    {
                        bootstrapIps.Add(ip);
                    }
                }
                return;
            }
        }

        DnsProfilePreset profile = catalog.GetDnsProfile(presetId);
        vpnServers = [.. profile.Servers];
        bootstrapIps = [.. profile.Bootstrap];
    }

    private static bool TryExtractBootstrapIp(string normalizedServer, out string ipText)
    {
        ipText = string.Empty;
        if (IPAddress.TryParse(normalizedServer.Trim('[', ']'), out IPAddress? directIp))
        {
            ipText = directIp.ToString();
            return true;
        }

        if (Uri.TryCreate(normalizedServer, UriKind.Absolute, out Uri? uri))
        {
            string host = uri.Host.Trim('[', ']');
            if (IPAddress.TryParse(host, out IPAddress? uriIp))
            {
                ipText = uriIp.ToString();
                return true;
            }
        }

        return false;
    }

    private static bool TryParseRemoteIpEndpoint(string raw, out string normalized)
    {
        normalized = string.Empty;

        if (IPAddress.TryParse(raw, out IPAddress? bareIp))
        {
            if (!IsAllowedRemoteIp(bareIp))
            {
                return false;
            }

            normalized = bareIp.AddressFamily == AddressFamily.InterNetworkV6
                ? $"[{bareIp}]"
                : bareIp.ToString();
            return true;
        }

        if (raw.StartsWith('['))
        {
            int close = raw.IndexOf(']');
            if (close <= 1)
            {
                return false;
            }

            string ipPart = raw[1..close];
            if (!IPAddress.TryParse(ipPart, out IPAddress? ip6) ||
                ip6.AddressFamily != AddressFamily.InterNetworkV6 ||
                !IsAllowedRemoteIp(ip6))
            {
                return false;
            }

            string rest = raw[(close + 1)..];
            if (rest.Length == 0)
            {
                normalized = $"[{ip6}]";
                return true;
            }

            if (rest[0] == ':' && int.TryParse(rest[1..], out int port6) && port6 is >= 1 and <= 65535)
            {
                normalized = port6 == 53 ? $"[{ip6}]" : $"[{ip6}]:{port6}";
                return true;
            }

            return false;
        }

        int colon = raw.LastIndexOf(':');
        if (colon > 0 && raw.IndexOf(':') == colon)
        {
            string ipPart = raw[..colon];
            if (IPAddress.TryParse(ipPart, out IPAddress? ip4) &&
                ip4.AddressFamily == AddressFamily.InterNetwork &&
                IsAllowedRemoteIp(ip4) &&
                int.TryParse(raw[(colon + 1)..], out int port4) &&
                port4 is >= 1 and <= 65535)
            {
                normalized = port4 == 53 ? ip4.ToString() : $"{ip4}:{port4}";
                return true;
            }
        }

        return false;
    }

    private static bool IsValidRemoteDnsHost(string host)
    {
        if (string.IsNullOrWhiteSpace(host) || host.Length > 253)
        {
            return false;
        }

        if (IPAddress.TryParse(host, out IPAddress? ip))
        {
            return IsAllowedRemoteIp(ip);
        }

        if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
            host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            !host.Contains('.', StringComparison.Ordinal))
        {
            return false;
        }

        string[] labels = host.Split('.');
        foreach (string label in labels)
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (char c in label)
            {
                if (c is not ((>= 'a' and <= 'z') or (>= 'A' and <= 'Z') or (>= '0' and <= '9') or '-'))
                {
                    return false;
                }
            }
        }

        return true;
    }

    internal static bool IsAllowedRemoteIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip) ||
            ip.Equals(IPAddress.Any) ||
            ip.Equals(IPAddress.IPv6Any) ||
            ip.Equals(IPAddress.Broadcast) ||
            ip.IsIPv6LinkLocal ||
            ip.IsIPv6Multicast ||
            ip.IsIPv6UniqueLocal || ip.IsIPv6SiteLocal ||
            ip.IsIPv4MappedToIPv6)
        {
            return false;
        }

        if (ip.AddressFamily == AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] is 0 or 127 or >= 224)
            {
                return false;
            }

            if (b[0] == 169 && b[1] == 254 || b[0] == 10 ||
                b[0] == 100 && b[1] is >= 64 and <= 127 ||
                b[0] == 172 && b[1] is >= 16 and <= 31 || b[0] == 192 && b[1] == 168)
            {
                return false;
            }
        }

        return true;
    }
}
