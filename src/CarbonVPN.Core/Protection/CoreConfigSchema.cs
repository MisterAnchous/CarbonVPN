using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Protection;

internal enum SchemaValueKind
{
    Scalar,
    Bool,
    Int,
    Port,
    NonEmptyScalar,
    ScalarOrSequence,
    ScalarSequence,
    IntSequence,
    StringMap,
    StringOrSequenceMap,
    InlinePem,
    Base64Scalar,
    HttpsUrl,
    RangeScalar,
    NestedMap,
    NestedMapSequence
}

internal sealed record SchemaFieldSpec(
    SchemaValueKind Kind,
    string? NestedSchema = null,
    int MinInt = int.MinValue,
    int MaxInt = int.MaxValue,
    int MaxLength = 4096,
    int MaxItems = 256,
    IReadOnlySet<string>? AllowedValues = null,
    bool AllowMultiline = false);

internal static partial class CoreErrorSanitizer
{
    [GeneratedRegex(@"-----BEGIN [^-]{1,64}-----[\s\S]*?-----END [^-]{1,64}-----", RegexOptions.CultureInvariant)]
    private static partial Regex PemBlockRegex();

    [GeneratedRegex(@"(?i)\b((?:[a-z0-9]+[-_])+(?:token|key|secret|password|passwd|pass|psk|auth|cookie|hwid|passphrase)|(?:access|refresh|api|sub|client|session|auth)(?:token|key|secret)|auth[-_]?str|short[-_]?id|pbk|sid|secret|password|passwd|pass|uuid|token|psk|auth|authorization|cookie|key)\b(\s*[:=]\s*""?|\s*""\s*:\s*"")([^\s"",;}\]\r\n]+)", RegexOptions.CultureInvariant)]
    private static partial Regex KeyValueSecretRegex();

    [GeneratedRegex(@"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}", RegexOptions.CultureInvariant)]
    private static partial Regex BearerTokenRegex();

    [GeneratedRegex(@"(?i)\b[a-z][a-z0-9+.-]{0,62}(?:://|%3a%2f%2f|%253a%252f%252f)[^\s""<>]+", RegexOptions.CultureInvariant)]
    private static partial Regex PrivateUriRegex();

    [GeneratedRegex(@"(?i)(?:\b[A-Z]:[\\/]|\\\\)[^\r\n""<>]*", RegexOptions.CultureInvariant)]
    private static partial Regex WindowsPathRegex();

    [GeneratedRegex(@"(?i)(?:\b(?!(?:system|microsoft|carbonvpn)\.)(?:[a-z0-9-]{1,63}\.)+(?!(?:exe|dll|json|yaml|yml|bak|dat|log|txt|ps1|bat|cmd|zip|tmp|pem|sig|sys|cs|go|py|js|mjs|ts|tsx|css|html|png|svg|ico|sha256|lock|part|old|new|conf|config|props|targets|csproj|sln|trx|xml|csv|md|pdb|lnk|msi|cab|inf|cat|ioexception|invalidoperationexception|argumentexception|formatexception|exception)\b)[a-z]{2,63}\b(?!\.[a-z0-9-])|\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<![\da-f:])(?:[\da-f]{0,4}:){2,7}[\da-f]{0,4}(?![\da-f:]))", RegexOptions.CultureInvariant)]
    private static partial Regex HostOrIpRegex();

    [GeneratedRegex(@"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", RegexOptions.CultureInvariant)]
    private static partial Regex UuidRegex();

    [GeneratedRegex(@"(?<![A-Za-z0-9_-])[A-Za-z0-9+/_=-]{32,}(?![A-Za-z0-9_-])", RegexOptions.CultureInvariant)]
    private static partial Regex LongOpaqueTokenRegex();

    internal static string SanitizeIdentifier(string? value, int maxLength = 64)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return "<invalid>";
        }

        string trimmed = value.Trim();
        if (trimmed.Length > maxLength)
        {
            return "<invalid>";
        }

        foreach (char c in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or '[' or ']'))
            {
                return "<invalid>";
            }
        }

        return trimmed;
    }

    internal static string SanitizeCoreDiagnostic(string? raw, int maxLength = 280)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string cleaned = RedactSecrets(raw);
        StringBuilder sb = new(Math.Min(cleaned.Length, maxLength));
        bool lastWasSpace = false;
        foreach (char c in cleaned)
        {
            if (c is '\r' or '\n' or '\t')
            {
                if (!lastWasSpace && sb.Length > 0)
                {
                    sb.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            if (char.IsControl(c))
            {
                continue;
            }

            if (c == ' ')
            {
                if (!lastWasSpace && sb.Length > 0)
                {
                    sb.Append(' ');
                    lastWasSpace = true;
                }
                continue;
            }

            sb.Append(c);
            lastWasSpace = false;
            if (sb.Length >= maxLength)
            {
                break;
            }
        }

        string result = sb.ToString().Trim();
        if (cleaned.Length > maxLength && result.Length >= maxLength - 3)
        {
            result = result[..Math.Max(0, maxLength - 3)].TrimEnd() + "...";
        }

        return result;
    }

    internal static string SanitizeUiError(string? raw, int maxLength = 400)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string redacted = RedactSecrets(raw);

        // Strip raw YAML dumps (multi-line indented mappings/sequences) so config contents never leak to UI.
        string[] lines = redacted.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
        List<string> safeLines = [];
        foreach (string line in lines)
        {
            string trimmed = line.Trim();
            if (trimmed.Length == 0)
            {
                continue;
            }

            if (LooksLikeRawYamlLine(line))
            {
                continue;
            }

            safeLines.Add(StripControlChars(trimmed));
            if (safeLines.Count >= 4)
            {
                break;
            }
        }

        string joined = safeLines.Count > 0
            ? string.Join(" ", safeLines)
            : AppLocalization.T("core.host.securityValidationFailed");

        if (joined.Length > maxLength)
        {
            joined = joined[..(maxLength - 3)].TrimEnd() + "...";
        }

        return joined;
    }

    internal static string RedactSecrets(string input)
    {
        string s = PemBlockRegex().Replace(input, "[REDACTED_PEM]");
        s = BearerTokenRegex().Replace(s, "Bearer [REDACTED]");
        s = PrivateUriRegex().Replace(s, "[URL]");
        s = WindowsPathRegex().Replace(s, "[PATH]");
        s = HostOrIpRegex().Replace(s, match =>
            match.Value.Count(c => c == ':') == 2 && !match.Value.Contains("::", StringComparison.Ordinal)
                ? match.Value : "[HOST]");
        s = KeyValueSecretRegex().Replace(s, "$1$2[REDACTED]");
        s = UuidRegex().Replace(s, "[REDACTED_UUID]");
        s = LongOpaqueTokenRegex().Replace(s, "[REDACTED]");
        return s;
    }

    private static bool LooksLikeRawYamlLine(string line)
    {
        if (line.StartsWith("  ", StringComparison.Ordinal) &&
            (line.Contains(": ", StringComparison.Ordinal) || line.TrimStart().StartsWith("- ", StringComparison.Ordinal)))
        {
            return true;
        }

        string trimmed = line.TrimStart();
        return trimmed.StartsWith("proxies:", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("proxy-groups:", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("external-controller:", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("secret:", StringComparison.OrdinalIgnoreCase);
    }

    private static string StripControlChars(string text)
    {
        StringBuilder sb = new(text.Length);
        foreach (char c in text)
        {
            if (!char.IsControl(c))
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }
}

/// <summary>
/// Shared fail-closed schemas for Mihomo proxy protocols, proxy-groups, and routing rules.
/// Compiled into both CarbonVPN.Core (pre-YAML validation) and CarbonVPN.Guard (IPC AST gate).
/// Derived directly from the pinned mihomo v1.19.34 outbound and outboundgroup sources.
/// </summary>
internal static class CoreConfigSchema
{
    internal const int MaxProxies = 5_000;
    internal const int MaxProxyGroups = 2_000;
    internal const int MaxRules = 50_000;
    internal const int MaxScalarLength = 32_768;
    internal const int MaxKeyLength = 128;
    internal const int MaxDomainKeyLength = 255;
    internal const int MaxMappingKeys = 256;
    internal const int MaxNameserverPolicyEntries = 10_000;
    internal const int MaxHeaderEntries = 64;

    private static readonly IdnMapping Idn = new();

    private static readonly char[] ForbiddenProcessFileChars =
    [
        '\\', '/', ':', '*', '?', '"', '<', '>', '|', ',', ';'
    ];

    internal static readonly HashSet<string> AllowedProtocols = new(StringComparer.Ordinal)
    {
        "vless", "vmess", "trojan", "ss", "ssr", "hysteria", "hysteria2", "tuic",
        "wireguard", "socks5", "http", "anytls", "mieru", "masque", "ssh",
        "snell", "shadowquic", "sudoku", "trusttunnel", "gost-relay", "openvpn"
    };

    internal static readonly HashSet<string> AllowedGroupTypes = new(StringComparer.Ordinal)
    {
        "select", "url-test", "fallback", "load-balance"
    };

    internal static readonly HashSet<string> AllowedIpVersions = new(StringComparer.OrdinalIgnoreCase)
    {
        "dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer"
    };

    internal static readonly HashSet<string> AllowedSmuxProtocols = new(StringComparer.OrdinalIgnoreCase)
    {
        "smux", "yamux", "h2mux"
    };

    internal static readonly HashSet<string> AllowedAndNetworks = new(StringComparer.OrdinalIgnoreCase)
    {
        "TCP", "UDP"
    };

    /// <summary>
    /// Security-critical keys that can trigger local filesystem access, process/routing escapes,
    /// or dynamic provider inclusion in mihomo and must always be rejected (even via underscore aliases).
    /// </summary>
    internal static readonly HashSet<string> GloballyForbiddenProxyKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "certificate",
        "state-dir",
        "planet",
        "interface-name",
        "routing-mark",
        "provider-name",
        "use"
    };

    internal static readonly Dictionary<string, SchemaFieldSpec> CommonProxyFields = new(StringComparer.Ordinal)
    {
        ["name"] = new(SchemaValueKind.NonEmptyScalar, MaxLength: 512),
        ["type"] = new(SchemaValueKind.NonEmptyScalar, MaxLength: 32, AllowedValues: AllowedProtocols),
        ["udp"] = new(SchemaValueKind.Bool),
        ["tfo"] = new(SchemaValueKind.Bool),
        ["mptcp"] = new(SchemaValueKind.Bool),
        ["ip-version"] = new(SchemaValueKind.NonEmptyScalar, MaxLength: 32, AllowedValues: AllowedIpVersions),
        ["dialer-proxy"] = new(SchemaValueKind.NonEmptyScalar, MaxLength: 512),
        ["tls-fragment"] = new(SchemaValueKind.NestedMap, NestedSchema: "tls-fragment"),
        ["smux"] = new(SchemaValueKind.NestedMap, NestedSchema: "smux")
    };

    private static readonly SchemaFieldSpec S = new(SchemaValueKind.Scalar);
    private static readonly SchemaFieldSpec SNonEmpty = new(SchemaValueKind.NonEmptyScalar, MaxLength: 512);
    private static readonly SchemaFieldSpec SLong = new(SchemaValueKind.Scalar, MaxLength: 16384);
    private static readonly SchemaFieldSpec SPem = new(SchemaValueKind.InlinePem, MaxLength: 32768, AllowMultiline: true);
    private static readonly SchemaFieldSpec SB64 = new(SchemaValueKind.Base64Scalar, MaxLength: 2048);
    private static readonly SchemaFieldSpec B = new(SchemaValueKind.Bool);
    private static readonly SchemaFieldSpec I = new(SchemaValueKind.Int);
    private static readonly SchemaFieldSpec INonNeg = new(SchemaValueKind.Int, MinInt: 0);
    private static readonly SchemaFieldSpec P = new(SchemaValueKind.Port, MinInt: 1, MaxInt: 65535);
    private static readonly SchemaFieldSpec SSeq = new(SchemaValueKind.ScalarSequence);
    private static readonly SchemaFieldSpec SOrSeq = new(SchemaValueKind.ScalarOrSequence);
    private static readonly SchemaFieldSpec ISeq = new(SchemaValueKind.IntSequence);
    private static readonly SchemaFieldSpec SMap = new(SchemaValueKind.StringMap, MaxItems: MaxHeaderEntries);
    private static readonly SchemaFieldSpec SOrSeqMap = new(SchemaValueKind.StringOrSequenceMap, MaxItems: MaxHeaderEntries);

    internal static readonly Dictionary<string, Dictionary<string, SchemaFieldSpec>> NestedSchemas = BuildNestedSchemas();
    internal static readonly Dictionary<string, Dictionary<string, SchemaFieldSpec>> ProtocolSchemas = BuildProtocolSchemas();

    internal static bool IsPrivateKeyAllowedForProtocol(string protocol) =>
        protocol is "wireguard" or "masque" or "ssh";

    internal static bool IsValidTunnelId(string? id)
    {
        if (string.IsNullOrWhiteSpace(id) || id.Length > 128)
        {
            return false;
        }

        foreach (char c in id)
        {
            if (!(char.IsLetterOrDigit(c) || c is '.' or '_' or '-'))
            {
                return false;
            }
        }

        return true;
    }

    internal static string NormalizeProcessName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > 1024 || trimmed.Any(char.IsControl) || trimmed.Contains(',', StringComparison.Ordinal))
        {
            return string.Empty;
        }

        string normalized = trimmed.Replace('/', '\\');
        string fileName;
        try
        {
            fileName = Path.GetFileName(normalized).Trim();
        }
        catch
        {
            return string.Empty;
        }

        return IsValidProcessName(fileName) ? fileName : string.Empty;
    }

    // Literal local drive paths only. No UNC, device namespaces, traversal, globs,
    // alternate streams or rule delimiters. Never resolve a supplied path on disk.
    internal static string NormalizeProcessPath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return "";
        string path = raw.Trim().Replace('/', '\\');
        if (path.Length is < 7 or > 800 || !char.IsAsciiLetter(path[0]) ||
            path[1] != ':' || path[2] != '\\' || !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            return "";
        string[] pieces = path[3..].Split('\\');
        if (pieces.Any(p => p.Length is 0 or > 255 || p is "." or ".." || p.EndsWith('.') ||
            p != p.Trim() || p.Any(c => char.IsControl(c) || ForbiddenProcessFileChars.Contains(c)))) return "";
        return IsValidProcessName(pieces[^1]) ? path : "";
    }

    internal static bool IsValidProcessName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Length > 260)
        {
            return false;
        }

        if (name is "." or ".." || name[0] == '.' || name[^1] == '.')
        {
            return false;
        }

        foreach (char c in name)
        {
            if (char.IsControl(c) || ForbiddenProcessFileChars.Contains(c))
            {
                return false;
            }
        }

        return name.Any(char.IsLetterOrDigit);
    }

    internal static string NormalizeDomain(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string s = raw.Trim();
        if (s.Length > 2048 || s.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
            s.Contains(',', StringComparison.Ordinal) || s.Contains(';', StringComparison.Ordinal))
        {
            return string.Empty;
        }

        if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
        {
            s = s["http://".Length..];
        }
        else if (s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
        {
            s = s["https://".Length..];
        }
        else if (s.Contains("://", StringComparison.Ordinal))
        {
            return string.Empty;
        }

        int cut = s.IndexOfAny(['/', '?', '#']);
        if (cut >= 0)
        {
            s = s[..cut];
        }

        int at = s.LastIndexOf('@');
        if (at >= 0)
        {
            s = s[(at + 1)..];
        }

        int colon = s.LastIndexOf(':');
        if (colon > 0 && int.TryParse(s[(colon + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int port) &&
            port is >= 1 and <= 65535)
        {
            s = s[..colon];
        }

        while (s.StartsWith("*.", StringComparison.Ordinal) || s.StartsWith("+.", StringComparison.Ordinal))
        {
            s = s[2..];
        }

        s = s.Trim('.');
        if (string.IsNullOrEmpty(s))
        {
            return string.Empty;
        }

        return TryNormalizeDomainHost(s, out string host) ? host : string.Empty;
    }

    internal static bool TryNormalizeDomainHost(string rawHost, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(rawHost) || rawHost.Length > 253)
        {
            return false;
        }

        foreach (char c in rawHost)
        {
            if (char.IsControl(c) || char.IsWhiteSpace(c) || c is ',' or ';' or ':' or '/' or '\\' or '[' or ']' or '*' or '?' or '%')
            {
                return false;
            }
        }

        string asciiHost = rawHost;
        if (rawHost.Any(c => c > 0x7F))
        {
            try
            {
                asciiHost = Idn.GetAscii(rawHost);
            }
            catch
            {
                return false;
            }
        }

        asciiHost = asciiHost.Trim('.').ToLowerInvariant();
        if (asciiHost.Length is < 1 or > 253 || IPAddress.TryParse(asciiHost, out _))
        {
            return false;
        }

        string[] labels = asciiHost.Split('.');
        foreach (string label in labels)
        {
            if (label.Length is < 1 or > 63 || label[0] == '-' || label[^1] == '-')
            {
                return false;
            }

            foreach (char c in label)
            {
                if (!(char.IsAsciiLetterOrDigit(c) || c is '-' or '_'))
                {
                    return false;
                }
            }
        }

        normalized = asciiHost;
        return true;
    }

    internal static string NormalizeIpCidr(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string s = raw.Trim();
        if (s.Length > 64 || s.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)) ||
            s.Contains(',', StringComparison.Ordinal) || s.Contains('%', StringComparison.Ordinal))
        {
            return string.Empty;
        }

        int slash = s.IndexOf('/');
        if (slash < 0)
        {
            if (!TryParseStrictIpAddress(s, out IPAddress? ip))
            {
                return string.Empty;
            }

            return ip!.AddressFamily == AddressFamily.InterNetworkV6
                ? $"{ip}/128"
                : $"{ip}/32";
        }

        if (s.IndexOf('/', slash + 1) >= 0)
        {
            return string.Empty;
        }

        string addrPart = s[..slash];
        string prefixPart = s[(slash + 1)..];
        if (!TryParseStrictIpAddress(addrPart, out IPAddress? baseIp))
        {
            return string.Empty;
        }

        int maxPrefix = baseIp!.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
        if (!int.TryParse(prefixPart, NumberStyles.None, CultureInfo.InvariantCulture, out int prefix) ||
            prefix < 1 || prefix > maxPrefix)
        {
            return string.Empty;
        }

        string candidate = $"{baseIp}/{prefix}";
        if (!IPNetwork.TryParse(candidate, out IPNetwork network) ||
            network.PrefixLength != prefix ||
            !network.BaseAddress.Equals(baseIp))
        {
            return string.Empty;
        }

        return network.ToString();
    }

    internal static bool TryParseStrictIpAddress(string raw, out IPAddress? ip)
    {
        ip = null;
        if (string.IsNullOrWhiteSpace(raw) || raw.Contains('%', StringComparison.Ordinal))
        {
            return false;
        }

        if (!IPAddress.TryParse(raw, out IPAddress? parsed))
        {
            return false;
        }

        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            // Reject ambiguous shorthand like "1.2.3" or integer IPs ("2130706433").
            string[] parts = raw.Split('.');
            if (parts.Length != 4)
            {
                return false;
            }

            foreach (string part in parts)
            {
                if (part.Length == 0 || (part.Length > 1 && part[0] == '0') ||
                    !byte.TryParse(part, NumberStyles.None, CultureInfo.InvariantCulture, out _))
                {
                    return false;
                }
            }
        }
        else if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
        {
            if (!raw.Contains(':', StringComparison.Ordinal) || parsed.IsIPv4MappedToIPv6)
            {
                return false;
            }
        }
        else
        {
            return false;
        }

        ip = parsed;
        return true;
    }

    internal static bool IsValidGroupMemberName(string? name) =>
        !string.IsNullOrWhiteSpace(name) &&
        name.Length <= 512 &&
        !name.Any(char.IsControl);

    internal static bool IsValidRuleTarget(string? target) =>
        IsValidGroupMemberName(target) &&
        !target!.Contains(',', StringComparison.Ordinal);

    internal static bool IsValidDomainKeyword(string? keyword) =>
        !string.IsNullOrWhiteSpace(keyword) &&
        keyword.Length <= 253 &&
        keyword.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') &&
        keyword.Any(char.IsAsciiLetterOrDigit);

    internal static bool IsValidInlinePem(string? value, bool requirePrivateKey = false)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > MaxScalarLength)
        {
            return false;
        }

        string trimmed = value.Trim();
        if (!trimmed.StartsWith("-----BEGIN ", StringComparison.Ordinal) ||
            !trimmed.EndsWith("-----", StringComparison.Ordinal) ||
            !trimmed.Contains('\n', StringComparison.Ordinal) ||
            !trimmed.Contains("-----END ", StringComparison.Ordinal))
        {
            return false;
        }

        if (requirePrivateKey && !trimmed.Contains("PRIVATE KEY", StringComparison.Ordinal))
        {
            return false;
        }

        foreach (char c in trimmed)
        {
            if (char.IsControl(c) && c is not ('\r' or '\n'))
            {
                return false;
            }
        }

        return true;
    }

    internal static bool IsValidBase64Scalar(string? value, int maxLength = 2048)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > maxLength)
        {
            return false;
        }

        string trimmed = value.Trim();
        foreach (char c in trimmed)
        {
            if (!(char.IsAsciiLetterOrDigit(c) || c is '+' or '/' or '=' or '-' or '_'))
            {
                return false;
            }
        }

        return trimmed.Length >= 8;
    }

    internal static bool IsValidHttpsUrl(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 512 || value.Any(char.IsControl))
        {
            return false;
        }

        if (!Uri.TryCreate(value.Trim(), UriKind.Absolute, out Uri? uri) ||
            !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) ||
            !string.IsNullOrEmpty(uri.UserInfo) ||
            string.IsNullOrWhiteSpace(uri.Host) ||
            uri.IsLoopback)
        {
            return false;
        }

        return true;
    }

    internal static bool IsValidRangeScalar(string? value, int min, int max)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > 32)
        {
            return false;
        }

        string s = value.Trim();
        if (s.Any(c => char.IsControl(c) || char.IsWhiteSpace(c)))
        {
            return false;
        }

        int dash = s.IndexOf('-');
        if (dash < 0)
        {
            return int.TryParse(s, NumberStyles.None, CultureInfo.InvariantCulture, out int single) &&
                   single >= min && single <= max;
        }

        if (dash == 0 || dash == s.Length - 1 || s.IndexOf('-', dash + 1) >= 0)
        {
            return false;
        }

        return int.TryParse(s[..dash], NumberStyles.None, CultureInfo.InvariantCulture, out int lo) &&
               int.TryParse(s[(dash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int hi) &&
               lo >= min && hi >= min && lo <= max && hi <= max;
    }

    internal static bool ValidateRule(
        string? rule,
        IReadOnlySet<string>? allowedTargets,
        IReadOnlySet<string>? allowedRuleProviders,
        out string? error)
    {
        error = null;
        if (string.IsNullOrWhiteSpace(rule) || rule.Length > 1024 || rule.Any(char.IsControl))
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        string trimmed = rule.Trim();
        if (trimmed == "IP-CIDR6,::/0,REJECT,no-resolve") return true;
        if (trimmed.StartsWith("AND,", StringComparison.Ordinal))
        {
            return ValidateAndRule(trimmed, allowedTargets, out error);
        }

        string[] parts = trimmed.Split(',', StringSplitOptions.TrimEntries);
        if (parts.Length < 2 || parts.Length > 4)
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        string ruleType = parts[0];
        if (string.Equals(ruleType, "MATCH", StringComparison.Ordinal))
        {
            if (parts.Length != 2 || !ValidateTarget(parts[1], allowedTargets))
            {
                error = AppLocalization.T("core.yaml.invalidRule");
                return false;
            }
            return true;
        }

        if (parts.Length < 3)
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        string value = parts[1];
        string target = parts[2];
        if (!ValidateTarget(target, allowedTargets))
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        switch (ruleType)
        {
            case "DOMAIN":
            case "DOMAIN-SUFFIX":
                if (parts.Length != 3 || !TryNormalizeDomainHost(value, out _))
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                return true;

            case "DOMAIN-KEYWORD":
                if (parts.Length != 3 || !IsValidDomainKeyword(value))
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                return true;

            case "PROCESS-PATH":
                if (parts.Length != 3 || !target.StartsWith("TUNNEL_", StringComparison.Ordinal) ||
                    !IsValidTunnelId(target[7..]) || value.Length == 0 || NormalizeProcessPath(value) != value)
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                return true;

            case "PROCESS-NAME":
                if (parts.Length != 3 || !IsValidProcessName(value))
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                return true;

            case "IP-CIDR":
                if ((parts.Length == 4 && !string.Equals(parts[3], "no-resolve", StringComparison.Ordinal)) ||
                    !ValidateStrictCidrRuleValue(value, expectV6: false))
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                return true;

            case "IP-CIDR6":
                if ((parts.Length == 4 && !string.Equals(parts[3], "no-resolve", StringComparison.Ordinal)) ||
                    !ValidateStrictCidrRuleValue(value, expectV6: true))
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                return true;

            case "RULE-SET":
                if (parts.Length != 3 ||
                    value is not ("carbon-ads" or "carbon-ru") ||
                    (allowedRuleProviders is not null && !allowedRuleProviders.Contains(value)))
                {
                    error = AppLocalization.T("core.yaml.onlyBuiltinRuleSets");
                    return false;
                }
                return true;

            default:
                error = AppLocalization.T("core.yaml.invalidRule");
                return false;
        }
    }

    private static bool ValidateAndRule(string rule, IReadOnlySet<string>? allowedTargets, out string? error)
    {
        error = null;
        int lastComma = rule.LastIndexOf(',');
        if (lastComma <= 4 || lastComma >= rule.Length - 1)
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        string target = rule[(lastComma + 1)..].Trim();
        if (!ValidateTarget(target, allowedTargets))
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        string expr = rule[4..lastComma].Trim();
        if (GoogleServiceRules.Accepts(expr, target)) return true;
        if (expr.Length < 6 || expr[0] != '(' || expr[^1] != ')')
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        string inner = expr[1..^1];
        int pos = 0;
        int subCount = 0;
        while (pos < inner.Length)
        {
            if (inner[pos] != '(')
            {
                error = AppLocalization.T("core.yaml.invalidRule");
                return false;
            }

            int close = inner.IndexOf(')', pos + 1);
            if (close < 0)
            {
                error = AppLocalization.T("core.yaml.invalidRule");
                return false;
            }

            string sub = inner[(pos + 1)..close];
            if (sub.Contains('(', StringComparison.Ordinal) || !ValidateAndSubClause(sub))
            {
                error = AppLocalization.T("core.yaml.invalidRule");
                return false;
            }

            subCount++;
            pos = close + 1;
            if (pos < inner.Length)
            {
                if (inner[pos] != ',')
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
                pos++;
                if (pos >= inner.Length)
                {
                    error = AppLocalization.T("core.yaml.invalidRule");
                    return false;
                }
            }
        }

        if (subCount is < 2 or > 8)
        {
            error = AppLocalization.T("core.yaml.invalidRule");
            return false;
        }

        return true;
    }

    private static bool ValidateAndSubClause(string clause)
    {
        string[] parts = clause.Split(',', StringSplitOptions.TrimEntries);
        if (parts.Length is < 2 or > 3)
        {
            return false;
        }

        return parts[0] switch
        {
            "PROCESS-NAME" => parts.Length == 2 && IsValidProcessName(parts[1]),
            "NETWORK" => parts.Length == 2 && AllowedAndNetworks.Contains(parts[1]),
            "DST-PORT" => parts.Length == 2 &&
                          int.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out int port) &&
                          port is >= 1 and <= 65535,
            "IP-CIDR" => (parts.Length == 2 || (parts.Length == 3 && string.Equals(parts[2], "no-resolve", StringComparison.Ordinal))) &&
                         ValidateStrictCidrRuleValue(parts[1], expectV6: false),
            "IP-CIDR6" => (parts.Length == 2 || (parts.Length == 3 && string.Equals(parts[2], "no-resolve", StringComparison.Ordinal))) &&
                          ValidateStrictCidrRuleValue(parts[1], expectV6: true),
            _ => false
        };
    }

    private static bool ValidateStrictCidrRuleValue(string value, bool expectV6)
    {
        if (!value.Contains('/', StringComparison.Ordinal))
        {
            return false;
        }

        string normalized = NormalizeIpCidr(value);
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        bool isV6 = normalized.Contains(':', StringComparison.Ordinal);
        return isV6 == expectV6;
    }

    private static bool ValidateTarget(string target, IReadOnlySet<string>? allowedTargets)
    {
        if (!IsValidRuleTarget(target))
        {
            return false;
        }

        if (allowedTargets is null)
        {
            return true;
        }

        return target is "DIRECT" or "REJECT" || allowedTargets.Contains(target);
    }

    /// <summary>
    /// Validates and sanitizes an untrusted proxy dictionary from a subscription before it enters
    /// the node catalog or YAML serializer. Rejects dangerous file/routing fields and strips unsupported clutter.
    /// </summary>
    internal static bool TrySanitizeProxyObject(
        string canonicalProtocol,
        Dictionary<string, object?> source,
        out Dictionary<string, object?> sanitized) =>
        TrySanitizeProxyObject(canonicalProtocol, source, out sanitized, out _);

    internal static bool TrySanitizeProxyObject(
        string canonicalProtocol,
        Dictionary<string, object?> source,
        out Dictionary<string, object?> sanitized,
        out int droppedParameterCount)
    {
        sanitized = new Dictionary<string, object?>(StringComparer.Ordinal);
        droppedParameterCount = 0;
        if (!ProtocolSchemas.TryGetValue(canonicalProtocol, out Dictionary<string, SchemaFieldSpec>? protoFields))
        {
            return false;
        }

        HashSet<string> seenNormalized = new(StringComparer.OrdinalIgnoreCase);
        foreach ((string rawKey, object? value) in source)
        {
            if (string.IsNullOrWhiteSpace(rawKey) || rawKey.Length > MaxKeyLength || rawKey.Any(char.IsControl))
            {
                return false;
            }

            string normalizedKey = NormalizeMihomoKey(rawKey);
            if (!seenNormalized.Add(normalizedKey))
            {
                return false;
            }

            if (GloballyForbiddenProxyKeys.Contains(normalizedKey))
            {
                return false;
            }

            if (normalizedKey.Equals("private-key", StringComparison.OrdinalIgnoreCase) &&
                !IsPrivateKeyAllowedForProtocol(canonicalProtocol))
            {
                return false;
            }

            if (value is null)
            {
                continue;
            }

            if (!TryLookupField(rawKey, normalizedKey, protoFields, CommonProxyFields, out string canonicalKey, out SchemaFieldSpec? spec))
            {
                // Drop unknown benign provider metadata keys on import, but never allow anything containing
                // security-sensitive substrings (file/path/cert/key/dir/script/provider/use).
                if (LooksLikeSensitiveUnknownKey(normalizedKey))
                {
                    return false;
                }
                droppedParameterCount++;
                continue;
            }

            if (!TrySanitizeObjectValue(value, spec!, canonicalProtocol, canonicalKey, depth: 0, out object? cleanVal))
            {
                return false;
            }

            if (cleanVal is not null)
            {
                sanitized[canonicalKey] = cleanVal;
            }
        }

        return sanitized.ContainsKey("name") && sanitized.ContainsKey("type");
    }

    /// <summary>
    /// Validates a generated proxy dictionary right before YAML serialization (strict fail-closed).
    /// </summary>
    internal static bool ValidateProxyObject(
        Dictionary<string, object?> proxy,
        out string? error)
    {
        error = null;
        if (!proxy.TryGetValue("type", out object? typeObj) || typeObj is not string protocol ||
            !ProtocolSchemas.TryGetValue(protocol, out Dictionary<string, SchemaFieldSpec>? protoFields))
        {
            error = AppLocalization.T("core.yaml.invalidProxyProtocol");
            return false;
        }

        if (!proxy.TryGetValue("name", out object? nameObj) || nameObj is not string name ||
            string.IsNullOrWhiteSpace(name) || name.Length > 512 || name.Any(char.IsControl))
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "proxies.name");
            return false;
        }

        HashSet<string> seenNormalized = new(StringComparer.OrdinalIgnoreCase);
        foreach ((string key, object? value) in proxy)
        {
            if (string.IsNullOrWhiteSpace(key) || key.Length > MaxKeyLength || key.Any(char.IsControl))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", "proxies");
                return false;
            }

            string normalizedKey = NormalizeMihomoKey(key);
            if (!seenNormalized.Add(normalizedKey))
            {
                error = AppLocalization.F("core.yaml.duplicateKey", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{key}"));
                return false;
            }

            if (GloballyForbiddenProxyKeys.Contains(normalizedKey) ||
                (normalizedKey.Equals("private-key", StringComparison.OrdinalIgnoreCase) && !IsPrivateKeyAllowedForProtocol(protocol)))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{normalizedKey}"));
                return false;
            }

            if (!TryLookupExactField(key, protoFields, CommonProxyFields, out SchemaFieldSpec? spec))
            {
                error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{key}"));
                return false;
            }

            if (value is not null && !TrySanitizeObjectValue(value, spec!, protocol, key, depth: 0, out _))
            {
                error = AppLocalization.F("core.yaml.invalidProxyField", CoreErrorSanitizer.SanitizeIdentifier($"proxies.{key}"));
                return false;
            }
        }

        return true;
    }

    internal static bool ValidateProxyGroupObject(
        Dictionary<string, object?> group,
        IReadOnlySet<string>? definedNames,
        out string? error)
    {
        error = null;
        if (!group.TryGetValue("name", out object? nameObj) || nameObj is not string name ||
            string.IsNullOrWhiteSpace(name) || name.Length > 512 || name.Any(char.IsControl) ||
            name is "DIRECT" or "REJECT")
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.name");
            return false;
        }

        if (!group.TryGetValue("type", out object? typeObj) || typeObj is not string type ||
            !AllowedGroupTypes.Contains(type))
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.type");
            return false;
        }

        bool isAutoGroup = type is "url-test" or "fallback" or "load-balance";
        bool hasProxies = false;
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach ((string key, object? value) in group)
        {
            string norm = NormalizeMihomoKey(key);
            if (!seen.Add(norm))
            {
                error = AppLocalization.F("core.yaml.duplicateKey", CoreErrorSanitizer.SanitizeIdentifier($"proxy-groups.{key}"));
                return false;
            }

            switch (key)
            {
                case "name":
                case "type":
                    break;
                case "hidden":
                    if (value is not bool)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.hidden");
                        return false;
                    }
                    break;
                case "proxies":
                    if (value is not IEnumerable<string> members)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                        return false;
                    }

                    int count = 0;
                    foreach (string member in members)
                    {
                        if (!IsValidGroupMemberName(member) ||
                            (definedNames is not null && member is not ("DIRECT" or "REJECT") && !definedNames.Contains(member)))
                        {
                            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                            return false;
                        }
                        count++;
                    }
                    if (count == 0)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
                        return false;
                    }
                    hasProxies = true;
                    break;
                case "url":
                    if (!isAutoGroup || value is not string urlStr || !IsValidHttpsUrl(urlStr))
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.url");
                        return false;
                    }
                    break;
                case "interval":
                    if (!isAutoGroup || !TryGetIntObject(value, out int interval) || interval is < 1 or > 86400)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.interval");
                        return false;
                    }
                    break;
                case "tolerance":
                    if (type != "url-test" || !TryGetIntObject(value, out int tol) || tol is < 0 or > 60000)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.tolerance");
                        return false;
                    }
                    break;
                case "timeout":
                    if (!isAutoGroup || !TryGetIntObject(value, out int timeout) || timeout is < 100 or > 60000)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.timeout");
                        return false;
                    }
                    break;
                case "lazy":
                    if (!isAutoGroup || value is not bool)
                    {
                        error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.lazy");
                        return false;
                    }
                    break;
                default:
                    error = AppLocalization.F("core.yaml.forbiddenKey", CoreErrorSanitizer.SanitizeIdentifier($"proxy-groups.{key}"));
                    return false;
            }
        }

        if (!hasProxies)
        {
            error = AppLocalization.F("core.yaml.forbiddenKey", "proxy-groups.proxies");
            return false;
        }

        return true;
    }

    internal static string NormalizeMihomoKey(string key) =>
        key.Trim().Replace('_', '-');

    internal static bool TryLookupExactField(
        string key,
        Dictionary<string, SchemaFieldSpec> protoFields,
        Dictionary<string, SchemaFieldSpec>? commonFields,
        out SchemaFieldSpec? spec)
    {
        if (protoFields.TryGetValue(key, out spec))
        {
            return true;
        }

        if (commonFields is not null && commonFields.TryGetValue(key, out spec))
        {
            return true;
        }

        spec = null;
        return false;
    }

    private static bool TryLookupField(
        string rawKey,
        string normalizedKey,
        Dictionary<string, SchemaFieldSpec> protoFields,
        Dictionary<string, SchemaFieldSpec>? commonFields,
        out string canonicalKey,
        out SchemaFieldSpec? spec)
    {
        if (TryLookupExactField(rawKey, protoFields, commonFields, out spec))
        {
            canonicalKey = rawKey;
            return true;
        }

        if (TryLookupExactField(normalizedKey, protoFields, commonFields, out spec))
        {
            canonicalKey = normalizedKey;
            return true;
        }

        foreach ((string k, SchemaFieldSpec s) in protoFields)
        {
            if (string.Equals(k, normalizedKey, StringComparison.OrdinalIgnoreCase))
            {
                canonicalKey = k;
                spec = s;
                return true;
            }
        }

        if (commonFields is not null)
        {
            foreach ((string k, SchemaFieldSpec s) in commonFields)
            {
                if (string.Equals(k, normalizedKey, StringComparison.OrdinalIgnoreCase))
                {
                    canonicalKey = k;
                    spec = s;
                    return true;
                }
            }
        }

        canonicalKey = string.Empty;
        spec = null;
        return false;
    }

    private static bool LooksLikeSensitiveUnknownKey(string normalizedKey)
    {
        string lower = normalizedKey.ToLowerInvariant();
        return lower.Contains("cert", StringComparison.Ordinal) ||
               lower.Contains("file", StringComparison.Ordinal) ||
               lower.Contains("path", StringComparison.Ordinal) ||
               lower.Contains("dir", StringComparison.Ordinal) ||
               lower.Contains("provider", StringComparison.Ordinal) ||
               lower.Contains("include-all", StringComparison.Ordinal) ||
               lower.Contains("script", StringComparison.Ordinal);
    }

    private static bool TrySanitizeObjectValue(
        object value,
        SchemaFieldSpec spec,
        string protocol,
        string fieldName,
        int depth,
        out object? clean)
    {
        clean = null;
        if (depth > 8)
        {
            return false;
        }

        switch (spec.Kind)
        {
            case SchemaValueKind.Bool:
                if (value is bool b) { clean = b; return true; }
                if (value is string bs && bool.TryParse(bs.Trim(), out bool parsedBool)) { clean = parsedBool; return true; }
                return false;

            case SchemaValueKind.Int:
                if (!TryGetIntObject(value, out int iv) || iv < spec.MinInt || iv > spec.MaxInt) return false;
                clean = iv;
                return true;

            case SchemaValueKind.Port:
                if (!TryGetIntObject(value, out int pv) || pv < 1 || pv > 65535) return false;
                clean = pv;
                return true;

            case SchemaValueKind.Scalar:
            case SchemaValueKind.NonEmptyScalar:
            {
                if (!TryGetScalarString(value, out string str)) return false;
                if (spec.Kind == SchemaValueKind.NonEmptyScalar && string.IsNullOrWhiteSpace(str)) return false;
                if (str.Length > spec.MaxLength) return false;
                if (!spec.AllowMultiline && str.Any(char.IsControl)) return false;
                if (spec.AllowMultiline && str.Any(c => char.IsControl(c) && c is not ('\r' or '\n'))) return false;
                if (spec.AllowedValues is not null && !spec.AllowedValues.Contains(str.Trim())) return false;
                clean = value is int or long or double or bool ? value : str;
                return true;
            }

            case SchemaValueKind.InlinePem:
            {
                if (!TryGetScalarString(value, out string pem)) return false;
                bool requirePriv = protocol == "ssh" && fieldName == "private-key";
                if (!IsValidInlinePem(pem, requirePrivateKey: requirePriv)) return false;
                clean = pem;
                return true;
            }

            case SchemaValueKind.Base64Scalar:
            {
                if (!TryGetScalarString(value, out string b64) || !IsValidBase64Scalar(b64, spec.MaxLength)) return false;
                clean = b64;
                return true;
            }

            case SchemaValueKind.HttpsUrl:
            {
                if (!TryGetScalarString(value, out string url) || !IsValidHttpsUrl(url)) return false;
                clean = url.Trim();
                return true;
            }

            case SchemaValueKind.RangeScalar:
            {
                if (!TryGetScalarString(value, out string rng) || !IsValidRangeScalar(rng, spec.MinInt, spec.MaxInt)) return false;
                clean = rng.Trim();
                return true;
            }

            case SchemaValueKind.ScalarOrSequence:
            {
                if (value is List<object?> list)
                {
                    if (list.Count > spec.MaxItems) return false;
                    List<object?> cleanList = new(list.Count);
                    foreach (object? item in list)
                    {
                        if (item is null || !TryGetScalarString(item, out string s) || s.Length > spec.MaxLength || s.Any(char.IsControl))
                            return false;
                        cleanList.Add(item is int or long or bool ? item : s);
                    }
                    clean = cleanList;
                    return true;
                }
                if (value is IEnumerable<string> strSeq)
                {
                    List<string> cleanList = [];
                    foreach (string s in strSeq)
                    {
                        if (cleanList.Count >= spec.MaxItems || s is null || s.Length > spec.MaxLength || s.Any(char.IsControl))
                            return false;
                        cleanList.Add(s);
                    }
                    clean = cleanList;
                    return true;
                }
                if (TryGetScalarString(value, out string single) && single.Length <= spec.MaxLength && !single.Any(char.IsControl))
                {
                    clean = value is int or long or bool ? value : single;
                    return true;
                }
                return false;
            }

            case SchemaValueKind.ScalarSequence:
            {
                List<object?> items = [];
                if (value is List<object?> objList)
                {
                    if (objList.Count > spec.MaxItems) return false;
                    foreach (object? item in objList)
                    {
                        if (item is null || !TryGetScalarString(item, out string s) || s.Length > spec.MaxLength || s.Any(char.IsControl))
                            return false;
                        items.Add(item is int or long or bool ? item : s);
                    }
                    clean = items;
                    return true;
                }
                if (value is IEnumerable<string> strSeq)
                {
                    List<string> strList = [];
                    foreach (string s in strSeq)
                    {
                        if (strList.Count >= spec.MaxItems || s is null || s.Length > spec.MaxLength || s.Any(char.IsControl))
                            return false;
                        strList.Add(s);
                    }
                    clean = strList;
                    return true;
                }
                return false;
            }

            case SchemaValueKind.IntSequence:
            {
                if (value is List<object?> objList)
                {
                    if (objList.Count > spec.MaxItems) return false;
                    List<object?> ints = new(objList.Count);
                    foreach (object? item in objList)
                    {
                        if (!TryGetIntObject(item, out int n) || n < spec.MinInt || n > spec.MaxInt) return false;
                        ints.Add(n);
                    }
                    clean = ints;
                    return true;
                }
                if (value is IEnumerable<int> intSeq)
                {
                    List<int> ints = [];
                    foreach (int n in intSeq)
                    {
                        if (ints.Count >= spec.MaxItems || n < spec.MinInt || n > spec.MaxInt) return false;
                        ints.Add(n);
                    }
                    clean = ints;
                    return true;
                }
                return false;
            }

            case SchemaValueKind.StringMap:
            {
                if (value is not IDictionary<string, object?> dict && value is not IDictionary<string, string>)
                    return false;
                if (value is IDictionary<string, string> strDict)
                {
                    if (strDict.Count > spec.MaxItems) return false;
                    Dictionary<string, string> copy = new(StringComparer.Ordinal);
                    foreach ((string k, string v) in strDict)
                    {
                        if (string.IsNullOrWhiteSpace(k) || k.Length > MaxKeyLength || k.Any(char.IsControl) ||
                            v is null || v.Length > spec.MaxLength || v.Any(char.IsControl))
                            return false;
                        copy[k] = v;
                    }
                    clean = copy;
                    return true;
                }
                var objDict = (IDictionary<string, object?>)value;
                if (objDict.Count > spec.MaxItems) return false;
                Dictionary<string, object?> cleanMap = new(StringComparer.Ordinal);
                foreach ((string k, object? v) in objDict)
                {
                    if (string.IsNullOrWhiteSpace(k) || k.Length > MaxKeyLength || k.Any(char.IsControl) ||
                        v is null || !TryGetScalarString(v, out string sv) || sv.Length > spec.MaxLength || sv.Any(char.IsControl))
                        return false;
                    cleanMap[k] = sv;
                }
                clean = cleanMap;
                return true;
            }

            case SchemaValueKind.StringOrSequenceMap:
            {
                if (value is not IDictionary<string, object?> objDict || objDict.Count > spec.MaxItems) return false;
                Dictionary<string, object?> cleanMap = new(StringComparer.Ordinal);
                SchemaFieldSpec itemSpec = new(SchemaValueKind.ScalarOrSequence, MaxLength: spec.MaxLength, MaxItems: 32);
                foreach ((string k, object? v) in objDict)
                {
                    if (string.IsNullOrWhiteSpace(k) || k.Length > MaxKeyLength || k.Any(char.IsControl) || v is null)
                        return false;
                    if (!TrySanitizeObjectValue(v, itemSpec, protocol, k, depth + 1, out object? itemClean))
                        return false;
                    cleanMap[k] = itemClean;
                }
                clean = cleanMap;
                return true;
            }

            case SchemaValueKind.NestedMap:
            {
                if (value is not Dictionary<string, object?> nested ||
                    string.IsNullOrEmpty(spec.NestedSchema) ||
                    !NestedSchemas.TryGetValue(spec.NestedSchema, out Dictionary<string, SchemaFieldSpec>? nestedFields))
                    return false;
                return TrySanitizeNestedMapObject(nested, nestedFields, protocol, depth + 1, out clean);
            }

            case SchemaValueKind.NestedMapSequence:
            {
                if (value is not List<object?> list || list.Count > spec.MaxItems ||
                    string.IsNullOrEmpty(spec.NestedSchema) ||
                    !NestedSchemas.TryGetValue(spec.NestedSchema, out Dictionary<string, SchemaFieldSpec>? nestedFields))
                    return false;
                List<object?> cleanSeq = new(list.Count);
                foreach (object? item in list)
                {
                    if (item is not Dictionary<string, object?> itemMap ||
                        !TrySanitizeNestedMapObject(itemMap, nestedFields, protocol, depth + 1, out object? cleanItem))
                        return false;
                    cleanSeq.Add(cleanItem);
                }
                clean = cleanSeq;
                return true;
            }

            default:
                return false;
        }
    }

    private static bool TrySanitizeNestedMapObject(
        Dictionary<string, object?> source,
        Dictionary<string, SchemaFieldSpec> schema,
        string protocol,
        int depth,
        out object? clean)
    {
        clean = null;
        if (source.Count > MaxMappingKeys) return false;

        Dictionary<string, object?> result = new(StringComparer.Ordinal);
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        foreach ((string rawKey, object? val) in source)
        {
            if (string.IsNullOrWhiteSpace(rawKey) || rawKey.Length > MaxKeyLength || rawKey.Any(char.IsControl))
                return false;

            string norm = NormalizeMihomoKey(rawKey);
            if (!seen.Add(norm)) return false;

            if (GloballyForbiddenProxyKeys.Contains(norm) || norm.Equals("private-key", StringComparison.OrdinalIgnoreCase))
                return false;

            if (val is null) continue;

            if (!TryLookupField(rawKey, norm, schema, null, out string canonKey, out SchemaFieldSpec? fieldSpec))
                return false;

            if (!TrySanitizeObjectValue(val, fieldSpec!, protocol, canonKey, depth + 1, out object? cleanVal))
                return false;

            if (cleanVal is not null) result[canonKey] = cleanVal;
        }

        clean = result;
        return true;
    }

    private static bool TryGetIntObject(object? value, out int result)
    {
        result = 0;
        return value switch
        {
            int i => (result = i) == i,
            long l when l is >= int.MinValue and <= int.MaxValue => (result = (int)l) == (int)l,
            string s => int.TryParse(s.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out result),
            _ => false
        };
    }

    private static bool TryGetScalarString(object? value, out string result)
    {
        result = string.Empty;
        switch (value)
        {
            case string s:
                result = s;
                return true;
            case int i:
                result = i.ToString(CultureInfo.InvariantCulture);
                return true;
            case long l:
                result = l.ToString(CultureInfo.InvariantCulture);
                return true;
            case double d when !double.IsNaN(d) && !double.IsInfinity(d):
                result = d.ToString(CultureInfo.InvariantCulture);
                return true;
            case bool b:
                result = b ? "true" : "false";
                return true;
            default:
                return false;
        }
    }

    private static Dictionary<string, Dictionary<string, SchemaFieldSpec>> BuildNestedSchemas()
    {
        var tlsFragment = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["enabled"] = B,
            ["length"] = new(SchemaValueKind.RangeScalar, MinInt: 1, MaxInt: 16384),
            ["interval"] = new(SchemaValueKind.RangeScalar, MinInt: 0, MaxInt: 500)
        };

        var brutalOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["enabled"] = B,
            ["up"] = INonNeg,
            ["down"] = INonNeg
        };

        var smux = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["enabled"] = B,
            ["protocol"] = new(SchemaValueKind.NonEmptyScalar, MaxLength: 16, AllowedValues: AllowedSmuxProtocols),
            ["max-connections"] = INonNeg,
            ["min-streams"] = INonNeg,
            ["max-streams"] = INonNeg,
            ["padding"] = B,
            ["statistic"] = B,
            ["only-tcp"] = B,
            ["brutal-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "brutal-opts")
        };

        var echOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["enable"] = B,
            ["config"] = new(SchemaValueKind.Scalar, MaxLength: 4096),
            ["query-server-name"] = new(SchemaValueKind.Scalar, MaxLength: 253)
        };

        var realityOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["public-key"] = S,
            ["short-id"] = S,
            ["support-x25519mlkem768"] = B
        };

        var shadowTlsOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["password"] = S,
            ["version"] = new(SchemaValueKind.Int, MinInt: 1, MaxInt: 3)
        };

        var restlsOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["password"] = S,
            ["version-hint"] = S,
            ["restls-script"] = SLong
        };

        var jlsOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["username"] = S,
            ["password"] = S
        };

        var wsOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["path"] = S,
            ["headers"] = SMap,
            ["max-early-data"] = INonNeg,
            ["early-data-header-name"] = S,
            ["v2ray-http-upgrade"] = B,
            ["v2ray-http-upgrade-fast-open"] = B
        };

        var grpcOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["grpc-service-name"] = S,
            ["grpc-user-agent"] = S,
            ["ping-interval"] = INonNeg,
            ["max-connections"] = INonNeg,
            ["min-streams"] = INonNeg,
            ["max-streams"] = INonNeg
        };

        var h2Opts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["host"] = SOrSeq,
            ["path"] = S
        };

        var httpOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["method"] = S,
            ["path"] = SOrSeq,
            ["headers"] = SOrSeqMap
        };

        var xhttpReuse = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["max-concurrency"] = S,
            ["max-connections"] = S,
            ["c-max-reuse-times"] = S,
            ["h-max-request-times"] = S,
            ["h-max-reusable-secs"] = S,
            ["h-keep-alive-period"] = S
        };

        // Explicitly excludes certificate and private-key (no local file access in ca.NewTLSKeyPairLoader).
        var xhttpDownload = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["path"] = S,
            ["host"] = S,
            ["headers"] = SMap,
            ["reuse-settings"] = new(SchemaValueKind.NestedMap, NestedSchema: "xhttp-reuse"),
            ["server"] = S,
            ["port"] = P,
            ["tls"] = B,
            ["alpn"] = SSeq,
            ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
            ["shadow-tls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "shadow-tls-opts"),
            ["restls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "restls-opts"),
            ["jls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "jls-opts"),
            ["reality-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "reality-opts"),
            ["skip-cert-verify"] = B,
            ["name-cert-verify"] = S,
            ["fingerprint"] = S,
            ["servername"] = S,
            ["client-fingerprint"] = S
        };

        var xhttpOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["path"] = S,
            ["host"] = S,
            ["mode"] = S,
            ["headers"] = SMap,
            ["no-grpc-header"] = B,
            ["x-padding-bytes"] = S,
            ["x-padding-obfs-mode"] = B,
            ["x-padding-key"] = S,
            ["x-padding-header"] = S,
            ["x-padding-placement"] = S,
            ["x-padding-method"] = S,
            ["uplink-http-method"] = S,
            ["session-placement"] = S,
            ["session-key"] = S,
            ["session-table"] = S,
            ["session-length"] = S,
            ["seq-placement"] = S,
            ["seq-key"] = S,
            ["uplink-data-placement"] = S,
            ["uplink-data-key"] = S,
            ["uplink-chunk-size"] = S,
            ["sc-max-each-post-bytes"] = S,
            ["sc-min-posts-interval-ms"] = S,
            ["reuse-settings"] = new(SchemaValueKind.NestedMap, NestedSchema: "xhttp-reuse"),
            ["download-settings"] = new(SchemaValueKind.NestedMap, NestedSchema: "xhttp-download")
        };

        var mkcpHeader = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["type"] = S
        };

        var mkcpOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["mtu"] = INonNeg,
            ["tti"] = INonNeg,
            ["uplink-capacity"] = INonNeg,
            ["downlink-capacity"] = INonNeg,
            ["congestion"] = B,
            ["write-buffer"] = INonNeg,
            ["read-buffer"] = INonNeg,
            ["seed"] = S,
            ["header"] = S
        };

        var mekyaOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["url"] = S,
            ["h2-pool-size"] = INonNeg,
            ["max-write-delay"] = INonNeg,
            ["max-request-size"] = INonNeg,
            ["polling-interval-initial"] = INonNeg,
            ["max-write-size"] = INonNeg,
            ["max-write-duration-ms"] = INonNeg,
            ["max-simultaneous-write-connection"] = INonNeg,
            ["packet-writing-buffer"] = INonNeg,
            ["kcp"] = new(SchemaValueKind.NestedMap, NestedSchema: "mkcp-opts")
        };

        var trojanSsOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["enabled"] = B,
            ["method"] = S,
            ["password"] = S
        };

        var ipStack = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["mode"] = S,
            ["congestion-controller"] = S
        };

        var wgPeer = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["server"] = SNonEmpty,
            ["port"] = P,
            ["public-key"] = SB64,
            ["pre-shared-key"] = SB64,
            ["reserved"] = new(SchemaValueKind.IntSequence, MinInt: 0, MaxInt: 255, MaxItems: 3),
            ["allowed-ips"] = SSeq
        };

        var amneziaWg = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["version"] = I,
            ["jc"] = I,
            ["jmin"] = I,
            ["jmax"] = I,
            ["s1"] = I,
            ["s2"] = I,
            ["s3"] = I,
            ["s4"] = I,
            ["h1"] = S,
            ["h2"] = S,
            ["h3"] = S,
            ["h4"] = S,
            ["i1"] = S,
            ["i2"] = S,
            ["i3"] = S,
            ["i4"] = S,
            ["i5"] = S,
            ["j1"] = S,
            ["j2"] = S,
            ["j3"] = S,
            ["itime"] = I,
            ["header-protection-key"] = S,
            ["content-padding-addition"] = I,
            ["rekey-after-time"] = I,
            ["rekey-timeout"] = I,
            ["reject-after-time"] = I,
            ["keepalive-timeout"] = I,
            ["max-handshake-attempts"] = I,
            ["random-trailers"] = B,
            ["disable-cookies"] = B
        };

        // Union of all mihomo SS plugin-opts (obfs, v2ray-plugin, gost-plugin, shadow-tls, restls, jls, kcptun)
        // explicitly EXCLUDING certificate and private-key.
        var ssPluginOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["mode"] = S,
            ["host"] = S,
            ["path"] = S,
            ["tls"] = B,
            ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
            ["fingerprint"] = S,
            ["headers"] = SMap,
            ["skip-cert-verify"] = B,
            ["name-cert-verify"] = S,
            ["mux"] = B,
            ["v2ray-http-upgrade"] = B,
            ["v2ray-http-upgrade-fast-open"] = B,
            ["password"] = S,
            ["version"] = I,
            ["alpn"] = SSeq,
            ["version-hint"] = S,
            ["restls-script"] = SLong,
            ["username"] = S,
            ["key"] = S,
            ["crypt"] = S,
            ["conn"] = INonNeg,
            ["autoexpire"] = INonNeg,
            ["scavengettl"] = INonNeg,
            ["mtu"] = INonNeg,
            ["ratelimit"] = INonNeg,
            ["sndwnd"] = INonNeg,
            ["rcvwnd"] = INonNeg,
            ["datashard"] = INonNeg,
            ["parityshard"] = INonNeg,
            ["dscp"] = INonNeg,
            ["nocomp"] = B,
            ["acknodelay"] = B,
            ["nodelay"] = INonNeg,
            ["interval"] = INonNeg,
            ["resend"] = INonNeg,
            ["nc"] = INonNeg,
            ["sockbuf"] = INonNeg,
            ["smuxver"] = INonNeg,
            ["smuxbuf"] = INonNeg,
            ["framesize"] = INonNeg,
            ["streambuf"] = INonNeg,
            ["keepalive"] = INonNeg
        };

        var snellObfsOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["mode"] = S,
            ["host"] = S,
            ["password"] = S,
            ["version"] = I,
            ["version-hint"] = S,
            ["restls-script"] = SLong,
            ["fingerprint"] = S,
            ["skip-cert-verify"] = B,
            ["name-cert-verify"] = S,
            ["alpn"] = SSeq,
            ["username"] = S
        };

        var hy2RealmOpts = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["enable"] = B,
            ["server-url"] = S,
            ["token"] = S,
            ["realm-id"] = S,
            ["stun-servers"] = SSeq,
            ["sni"] = S,
            ["skip-cert-verify"] = B,
            ["name-cert-verify"] = S,
            ["fingerprint"] = S,
            ["alpn"] = SSeq
        };

        var sudokuHttpMask = new Dictionary<string, SchemaFieldSpec>(StringComparer.Ordinal)
        {
            ["disable"] = B,
            ["mode"] = S,
            ["tls"] = B,
            ["host"] = S,
            ["path-root"] = S,
            ["multiplex"] = S
        };

        return new(StringComparer.Ordinal)
        {
            ["tls-fragment"] = tlsFragment,
            ["brutal-opts"] = brutalOpts,
            ["smux"] = smux,
            ["ech-opts"] = echOpts,
            ["reality-opts"] = realityOpts,
            ["shadow-tls-opts"] = shadowTlsOpts,
            ["restls-opts"] = restlsOpts,
            ["jls-opts"] = jlsOpts,
            ["ws-opts"] = wsOpts,
            ["grpc-opts"] = grpcOpts,
            ["h2-opts"] = h2Opts,
            ["http-opts"] = httpOpts,
            ["xhttp-reuse"] = xhttpReuse,
            ["xhttp-download"] = xhttpDownload,
            ["xhttp-opts"] = xhttpOpts,
            ["mkcp-header"] = mkcpHeader,
            ["mkcp-opts"] = mkcpOpts,
            ["mekya-opts"] = mekyaOpts,
            ["trojan-ss-opts"] = trojanSsOpts,
            ["ip-stack"] = ipStack,
            ["wg-peer"] = wgPeer,
            ["amnezia-wg-option"] = amneziaWg,
            ["ss-plugin-opts"] = ssPluginOpts,
            ["snell-obfs-opts"] = snellObfsOpts,
            ["hy2-realm-opts"] = hy2RealmOpts,
            ["sudoku-httpmask"] = sudokuHttpMask
        };
    }

    private static Dictionary<string, Dictionary<string, SchemaFieldSpec>> BuildProtocolSchemas()
    {
        return new(StringComparer.Ordinal)
        {
            ["vless"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["uuid"] = SNonEmpty,
                ["flow"] = S,
                ["tls"] = B,
                ["alpn"] = SSeq,
                ["packet-addr"] = B,
                ["xudp"] = B,
                ["packet-encoding"] = S,
                ["encryption"] = S,
                ["network"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["shadow-tls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "shadow-tls-opts"),
                ["restls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "restls-opts"),
                ["jls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "jls-opts"),
                ["reality-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "reality-opts"),
                ["http-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "http-opts"),
                ["h2-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "h2-opts"),
                ["grpc-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "grpc-opts"),
                ["ws-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ws-opts"),
                ["xhttp-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "xhttp-opts"),
                ["ws-headers"] = SMap,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["servername"] = S,
                ["client-fingerprint"] = S
            },
            ["vmess"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["uuid"] = SNonEmpty,
                ["alterId"] = INonNeg,
                ["cipher"] = S,
                ["network"] = S,
                ["tls"] = B,
                ["alpn"] = SSeq,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["servername"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["shadow-tls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "shadow-tls-opts"),
                ["restls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "restls-opts"),
                ["jls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "jls-opts"),
                ["reality-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "reality-opts"),
                ["mekya-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "mekya-opts"),
                ["mkcp-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "mkcp-opts"),
                ["http-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "http-opts"),
                ["h2-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "h2-opts"),
                ["grpc-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "grpc-opts"),
                ["ws-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ws-opts"),
                ["packet-addr"] = B,
                ["xudp"] = B,
                ["packet-encoding"] = S,
                ["global-padding"] = B,
                ["authenticated-length"] = B,
                ["client-fingerprint"] = S
            },
            ["trojan"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["password"] = SNonEmpty,
                ["alpn"] = SSeq,
                ["sni"] = S,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["network"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["shadow-tls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "shadow-tls-opts"),
                ["restls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "restls-opts"),
                ["jls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "jls-opts"),
                ["reality-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "reality-opts"),
                ["grpc-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "grpc-opts"),
                ["ws-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ws-opts"),
                ["ss-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "trojan-ss-opts"),
                ["client-fingerprint"] = S
            },
            ["ss"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["password"] = SNonEmpty,
                ["cipher"] = SNonEmpty,
                ["plugin"] = S,
                ["plugin-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ss-plugin-opts"),
                ["udp-over-tcp"] = B,
                ["udp-over-tcp-version"] = INonNeg,
                ["client-fingerprint"] = S
            },
            ["ssr"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["password"] = SNonEmpty,
                ["cipher"] = SNonEmpty,
                ["obfs"] = SNonEmpty,
                ["obfs-param"] = S,
                ["protocol"] = SNonEmpty,
                ["protocol-param"] = S
            },
            ["hysteria"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["ports"] = S,
                ["protocol"] = S,
                ["obfs-protocol"] = S,
                ["up"] = S,
                ["up-speed"] = INonNeg,
                ["down"] = S,
                ["down-speed"] = INonNeg,
                ["auth"] = S,
                ["auth-str"] = S,
                ["obfs"] = S,
                ["sni"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["alpn"] = SSeq,
                ["recv-window-conn"] = INonNeg,
                ["recv-window"] = INonNeg,
                ["disable-mtu-discovery"] = B,
                ["fast-open"] = B,
                ["hop-interval"] = INonNeg
            },
            ["hysteria2"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["ports"] = S,
                ["hop-interval"] = INonNeg,
                ["up"] = S,
                ["down"] = S,
                ["password"] = S,
                ["obfs"] = S,
                ["obfs-password"] = S,
                ["obfs-min-packet-size"] = INonNeg,
                ["obfs-max-packet-size"] = INonNeg,
                ["sni"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["alpn"] = SSeq,
                ["cwnd"] = INonNeg,
                ["bbr-profile"] = S,
                ["udp-mtu"] = INonNeg,
                ["handshake-timeout"] = INonNeg,
                ["realm-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "hy2-realm-opts"),
                ["initial-stream-receive-window"] = INonNeg,
                ["max-stream-receive-window"] = INonNeg,
                ["initial-connection-receive-window"] = INonNeg,
                ["max-connection-receive-window"] = INonNeg
            },
            ["tuic"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["token"] = S,
                ["uuid"] = S,
                ["password"] = S,
                ["ip"] = S,
                ["heartbeat-interval"] = INonNeg,
                ["alpn"] = SSeq,
                ["reduce-rtt"] = B,
                ["request-timeout"] = INonNeg,
                ["udp-relay-mode"] = S,
                ["congestion-controller"] = S,
                ["disable-sni"] = B,
                ["max-udp-relay-packet-size"] = INonNeg,
                ["fast-open"] = B,
                ["max-open-streams"] = INonNeg,
                ["cwnd"] = INonNeg,
                ["bbr-profile"] = S,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["recv-window-conn"] = INonNeg,
                ["recv-window"] = INonNeg,
                ["disable-mtu-discovery"] = B,
                ["max-datagram-frame-size"] = INonNeg,
                ["sni"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["udp-over-stream"] = B,
                ["udp-over-stream-version"] = INonNeg
            },
            ["wireguard"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["public-key"] = SB64,
                ["pre-shared-key"] = SB64,
                ["reserved"] = new(SchemaValueKind.IntSequence, MinInt: 0, MaxInt: 255, MaxItems: 3),
                ["allowed-ips"] = SSeq,
                ["ip"] = S,
                ["ipv6"] = S,
                ["private-key"] = SB64,
                ["workers"] = INonNeg,
                ["mtu"] = INonNeg,
                ["persistent-keepalive"] = INonNeg,
                ["ip-stack"] = new(SchemaValueKind.NestedMap, NestedSchema: "ip-stack"),
                ["amnezia-wg-option"] = new(SchemaValueKind.NestedMap, NestedSchema: "amnezia-wg-option"),
                ["peers"] = new(SchemaValueKind.NestedMapSequence, NestedSchema: "wg-peer", MaxItems: 64),
                ["remote-dns-resolve"] = B,
                ["dns"] = SSeq,
                ["refresh-server-ip-interval"] = INonNeg
            },
            ["socks5"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["username"] = S,
                ["password"] = S,
                ["tls"] = B,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S
            },
            ["http"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["username"] = S,
                ["password"] = S,
                ["tls"] = B,
                ["sni"] = S,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["headers"] = SMap
            },
            ["anytls"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["password"] = SNonEmpty,
                ["alpn"] = SSeq,
                ["sni"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["shadow-tls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "shadow-tls-opts"),
                ["restls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "restls-opts"),
                ["jls-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "jls-opts"),
                ["client-fingerprint"] = S,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["client-metadata"] = SMap,
                ["idle-session-check-interval"] = INonNeg,
                ["idle-session-timeout"] = INonNeg,
                ["min-idle-session"] = INonNeg,
                ["disable-reuse"] = B
            },
            ["mieru"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["port-range"] = S,
                ["transport"] = SNonEmpty,
                ["username"] = SNonEmpty,
                ["password"] = SNonEmpty,
                ["multiplexing"] = S,
                ["handshake-mode"] = S,
                ["traffic-pattern"] = S
            },
            ["masque"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["private-key"] = SB64,
                ["public-key"] = SB64,
                ["ip"] = S,
                ["ipv6"] = S,
                ["uri"] = S,
                ["sni"] = S,
                ["mtu"] = INonNeg,
                ["handshake-timeout"] = INonNeg,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["network"] = S,
                ["congestion-controller"] = S,
                ["cwnd"] = INonNeg,
                ["bbr-profile"] = S,
                ["ip-stack"] = new(SchemaValueKind.NestedMap, NestedSchema: "ip-stack"),
                ["remote-dns-resolve"] = B,
                ["dns"] = SSeq
            },
            ["ssh"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["username"] = SNonEmpty,
                ["password"] = S,
                ["private-key"] = SPem,
                ["private-key-passphrase"] = S,
                ["host-key"] = SSeq,
                ["host-key-algorithms"] = SSeq
            },
            ["snell"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["psk"] = SNonEmpty,
                ["version"] = INonNeg,
                ["reuse"] = B,
                ["mode"] = S,
                ["obfs-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "snell-obfs-opts"),
                ["client-fingerprint"] = S
            },
            ["shadowquic"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["username"] = S,
                ["password"] = S,
                ["sni"] = S,
                ["alpn"] = SSeq,
                ["quic-versions"] = SSeq,
                ["udp-over-stream"] = B,
                ["zero-rtt"] = B,
                ["keep-alive-interval"] = INonNeg,
                ["congestion-controller"] = S,
                ["up"] = S,
                ["down"] = S,
                ["cwnd"] = INonNeg,
                ["bbr-profile"] = S,
                ["recv-window-conn"] = INonNeg,
                ["recv-window"] = INonNeg,
                ["disable-mtu-discovery"] = B,
                ["max-datagram-frame-size"] = INonNeg,
                ["max-open-streams"] = INonNeg
            },
            ["sudoku"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["key"] = SNonEmpty,
                ["aead-method"] = S,
                ["padding-min"] = INonNeg,
                ["padding-max"] = INonNeg,
                ["table-type"] = S,
                ["enable-pure-downlink"] = B,
                ["http-mask"] = B,
                ["http-mask-mode"] = S,
                ["http-mask-tls"] = B,
                ["http-mask-host"] = S,
                ["path-root"] = S,
                ["multiplex"] = S,
                ["http-mask-multiplex"] = S,
                ["httpmask"] = new(SchemaValueKind.NestedMap, NestedSchema: "sudoku-httpmask"),
                ["custom-table"] = S,
                ["custom-tables"] = SSeq
            },
            ["trusttunnel"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["username"] = S,
                ["password"] = S,
                ["alpn"] = SSeq,
                ["sni"] = S,
                ["ech-opts"] = new(SchemaValueKind.NestedMap, NestedSchema: "ech-opts"),
                ["client-fingerprint"] = S,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["health-check"] = B,
                ["quic"] = B,
                ["congestion-controller"] = S,
                ["cwnd"] = INonNeg,
                ["bbr-profile"] = S,
                ["max-connections"] = INonNeg,
                ["min-streams"] = INonNeg,
                ["max-streams"] = INonNeg
            },
            ["gost-relay"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["forward"] = B,
                ["tls"] = B,
                ["mux"] = B,
                ["sni"] = S,
                ["username"] = S,
                ["password"] = S,
                ["skip-cert-verify"] = B,
                ["name-cert-verify"] = S,
                ["fingerprint"] = S,
                ["client-fingerprint"] = S
            },
            ["openvpn"] = new(StringComparer.Ordinal)
            {
                ["server"] = SNonEmpty,
                ["port"] = P,
                ["proto"] = S,
                ["dev"] = S,
                ["cipher"] = S,
                ["data-ciphers"] = SSeq,
                ["data-ciphers-fallback"] = S,
                ["auth"] = S,
                ["comp-lzo"] = S,
                ["ca"] = SPem,
                ["cert"] = SPem,
                ["key"] = SPem,
                ["tls-auth"] = new(SchemaValueKind.Scalar, MaxLength: 32768, AllowMultiline: true),
                ["key-direction"] = S,
                ["tls-crypt"] = new(SchemaValueKind.Scalar, MaxLength: 32768, AllowMultiline: true),
                ["tls-crypt-v2"] = new(SchemaValueKind.Scalar, MaxLength: 32768, AllowMultiline: true),
                ["username"] = S,
                ["password"] = S,
                ["peer-info"] = SMap,
                ["ping"] = INonNeg,
                ["ping-restart"] = INonNeg,
                ["tran-window"] = INonNeg,
                ["handshake-timeout"] = INonNeg,
                ["mtu"] = INonNeg,
                ["ip-stack"] = new(SchemaValueKind.NestedMap, NestedSchema: "ip-stack"),
                ["remote-dns-resolve"] = B,
                ["dns"] = SSeq
            }
        };
    }
}
