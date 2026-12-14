using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

internal sealed record ProviderRoutingRule(string Type, string Value, string Target)
{
    public string ToMihomoExpression() =>
        Type is "IP-CIDR" or "IP-CIDR6"
            ? $"{Type},{Value},{Target},no-resolve"
            : $"{Type},{Value},{Target}";
}

internal sealed record ParsedHappRouting(
    string Name,
    string Fingerprint,
    List<ProviderRoutingRule> Rules,
    int DirectCount,
    int ProxyCount,
    int BlockCount,
    int IgnoredCount,
    bool IgnoredSystemSettings,
    List<string> SampleRules)
{
    public ProviderRoutingOffer ToSafeOffer(bool approved) => new()
    {
        Name = Name,
        Fingerprint = Fingerprint,
        DirectCount = DirectCount,
        ProxyCount = ProxyCount,
        BlockCount = BlockCount,
        TotalRules = Rules.Count,
        IgnoredCount = IgnoredCount,
        IgnoredSystemSettings = IgnoredSystemSettings,
        Approved = approved,
        SampleRules = [.. SampleRules]
    };
}

/// <summary>
/// Safely parses the compatible routing subset from HTTP <c>routing</c> headers and open Happ
/// routing links (<c>happ://routing/add/&lt;base64&gt;</c>, <c>happ://routing/onadd/&lt;base64&gt;</c>,
/// or open JSON profiles).
/// Strictly ignores app control commands (<c>happ://routing/off</c>), DNS overrides, FakeDNS,
/// automatic geodatabase download URLs, and <c>geosite:</c>/<c>geoip:</c>/<c>regexp:</c> rules.
/// </summary>
internal static class HappRoutingParser
{
    private const int MaxPayloadBytes = 256 * 1024;
    private const int MaxRules = 2_000;
    private const int MaxJsonDepth = 16;
    private const int MaxSampleRules = 8;

    private static readonly string[] IgnoredSystemFields =
    [
        "RemoteDNSType", "RemoteDNSDomain", "RemoteDNSIP",
        "DomesticDNSType", "DomesticDNSDomain", "DomesticDNSIP",
        "DnsHosts", "Geoipurl", "Geositeurl", "UseChunkFiles",
        "FakeDNS", "DomainStrategy", "GlobalProxy", "RouteOrder"
    ];

    public static bool IsControlCommand(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        return trimmed.Equals("happ://routing/off", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("happ://routing/off?", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("happ://routing/off/", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsOpenRoutingLink(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        return trimmed.StartsWith("happ://routing/add/", StringComparison.OrdinalIgnoreCase) ||
               trimmed.StartsWith("happ://routing/onadd/", StringComparison.OrdinalIgnoreCase);
    }

    public static string? ExtractInlineRoutingLine(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        int pos = 0;
        while (pos < content.Length)
        {
            int nextBreak = content.IndexOfAny(['\r', '\n'], pos);
            ReadOnlySpan<char> line = nextBreak >= 0
                ? content.AsSpan(pos, nextBreak - pos)
                : content.AsSpan(pos);
            pos = nextBreak >= 0 ? nextBreak + 1 : content.Length;

            ReadOnlySpan<char> trimmed = line.Trim();
            if (trimmed.StartsWith("happ://routing/add/", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("happ://routing/onadd/", StringComparison.OrdinalIgnoreCase))
            {
                return trimmed.ToString();
            }
        }

        return null;
    }

    public static ParsedHappRouting? TryParse(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string trimmed = raw.Trim();
        if (trimmed.Length > MaxPayloadBytes * 2 || trimmed.Any(c => char.IsControl(c) && c is not ('\r' or '\n' or '\t')))
        {
            return null;
        }

        // Never execute app control commands like happ://routing/off.
        if (IsControlCommand(trimmed))
        {
            return null;
        }

        string jsonText;
        if (trimmed.StartsWith("happ://routing/add/", StringComparison.OrdinalIgnoreCase))
        {
            string b64 = trimmed["happ://routing/add/".Length..].Trim();
            if (!TryDecodeRoutingBase64(b64, out jsonText))
            {
                return null;
            }
        }
        else if (trimmed.StartsWith("happ://routing/onadd/", StringComparison.OrdinalIgnoreCase))
        {
            string b64 = trimmed["happ://routing/onadd/".Length..].Trim();
            if (!TryDecodeRoutingBase64(b64, out jsonText))
            {
                return null;
            }
        }
        else if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            string b64 = trimmed["base64:".Length..].Trim();
            if (!TryDecodeRoutingBase64(b64, out jsonText))
            {
                return null;
            }
        }
        else if (trimmed.StartsWith('{'))
        {
            if (Encoding.UTF8.GetByteCount(trimmed) > MaxPayloadBytes)
            {
                return null;
            }

            jsonText = trimmed;
        }
        else
        {
            // Also accept bare Base64 JSON if a panel omits the happ://routing/add/ prefix.
            if (!TryDecodeRoutingBase64(trimmed, out jsonText) || !jsonText.TrimStart().StartsWith('{'))
            {
                return null;
            }
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(jsonText, new JsonDocumentOptions { MaxDepth = MaxJsonDepth });
            if (doc.RootElement.ValueKind != JsonValueKind.Object)
            {
                return null;
            }

            JsonElement root = doc.RootElement;
            string name = SanitizeProfileName(TryGetString(root, "Name"));
            bool ignoredSystemSettings = HasAnyNonEmptyProperty(root, IgnoredSystemFields);

            List<ProviderRoutingRule> rules = [];
            HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
            int directCount = 0;
            int proxyCount = 0;
            int blockCount = 0;
            int ignoredCount = 0;
            List<string> samples = [];

            void AddRule(ProviderRoutingRule rule)
            {
                string expr = rule.ToMihomoExpression();
                if (!seen.Add(expr))
                {
                    return;
                }

                if (rules.Count >= MaxRules)
                {
                    ignoredCount++;
                    return;
                }

                rules.Add(rule);
                switch (rule.Target)
                {
                    case "DIRECT": directCount++; break;
                    case "MAIN-VPN": proxyCount++; break;
                    case "REJECT": blockCount++; break;
                }

                if (samples.Count < MaxSampleRules)
                {
                    string tag = rule.Target switch
                    {
                        "DIRECT" => "DIRECT",
                        "REJECT" => "BLOCK",
                        _ => "VPN"
                    };
                    samples.Add($"{tag} · {rule.Value}");
                }
            }

            // Evaluate in a deterministic safe order: Block -> Proxy -> Direct (user tunnels & Guard always remain above).
            ReadSiteArray(root, "BlockSites", "REJECT", AddRule, ref ignoredCount);
            ReadIpArray(root, "BlockIp", "REJECT", AddRule, ref ignoredCount);
            ReadSiteArray(root, "ProxySites", "MAIN-VPN", AddRule, ref ignoredCount);
            ReadIpArray(root, "ProxyIp", "MAIN-VPN", AddRule, ref ignoredCount);
            ReadSiteArray(root, "DirectSites", "DIRECT", AddRule, ref ignoredCount);
            ReadIpArray(root, "DirectIp", "DIRECT", AddRule, ref ignoredCount);

            if (rules.Count == 0)
            {
                return null;
            }

            string fingerprint = ComputeFingerprint(name, rules);
            return new ParsedHappRouting(
                name,
                fingerprint,
                rules,
                directCount,
                proxyCount,
                blockCount,
                ignoredCount,
                ignoredSystemSettings,
                samples);
        }
        catch
        {
            return null;
        }
    }

    private static void ReadSiteArray(
        JsonElement root,
        string propertyName,
        string target,
        Action<ProviderRoutingRule> addRule,
        ref int ignoredCount)
    {
        if (!TryGetPropertyCaseInsensitive(root, propertyName, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (JsonElement item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                ignoredCount++;
                continue;
            }

            string raw = (item.GetString() ?? string.Empty).Trim();
            if (raw.Length == 0)
            {
                continue;
            }

            if (raw.Length > 255 || raw.Any(char.IsControl) || raw.Contains(',', StringComparison.Ordinal))
            {
                ignoredCount++;
                continue;
            }

            // Never import external geodata tags or regex rules.
            if (raw.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase) ||
                raw.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) ||
                raw.StartsWith("regexp:", StringComparison.OrdinalIgnoreCase) ||
                raw.StartsWith("ext:", StringComparison.OrdinalIgnoreCase))
            {
                ignoredCount++;
                continue;
            }

            string ruleType;
            string value;
            if (raw.StartsWith("full:", StringComparison.OrdinalIgnoreCase))
            {
                ruleType = "DOMAIN";
                value = raw["full:".Length..].Trim().TrimStart('.');
            }
            else if (raw.StartsWith("domain:", StringComparison.OrdinalIgnoreCase))
            {
                ruleType = "DOMAIN-SUFFIX";
                value = raw["domain:".Length..].Trim().TrimStart('.');
            }
            else if (raw.StartsWith("keyword:", StringComparison.OrdinalIgnoreCase))
            {
                ruleType = "DOMAIN-KEYWORD";
                value = raw["keyword:".Length..].Trim();
            }
            else if (raw.Contains(':', StringComparison.Ordinal))
            {
                ignoredCount++;
                continue;
            }
            else
            {
                ruleType = "DOMAIN-SUFFIX";
                value = raw.TrimStart('+').TrimStart('.');
            }

            if (ruleType == "DOMAIN-KEYWORD")
            {
                if (value.Length is 0 or > 128 ||
                    !value.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_') ||
                    !value.Any(char.IsAsciiLetterOrDigit))
                {
                    ignoredCount++;
                    continue;
                }

                addRule(new ProviderRoutingRule(ruleType, value.ToLowerInvariant(), target));
                continue;
            }

            string normalizedDomain = CoreConfigSchema.NormalizeDomain(value);
            if (string.IsNullOrEmpty(normalizedDomain) || Uri.CheckHostName(normalizedDomain) != UriHostNameType.Dns)
            {
                ignoredCount++;
                continue;
            }

            addRule(new ProviderRoutingRule(ruleType, normalizedDomain, target));
        }
    }

    private static void ReadIpArray(
        JsonElement root,
        string propertyName,
        string target,
        Action<ProviderRoutingRule> addRule,
        ref int ignoredCount)
    {
        if (!TryGetPropertyCaseInsensitive(root, propertyName, out JsonElement arr) || arr.ValueKind != JsonValueKind.Array)
        {
            return;
        }

        foreach (JsonElement item in arr.EnumerateArray())
        {
            if (item.ValueKind != JsonValueKind.String)
            {
                ignoredCount++;
                continue;
            }

            string raw = (item.GetString() ?? string.Empty).Trim();
            if (raw.Length == 0)
            {
                continue;
            }

            if (raw.Length > 64 || raw.Any(char.IsControl) || raw.Contains('%') ||
                raw.StartsWith("geoip:", StringComparison.OrdinalIgnoreCase) ||
                raw.StartsWith("geosite:", StringComparison.OrdinalIgnoreCase))
            {
                ignoredCount++;
                continue;
            }

            string cidrText = raw;
            if (!cidrText.Contains('/', StringComparison.Ordinal))
            {
                if (!IPAddress.TryParse(cidrText, out IPAddress? singleIp))
                {
                    ignoredCount++;
                    continue;
                }

                cidrText = singleIp.AddressFamily == AddressFamily.InterNetworkV6
                    ? $"{singleIp}/128"
                    : $"{singleIp}/32";
            }

            if (!IPNetwork.TryParse(cidrText, out IPNetwork subnet) || subnet.PrefixLength == 0)
            {
                ignoredCount++;
                continue;
            }

            bool isV6 = subnet.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6;
            string type = isV6 ? "IP-CIDR6" : "IP-CIDR";
            addRule(new ProviderRoutingRule(type, subnet.ToString(), target));
        }
    }

    private static bool TryDecodeRoutingBase64(string raw, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        // Unescape URL-encoded base64 characters if a deep-link encoded +, /, or =.
        string candidate = raw.Contains('%', StringComparison.Ordinal) ? SafeUnescape(raw) : raw;
        try
        {
            return FormatDetector.TryDecodeBase64Text(candidate, MaxPayloadBytes, out decoded);
        }
        catch
        {
            return false;
        }
    }

    private static string SafeUnescape(string value)
    {
        try { return Uri.UnescapeDataString(value); }
        catch { return value; }
    }

    private static string SanitizeProfileName(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        string trimmed = raw.Trim();
        if (trimmed.Any(char.IsControl) || trimmed.Contains("://", StringComparison.Ordinal))
        {
            return string.Empty;
        }

        return trimmed.Length > 80 ? trimmed[..80].Trim() : trimmed;
    }

    private static string ComputeFingerprint(string name, List<ProviderRoutingRule> rules)
    {
        StringBuilder sb = new(rules.Count * 32);
        sb.Append("happ-routing-v1|").Append(name).Append('\n');
        foreach (string expr in rules.Select(r => r.ToMihomoExpression()).OrderBy(x => x, StringComparer.Ordinal))
        {
            sb.Append(expr).Append('\n');
        }

        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexStringLower(hash);
    }

    private static bool HasAnyNonEmptyProperty(JsonElement obj, string[] names)
    {
        foreach (string name in names)
        {
            if (!TryGetPropertyCaseInsensitive(obj, name, out JsonElement val))
            {
                continue;
            }

            bool nonEmpty = val.ValueKind switch
            {
                JsonValueKind.String => !string.IsNullOrWhiteSpace(val.GetString()),
                JsonValueKind.Object => val.EnumerateObject().Any(),
                JsonValueKind.Array => val.GetArrayLength() > 0,
                JsonValueKind.True or JsonValueKind.Number => true,
                _ => false
            };
            if (nonEmpty)
            {
                return true;
            }
        }

        return false;
    }

    private static string? TryGetString(JsonElement obj, string name) =>
        TryGetPropertyCaseInsensitive(obj, name, out JsonElement el) && el.ValueKind == JsonValueKind.String
            ? el.GetString()
            : null;

    private static bool TryGetPropertyCaseInsensitive(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.TryGetProperty(name, out value))
        {
            return true;
        }

        foreach (JsonProperty prop in obj.EnumerateObject())
        {
            if (string.Equals(prop.Name, name, StringComparison.OrdinalIgnoreCase))
            {
                value = prop.Value;
                return true;
            }
        }

        value = default;
        return false;
    }
}
