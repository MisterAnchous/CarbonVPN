using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Detects subscription document formats (Clash/Mihomo YAML, Xray JSON, sing-box JSON, plain URI lists,
/// Base64-wrapped payloads, single proxy URIs, or HTML error pages) while strictly enforcing size and
/// structural depth limits before decoding.
/// </summary>
internal static class FormatDetector
{
    private static readonly string[] SupportedUriPrefixes =
    [
        "vless://",
        "vmess://",
        "trojan://",
        "ss://",
        "hy2://",
        "hysteria2://",
        "tuic://",
        "anytls://",
        "wireguard://",
        "wg://",
        "mierus://"
    ];

    public static bool LooksLikeHtml(string text)
    {
        ReadOnlySpan<char> span = text.AsSpan().TrimStart();
        return span.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase) ||
               span.StartsWith("<html", StringComparison.OrdinalIgnoreCase) ||
               span.StartsWith("<head", StringComparison.OrdinalIgnoreCase) ||
               span.StartsWith("<body", StringComparison.OrdinalIgnoreCase);
    }

    public static bool TryDecodeBase64Text(string input, int maxDecodedBytes, out string decoded)
    {
        decoded = string.Empty;
        if (string.IsNullOrWhiteSpace(input) || LooksLikeHtml(input))
        {
            return false;
        }

        // Fast pre-check without allocating huge intermediate buffers.
        int nonWhitespaceCount = 0;
        int padding = 0;
        foreach (char c in input)
        {
            if (!char.IsWhiteSpace(c))
            {
                nonWhitespaceCount++;
                padding = c == '=' ? Math.Min(2, padding + 1) : 0;
            }
        }

        if (nonWhitespaceCount < 12)
        {
            return false;
        }

        long estimatedDecodedBytes = ((long)(nonWhitespaceCount - padding) * 3) / 4;
        if (estimatedDecodedBytes > maxDecodedBytes)
        {
            throw new SubscriptionSizeLimitException("base64", AppLocalization.T("sub.payloadTooLarge"));
        }

        StringBuilder sb = new(nonWhitespaceCount);
        foreach (char c in input)
        {
            if (!char.IsWhiteSpace(c))
            {
                sb.Append(c switch
                {
                    '-' => '+',
                    '_' => '/',
                    _ => c
                });
            }
        }

        int mod = sb.Length % 4;
        if (mod == 1)
        {
            return false;
        }

        if (mod > 0)
        {
            sb.Append('=', 4 - mod);
        }

        try
        {
            byte[] bytes = Convert.FromBase64String(sb.ToString());
            if (bytes.Length > maxDecodedBytes)
            {
                throw new SubscriptionSizeLimitException("base64", AppLocalization.T("sub.payloadTooLarge"));
            }

            decoded = Encoding.UTF8.GetString(bytes);
            return true;
        }
        catch (SubscriptionSizeLimitException)
        {
            throw;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Produces an ordered list of format candidates (normally 1) without decoding Base64 more than once
    /// and without parsing YAML.
    /// </summary>
    public static List<DetectedSubscriptionFormat> DetectCandidates(string rawText, SubscriptionImportLimits limits)
    {
        List<DetectedSubscriptionFormat> candidates = [];
        if (string.IsNullOrWhiteSpace(rawText))
        {
            return candidates;
        }

        if (Encoding.UTF8.GetByteCount(rawText) > limits.MaxDecompressedBytes)
        {
            throw new SubscriptionSizeLimitException("decompressed", AppLocalization.T("sub.payloadTooLarge"));
        }

        string normalized = rawText.TrimStart('\uFEFF').Trim();
        if (normalized.Length == 0)
        {
            return candidates;
        }

        if (LooksLikeHtml(normalized))
        {
            candidates.Add(new DetectedSubscriptionFormat(SubscriptionFormatKind.Html, "html", normalized, false));
            return candidates;
        }

        if (WireGuardConfParser.HasInterfaceHeader(normalized))
            return [new(SubscriptionFormatKind.WireGuardConf, "wireguard-conf", normalized, false)];

        // Fast check for direct single URI or plain-text URI list before attempting JSON/YAML.
        bool startsLikeUriList = LooksLikeUriList(normalized, out bool isSingleUri);
        if (startsLikeUriList)
        {
            candidates.Add(new DetectedSubscriptionFormat(
                isSingleUri ? SubscriptionFormatKind.SingleUri : SubscriptionFormatKind.UriList,
                isSingleUri ? "single-uri" : "uri-list",
                normalized,
                WasBase64Encoded: false));
            return candidates;
        }

        // Fast check for JSON formats (Xray JSON / sing-box JSON) before Clash YAML.
        SubscriptionFormatKind jsonKind = DetectJsonFormatKind(normalized, limits.MaxStructureDepth, wasBase64: false);
        if (jsonKind != SubscriptionFormatKind.Unknown)
        {
            candidates.Add(new DetectedSubscriptionFormat(
                jsonKind,
                FormatIdOf(jsonKind),
                normalized,
                WasBase64Encoded: false));
            return candidates;
        }

        bool looksYaml = LooksLikeClashYaml(normalized);
        if (looksYaml)
        {
            candidates.Add(new DetectedSubscriptionFormat(
                SubscriptionFormatKind.ClashYaml,
                "clash-yaml",
                normalized,
                WasBase64Encoded: false));
            return candidates;
        }

        // Try Base64 decoding once (covers Base64-encoded Clash YAML, JSON, and URI lists).
        if (TryDecodeBase64Text(normalized, limits.MaxBase64DecodedBytes, out string decoded) &&
            !string.IsNullOrWhiteSpace(decoded))
        {
            string decodedTrimmed = decoded.TrimStart('\uFEFF').Trim();
            if (LooksLikeHtml(decodedTrimmed))
            {
                candidates.Add(new DetectedSubscriptionFormat(SubscriptionFormatKind.Html, "html", decodedTrimmed, true));
                return candidates;
            }

            if (WireGuardConfParser.HasInterfaceHeader(decodedTrimmed))
                return [new(SubscriptionFormatKind.WireGuardConf, "wireguard-conf", decodedTrimmed, true)];

            SubscriptionFormatKind decodedJsonKind = DetectJsonFormatKind(decodedTrimmed, limits.MaxStructureDepth, wasBase64: true);
            if (decodedJsonKind != SubscriptionFormatKind.Unknown)
            {
                candidates.Add(new DetectedSubscriptionFormat(
                    decodedJsonKind,
                    FormatIdOf(decodedJsonKind),
                    decodedTrimmed,
                    WasBase64Encoded: true));
                return candidates;
            }

            if (LooksLikeClashYaml(decodedTrimmed))
            {
                candidates.Add(new DetectedSubscriptionFormat(
                    SubscriptionFormatKind.Base64ClashYaml,
                    "base64-yaml",
                    decodedTrimmed,
                    WasBase64Encoded: true));
            }

            if (LooksLikeUriList(decodedTrimmed, out _))
            {
                candidates.Add(new DetectedSubscriptionFormat(
                    SubscriptionFormatKind.Base64UriList,
                    "base64-uri",
                    decodedTrimmed,
                    WasBase64Encoded: true));
            }

            if (candidates.Count == 0)
            {
                // Unknown decoded text: still allow registered parsers (e.g. Clash YAML fallback, URI fallback).
                candidates.Add(new DetectedSubscriptionFormat(
                    SubscriptionFormatKind.Base64ClashYaml,
                    "base64-yaml",
                    decodedTrimmed,
                    WasBase64Encoded: true));
                candidates.Add(new DetectedSubscriptionFormat(
                    SubscriptionFormatKind.Base64UriList,
                    "base64-uri",
                    decodedTrimmed,
                    WasBase64Encoded: true));
            }

            return candidates;
        }

        // Fallback for non-standard YAML or mixed text (still parsed at most once per parser).
        candidates.Add(new DetectedSubscriptionFormat(
            SubscriptionFormatKind.ClashYaml,
            "clash-yaml",
            normalized,
            WasBase64Encoded: false));
        candidates.Add(new DetectedSubscriptionFormat(
            SubscriptionFormatKind.UriList,
            "uri-list",
            normalized,
            WasBase64Encoded: false));
        return candidates;
    }

    internal static string FormatIdOf(SubscriptionFormatKind kind) => kind switch
    {
        SubscriptionFormatKind.ClashYaml => "clash-yaml",
        SubscriptionFormatKind.Base64ClashYaml => "base64-yaml",
        SubscriptionFormatKind.UriList => "uri-list",
        SubscriptionFormatKind.Base64UriList => "base64-uri",
        SubscriptionFormatKind.SingleUri => "single-uri",
        SubscriptionFormatKind.XrayJson => "xray-json",
        SubscriptionFormatKind.Base64XrayJson => "base64-xray-json",
        SubscriptionFormatKind.SingBoxJson => "singbox-json",
        SubscriptionFormatKind.Base64SingBoxJson => "base64-singbox-json",
        SubscriptionFormatKind.Html => "html",
        _ => "unknown"
    };

    internal static SubscriptionFormatKind DetectJsonFormatKind(string trimmed, int maxDepth, bool wasBase64)
    {
        if (string.IsNullOrEmpty(trimmed) || (trimmed[0] is not ('{' or '[') &&
            !trimmed.StartsWith("//", StringComparison.Ordinal) && !trimmed.StartsWith("/*", StringComparison.Ordinal)))
        {
            return SubscriptionFormatKind.Unknown;
        }

        try
        {
            JsonDocumentOptions opts = new()
            {
                MaxDepth = Math.Clamp(maxDepth, 8, 64),
                CommentHandling = JsonCommentHandling.Skip,
                AllowTrailingCommas = true
            };
            using JsonDocument doc = JsonDocument.Parse(trimmed, opts);
            JsonElement root = doc.RootElement;
            return ClassifyJsonElement(root, wasBase64);
        }
        catch
        {
            return SubscriptionFormatKind.Unknown;
        }
    }

    private static SubscriptionFormatKind ClassifyJsonElement(JsonElement root, bool wasBase64)
    {
        if (root.ValueKind == JsonValueKind.Object)
        {
            // Clash JSON/flow-YAML uses top-level "proxies" or "proxy" without "outbounds"/"endpoints".
            if ((HasPropIgnoreCase(root, "proxies") || HasPropIgnoreCase(root, "proxy")) &&
                !HasPropIgnoreCase(root, "outbounds") && !HasPropIgnoreCase(root, "endpoints"))
            {
                return SubscriptionFormatKind.Unknown;
            }

            if (TryGetPropIgnoreCase(root, "outbounds", out JsonElement outbounds) &&
                outbounds.ValueKind == JsonValueKind.Array)
            {
                var arrayVerdict = ClassifyOutboundArray(outbounds, wasBase64);
                if (arrayVerdict != SubscriptionFormatKind.Unknown)
                {
                    return arrayVerdict;
                }
            }

            if (TryGetPropIgnoreCase(root, "endpoints", out JsonElement endpoints) &&
                endpoints.ValueKind == JsonValueKind.Array)
            {
                return wasBase64 ? SubscriptionFormatKind.Base64SingBoxJson : SubscriptionFormatKind.SingBoxJson;
            }

            if (TryGetPropIgnoreCase(root, "outbound", out JsonElement singleOutbound) &&
                singleOutbound.ValueKind == JsonValueKind.Object)
            {
                if (HasPropIgnoreCase(singleOutbound, "protocol"))
                {
                    return wasBase64 ? SubscriptionFormatKind.Base64XrayJson : SubscriptionFormatKind.XrayJson;
                }
                if (HasPropIgnoreCase(singleOutbound, "type"))
                {
                    return wasBase64 ? SubscriptionFormatKind.Base64SingBoxJson : SubscriptionFormatKind.SingBoxJson;
                }
            }

            // Single standalone outbound object
            if (HasPropIgnoreCase(root, "protocol") &&
                (HasPropIgnoreCase(root, "settings") || HasPropIgnoreCase(root, "streamSettings") || HasPropIgnoreCase(root, "tag")))
            {
                return wasBase64 ? SubscriptionFormatKind.Base64XrayJson : SubscriptionFormatKind.XrayJson;
            }

            if (HasPropIgnoreCase(root, "type") &&
                (HasPropIgnoreCase(root, "server") || HasPropIgnoreCase(root, "peers") || HasPropIgnoreCase(root, "server_port") || HasPropIgnoreCase(root, "private_key")))
            {
                return wasBase64 ? SubscriptionFormatKind.Base64SingBoxJson : SubscriptionFormatKind.SingBoxJson;
            }

            // Empty outbounds / metadata-only config disambiguation
            if (HasPropIgnoreCase(root, "outbounds"))
            {
                if (HasPropIgnoreCase(root, "route") || HasPropIgnoreCase(root, "experimental") || HasPropIgnoreCase(root, "ntp"))
                {
                    return wasBase64 ? SubscriptionFormatKind.Base64SingBoxJson : SubscriptionFormatKind.SingBoxJson;
                }
                if (HasPropIgnoreCase(root, "routing") || HasPropIgnoreCase(root, "policy") || HasPropIgnoreCase(root, "remarks") || HasPropIgnoreCase(root, "stats"))
                {
                    return wasBase64 ? SubscriptionFormatKind.Base64XrayJson : SubscriptionFormatKind.XrayJson;
                }
            }

            return SubscriptionFormatKind.Unknown;
        }

        if (root.ValueKind == JsonValueKind.Array)
        {
            int xrayScore = 0;
            int singBoxScore = 0;
            int inspected = 0;
            foreach (JsonElement item in root.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                inspected++;
                var sub = ClassifyJsonElement(item, wasBase64);
                if (sub is SubscriptionFormatKind.XrayJson or SubscriptionFormatKind.Base64XrayJson)
                {
                    xrayScore++;
                }
                else if (sub is SubscriptionFormatKind.SingBoxJson or SubscriptionFormatKind.Base64SingBoxJson)
                {
                    singBoxScore++;
                }
                if (inspected >= 16 && (xrayScore > 0 || singBoxScore > 0)) break;
            }

            if (xrayScore > 0 && xrayScore >= singBoxScore)
            {
                return wasBase64 ? SubscriptionFormatKind.Base64XrayJson : SubscriptionFormatKind.XrayJson;
            }

            if (singBoxScore > 0)
            {
                return wasBase64 ? SubscriptionFormatKind.Base64SingBoxJson : SubscriptionFormatKind.SingBoxJson;
            }
        }

        return SubscriptionFormatKind.Unknown;
    }

    private static SubscriptionFormatKind ClassifyOutboundArray(JsonElement array, bool wasBase64)
    {
        int xrayHits = 0;
        int singBoxHits = 0;
        int inspected = 0;
        foreach (JsonElement elem in array.EnumerateArray())
        {
            if (elem.ValueKind != JsonValueKind.Object) continue;
            inspected++;
            bool hasProtocol = HasPropIgnoreCase(elem, "protocol");
            bool hasType = HasPropIgnoreCase(elem, "type");
            if (hasProtocol && !hasType)
            {
                xrayHits++;
            }
            else if (hasType && !hasProtocol)
            {
                singBoxHits++;
            }
            else if (hasProtocol && hasType)
            {
                if (HasPropIgnoreCase(elem, "streamSettings") || HasPropIgnoreCase(elem, "settings"))
                    xrayHits++;
                else
                    singBoxHits++;
            }
            if (inspected >= 32 && (xrayHits > 0 || singBoxHits > 0)) break;
        }

        if (xrayHits > 0 && xrayHits >= singBoxHits)
        {
            return wasBase64 ? SubscriptionFormatKind.Base64XrayJson : SubscriptionFormatKind.XrayJson;
        }

        if (singBoxHits > 0)
        {
            return wasBase64 ? SubscriptionFormatKind.Base64SingBoxJson : SubscriptionFormatKind.SingBoxJson;
        }

        return SubscriptionFormatKind.Unknown;
    }

    private static bool HasPropIgnoreCase(JsonElement obj, string name) =>
        TryGetPropIgnoreCase(obj, name, out _);

    private static bool TryGetPropIgnoreCase(JsonElement obj, string name, out JsonElement value)
    {
        if (obj.ValueKind == JsonValueKind.Object)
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
        }

        value = default;
        return false;
    }

    internal static bool LooksLikeClashYaml(string text)
    {
        ReadOnlySpan<char> span = text.AsSpan().TrimStart();
        if (span.Length == 0)
        {
            return false;
        }

        if (span.StartsWith("---", StringComparison.Ordinal))
        {
            return true;
        }

        // Flow-style YAML root mapping, e.g. {proxies: [...]}
        if (span[0] == '{' &&
            (text.Contains("proxies:", StringComparison.OrdinalIgnoreCase) ||
             text.Contains("\"proxies\"", StringComparison.OrdinalIgnoreCase) ||
             text.Contains("proxy:", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        // Scan lines without allocating an array; stop early once we find a top-level YAML key.
        int inspected = 0;
        int pos = 0;
        while (pos < text.Length && inspected < 120)
        {
            int nextBreak = text.IndexOfAny(['\r', '\n'], pos);
            ReadOnlySpan<char> line = nextBreak >= 0
                ? text.AsSpan(pos, nextBreak - pos)
                : text.AsSpan(pos);
            pos = nextBreak >= 0 ? nextBreak + 1 : text.Length;

            ReadOnlySpan<char> trimmed = line.Trim();
            if (trimmed.IsEmpty || trimmed[0] == '#')
            {
                continue;
            }

            inspected++;
            if (HasUriSchemePrefix(trimmed))
            {
                return false;
            }

            if (trimmed.StartsWith("proxies:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("proxy:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("proxy-groups:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("profile-title:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("mixed-port:", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("port:", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool LooksLikeUriList(string text, out bool isSingleUri)
    {
        isSingleUri = false;
        int uriLines = 0;
        int nonCommentLines = 0;
        int pos = 0;

        while (pos < text.Length && nonCommentLines < 64)
        {
            int nextBreak = text.IndexOfAny(['\r', '\n'], pos);
            ReadOnlySpan<char> line = nextBreak >= 0
                ? text.AsSpan(pos, nextBreak - pos)
                : text.AsSpan(pos);
            pos = nextBreak >= 0 ? nextBreak + 1 : text.Length;

            ReadOnlySpan<char> trimmed = line.Trim();
            if (trimmed.IsEmpty || trimmed[0] == '#' || trimmed.StartsWith("//", StringComparison.Ordinal))
            {
                continue;
            }

            nonCommentLines++;
            if (HasUriSchemePrefix(trimmed))
            {
                uriLines++;
            }
            else if (nonCommentLines == 1 && !ContainsGenericScheme(trimmed))
            {
                return false;
            }
        }

        if (uriLines == 0)
        {
            return false;
        }

        isSingleUri = nonCommentLines == 1 && uriLines == 1;
        return true;
    }

    private static bool HasUriSchemePrefix(ReadOnlySpan<char> line)
    {
        foreach (string prefix in SupportedUriPrefixes)
        {
            if (line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsGenericScheme(ReadOnlySpan<char> line)
    {
        int idx = line.IndexOf("://", StringComparison.Ordinal);
        if (idx is <= 0 or > 24)
        {
            return false;
        }

        for (int i = 0; i < idx; i++)
        {
            char c = line[i];
            if (!(char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.'))
            {
                return false;
            }
        }

        return true;
    }
}
