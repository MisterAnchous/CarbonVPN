using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

public sealed record ParsedDeepLink(
    string Scheme,
    string Source,
    bool IsLocal,
    string Description,
    string? SuggestedTitle);

/// <summary>
/// Parses one-click provider deep-links (carbonvpn://, clash://, and common Clash/FlClash aliases)
/// into a validated subscription URL or single-node URI plus an optional sanitized profile title.
/// </summary>
public static partial class DeepLinkParser
{
    private const int MaxUriLength = 32768;

    private static readonly string[] DeepLinkSchemes =
    [
        "carbonvpn",
        "clash",
        "clashmeta",
        "flclash",
        "flclashx",
        "incy",
        "happ"
    ];

    private static readonly HashSet<string> KnownQueryKeys = new(StringComparer.OrdinalIgnoreCase)
    {
        "url", "src", "link", "subscription", "sub",
        "name", "title", "remark", "profile", "label",
        "type", "action", "config"
    };

    [GeneratedRegex(@"^([a-zA-Z][a-zA-Z0-9+.-]*)://", RegexOptions.CultureInvariant)]
    private static partial Regex SchemePrefixRegex();

    public static bool IsDeepLink(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        int sep = trimmed.IndexOf("://", StringComparison.Ordinal);
        if (sep <= 0)
        {
            return false;
        }

        string scheme = trimmed[..sep];
        return DeepLinkSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase);
    }

    public static ParsedDeepLink Parse(string raw)
    {
        if (!TryParse(raw, out ParsedDeepLink? parsed, out string? error) || parsed is null)
        {
            throw new InvalidDataException(error ?? AppLocalization.T("deeplink.parseFailed"));
        }

        return parsed;
    }

    public static bool TryParse(string? raw, out ParsedDeepLink? parsed, out string? error)
    {
        parsed = null;
        error = null;

        if (string.IsNullOrWhiteSpace(raw))
        {
            error = AppLocalization.T("deeplink.empty");
            return false;
        }

        string text = raw.Trim();
        if (text.Length > MaxUriLength || text.Any(char.IsControl))
        {
            error = AppLocalization.T("deeplink.invalidFormat");
            return false;
        }

        Match match = SchemePrefixRegex().Match(text);
        if (!match.Success)
        {
            error = AppLocalization.T("deeplink.unsupportedFormat");
            return false;
        }

        string scheme = match.Groups[1].Value.ToLowerInvariant();
        if (!DeepLinkSchemes.Contains(scheme, StringComparer.OrdinalIgnoreCase))
        {
            error = AppLocalization.F("deeplink.unsupportedScheme", scheme);
            return false;
        }

        string rest = text[(scheme.Length + 3)..];
        if (string.IsNullOrWhiteSpace(rest))
        {
            error = AppLocalization.T("deeplink.missingAddress");
            return false;
        }

        string? extractedUrl = null;
        string? rawTitle = null;

        int queryIndex = rest.IndexOf('?');
        string head = queryIndex >= 0 ? rest[..queryIndex] : rest;
        string query = queryIndex >= 0 ? rest[(queryIndex + 1)..] : string.Empty;

        if (scheme == "happ")
        {
            string trimmedHead = head.TrimStart('/');
            if (trimmedHead.StartsWith("crypt", StringComparison.OrdinalIgnoreCase))
            {
                error = AppLocalization.T("deeplink.happEncryptedHint");
                return false;
            }

            if (HappRoutingParser.IsControlCommand(text))
            {
                error = AppLocalization.T("deeplink.happControlCommandIgnored");
                return false;
            }
        }

        // Path-shorthand forms: carbonvpn://add/<url>, carbonvpn://import/<url>, incy://add/<url>, clash://import/<url>
        if (TryExtractPathPayload(head, query, out string? pathPayload))
        {
            extractedUrl = pathPayload;
        }

        // Query forms: clash://install-config?url=...&name=..., carbonvpn://import?url=...&name=...
        if (string.IsNullOrWhiteSpace(extractedUrl) && !string.IsNullOrWhiteSpace(query))
        {
            ExtractFromQuery(query, out extractedUrl, out rawTitle);
        }

        // Direct fallback: carbonvpn://https://... or clash://https://...
        if (string.IsNullOrWhiteSpace(extractedUrl) &&
            (rest.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
             rest.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
             rest.StartsWith("http%3A", StringComparison.OrdinalIgnoreCase) ||
             rest.StartsWith("https%3A", StringComparison.OrdinalIgnoreCase)))
        {
            extractedUrl = rest;
        }

        if (string.IsNullOrWhiteSpace(extractedUrl))
        {
            error = AppLocalization.T("deeplink.missingUrlParam");
            return false;
        }

        string candidate = NormalizeExtractedTarget(extractedUrl);
        if (string.IsNullOrWhiteSpace(candidate) || candidate.Any(char.IsControl))
        {
            error = AppLocalization.T("deeplink.invalidSubscriptionUrl");
            return false;
        }

        try
        {
            (string source, bool isLocal, string description) = SubscriptionCatalog.InspectDirectSource(candidate);
            string? suggestedTitle = SanitizeSuggestedTitle(rawTitle);
            parsed = new ParsedDeepLink(scheme, source, isLocal, description, suggestedTitle);
            return true;
        }
        catch (InvalidDataException ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool TryExtractPathPayload(string head, string query, out string? payload)
    {
        payload = null;
        string trimmedHead = head.TrimStart('/');
        int slash = trimmedHead.IndexOf('/');
        if (slash <= 0 || slash >= trimmedHead.Length - 1)
        {
            return false;
        }

        string verb = trimmedHead[..slash].ToLowerInvariant();
        if (verb is not ("add" or "import" or "sub" or "install-config" or "install" or "subscribe"))
        {
            return false;
        }

        string tail = trimmedHead[(slash + 1)..];
        if (string.IsNullOrWhiteSpace(tail))
        {
            return false;
        }

        // Re-attach inner query string if the link wasn't percent-encoded (e.g. carbonvpn://add/https://host/sub?k=v).
        payload = string.IsNullOrEmpty(query) ? tail : $"{tail}?{query}";
        return true;
    }

    private static void ExtractFromQuery(string query, out string? urlValue, out string? titleValue)
    {
        urlValue = null;
        titleValue = null;

        // Preserve a raw node URI's own #remark. Encoded %23 is decoded later with the target.
        int fragment = query.IndexOf('#');
        if (fragment >= 0)
        {
            ReadOnlySpan<char> tail = query.AsSpan(0, fragment);
            tail = tail[(tail.LastIndexOf('&') + 1)..];
            int separator = tail.IndexOf('=');
            string value = tail[(separator + 1)..].ToString();
            if (!SchemePrefixRegex().IsMatch(value) || value.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
                value.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
                query = query[..fragment];
        }
        string[] segments = query.Split('&', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < segments.Length; i++)
        {
            string segment = segments[i];
            int eq = segment.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = SafeUnescape(segment[..eq]).Trim();
            string rawVal = segment[(eq + 1)..];

            if (urlValue is null &&
                key.Equals("url", StringComparison.OrdinalIgnoreCase) ||
                (urlValue is null && (key.Equals("src", StringComparison.OrdinalIgnoreCase) ||
                                      key.Equals("link", StringComparison.OrdinalIgnoreCase) ||
                                      key.Equals("subscription", StringComparison.OrdinalIgnoreCase) ||
                                      key.Equals("sub", StringComparison.OrdinalIgnoreCase))))
            {
                // Support unencoded inner query parameters: absorb following unknown '&k=v' chunks into urlValue.
                var builder = new System.Text.StringBuilder(rawVal);
                while (i + 1 < segments.Length)
                {
                    string nextSeg = segments[i + 1];
                    int nextEq = nextSeg.IndexOf('=');
                    string nextKey = nextEq > 0 ? SafeUnescape(nextSeg[..nextEq]).Trim() : string.Empty;
                    if (!string.IsNullOrEmpty(nextKey) && KnownQueryKeys.Contains(nextKey))
                    {
                        break;
                    }

                    builder.Append('&').Append(nextSeg);
                    i++;
                }

                urlValue = builder.ToString();
            }
            else if (titleValue is null &&
                     (key.Equals("name", StringComparison.OrdinalIgnoreCase) ||
                      key.Equals("title", StringComparison.OrdinalIgnoreCase) ||
                      key.Equals("remark", StringComparison.OrdinalIgnoreCase) ||
                      key.Equals("profile", StringComparison.OrdinalIgnoreCase) ||
                      key.Equals("label", StringComparison.OrdinalIgnoreCase)))
            {
                titleValue = SafeUnescape(rawVal.Replace('+', ' '));
            }
        }
    }

    private static string NormalizeExtractedTarget(string raw)
    {
        string value = raw.Trim();
        // Decode up to 2 layers of percent-encoding when the scheme itself is encoded (e.g. https%3A%2F%2F or double-encoded).
        for (int pass = 0; pass < 2; pass++)
        {
            if (value.Contains("://", StringComparison.Ordinal))
            {
                break;
            }

            string decoded = SafeUnescape(value);
            if (string.Equals(decoded, value, StringComparison.Ordinal))
            {
                break;
            }

            value = decoded.Trim();
        }

        return value;
    }

    private static string? SanitizeSuggestedTitle(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string decoded = SubscriptionService.DecodeProfileTitle(raw).Trim();
        if (decoded.Length == 0 ||
            decoded.Any(char.IsControl) ||
            decoded.Contains("://", StringComparison.Ordinal))
        {
            return null;
        }

        return decoded.Length > 80 ? decoded[..80].Trim() : decoded;
    }

    private static string SafeUnescape(string value)
    {
        try
        {
            return Uri.UnescapeDataString(value);
        }
        catch
        {
            return value;
        }
    }
}
