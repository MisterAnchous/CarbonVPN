using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

// Values cross IPC and are also used in the closed diagnostics schema.
// Never put a provider message, URL or identifier in a code.
public enum SubscriptionIssue
{
    HWID_CONSENT_REQUIRED,
    DEVICE_LIMIT,
    HWID_CONFLICT,
    HWID_REJECTED,
    HWID_REDIRECT,
    HWID_BLOCKED,
    HWID_DECLINED,
    HWID_RENEW_REQUIRED,
    HWID_UNAVAILABLE,
    SUBSCRIPTION_INACTIVE,
    SUBSCRIPTION_INCOMPLETE,
    SUBSCRIPTION_RATE_LIMIT,
    SUBSCRIPTION_UNAUTHORIZED,
    SUBSCRIPTION_FORBIDDEN,
    SUBSCRIPTION_NOT_FOUND,
    SUBSCRIPTION_PROVIDER_ERROR,
    SUBSCRIPTION_NETWORK,
    SUBSCRIPTION_TIMEOUT,
    SUBSCRIPTION_PAUSED
}

public class SubscriptionAccessException : InvalidOperationException
{
    public SubscriptionIssue Issue { get; }
    internal DateTimeOffset? RetryAfter { get; init; }

    internal SubscriptionAccessException(SubscriptionIssue issue, string? message = null)
        : base(message ?? Describe(issue)) => Issue = issue;

    internal static string Describe(SubscriptionIssue issue) => AppLocalization.T(issue switch
    {
        SubscriptionIssue.HWID_CONSENT_REQUIRED => "sub.hwidRequiredHint",
        SubscriptionIssue.DEVICE_LIMIT => "sub.deviceLimitGeneric",
        SubscriptionIssue.HWID_CONFLICT => "sub.hwidConflict",
        SubscriptionIssue.HWID_REJECTED => "sub.hwidRejected",
        SubscriptionIssue.HWID_REDIRECT => "sub.hwidRedirect",
        SubscriptionIssue.HWID_BLOCKED => "sub.hwidBlockedGlobally",
        SubscriptionIssue.HWID_DECLINED => "sub.hwidDeclined",
        SubscriptionIssue.HWID_RENEW_REQUIRED => "sub.hwidRenew",
        SubscriptionIssue.HWID_UNAVAILABLE => "sub.hwidUnavailable",
        SubscriptionIssue.SUBSCRIPTION_INACTIVE => "sub.inactive",
        SubscriptionIssue.SUBSCRIPTION_INCOMPLETE => "sub.incomplete",
        SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT => "sub.rateLimited",
        SubscriptionIssue.SUBSCRIPTION_UNAUTHORIZED => "sub.unauthorized",
        SubscriptionIssue.SUBSCRIPTION_FORBIDDEN => "sub.forbidden",
        SubscriptionIssue.SUBSCRIPTION_NOT_FOUND => "sub.notFound",
        SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR => "sub.providerError",
        SubscriptionIssue.SUBSCRIPTION_NETWORK => "sub.network",
        SubscriptionIssue.SUBSCRIPTION_TIMEOUT => "sub.timeout",
        SubscriptionIssue.SUBSCRIPTION_PAUSED => "sub.paused",
        _ => "sub.fetchOrVerifyFailed"
    });
}

internal static partial class SubscriptionAccess
{
    internal static readonly string[] QuotaHeaders =
    [
        "flclashx-device-limit", "flclashx-hwid-limit", "flclashx-max-devices", "flclashx-devices-limit",
        "hwid-device-limit", "x-device-limit", "device-limit", "max-devices", "x-hwid-limit"
    ];

    private static readonly string[] ReachedHeaders =
    [
        "flclashx-hwid-limit-reached", "flclashx-device-limit-exceeded",
        "x-hwid-limit-reached", "x-device-limit-exceeded", "x-hwid-max-devices-reached"
    ];

    // The fetcher handles explicit format negotiation before mapping a final refusal.
    internal static SubscriptionIssue? FinalFailure(Exception? failure) => failure switch
    {
        HttpRequestException { StatusCode: HttpStatusCode.Unauthorized } => SubscriptionIssue.SUBSCRIPTION_UNAUTHORIZED,
        HttpRequestException { StatusCode: HttpStatusCode.Forbidden } => SubscriptionIssue.SUBSCRIPTION_FORBIDDEN,
        HttpRequestException { StatusCode: HttpStatusCode.NotFound } => SubscriptionIssue.SUBSCRIPTION_NOT_FOUND,
        HttpRequestException { StatusCode: >= HttpStatusCode.InternalServerError } => SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR,
        HttpRequestException { StatusCode: null } => SubscriptionIssue.SUBSCRIPTION_NETWORK,
        TimeoutException or OperationCanceledException => SubscriptionIssue.SUBSCRIPTION_TIMEOUT,
        _ => null
    };

    // 3x-ui can deliberately return a successful HTTP response containing a single
    // unusable endpoint (or only a blackhole). Never classify by a server name.
    internal static SubscriptionIssue? StatusResponse(System.Net.Http.Headers.HttpResponseHeaders headers,
        string body, NormalizedSubscription parsed, bool sentIdentity, bool crossOrigin)
    {
        if (body.Length > 65536 || !headers.TryGetValues("Announce", out var values)) return null;
        string announcement = SubscriptionMetadataExtractor.DecodeProfileTitle(values.FirstOrDefault() ?? "").Trim();
        if (announcement is not ("Device limit reached" or "Device blocked" or "HWID required")) return null;
        if (parsed.Nodes.Count > 0 || parsed.EffectivePartialCandidates.Count > 0)
        {
            if (parsed.Nodes is not [{ Server: "192.0.2.1", Port: 1, Protocol: "socks5" }]) return null;
        }
        else
        {
            string text = body.Trim();
            if (FormatDetector.TryDecodeBase64Text(text, 65536, out string decoded)) text = decoded.Trim();
            bool statusUri = text.StartsWith("socks://192.0.2.1:1#", StringComparison.OrdinalIgnoreCase) &&
                !text.Any(char.IsControl);
            if (!statusUri && !BlackholeOnly(text)) return null;
        }
        if (announcement == "Device limit reached") return SubscriptionIssue.DEVICE_LIMIT;
        if (announcement == "Device blocked") return SubscriptionIssue.HWID_REJECTED;
        if (crossOrigin) return SubscriptionIssue.HWID_REDIRECT;
        return sentIdentity ? SubscriptionIssue.HWID_REJECTED : SubscriptionIssue.HWID_CONSENT_REQUIRED;
    }

    private static bool BlackholeOnly(string text)
    {
        try
        {
            using var json = JsonDocument.Parse(text);
            var root = json.RootElement;
            if (root.ValueKind == JsonValueKind.Array && root.GetArrayLength() == 1) root = root[0];
            return root.ValueKind == JsonValueKind.Object && root.TryGetProperty("outbounds", out var list) &&
                list.ValueKind == JsonValueKind.Array && list.GetArrayLength() == 1 &&
                list[0].ValueKind == JsonValueKind.Object && list[0].TryGetProperty("protocol", out var protocol) &&
                protocol.ValueKind == JsonValueKind.String && protocol.GetString() == "blackhole";
        }
        catch (JsonException) { return false; }
    }

    // x-hwid-limit:true is also sent by some panels for clients that omitted the ID.
    // A numeric quota (even 1) and x-hwid-active alone are informational.
    public static SubscriptionIssue? Classify(
        IEnumerable<KeyValuePair<string, IEnumerable<string>>> headers, HttpStatusCode status,
        string? errorText = null, bool sentIdentity = false, bool crossOrigin = false)
    {
        bool missing = false, reached = false, legacyLimit = false;
        foreach (var (name, values) in headers)
        {
            bool isMissing = name.Equals("x-hwid-not-supported", StringComparison.OrdinalIgnoreCase);
            bool dedicated = ReachedHeaders.Contains(name, StringComparer.OrdinalIgnoreCase);
            if (!isMissing && !dedicated && !QuotaHeaders.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
            foreach (var raw in values)
            foreach (var value in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                if (isMissing) missing |= SubscriptionMetadataExtractor.IsTruthyHeaderValue(value);
                else if (dedicated) reached |= SubscriptionMetadataExtractor.IsTruthyHeaderValue(value);
                else if (value.Equals("true", StringComparison.OrdinalIgnoreCase)) legacyLimit = true;
                else if (value.Equals("exceeded", StringComparison.OrdinalIgnoreCase) ||
                         value.Equals("reached", StringComparison.OrdinalIgnoreCase)) reached = true;
            }
        }

        if (reached && missing) return SubscriptionIssue.HWID_CONFLICT;
        if (reached) return SubscriptionIssue.DEVICE_LIMIT;

        // A blocked request cannot be fixed by giving the server another device.
        if (status == HttpStatusCode.TooManyRequests) return SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT;
        if ((int)status >= 500) return null;
        if (!string.IsNullOrEmpty(errorText))
        {
            string text = DecisionText(errorText).ToLowerInvariant();
            if (text.Contains("rate limit") || text.Contains("too many requests") ||
                text.Contains("слишком много запросов")) return SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT;
            if (WithdrawalMessage().IsMatch(text)) return SubscriptionIssue.SUBSCRIPTION_INACTIVE;
            if (LimitMessage().IsMatch(text))
                return missing ? SubscriptionIssue.HWID_CONFLICT : SubscriptionIssue.DEVICE_LIMIT;
            missing |= IdentityRequest().IsMatch(text);
        }
        if (!missing) return legacyLimit ? SubscriptionIssue.DEVICE_LIMIT : null;
        if (crossOrigin) return SubscriptionIssue.HWID_REDIRECT;
        return sentIdentity ? SubscriptionIssue.HWID_REJECTED : SubscriptionIssue.HWID_CONSENT_REQUIRED;
    }

    // A help page, a field name or a question is not an account decision.
    // Only read a short direct message or one of the usual error fields.
    private static string DecisionText(string body)
    {
        if (body.Length > 64 * 1024) return "";
        string text = body.Trim();
        if (text.Length > 4096 && !text.StartsWith('{')) return "";
        if (text.StartsWith('<') || text.StartsWith('[')) return "";
        if (!text.StartsWith('{')) return text;
        try
        {
            using var json = JsonDocument.Parse(text);
            var root = json.RootElement;
            if (root.TryGetProperty("active", out var active) && active.ValueKind == JsonValueKind.True) return "";
            foreach (string field in new[] { "detail", "message", "error" })
                if (root.TryGetProperty(field, out var value) && value.ValueKind == JsonValueKind.String)
                    return value.GetString()!.Trim();
        }
        catch (JsonException) { }
        return "";
    }

    [GeneratedRegex(@"^(?:error:\s*)?(?:(?:your\s+)?subscription\s+(?:(?:has\s+|is\s+)?expired|(?:is\s+|has\s+been\s+)?disabled)|(?:ваша\s+)?подписка\s+(?:истекла|отключена))(?:[.!](?:\s|$)|$)", RegexOptions.CultureInvariant)]
    private static partial Regex WithdrawalMessage();

    [GeneratedRegex(@"(?:\b(?:x-)?hwid(?:\s+header)?\s+(?:is\s+)?(?:required|missing|not supported|not provided|обязател\w*|требуется)|\b(?:missing|required|требуется|обязательно)\s+(?:x-)?hwid)\b", RegexOptions.CultureInvariant)]
    private static partial Regex IdentityRequest();

    [GeneratedRegex(@"(?:hwid|devices?)\s+limit\s+(?:has been\s+|is\s+)?(?:reached|exceeded)|max(?:imum)?\s+devices?\s+reached|too many devices|превышен\s+лимит устройств|лимит устройств\s+(?:исчерпан|превышен|достигнут)", RegexOptions.CultureInvariant)]
    private static partial Regex LimitMessage();
}
