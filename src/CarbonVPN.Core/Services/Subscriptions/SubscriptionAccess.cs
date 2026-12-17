using System.Net;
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
    SUBSCRIPTION_RATE_LIMIT,
    SUBSCRIPTION_UNAUTHORIZED,
    SUBSCRIPTION_FORBIDDEN,
    SUBSCRIPTION_NOT_FOUND,
    SUBSCRIPTION_PROVIDER_ERROR,
    SUBSCRIPTION_NETWORK,
    SUBSCRIPTION_TIMEOUT
}

public class SubscriptionAccessException : InvalidOperationException
{
    public SubscriptionIssue Issue { get; }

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
        SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT => "sub.rateLimited",
        SubscriptionIssue.SUBSCRIPTION_UNAUTHORIZED => "sub.unauthorized",
        SubscriptionIssue.SUBSCRIPTION_FORBIDDEN => "sub.forbidden",
        SubscriptionIssue.SUBSCRIPTION_NOT_FOUND => "sub.notFound",
        SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR => "sub.providerError",
        SubscriptionIssue.SUBSCRIPTION_NETWORK => "sub.network",
        SubscriptionIssue.SUBSCRIPTION_TIMEOUT => "sub.timeout",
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

    // A plain 403 may still be resolved by a supported client format.
    // Map the final transport outcome only after those attempts are exhausted.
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
            string text = errorText[..Math.Min(errorText.Length, 512)].ToLowerInvariant();
            if (text.Contains("rate limit") || text.Contains("too many requests") ||
                text.Contains("слишком много запросов")) return SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT;
            if (text.Contains("subscription expired") || text.Contains("subscription has expired") ||
                text.Contains("subscription disabled") || text.Contains("подписка истекла") ||
                text.Contains("подписка отключена")) return SubscriptionIssue.SUBSCRIPTION_INACTIVE;
            if (LimitMessage().IsMatch(text))
                return missing ? SubscriptionIssue.HWID_CONFLICT : SubscriptionIssue.DEVICE_LIMIT;
            missing |= text.Contains("hwid") &&
                (text.Contains("required") || text.Contains("missing") || text.Contains("not supported") ||
                 text.Contains("not provided") || text.Contains("обязател") || text.Contains("требует"));
        }
        if (!missing) return legacyLimit ? SubscriptionIssue.DEVICE_LIMIT : null;
        if (crossOrigin) return SubscriptionIssue.HWID_REDIRECT;
        return sentIdentity ? SubscriptionIssue.HWID_REJECTED : SubscriptionIssue.HWID_CONSENT_REQUIRED;
    }

    [GeneratedRegex(@"(?:hwid|devices?)\s+limit\s+(?:has been\s+|is\s+)?(?:reached|exceeded)|max(?:imum)?\s+devices?\s+reached|too many devices|превышен\s+лимит устройств|лимит устройств\s+(?:исчерпан|превышен|достигнут)", RegexOptions.CultureInvariant)]
    private static partial Regex LimitMessage();
}
