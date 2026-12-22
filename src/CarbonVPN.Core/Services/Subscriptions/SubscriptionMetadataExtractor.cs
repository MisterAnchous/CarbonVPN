using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Extracts and sanitizes subscription metadata from HTTP response headers,
/// Subscription-Userinfo headers, Content-Disposition filenames, and YAML document metadata.
/// </summary>
internal static partial class SubscriptionMetadataExtractor
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    [GeneratedRegex(@"filename\*?=(?:UTF-8'')?""?([^"";\r\n]+)""?", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex ContentDispositionFilenameRegex();

    public static void ParseUserInfoHeader(string headerValue, SubscriptionMeta meta)
    {
        if (string.IsNullOrWhiteSpace(headerValue))
        {
            return;
        }

        string[] parts = headerValue.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (string part in parts)
        {
            int eq = part.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            string key = part[..eq].Trim().ToLowerInvariant();
            string valStr = part[(eq + 1)..].Trim();
            if (!long.TryParse(valStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out long val))
            {
                continue;
            }

            switch (key)
            {
                case "upload":
                    meta.UploadBytes = val >= 0 && val <= long.MaxValue - Math.Max(0, meta.DownloadBytes) ? val : 0;
                    break;
                case "download":
                    meta.DownloadBytes = val >= 0 && val <= long.MaxValue - Math.Max(0, meta.UploadBytes) ? val : 0;
                    break;
                case "total":
                    meta.TotalBytes = Math.Max(0, val);
                    break;
                case "expire":
                    if (val is >= 1_000_000_000_000L and < 10_000_000_000_000L) val /= 1000;
                    meta.ExpireUnix = val is > 0 and <= 253402300799L ? val : 0;
                    break;
                case "device_limit":
                case "devicelimit":
                case "hwid_limit":
                case "hwidlimit":
                case "max_devices":
                case "devices_limit":
                case "limit_devices":
                    if (val is > 0 and <= 1000)
                    {
                        meta.DeviceLimit = (int)val;
                    }
                    break;
                case "devices":
                case "active_devices":
                case "hwid_count":
                case "device_count":
                case "used_devices":
                    if (val is >= 0 and <= 1000)
                    {
                        meta.ActiveDevices = (int)val;
                    }
                    break;
            }
        }
    }

    [GeneratedRegex(@"^tg://resolve\?domain=[A-Za-z0-9_]{3,32}(?:&start=[A-Za-z0-9_-]{1,64})?\z", RegexOptions.CultureInvariant)]
    private static partial Regex TelegramSupport();

    public static string? SanitizeExternalUrl(string? raw, bool allowTelegram = false)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string candidate = DecodeProfileTitle(raw).Trim();
        if (candidate.Length is 0 or > 2048 || candidate.Any(char.IsControl))
        {
            return null;
        }

        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri))
        {
            return null;
        }

        string scheme = uri.Scheme.ToLowerInvariant();
        if (uri.UserInfo.Length > 0 || Uri.UnescapeDataString(candidate).Any(char.IsControl)) return null;
        if (scheme == "tg")
        {
            // No other Telegram actions may be launched by subscription metadata.
            return allowTelegram && TelegramSupport().IsMatch(candidate) ? candidate : null;
        }
        if (scheme != "https" || uri.IsLoopback || string.IsNullOrWhiteSpace(uri.Host) ||
            uri.IdnHost.TrimEnd('.').EndsWith(".localhost", StringComparison.OrdinalIgnoreCase) ||
            IPAddress.TryParse(uri.IdnHost, out var address) && !DnsSettings.IsAllowedRemoteIp(address))
            return null;

        return uri.AbsoluteUri;
    }

    public static string? SanitizeRenewLabel(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return null;
        }

        string decoded = DecodeProfileTitle(raw).Trim();
        if (decoded.Length == 0 ||
            decoded.Any(char.IsControl) ||
            decoded.Contains("://", StringComparison.Ordinal))
        {
            return null;
        }

        return decoded.Length > 32 ? decoded[..32].Trim() : decoded;
    }

    public static string DecodeProfileTitle(string rawTitle)
    {
        if (string.IsNullOrWhiteSpace(rawTitle))
        {
            return string.Empty;
        }

        string trimmed = rawTitle.Trim();
        if (trimmed.StartsWith("base64:", StringComparison.OrdinalIgnoreCase))
        {
            string rawPayload = trimmed["base64:".Length..];
            StringBuilder compact = new(rawPayload.Length);
            foreach (char c in rawPayload)
            {
                if (!char.IsWhiteSpace(c))
                {
                    compact.Append(c switch
                    {
                        '-' => '+',
                        '_' => '/',
                        _ => c
                    });
                }
            }

            if (compact.Length == 0 || compact.Length % 4 == 1)
            {
                return trimmed;
            }

            int mod = compact.Length % 4;
            if (mod > 0)
            {
                compact.Append('=', 4 - mod);
            }

            try
            {
                byte[] bytes = Convert.FromBase64String(compact.ToString());
                string decoded = StrictUtf8.GetString(bytes).Trim();
                return decoded.Length > 0 ? decoded : trimmed;
            }
            catch
            {
                return trimmed;
            }
        }

        return trimmed;
    }

    public static void ApplyResponseHeaders(
        IEnumerable<KeyValuePair<string, IEnumerable<string>>> rawHeaders,
        SubscriptionMeta meta,
        string? yamlTitle = null,
        string? yamlAnnounce = null,
        string? contentDispositionFileName = null,
        SubscriptionMeta? yamlMeta = null)
    {
        var headers = rawHeaders.ToArray();
        Dictionary<string, string> map = new(StringComparer.OrdinalIgnoreCase);
        foreach (KeyValuePair<string, IEnumerable<string>> kv in headers)
        {
            string joined = string.Join("; ", kv.Value).Trim();
            if (!string.IsNullOrEmpty(joined))
            {
                map[kv.Key] = kv.Key.Equals("Subscription-Userinfo", StringComparison.OrdinalIgnoreCase) &&
                    map.TryGetValue(kv.Key, out var previous) ? previous + "; " + joined : joined;
            }
        }

        string? FirstHeader(params string[] names)
        {
            foreach (string name in names)
            {
                if (map.TryGetValue(name, out string? v) && !string.IsNullOrWhiteSpace(v))
                {
                    return v.Trim();
                }
            }

            return null;
        }

        if (FirstHeader("Subscription-Userinfo", "flclashx-userinfo") is { } userInfo)
        {
            ParseUserInfoHeader(userInfo, meta);
        }

        if (FirstHeader("Profile-Title", "flclashx-servicename", "flclashx-title", "flclashx-profile-title", "flclashx-name") is { } profileTitle)
        {
            string decoded = DecodeProfileTitle(profileTitle);
            if (!string.IsNullOrWhiteSpace(decoded))
            {
                meta.Title = decoded;
            }
        }
        else if (!string.IsNullOrWhiteSpace(contentDispositionFileName))
        {
            meta.Title = Path.GetFileNameWithoutExtension(contentDispositionFileName.Trim('"'));
        }
        else if (FirstHeader("Content-Disposition") is { } cdRaw)
        {
            Match m = ContentDispositionFilenameRegex().Match(cdRaw);
            if (m.Success)
            {
                string fn = UnescapeUriComponentSafe(m.Groups[1].Value.Trim());
                if (!string.IsNullOrWhiteSpace(fn))
                {
                    meta.Title = Path.GetFileNameWithoutExtension(fn);
                }
            }
        }
        else if (!string.IsNullOrWhiteSpace(yamlTitle))
        {
            meta.Title = yamlTitle;
        }

        if (FirstHeader("Announce", "flclashx-announce", "flclashx-announcement", "flclashx-message", "flclashx-notice") is { } announceHdr)
        {
            meta.AnnounceText = DecodeProfileTitle(announceHdr);
        }
        else if (!string.IsNullOrWhiteSpace(yamlAnnounce))
        {
            meta.AnnounceText = yamlAnnounce;
        }

        string? webPageRaw = FirstHeader(
            "flclashx-renew-url", "flclashx-refill-url", "flclashx-buy-url",
            "flclashx-payment-url", "flclashx-billing-url", "flclashx-web-page-url",
            "flclashx-webpage", "flclashx-url",
            "profile-web-page-url", "renew-url", "refill-url", "web-page-url", "payment-url");
        if (SanitizeExternalUrl(webPageRaw, allowTelegram: false) is { } sanitizedWebUrl)
        {
            meta.ProviderWebPageUrl = sanitizedWebUrl;
        }
        else if (SanitizeExternalUrl(yamlMeta?.ProviderWebPageUrl, allowTelegram: false) is { } yamlWebUrl)
        {
            meta.ProviderWebPageUrl = yamlWebUrl;
        }

        string? renewLabelRaw = FirstHeader(
            "flclashx-renew-title", "flclashx-renew-label", "flclashx-button-text", "flclashx-refill-title");
        if (SanitizeRenewLabel(renewLabelRaw) is { } cleanRenewLabel)
        {
            meta.RenewLabel = cleanRenewLabel;
        }

        string? supportRaw = FirstHeader("flclashx-support-url", "flclashx-support", "support-url");
        if (SanitizeExternalUrl(supportRaw, allowTelegram: true) is { } sanitizedSupport)
        {
            meta.SupportUrl = sanitizedSupport;
        }
        else if (SanitizeExternalUrl(yamlMeta?.SupportUrl, allowTelegram: true) is { } yamlSupport)
        {
            meta.SupportUrl = yamlSupport;
        }

        // Device limits & active count
        if (FirstHeader("flclashx-devices", "x-devices", "flclashx-hwids") is { } devicesSpec)
        {
            ApplyDeviceSpecHeader(devicesSpec, meta);
        }

        bool limitSetFromHeader = false;
        foreach (string headerName in SubscriptionAccess.QuotaHeaders)
        {
            string? limitHeader = FirstHeader(headerName);
            if (limitHeader is null)
            {
                continue;
            }

            if (!limitSetFromHeader &&
                int.TryParse(limitHeader, NumberStyles.Integer, CultureInfo.InvariantCulture, out int limitVal) &&
                limitVal is > 0 and <= 1000)
            {
                meta.DeviceLimit = limitVal;
                limitSetFromHeader = true;
            }
        }
        if (!limitSetFromHeader && yamlMeta?.DeviceLimit is > 0)
        {
            meta.DeviceLimit = yamlMeta.DeviceLimit;
        }

        string? activeHeader = FirstHeader(
            "flclashx-devices-used", "flclashx-active-devices", "flclashx-device-count", "flclashx-hwid-count",
            "x-devices-used", "x-active-devices", "x-hwid-count", "device-count");
        if (activeHeader is not null &&
            int.TryParse(activeHeader, NumberStyles.Integer, CultureInfo.InvariantCulture, out int activeVal) &&
            activeVal is >= 0 and <= 1000)
        {
            meta.ActiveDevices = activeVal;
        }
        else if (yamlMeta?.ActiveDevices is >= 0)
        {
            meta.ActiveDevices = yamlMeta.ActiveDevices;
        }

        var issue = SubscriptionAccess.Classify(headers, HttpStatusCode.OK);
        meta.DeviceLimitReached = issue == SubscriptionIssue.DEVICE_LIMIT;
        meta.HwidConsentNeeded = issue == SubscriptionIssue.HWID_CONSENT_REQUIRED;

        string? hwidActiveHeader = FirstHeader("x-hwid-active");
        if (hwidActiveHeader is not null && IsTruthyHeaderValue(hwidActiveHeader))
        {
            meta.HwidActive = true;
        }

        string? updateIntervalRaw = FirstHeader("Profile-Update-Interval", "flclashx-update-interval");
        if (updateIntervalRaw is not null &&
            int.TryParse(updateIntervalRaw, NumberStyles.Integer, CultureInfo.InvariantCulture, out int intervalHours) &&
            intervalHours >= 1)
        {
            meta.SuggestedUpdateIntervalHours = SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(intervalHours);
        }
        else if (yamlMeta?.SuggestedUpdateIntervalHours is >= 1)
        {
            meta.SuggestedUpdateIntervalHours = SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(
                yamlMeta.SuggestedUpdateIntervalHours.Value);
        }

        string? refillRaw = FirstHeader("flclashx-refill-date", "refill-date");
        if (TryParseRefillUnix(refillRaw, out long refillUnix))
        {
            meta.RefillUnix = refillUnix;
        }
    }

    public static void ApplyHeadersToMeta(
        HttpResponseHeaders headers,
        HttpContentHeaders contentHeaders,
        SubscriptionMeta meta,
        DocumentSubscriptionMeta? docMeta = null)
    {
        string? cdFileName = contentHeaders.ContentDisposition?.FileNameStar;
        if (string.IsNullOrWhiteSpace(cdFileName))
        {
            cdFileName = contentHeaders.ContentDisposition?.FileName;
        }

        ApplyResponseHeaders(
            headers,
            meta,
            docMeta?.Title,
            docMeta?.AnnounceText,
            cdFileName,
            docMeta?.ToPartialMeta());
    }

    public static bool IsDeviceLimitErrorResponse(HttpResponseMessage response, string? shortBody) =>
        !response.IsSuccessStatusCode &&
        SubscriptionAccess.Classify(response.Headers, response.StatusCode, shortBody) == SubscriptionIssue.DEVICE_LIMIT;

    internal static bool IsTruthyHeaderValue(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string norm = raw.Trim();
        return norm.Equals("true", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("1", StringComparison.Ordinal) ||
               norm.Equals("yes", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("exceeded", StringComparison.OrdinalIgnoreCase) ||
               norm.Equals("reached", StringComparison.OrdinalIgnoreCase);
    }

    public static SubscriptionMeta CloneMeta(SubscriptionMeta? existing, string? subscriptionUrl)
    {
        SubscriptionMeta meta = existing is null
            ? new SubscriptionMeta()
            : new SubscriptionMeta
            {
                MaskedSourceUrl = existing.MaskedSourceUrl,
                HasSourceUrl = existing.HasSourceUrl,
                Title = existing.Title,
                UploadBytes = existing.UploadBytes,
                DownloadBytes = existing.DownloadBytes,
                TotalBytes = existing.TotalBytes,
                ExpireUnix = existing.ExpireUnix,
                ExpiryConfirmedAt = existing.ExpiryConfirmedAt,
                AnnounceText = existing.AnnounceText,
                UpdatedAt = existing.UpdatedAt,
                NodeCount = existing.NodeCount,
                LastError = existing.LastError,
                ProviderWebPageUrl = existing.ProviderWebPageUrl,
                SupportUrl = existing.SupportUrl,
                RenewLabel = existing.RenewLabel,
                DeviceLimit = existing.DeviceLimit,
                ActiveDevices = existing.ActiveDevices,
                DeviceLimitReached = existing.DeviceLimitReached,
                HwidActive = existing.HwidActive,
                HwidConsentNeeded = existing.HwidConsentNeeded,
                SuggestedUpdateIntervalHours = existing.SuggestedUpdateIntervalHours,
                RefillUnix = existing.RefillUnix,
                ImportReport = existing.ImportReport,
                RoutingOffer = existing.RoutingOffer
            };

        if (!string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            meta.HasSourceUrl = true;
            meta.MaskedSourceUrl = ConfigStore.MaskUrl(subscriptionUrl);
        }

        return meta;
    }

    private static void ApplyDeviceSpecHeader(string raw, SubscriptionMeta meta)
    {
        string trimmed = raw.Trim();
        int slash = trimmed.IndexOf('/');
        if (slash > 0 && slash < trimmed.Length - 1)
        {
            if (int.TryParse(trimmed[..slash].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int used) &&
                int.TryParse(trimmed[(slash + 1)..].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int limit) &&
                used is >= 0 and <= 1000 &&
                limit is > 0 and <= 1000)
            {
                meta.ActiveDevices = used;
                meta.DeviceLimit = limit;
            }

            return;
        }

        if (int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int single) &&
            single is >= 0 and <= 1000)
        {
            meta.ActiveDevices = single;
            return;
        }

        if (trimmed.Contains(',', StringComparison.Ordinal))
        {
            int count = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Length;
            if (count is > 0 and <= 1000)
            {
                meta.ActiveDevices = count;
            }
        }
    }

    private static bool TryParseRefillUnix(string? raw, out long unixSeconds)
    {
        unixSeconds = 0;
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        string trimmed = raw.Trim();
        if (long.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out long num) && num > 0)
        {
            unixSeconds = num > 10_000_000_000L ? num / 1000L : num;
            return true;
        }

        if (DateTimeOffset.TryParse(trimmed, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out DateTimeOffset dto))
        {
            long unix = dto.ToUnixTimeSeconds();
            if (unix > 0)
            {
                unixSeconds = unix;
                return true;
            }
        }

        return false;
    }

    private static string UnescapeUriComponentSafe(string raw)
    {
        try
        {
            return Uri.UnescapeDataString(raw);
        }
        catch
        {
            return raw;
        }
    }
}
