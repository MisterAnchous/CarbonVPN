using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Models;
using Microsoft.Win32;

namespace CarbonVPN.Core.Services;

public sealed record SubscriptionLoadResult(
    List<ServerNode> Nodes,
    SubscriptionMeta Meta);

public sealed class SubscriptionDeviceLimitException : SubscriptionAccessException
{
    public SubscriptionMeta PartialMeta { get; }

    public SubscriptionDeviceLimitException(string message, SubscriptionMeta partialMeta)
        : base(SubscriptionIssue.DEVICE_LIMIT, message)
    {
        PartialMeta = partialMeta;
    }
}

/// <summary>
/// Public facade over the unified subscription import pipeline
/// (<see cref="SubscriptionFetcher"/> -> <see cref="FormatDetector"/> -> <see cref="SubscriptionPipeline"/>
/// -> <see cref="SubscriptionMetadataExtractor"/>).
/// Preserves existing API contracts for legacy cache loading, parsing, and metadata extraction.
/// </summary>
public sealed class SubscriptionService
{
    private static readonly Lazy<IReadOnlyDictionary<string, string>> LegacyDeviceIdentityHeaders = new(BuildLegacyDeviceIdentityHeaders);

    private readonly string _baseDataDir;
    private readonly string _cachePath;
    private readonly string? _seedYamlPath;

    public SubscriptionService(string? baseDataDir = null, string? seedYamlPath = null)
    {
        _baseDataDir = string.IsNullOrWhiteSpace(baseDataDir)
            ? ConfigStore.ResolveDefaultDataDirectory()
            : baseDataDir;
        _cachePath = Path.Combine(_baseDataDir, "subscription_cache.yaml");
        _seedYamlPath = string.IsNullOrWhiteSpace(seedYamlPath) ? null : seedYamlPath;
    }

    public string CachePath => _cachePath;

    public SubscriptionLoadResult LoadCached(SubscriptionMeta? existingMeta = null, string? subscriptionUrl = null)
    {
        SubscriptionMeta meta = SubscriptionMetadataExtractor.CloneMeta(existingMeta, subscriptionUrl);

        if (!File.Exists(_cachePath) &&
            !string.IsNullOrWhiteSpace(_seedYamlPath) &&
            File.Exists(_seedYamlPath))
        {
            try
            {
                string seedYaml = File.ReadAllText(_seedYamlPath, Encoding.UTF8);
                NormalizedSubscription normalizedSeed = SubscriptionPipeline.Default.Parse(seedYaml);
                if (normalizedSeed.Nodes.Count > 0)
                {
                    SaveCacheAtomic(seedYaml);
                    meta.NodeCount = normalizedSeed.Nodes.Count;
                    meta.UpdatedAt ??= File.GetLastWriteTimeUtc(_seedYamlPath);
                    ApplyDocumentMetaFallbacks(meta, normalizedSeed.DocumentMeta, overwriteTitle: true);
                    meta.ImportReport = normalizedSeed.ToSafeReport();
                    meta.LastError = null;
                    return new SubscriptionLoadResult(normalizedSeed.Nodes, meta);
                }
            }
            catch
            {
                // Ignore invalid external seed; cache stays clean.
            }
        }

        if (!File.Exists(_cachePath))
        {
            meta.NodeCount = 0;
            return new SubscriptionLoadResult([], meta);
        }

        string yaml = File.ReadAllText(_cachePath, Encoding.UTF8);
        NormalizedSubscription normalized = SubscriptionPipeline.Default.Parse(yaml);
        meta.NodeCount = normalized.Nodes.Count;
        meta.UpdatedAt ??= File.GetLastWriteTimeUtc(_cachePath);
        ApplyDocumentMetaFallbacks(meta, normalized.DocumentMeta, overwriteTitle: false);
        meta.ImportReport = normalized.ToSafeReport();
        meta.LastError = null;
        return new SubscriptionLoadResult(normalized.Nodes, meta);
    }

    public async Task<SubscriptionLoadResult> RefreshAsync(
        string subscriptionUrl,
        int? localProxyPort = null,
        SubscriptionMeta? existingMeta = null,
        CancellationToken ct = default,
        bool sendDeviceIdentity = true,
        string? regionalDnsPreset = null)
    {
        var (body, result) = await DownloadAsync(
            subscriptionUrl,
            localProxyPort,
            existingMeta,
            ct,
            sendDeviceIdentity,
            regionalDnsPreset).ConfigureAwait(false);
        SaveCacheAtomic(body);
        return result;
    }

    internal static Task<(string Body, SubscriptionLoadResult Result)> DownloadAsync(
        string subscriptionUrl,
        int? localProxyPort,
        SubscriptionMeta? existingMeta,
        CancellationToken ct,
        bool sendDeviceIdentity = true,
        string? regionalDnsPreset = null) =>
        DownloadAsync(
            subscriptionUrl,
            localProxyPort,
            existingMeta,
            fetcher: null,
            ct: ct,
            sendDeviceIdentity: sendDeviceIdentity,
            regionalDnsPreset: regionalDnsPreset);

    internal static async Task<(string Body, SubscriptionLoadResult Result)> DownloadAsync(
        string subscriptionUrl,
        int? localProxyPort,
        SubscriptionMeta? existingMeta,
        SubscriptionFetcher? fetcher,
        CancellationToken ct,
        bool sendDeviceIdentity = true,
        string? regionalDnsPreset = null)
    {
        IReadOnlyDictionary<string, string>? identityHeaders = sendDeviceIdentity
            ? LegacyDeviceIdentityHeaders.Value
            : null;
        var (body, _, result) = await DownloadDetailedAsync(
            subscriptionUrl,
            localProxyPort,
            existingMeta,
            fetcher,
            identityHeaders,
            regionalDnsPreset,
            ct).ConfigureAwait(false);
        return (body, result);
    }

    internal static async Task<(string Body, string? RoutingHeader, SubscriptionLoadResult Result)> DownloadDetailedAsync(
        string subscriptionUrl,
        int? localProxyPort,
        SubscriptionMeta? existingMeta,
        SubscriptionFetcher? fetcher,
        IReadOnlyDictionary<string, string>? identityHeaders,
        string? regionalDnsPreset,
        CancellationToken ct,
        bool includePartial = false,
        SubscriptionRequestTrace? trace = null)
    {
        if (string.IsNullOrWhiteSpace(subscriptionUrl))
        {
            throw new ArgumentException("Subscription URL is empty.", nameof(subscriptionUrl));
        }

        string trimmedUrl = subscriptionUrl.Trim();
        SubscriptionFetchResult fetched = await (fetcher ?? SubscriptionFetcher.Default)
            .FetchAsync(trimmedUrl, localProxyPort, identityHeaders, regionalDnsPreset, includePartial, ct, trace)
            .ConfigureAwait(false);

        // A successful response is an authoritative snapshot, not a patch.
        // Never carry forward stale billing links, quotas, or account notices.
        SubscriptionMeta meta = SubscriptionMetadataExtractor.CloneMeta(null, trimmedUrl);
        if (!string.IsNullOrWhiteSpace(existingMeta?.Title)) meta.Title = existingMeta.Title;
        meta.UpdatedAt = DateTimeOffset.UtcNow;
        // A successful download with no expiry is not evidence for the previous date.
        meta.ExpireUnix = 0;
        meta.ExpiryConfirmedAt = null;
        meta.NodeCount = fetched.Normalized.Nodes.Count;
        meta.LastError = null;
        meta.DeviceLimitReached = false;
        meta.HwidConsentNeeded = false;
        meta.ImportReport = fetched.Normalized.ToSafeReport() with
        {
            UsedFallbackUserAgent = fetched.UsedFallbackUserAgent,
            FallbackUserAgentId = fetched.FallbackUserAgentId,
            FallbackReason = fetched.FallbackReason,
            RedirectedCrossOrigin = fetched.RedirectedCrossOrigin
        };

        SubscriptionMetadataExtractor.ApplyResponseHeaders(
            fetched.ResponseHeaders,
            meta,
            fetched.Normalized.DocumentMeta.Title,
            fetched.Normalized.DocumentMeta.AnnounceText,
            fetched.ContentDispositionFileName,
            fetched.Normalized.DocumentMeta.ToPartialMeta());
        if (fetched.RedirectedCrossOrigin)
        {
            meta.ProviderWebPageUrl = existingMeta?.ProviderWebPageUrl;
            meta.SupportUrl = existingMeta?.SupportUrl;
            meta.RenewLabel = existingMeta?.RenewLabel;
        }
        if (meta.ExpireUnix > 0) meta.ExpiryConfirmedAt = meta.UpdatedAt;

        return (fetched.RawBody, fetched.RawRoutingHeader, new SubscriptionLoadResult(fetched.Normalized.Nodes, meta));
    }

    public static (List<ServerNode> Nodes, string? Title, string? Announce) ParseSubscriptionYaml(string yaml)
    {
        NormalizedSubscription normalized = SubscriptionPipeline.Default.Parse(yaml);
        return (normalized.Nodes, normalized.DocumentMeta.Title, normalized.DocumentMeta.AnnounceText);
    }

    public static void ParseUserInfoHeader(string headerValue, SubscriptionMeta meta) =>
        SubscriptionMetadataExtractor.ParseUserInfoHeader(headerValue, meta);

    public static string? SanitizeExternalUrl(string? raw, bool allowTelegram = false) =>
        SubscriptionMetadataExtractor.SanitizeExternalUrl(raw, allowTelegram);

    public static string? SanitizeRenewLabel(string? raw) =>
        SubscriptionMetadataExtractor.SanitizeRenewLabel(raw);

    public static string DecodeProfileTitle(string rawTitle) =>
        SubscriptionMetadataExtractor.DecodeProfileTitle(rawTitle);

    public static void ApplyResponseHeaders(
        IEnumerable<KeyValuePair<string, IEnumerable<string>>> rawHeaders,
        SubscriptionMeta meta,
        string? yamlTitle = null,
        string? yamlAnnounce = null,
        string? contentDispositionFileName = null,
        SubscriptionMeta? yamlMeta = null) =>
        SubscriptionMetadataExtractor.ApplyResponseHeaders(
            rawHeaders,
            meta,
            yamlTitle,
            yamlAnnounce,
            contentDispositionFileName,
            yamlMeta);

    internal static bool IsDeviceLimitErrorResponse(HttpResponseMessage response, string? shortBody) =>
        SubscriptionMetadataExtractor.IsDeviceLimitErrorResponse(response, shortBody);

    internal static IReadOnlyDictionary<string, string> GetLegacyDeviceIdentityHeaders() =>
        LegacyDeviceIdentityHeaders.Value;

    private static void ApplyDocumentMetaFallbacks(
        SubscriptionMeta meta,
        DocumentSubscriptionMeta docMeta,
        bool overwriteTitle)
    {
        if (!string.IsNullOrWhiteSpace(docMeta.Title) && (overwriteTitle || string.IsNullOrWhiteSpace(meta.Title)))
        {
            meta.Title = docMeta.Title;
        }

        if (!string.IsNullOrWhiteSpace(docMeta.AnnounceText) && (overwriteTitle || string.IsNullOrWhiteSpace(meta.AnnounceText)))
        {
            meta.AnnounceText = docMeta.AnnounceText;
        }

        meta.ProviderWebPageUrl ??= docMeta.ProviderWebPageUrl;
        meta.SupportUrl ??= docMeta.SupportUrl;
        meta.DeviceLimit ??= docMeta.DeviceLimit;
        meta.ActiveDevices ??= docMeta.ActiveDevices;
        meta.SuggestedUpdateIntervalHours ??= docMeta.SuggestedUpdateIntervalHours;
    }

    private static IReadOnlyDictionary<string, string> BuildLegacyDeviceIdentityHeaders()
    {
        Dictionary<string, string> headers = new(StringComparer.OrdinalIgnoreCase);

        try
        {
            string? machineGuid = null;
            string? osVersion = Environment.OSVersion.Version.ToString();
            string? deviceModel = Environment.MachineName;

            if (OperatingSystem.IsWindows())
            {
                try
                {
                    using RegistryKey? cryptoKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Cryptography");
                    machineGuid = cryptoKey?.GetValue("MachineGuid")?.ToString();
                }
                catch
                {
                    // Fallback below if registry is unavailable.
                }

                try
                {
                    using RegistryKey? verKey = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
                    string? displayVer = verKey?.GetValue("DisplayVersion")?.ToString();
                    string? productName = verKey?.GetValue("ProductName")?.ToString();
                    if (!string.IsNullOrWhiteSpace(displayVer))
                    {
                        osVersion = displayVer.Trim();
                    }

                    if (!string.IsNullOrWhiteSpace(productName))
                    {
                        deviceModel = productName.Trim();
                    }
                }
                catch
                {
                    // Keep Environment fallbacks.
                }
            }

            string hwidSource = !string.IsNullOrWhiteSpace(machineGuid)
                ? machineGuid.Trim()
                : $"{Environment.MachineName}-{Environment.UserName}";

            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(hwidSource));
            string compactHwid = Convert.ToHexString(hash).ToLowerInvariant()[..16];

            headers["x-hwid"] = compactHwid;
            headers["x-device-os"] = "Windows";
            if (!string.IsNullOrWhiteSpace(osVersion))
            {
                headers["x-ver-os"] = osVersion;
            }

            if (!string.IsNullOrWhiteSpace(deviceModel))
            {
                headers["x-device-model"] = deviceModel;
            }
        }
        catch
        {
            // Never fail subscription refresh because of device header detection.
        }

        return headers;
    }

    private void SaveCacheAtomic(string yaml)
    {
        Directory.CreateDirectory(_baseDataDir);
        PendingFile.Write(_cachePath, Encoding.UTF8.GetBytes(yaml));
    }
}
