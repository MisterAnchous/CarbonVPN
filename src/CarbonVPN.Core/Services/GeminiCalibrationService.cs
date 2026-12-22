using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public enum GeminiProbeVerdict
{
    Clean,
    GeoBlocked,
    NetworkError,
    Inconclusive
}

public sealed record GeminiProbeResult(
    GeminiProbeVerdict Verdict,
    int? StatusCode = null,
    string? Detail = null,
    int? ElapsedMs = null);

public enum GeminiWatchdogOutcome
{
    Skipped,
    Healthy,
    FailedOverFromReserve,
    RefilledPool,
    TransientNetworkError,
    NoCleanNodesFound
}

public interface IGeminiNodeProber
{
    int MaxConcurrency => 1;
    Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct);
    Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct);
}

/// <summary>
/// Isolated, cookie-free checks of fixed public endpoints. A successful
/// transport check does not imply access to a signed-in account or model.
/// </summary>
public sealed class MihomoGeminiNodeProber : IGeminiNodeProber, IDisposable
{
    public const int MaxApiBodyBytes = 512 * 1024;
    private const int MaxWebBodyBytes = 64 * 1024;
    private const string ChromeUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private sealed class ProbeSlot : IDisposable
    {
        public string GroupName { get; }
        public HttpClient ApiHttp { get; }

        public ProbeSlot(int slotIndex, int probePort, TimeSpan probeTimeout)
        {
            GroupName = MihomoConfigGenerator.GetProbeSelectGroupName(slotIndex);

            WebProxy loopbackProxy = new($"http://127.0.0.1:{probePort}")
            {
                BypassProxyOnLocal = false
            };

            // PooledConnectionLifetime = TimeSpan.Zero ensures every probe opens a fresh HTTP CONNECT
            // tunnel through 127.0.0.1:<probePort> so Mihomo routes it via the newly selected PROBE-SELECT* node.
            SocketsHttpHandler apiHandler = new()
            {
                UseProxy = true,
                Proxy = loopbackProxy,
                UseCookies = false,
                AllowAutoRedirect = false,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
                PooledConnectionLifetime = TimeSpan.Zero,
                ConnectTimeout = probeTimeout
            };
            ApiHttp = new HttpClient(apiHandler)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
        }

        public void Dispose() => ApiHttp.Dispose();
    }

    private readonly MihomoApiClient _api;
    private readonly TimeSpan _probeTimeout;
    private readonly ProbeSlot[] _slots;
    private readonly ConcurrentQueue<ProbeSlot> _availableSlots = new();
    private readonly SemaphoreSlim _slotSemaphore;
    private bool _disposed;

    public int MaxConcurrency => _slots.Length;

    public MihomoGeminiNodeProber(
        MihomoApiClient api,
        int probePort,
        TimeSpan? probeTimeout = null)
        : this(api, [probePort], probeTimeout)
    {
    }

    public MihomoGeminiNodeProber(
        MihomoApiClient api,
        IReadOnlyList<int> probePorts,
        TimeSpan? probeTimeout = null)
        : this(api, probePorts, 0, probeTimeout)
    {
    }

    internal MihomoGeminiNodeProber(MihomoApiClient api, IReadOnlyList<int> probePorts,
        int firstSlot, TimeSpan? probeTimeout = null)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        ArgumentNullException.ThrowIfNull(probePorts);

        List<int> validPorts = [.. probePorts.Where(p => p is > 0 and <= 65535).Distinct()];
        if (validPorts.Count == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(probePorts), "Probe port must be in 1..65535.");
        }

        _probeTimeout = probeTimeout is { TotalMilliseconds: >= 500 } t
            ? t
            : GeminiCalibrationService.DefaultProbeTimeout;

        _slots = new ProbeSlot[validPorts.Count];
        for (int i = 0; i < validPorts.Count; i++)
        {
            ProbeSlot slot = new(firstSlot + i, validPorts[i], _probeTimeout);
            _slots[i] = slot;
            _availableSlots.Enqueue(slot);
        }

        _slotSemaphore = new SemaphoreSlim(_slots.Length, _slots.Length);
    }

    public async Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct)
    {
        var result = await ProbeTargetAsync(nodeName, GoogleService.Web.Host, ct).ConfigureAwait(false);
        return result ?? new(GeminiProbeVerdict.NetworkError);
    }

    public async Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct) =>
        (await ProbeApiAsync(nodeName, ct).ConfigureAwait(false)).Verdict;

    // null means the local selector could not be verified. HTTP uncertainty is separate.
    // Only a failure after the loopback selector is confirmed is evidence about an exit.
    internal async Task<GeminiProbeResult?> ProbeTargetAsync(string nodeName, string host, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!GoogleService.All.Any(s => s.Targets.Contains(host)) ||
            string.IsNullOrWhiteSpace(nodeName) || nodeName is "DIRECT" or "REJECT") return null;
        await _slotSemaphore.WaitAsync(ct).ConfigureAwait(false);
        if (!_availableSlots.TryDequeue(out var slot))
        {
            _slotSemaphore.Release();
            throw new InvalidOperationException();
        }
        try
        {
            await _api.SelectProxyAsync(slot.GroupName, nodeName, ct).ConfigureAwait(false);
            if (await _api.SelectorAsync(slot.GroupName, ct).ConfigureAwait(false) != nodeName) return null;
            GeminiProbeResult? result = await CheckEndpointAsync(slot.ApiHttp, host, _probeTimeout, ct).ConfigureAwait(false);
            return await _api.SelectorAsync(slot.GroupName, ct).ConfigureAwait(false) == nodeName ? result : null;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or IOException or InvalidOperationException or OperationCanceledException)
        {
            return null;
        }
        finally
        {
            _availableSlots.Enqueue(slot);
            _slotSemaphore.Release();
        }
    }

    private static HttpRequestMessage PublicRequest(HttpMethod method, string url)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.ConnectionClose = true;
        request.Headers.TryAddWithoutValidation("Accept-Language", "en-US,en;q=0.9");
        request.Headers.TryAddWithoutValidation("User-Agent", ChromeUserAgent);
        return request;
    }

    internal static async Task<GeminiProbeResult?> CheckEndpointAsync(HttpClient client, string host,
        TimeSpan timeout, CancellationToken ct)
    {
        bool web = host == GoogleService.Web.Host;
        // Request the web application's entry point directly. The marketing
        // root can redirect before any part of the application is served.
        using var req = PublicRequest(web ? HttpMethod.Get : HttpMethod.Head,
            web ? $"https://{host}/app" : $"https://{host}/");
        bool voice = host == GoogleService.Code.Companion;
        if (voice)
        {
            // gRPC requires ALPN h2. Probe transport without credentials,
            // audio or a call to the transcription method.
            req.Headers.ConnectionClose = false;
            req.Version = HttpVersion.Version20;
            req.VersionPolicy = HttpVersionPolicy.RequestVersionExact;
        }
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(timeout);
        var timer = Stopwatch.StartNew();
        try
        {
            using var response = await client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, deadline.Token)
                .ConfigureAwait(false);
            int ms = Math.Max(1, (int)timer.ElapsedMilliseconds);
            int status = (int)response.StatusCode;
            if (voice && response.Version.Major != 2)
                return new(GeminiProbeVerdict.NetworkError, status, Detail: "tls", ElapsedMs: ms);
            if (status >= 500 || status is 407 or 408 or 429)
                return new(GeminiProbeVerdict.Inconclusive, status, ElapsedMs: ms);

            // Anonymous HEAD can legitimately return 401/403/404. This proves
            // transport only. Never replay a user's POST or follow a redirect.
            if (!web) return new(GeminiProbeVerdict.Clean, status, ElapsedMs: ms);
            var location = response.Headers.Location;
            string? path = location != null && Uri.TryCreate(req.RequestUri, location, out var redirect) &&
                redirect.Scheme == "https" && redirect.Host == host ? redirect.AbsolutePath : null;
            if (status is >= 300 and < 400 && path is "/unsupported" or "/region_not_supported")
                return new(GeminiProbeVerdict.GeoBlocked, status, ElapsedMs: ms);
            if (status is not (200 or 403 or 451))
                return new(GeminiProbeVerdict.Inconclusive, status, ElapsedMs: ms);

            // The first HTTP response already arrived. A truncated page or slow
            // decompression cannot retroactively be a TCP/TLS failure.
            string body;
            try
            {
                body = await ReadBoundedTextAsync(response.Content, MaxWebBodyBytes, deadline.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested &&
                ex is HttpRequestException or IOException or OperationCanceledException or InvalidDataException)
            {
                return new(GeminiProbeVerdict.Inconclusive, status, ElapsedMs: ms);
            }
            // Measure the bounded application download before parsing the page.
            ms = Math.Max(ms, (int)timer.ElapsedMilliseconds);
            string text = WebUtility.HtmlDecode(NonPageText.Replace(body, " "));
            if (GeminiCalibrationService.ClassifyGeminiWebResponse(status, null, text) == GeminiProbeVerdict.GeoBlocked)
                return new(GeminiProbeVerdict.GeoBlocked, status, ElapsedMs: ms);
            bool app = body.Contains("BardChatUi", StringComparison.Ordinal) ||
                body.Contains("name=\"application-name\" content=\"Gemini\"", StringComparison.OrdinalIgnoreCase);
            if (status != 200 || !app)
                return new(GeminiProbeVerdict.Inconclusive, status, ElapsedMs: ms);

            // Gemini can serve its entire sign-in shell to an unsupported exit.
            // Both requests share one private selector and deadline. Keep latency
            // specific to Gemini so a slow country lookup cannot cause a switch.
            var region = await CheckRegionAsync(client, body, deadline.Token, ct).ConfigureAwait(false);
            return region with { ElapsedMs = ms };
        }
        catch (HttpRequestException ex) when (ex.HttpRequestError == HttpRequestError.ProxyTunnelError)
        {
            return ex.StatusCode is HttpStatusCode.BadGateway or HttpStatusCode.GatewayTimeout
                ? new(GeminiProbeVerdict.NetworkError, Detail: "connect") : null;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or IOException or OperationCanceledException)
        {
            string stage = ex switch
            {
                OperationCanceledException => "timeout",
                HttpRequestException { HttpRequestError: HttpRequestError.SecureConnectionError } => "tls",
                _ => "connect"
            };
            return new(GeminiProbeVerdict.NetworkError, Detail: stage);
        }
    }

    private static async Task<GeminiProbeResult> CheckRegionAsync(HttpClient client, string app,
        CancellationToken deadline, CancellationToken ct)
    {
        var region = GeminiCalibrationService.ClassifyGeminiApiResponse(200, app);
        if (region.Verdict != GeminiProbeVerdict.NetworkError) return region;
        try
        {
            using var lookup = PublicRequest(HttpMethod.Get, GeminiCalibrationService.ApiProbeUrl);
            using var page = await client.SendAsync(lookup, HttpCompletionOption.ResponseHeadersRead, deadline)
                .ConfigureAwait(false);
            int status = (int)page.StatusCode;
            if (status != 200) return new(GeminiProbeVerdict.Inconclusive, status);
            string html = await ReadBoundedTextAsync(page.Content, MaxApiBodyBytes, deadline).ConfigureAwait(false);
            region = GeminiCalibrationService.ClassifyGeminiApiResponse(status, html);
            return region.Verdict == GeminiProbeVerdict.NetworkError
                ? new(GeminiProbeVerdict.Inconclusive, status) : region;
        }
        catch (Exception ex) when (!ct.IsCancellationRequested &&
            ex is HttpRequestException or IOException or OperationCanceledException or InvalidDataException)
        {
            // A failed country lookup is not evidence that Gemini is down.
            return new(GeminiProbeVerdict.Inconclusive);
        }
    }

    // Translation bundles frequently contain error strings for every country.
    // The sample can end in the middle of a script, so also stop at end of input.
    private static readonly Regex NonPageText = new(
        @"<!--.*?(?:-->|\z)|<script\b.*?(?:</script\s*>|\z)|<style\b.*?(?:</style\s*>|\z)|<template\b.*?(?:</template\s*>|\z)|<[^>]*(?:>|\z)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline | RegexOptions.NonBacktracking);

    private static async Task<string> ReadBoundedTextAsync(HttpContent content, int maxBytes, CancellationToken ct)
    {
        await using Stream stream = await content.ReadAsStreamAsync(ct).ConfigureAwait(false);
        byte[] buffer = new byte[Math.Min(8192, maxBytes)];
        using MemoryStream ms = new(Math.Min(maxBytes, 16384));

        int total = 0;
        while (total < maxBytes)
        {
            int toRead = Math.Min(buffer.Length, maxBytes - total);
            int read = await stream.ReadAsync(buffer.AsMemory(0, toRead), ct).ConfigureAwait(false);
            if (read <= 0)
            {
                break;
            }

            ms.Write(buffer, 0, read);
            total += read;
        }

        return Encoding.UTF8.GetString(ms.GetBuffer(), 0, (int)ms.Length);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        foreach (ProbeSlot slot in _slots)
        {
            slot.Dispose();
        }

        _slotSemaphore.Dispose();
    }
}

/// <summary>
/// Candidate ordering and the independent Gemini tunnel for sessions
/// without a protected main VPN.
/// </summary>
public sealed partial class GeminiCalibrationService : IDisposable
{
    public const string ApiProbeUrl = "https://www.google.com/";
    internal static readonly string RegionHost = new Uri(ApiProbeUrl).Host;
    public const string WebConfirmUrl = "https://gemini.google.com/";
    public const int TargetCleanPoolSize = 5; // 1 active + up to 4 standby reserve nodes
    public const int MaxCandidatesPerRun = 60;
    public const int NodesPerCountryPerRound = 2;
    public const int FastCleanPingThresholdMs = 180;
    public const int WatchdogMaxHealthyDelayMs = 500;
    public const int WatchdogMaxHealthyProbeMs = 2000;

    public static readonly TimeSpan DefaultProbeTimeout = TimeSpan.FromMilliseconds(3500);
    public static readonly TimeSpan DefaultWatchdogInterval = TimeSpan.FromMinutes(3);
    public static readonly TimeSpan DefaultWatchdogRetryDelay = TimeSpan.FromMilliseconds(1500);
    public static readonly TimeSpan BlockedNodeCooldown = TimeSpan.FromMinutes(30);
    public static readonly TimeSpan FailedNodeCooldown = TimeSpan.FromMinutes(7);

    private static readonly HashSet<string> BlockedCountryCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "RU",
        "BY",
        "CN",
        "HK",
        "CU",
        "IR",
        "SY",
        "KP"
    };

    [GeneratedRegex("\"(?:MgUcDb|B4pZbd)\"\\s*:\\s*\"([A-Z]{2})\"", RegexOptions.CultureInvariant)]
    private static partial Regex GoogleGeoCountryRegex();

    private static readonly string[] ExcludedNameMarkers =
    [
        "мост",
        "bridge",
        "авто",
        "auto",
        "balancer",
        "балансир",
        "load-balance",
        "loadbalance",
        "round-robin"
    ];

    private static readonly string[] RussianNameMarkers =
    [
        "🇷🇺",
        "росси",
        "russia",
        "москв",
        "moscow",
        "мск",
        "спб",
        "петербург",
        "екатеринбург",
        "новосибирск",
        "хабаровск",
        "владивосток"
    ];

    private static readonly HashSet<string> EuropeCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "CH", "AT", "IE", "NO", "SE", "DK", "CZ", "GB", "FR", "ES", "IT", "PT", "BE", "LU", "IS",
        "RO", "BG", "HU", "SK", "HR", "SI", "GR", "PL", "NL", "DE", "FI", "EE", "LV", "LT",
        "MD", "RS", "BA", "ME", "AL", "MK", "CY", "MT", "EU"
    };

    private static readonly HashSet<string> Tier1Codes = new(StringComparer.OrdinalIgnoreCase)
    {
        "US", "CA", "TR", "IL", "AE", "GE", "AM", "KZ"
    };

    private static readonly HashSet<string> AsiaPacificCodes = new(StringComparer.OrdinalIgnoreCase)
    {
        "JP", "SG", "KR", "TW", "AU", "NZ", "IN", "ID", "MY", "TH", "VN", "PH"
    };

    private static readonly string[] WebGeoBlockMarkers =
    [
        "gemini isn't currently supported in your country",
        "gemini isn\u2019t currently supported in your country",
        "isn't currently supported in your country",
        "isn\u2019t currently supported in your country",
        "not currently available in your country",
        "not available in your country",
        "gemini is not available in your country",
        "gemini is not available in your region",
        "gemini isn't available in your region",
        "gemini isn\u2019t available in your region",
        "gemini is currently not supported in your location",
        "недоступна в вашем регионе",
        "недоступен в вашем регионе",
        "недоступна в вашей стране",
        "не поддерживается в вашей стране",
        "недоступен в вашей стране",
        "недоступно в вашей стране"
    ];

    private readonly SemaphoreSlim _calibrationLock = new(1, 1);
    private readonly object _stateLock = new();
    private readonly List<string> _reserveNodes = [];
    private readonly Dictionary<string, int> _nodeLatenciesMs = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _recentlyBlocked = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _recentlyFailed = new(StringComparer.Ordinal);

    private string _status = "idle";
    private string? _activeNode;
    private int? _activeNodePingMs;
    private int _probedCount;
    private int _totalCandidates;
    private int _consecutiveNetworkErrors;
    private DateTimeOffset? _lastCheckedAt;
    private DateTimeOffset? _lastSwitchedAt;
    private string? _lastError;
    private bool _disposed;

    internal TimeSpan WatchdogRetryDelay { get; set; } = DefaultWatchdogRetryDelay;

    internal bool IsNodeInBlockedCooldown(string nodeName)
    {
        lock (_stateLock)
        {
            PruneExpiredCooldownsLocked(DateTimeOffset.UtcNow);
            return _recentlyBlocked.ContainsKey(nodeName);
        }
    }

    internal bool IsNodeInNetworkCooldown(string nodeName)
    {
        lock (_stateLock)
        {
            PruneExpiredCooldownsLocked(DateTimeOffset.UtcNow);
            return _recentlyFailed.ContainsKey(nodeName);
        }
    }

    public bool IsCalibrating
    {
        get
        {
            lock (_stateLock)
            {
                return string.Equals(_status, "calibrating", StringComparison.Ordinal);
            }
        }
    }

    public GeminiCalibrationStatus BuildStatusSnapshot(bool enabled)
    {
        lock (_stateLock)
        {
            return new GeminiCalibrationStatus
            {
                Enabled = enabled,
                Status = _status,
                ActiveNode = _activeNode,
                ActiveNodePingMs = _activeNodePingMs,
                ReserveCount = _reserveNodes.Count,
                ReserveNodes = [.. _reserveNodes],
                ProbedCount = _probedCount,
                TotalCandidates = _totalCandidates,
                LastCheckedAt = _lastCheckedAt,
                LastSwitchedAt = _lastSwitchedAt,
                LastError = _lastError
            };
        }
    }

    public void RestorePersistedActiveNode(string? nodeName, int? pingMs)
    {
        if (string.IsNullOrWhiteSpace(nodeName))
        {
            return;
        }

        lock (_stateLock)
        {
            if (string.IsNullOrWhiteSpace(_activeNode))
            {
                _activeNode = nodeName.Trim();
                _activeNodePingMs = pingMs is > 0 ? pingMs.Value : null;
                if (_status == "idle")
                {
                    _status = "ready";
                }
            }
        }
    }

    public void ResetRuntimeState()
    {
        lock (_stateLock)
        {
            _status = "idle";
            _activeNode = null;
            _activeNodePingMs = null;
            _reserveNodes.Clear();
            _nodeLatenciesMs.Clear();
            _recentlyBlocked.Clear();
            _recentlyFailed.Clear();
            _probedCount = 0;
            _totalCandidates = 0;
            _consecutiveNetworkErrors = 0;
            _lastCheckedAt = null;
            _lastSwitchedAt = null;
            _lastError = null;
        }
    }

    public void PruneUnavailableNodes(IReadOnlyList<ServerNode> availableNodes)
    {
        HashSet<string> available = new(
            availableNodes.Select(n => n.Name).Where(n => !string.IsNullOrWhiteSpace(n)),
            StringComparer.Ordinal);

        lock (_stateLock)
        {
            _reserveNodes.RemoveAll(name => !available.Contains(name));
            if (!string.IsNullOrWhiteSpace(_activeNode) && !available.Contains(_activeNode))
            {
                _activeNode = null;
                _activeNodePingMs = null;
            }
        }
    }

    public static bool IsEligibleStaticCandidate(ServerNode? node)
    {
        if (node is null || string.IsNullOrWhiteSpace(node.Name))
        {
            return false;
        }

        if (string.Equals(node.CountryCode, "RU", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (node.IsBridge || node.IsAuto)
        {
            return false;
        }

        string name = node.DisplayName;
        foreach (string ruMarker in RussianNameMarkers)
        {
            if (name.Contains(ruMarker, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        foreach (string excluded in ExcludedNameMarkers)
        {
            if (name.Contains(excluded, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    public static int GetRegionPriority(string? countryCode)
    {
        if (string.IsNullOrWhiteSpace(countryCode))
        {
            return 3;
        }

        string cc = countryCode.Trim();
        if (EuropeCodes.Contains(cc))
        {
            return 0;
        }

        if (Tier1Codes.Contains(cc))
        {
            return 1;
        }

        if (AsiaPacificCodes.Contains(cc))
        {
            return 2;
        }

        return 3;
    }

    public static int ComputeSpeedScoreMs(int? knownPingMs, int probeElapsedMs)
    {
        int safeProbeMs = Math.Max(1, probeElapsedMs);
        return knownPingMs is > 0
            ? knownPingMs.Value + (safeProbeMs / 4)
            : safeProbeMs;
    }

    public static List<ServerNode> SelectCandidates(
        IReadOnlyList<ServerNode> nodes,
        bool hotspotLteMode = false,
        IReadOnlySet<string>? excludeNodes = null)
    {
        if (nodes is null || nodes.Count == 0)
        {
            return [];
        }

        List<ServerNode> eligible =
        [
            .. nodes.Where(n => IsEligibleStaticCandidate(n) &&
                                (excludeNodes is null || !excludeNodes.Contains(n.Name)))
        ];
        if (eligible.Count == 0)
        {
            return [];
        }

        List<ServerNode> preferredLteBucket =
            [.. eligible.Where(n => hotspotLteMode ? n.IsLte : !n.IsLte)];
        List<ServerNode> secondaryLteBucket =
            [.. eligible.Where(n => hotspotLteMode ? !n.IsLte : n.IsLte)];

        List<ServerNode> ordered = new(eligible.Count);
        AppendRoundRobinByCountry(preferredLteBucket, ordered);
        AppendRoundRobinByCountry(secondaryLteBucket, ordered);
        return ordered;
    }

    private static void AppendRoundRobinByCountry(List<ServerNode> bucket, List<ServerNode> destination)
    {
        if (bucket.Count == 0)
        {
            return;
        }

        // Exhaust faster region tiers first (Priority 0 Europe -> Priority 1 US/CA/ME ->
        // Priority 2 Asia-Pacific -> Priority 3 Other), round-robin across countries within each tier.
        foreach (IGrouping<int, ServerNode> tierGroup in bucket
            .GroupBy(n => GetRegionPriority(n.CountryCode))
            .OrderBy(g => g.Key))
        {
            List<List<ServerNode>> countryQueues =
            [
                .. tierGroup
                    .GroupBy(
                        n => string.IsNullOrWhiteSpace(n.CountryCode) ? "OTHER" : n.CountryCode.Trim().ToUpperInvariant(),
                        StringComparer.OrdinalIgnoreCase)
                    .Select(g => g
                        .OrderBy(n => n.PingMs is > 0 ? 0 : 1)
                        .ThenBy(n => n.PingMs is > 0 ? n.PingMs.Value : int.MaxValue)
                        .ThenBy(n => n.IsAiReady ? 0 : 1)
                        .ThenBy(n => n.SubscriptionIndex)
                        .ToList())
                    .OrderBy(q => q[0].PingMs is > 0 ? 0 : 1)
                    .ThenBy(q => q[0].PingMs is int p and > 0 ? p : int.MaxValue)
                    .ThenBy(q => q[0].SubscriptionIndex)
            ];

            int[] offsets = new int[countryQueues.Count];
            bool anyRemaining = true;
            while (anyRemaining)
            {
                anyRemaining = false;
                for (int i = 0; i < countryQueues.Count; i++)
                {
                    List<ServerNode> queue = countryQueues[i];
                    int taken = 0;
                    while (offsets[i] < queue.Count && taken < NodesPerCountryPerRound)
                    {
                        destination.Add(queue[offsets[i]++]);
                        taken++;
                    }

                    if (offsets[i] < queue.Count)
                    {
                        anyRemaining = true;
                    }
                }
            }
        }
    }

    /// <summary>
    /// Classifies the HTML response from GET https://www.google.com/ by extracting the live
    /// 2-letter ISO country code emitted by Google's GeoIP database in "MgUcDb":"XX" / "B4pZbd":"XX".
    /// </summary>
    public static GeminiProbeResult ClassifyGeminiApiResponse(int statusCode, string? responseBody)
    {
        if (statusCode != 200)
        {
            return new GeminiProbeResult(
                GeminiProbeVerdict.NetworkError,
                statusCode,
                $"HTTP {statusCode}");
        }

        if (string.IsNullOrEmpty(responseBody))
        {
            return new GeminiProbeResult(
                GeminiProbeVerdict.NetworkError,
                statusCode,
                "Empty response body.");
        }

        MatchCollection matches = GoogleGeoCountryRegex().Matches(responseBody);
        if (matches.Count == 0)
        {
            return new GeminiProbeResult(
                GeminiProbeVerdict.NetworkError,
                statusCode,
                "Google GeoIP country marker not found.");
        }

        string? firstCleanCountry = null;
        foreach (Match match in matches)
        {
            string code = match.Groups[1].Value;
            if (BlockedCountryCodes.Contains(code))
            {
                return new GeminiProbeResult(GeminiProbeVerdict.GeoBlocked, statusCode, code);
            }

            if (code is not ("ZZ" or "XX")) firstCleanCountry ??= code;
        }

        return new GeminiProbeResult(firstCleanCountry == null ? GeminiProbeVerdict.Inconclusive : GeminiProbeVerdict.Clean,
            statusCode, firstCleanCountry);
    }

    public static GeminiProbeVerdict ClassifyGeminiWebResponse(int statusCode, string? finalUrl, string? body)
    {
        if (statusCode <= 0 || statusCode >= 500 || statusCode is 407 or 408 or 429)
        {
            return GeminiProbeVerdict.NetworkError;
        }

        if (!string.IsNullOrWhiteSpace(finalUrl) &&
            (finalUrl.Contains("faq#regions", StringComparison.OrdinalIgnoreCase) ||
             finalUrl.Contains("unsupported", StringComparison.OrdinalIgnoreCase) ||
             finalUrl.Contains("region_not_supported", StringComparison.OrdinalIgnoreCase)))
        {
            return GeminiProbeVerdict.GeoBlocked;
        }

        if (!string.IsNullOrWhiteSpace(body))
        {
            foreach (string marker in WebGeoBlockMarkers)
            {
                if (body.Contains(marker, StringComparison.OrdinalIgnoreCase))
                {
                    return GeminiProbeVerdict.GeoBlocked;
                }
            }
        }

        if (statusCode is >= 200 and < 400)
        {
            return GeminiProbeVerdict.Clean;
        }

        return GeminiProbeVerdict.NetworkError;
    }

    public async Task<bool> CalibrateAsync(
        IReadOnlyList<ServerNode> nodes,
        IGeminiNodeProber prober,
        Func<string, CancellationToken, Task> applyNodeAsync,
        bool hotspotLteMode = false,
        Action? onProgress = null,
        bool confirmFirstCandidateOnWeb = false,
        int targetCleanPoolSize = TargetCleanPoolSize,
        int maxCandidates = MaxCandidatesPerRun,
        bool fastReturnOnFirstClean = false,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(prober);
        ArgumentNullException.ThrowIfNull(applyNodeAsync);

        await _calibrationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            CalibrationRunResult result = await CalibrateInternalAsync(
                nodes,
                prober,
                applyNodeAsync,
                hotspotLteMode,
                onProgress,
                confirmFirstCandidateOnWeb,
                targetCleanPoolSize,
                maxCandidates,
                clearBlockedHistory: true,
                extraExcludeNode: null,
                preserveStateOnTotalNetworkOutage: false,
                fastReturnOnFirstClean: fastReturnOnFirstClean,
                ct).ConfigureAwait(false);
            return result.FoundClean;
        }
        finally
        {
            _calibrationLock.Release();
        }
    }

    public async Task<int> RefillReserveAsync(
        string? currentActiveNode,
        IReadOnlyList<ServerNode> nodes,
        IGeminiNodeProber prober,
        bool hotspotLteMode = false,
        Action? onProgress = null,
        int targetCleanPoolSize = TargetCleanPoolSize,
        int maxCandidates = MaxCandidatesPerRun,
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(prober);

        int targetReserveCount = Math.Clamp(targetCleanPoolSize, 1, 8) - 1;
        if (targetReserveCount <= 0)
        {
            return 0;
        }

        if (!await _calibrationLock.WaitAsync(0, ct).ConfigureAwait(false))
        {
            return 0;
        }

        try
        {
            HashSet<string> availableNames = new(
                nodes.Select(n => n.Name).Where(n => !string.IsNullOrWhiteSpace(n)),
                StringComparer.Ordinal);

            HashSet<string> exclude = new(StringComparer.Ordinal);
            string? effectiveActive;
            int initialReserveCount;

            lock (_stateLock)
            {
                PruneExpiredCooldownsLocked(DateTimeOffset.UtcNow);
                _reserveNodes.RemoveAll(n => !availableNames.Contains(n));
                effectiveActive = !string.IsNullOrWhiteSpace(currentActiveNode) ? currentActiveNode : _activeNode;
                initialReserveCount = _reserveNodes.Count;
                if (initialReserveCount >= targetReserveCount)
                {
                    return 0;
                }

                if (!string.IsNullOrWhiteSpace(effectiveActive))
                {
                    exclude.Add(effectiveActive);
                }

                foreach (string existing in _reserveNodes)
                {
                    exclude.Add(existing);
                }

                foreach (string blocked in _recentlyBlocked.Keys)
                {
                    exclude.Add(blocked);
                }

                foreach (string failed in _recentlyFailed.Keys)
                {
                    exclude.Add(failed);
                }
            }

            List<ServerNode> candidates =
            [
                .. SelectCandidates(nodes, hotspotLteMode, exclude).Take(Math.Max(1, maxCandidates))
            ];
            if (candidates.Count == 0)
            {
                return 0;
            }

            int concurrency = Math.Clamp(prober.MaxConcurrency, 1, MihomoConfigGenerator.DefaultProbeSlotCount);
            int added = 0;

            for (int offset = 0; offset < candidates.Count; offset += concurrency)
            {
                ct.ThrowIfCancellationRequested();
                lock (_stateLock)
                {
                    if (_reserveNodes.Count >= targetReserveCount)
                    {
                        break;
                    }
                }

                List<ServerNode> wave = [.. candidates.Skip(offset).Take(concurrency)];
                using CancellationTokenSource waveCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

                Task[] waveTasks = [.. wave.Select(candidate => Task.Run(async () =>
                {
                    if (waveCts.IsCancellationRequested)
                    {
                        return;
                    }

                    Stopwatch sw = Stopwatch.StartNew();
                    GeminiProbeResult result;
                    try
                    {
                        result = await prober.ProbeApiAsync(candidate.Name, waveCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        return;
                    }

                    sw.Stop();
                    int elapsedMs = result.ElapsedMs is > 0
                        ? result.ElapsedMs.Value
                        : Math.Max(1, (int)sw.ElapsedMilliseconds);

                    if (result.Verdict == GeminiProbeVerdict.GeoBlocked)
                    {
                        RecordBlockedNode(candidate.Name, DateTimeOffset.UtcNow);
                        return;
                    }

                    if (result.Verdict != GeminiProbeVerdict.Clean)
                    {
                        return;
                    }

                    int displayLatencyMs = candidate.PingMs is > 0 ? candidate.PingMs.Value : elapsedMs;
                    bool shouldNotify = false;
                    bool reachedTarget = false;

                    lock (_stateLock)
                    {
                        if (!string.Equals(candidate.Name, _activeNode, StringComparison.Ordinal) &&
                            !string.Equals(candidate.Name, effectiveActive, StringComparison.Ordinal) &&
                            !_reserveNodes.Contains(candidate.Name, StringComparer.Ordinal))
                        {
                            _nodeLatenciesMs[candidate.Name] = displayLatencyMs;
                            _reserveNodes.Add(candidate.Name);
                            SortReserveNodesLocked(nodes);
                            if (_reserveNodes.Count > targetReserveCount)
                            {
                                _reserveNodes.RemoveRange(targetReserveCount, _reserveNodes.Count - targetReserveCount);
                            }

                            added++;
                            shouldNotify = true;
                        }

                        if (_reserveNodes.Count >= targetReserveCount)
                        {
                            reachedTarget = true;
                        }
                    }

                    if (shouldNotify)
                    {
                        onProgress?.Invoke();
                    }

                    if (reachedTarget)
                    {
                        BackgroundChecks.Cancel(waveCts);
                    }
                }, ct))];

                try
                {
                    await Task.WhenAll(waveTasks).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    // Wave cancelled early after reaching reserve target.
                }
            }

            return added;
        }
        finally
        {
            _calibrationLock.Release();
        }
    }

    public async Task<GeminiWatchdogOutcome> CheckCurrentAndFailoverAsync(
        string? currentActiveNode,
        IReadOnlyList<ServerNode> nodes,
        IGeminiNodeProber prober,
        Func<string, CancellationToken, Task> applyNodeAsync,
        bool hotspotLteMode = false,
        Action? onProgress = null,
        bool confirmFirstCandidateOnWeb = false,
        int targetCleanPoolSize = TargetCleanPoolSize,
        int maxCandidates = MaxCandidatesPerRun,
        Func<string, CancellationToken, Task<int?>>? measureDelayAsync = null,
        bool fastReturnOnFirstClean = false,
        CancellationToken ct = default,
        bool verifyReserve = false)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(prober);
        ArgumentNullException.ThrowIfNull(applyNodeAsync);

        if (!await _calibrationLock.WaitAsync(0, ct).ConfigureAwait(false))
        {
            return GeminiWatchdogOutcome.Skipped;
        }

        try
        {
            HashSet<string> availableNames = new(
                nodes.Select(n => n.Name).Where(n => !string.IsNullOrWhiteSpace(n)),
                StringComparer.Ordinal);

            lock (_stateLock)
            {
                _reserveNodes.RemoveAll(n => !availableNames.Contains(n));
            }

            async Task<string?> NextReserve(string? exclude)
            {
                while (TryDequeueReserveNode(availableNames, exclude, out var candidate))
                {
                    if (!verifyReserve) return candidate;
                    var result = await prober.ProbeApiAsync(candidate!, ct).ConfigureAwait(false);
                    if (result.Verdict == GeminiProbeVerdict.Clean) return candidate;
                    if (result.Verdict == GeminiProbeVerdict.GeoBlocked)
                        RecordBlockedNode(candidate!, DateTimeOffset.UtcNow);
                }
                return null;
            }

            if (string.IsNullOrWhiteSpace(currentActiveNode) || !availableNames.Contains(currentActiveNode))
            {
                if (await NextReserve(null).ConfigureAwait(false) is { } reserveCandidate)
                {
                    await applyNodeAsync(reserveCandidate!, ct).ConfigureAwait(false);
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    int? latency = ResolveDisplayLatencyMs(reserveCandidate!, nodes);
                    lock (_stateLock)
                    {
                        _activeNode = reserveCandidate;
                        _activeNodePingMs = latency;
                        _status = "ready";
                        _consecutiveNetworkErrors = 0;
                        _lastCheckedAt = now;
                        _lastSwitchedAt = now;
                        _lastError = null;
                    }

                    onProgress?.Invoke();
                    return GeminiWatchdogOutcome.FailedOverFromReserve;
                }

                CalibrationRunResult refilled = await CalibrateInternalAsync(
                    nodes,
                    prober,
                    applyNodeAsync,
                    hotspotLteMode,
                    onProgress,
                    confirmFirstCandidateOnWeb,
                    targetCleanPoolSize,
                    maxCandidates,
                    clearBlockedHistory: false,
                    extraExcludeNode: null,
                    preserveStateOnTotalNetworkOutage: true,
                    fastReturnOnFirstClean: fastReturnOnFirstClean,
                    ct).ConfigureAwait(false);
                return refilled.FoundClean
                    ? GeminiWatchdogOutcome.RefilledPool
                    : refilled.AllNetworkErrors
                        ? GeminiWatchdogOutcome.TransientNetworkError
                        : GeminiWatchdogOutcome.NoCleanNodesFound;
            }

            // Lightweight health check against the currently active tunnel node.
            GeminiProbeResult probe = await prober.ProbeApiAsync(currentActiveNode, ct).ConfigureAwait(false);
            DateTimeOffset checkedAt = DateTimeOffset.UtcNow;

            if (probe.Verdict == GeminiProbeVerdict.NetworkError)
            {
                lock (_stateLock)
                {
                    _consecutiveNetworkErrors++;
                    _lastCheckedAt = checkedAt;
                }

                // Immediately do one confirmatory retry within the same tick instead of waiting another 3 minutes.
                if (WatchdogRetryDelay > TimeSpan.Zero)
                {
                    await Task.Delay(WatchdogRetryDelay, ct).ConfigureAwait(false);
                }

                probe = await prober.ProbeApiAsync(currentActiveNode, ct).ConfigureAwait(false);
                checkedAt = DateTimeOffset.UtcNow;

                if (probe.Verdict == GeminiProbeVerdict.NetworkError)
                {
                    // Second consecutive NetworkError: immediate failover (short network cooldown, separate from 30-min geo-block).
                    if (await NextReserve(currentActiveNode).ConfigureAwait(false) is { } reserveAfterNetErr)
                    {
                        RecordFailedNode(currentActiveNode, checkedAt);
                        await applyNodeAsync(reserveAfterNetErr!, ct).ConfigureAwait(false);
                        DateTimeOffset switchedAt = DateTimeOffset.UtcNow;
                        int? reserveLatency = measureDelayAsync is not null
                            ? await SafeMeasureDelayAsync(measureDelayAsync, reserveAfterNetErr!, ct).ConfigureAwait(false)
                            : null;
                        int? displayLatency = reserveLatency is > 0
                            ? reserveLatency
                            : ResolveDisplayLatencyMs(reserveAfterNetErr!, nodes);
                        lock (_stateLock)
                        {
                            _activeNode = reserveAfterNetErr;
                            _activeNodePingMs = displayLatency;
                            if (displayLatency.HasValue)
                            {
                                _nodeLatenciesMs[reserveAfterNetErr!] = displayLatency.Value;
                            }
                            _status = "ready";
                            _consecutiveNetworkErrors = 0;
                            _lastCheckedAt = switchedAt;
                            _lastSwitchedAt = switchedAt;
                            _lastError = null;
                        }

                        onProgress?.Invoke();
                        return GeminiWatchdogOutcome.FailedOverFromReserve;
                    }

                    // No reserve available: recalibrate excluding currentActiveNode without poisoning cooldowns yet.
                    CalibrationRunResult recal = await CalibrateInternalAsync(
                        nodes,
                        prober,
                        applyNodeAsync,
                        hotspotLteMode,
                        onProgress,
                        confirmFirstCandidateOnWeb,
                        targetCleanPoolSize,
                        maxCandidates,
                        clearBlockedHistory: false,
                        extraExcludeNode: currentActiveNode,
                        preserveStateOnTotalNetworkOutage: true,
                        fastReturnOnFirstClean: fastReturnOnFirstClean,
                        ct).ConfigureAwait(false);

                    if (recal.FoundClean)
                    {
                        RecordFailedNode(currentActiveNode, DateTimeOffset.UtcNow);
                        return GeminiWatchdogOutcome.RefilledPool;
                    }

                    if (recal.AllNetworkErrors)
                    {
                        // Total local internet outage: do NOT poison cooldown caches and do NOT erase active node.
                        lock (_stateLock)
                        {
                            _lastCheckedAt = DateTimeOffset.UtcNow;
                        }

                        onProgress?.Invoke();
                        return GeminiWatchdogOutcome.TransientNetworkError;
                    }

                    RecordFailedNode(currentActiveNode, DateTimeOffset.UtcNow);
                    return GeminiWatchdogOutcome.NoCleanNodesFound;
                }
            }

            if (probe.Verdict == GeminiProbeVerdict.Inconclusive)
            {
                lock (_stateLock) _lastCheckedAt = checkedAt;
                return GeminiWatchdogOutcome.TransientNetworkError;
            }

            if (probe.Verdict == GeminiProbeVerdict.Clean)
            {
                int? liveDelayMs = measureDelayAsync is not null
                    ? await SafeMeasureDelayAsync(measureDelayAsync, currentActiveNode, ct).ConfigureAwait(false)
                    : null;

                int? latency = liveDelayMs is > 0
                    ? liveDelayMs.Value
                    : ResolveDisplayLatencyMs(currentActiveNode, nodes, probe.ElapsedMs);

                bool isLagging = (liveDelayMs is > WatchdogMaxHealthyDelayMs) ||
                                 (probe.ElapsedMs is > WatchdogMaxHealthyProbeMs);

                if (isLagging && HasAvailableReserve(availableNames, excludeNode: currentActiveNode))
                {
                    if (WatchdogRetryDelay > TimeSpan.Zero)
                    {
                        await Task.Delay(WatchdogRetryDelay, ct).ConfigureAwait(false);
                    }

                    bool confirmedLag = false;
                    int? confirmedDelayMs = liveDelayMs;
                    int? confirmedProbeMs = probe.ElapsedMs;

                    if (measureDelayAsync is not null)
                    {
                        int? recheckDelay = await SafeMeasureDelayAsync(measureDelayAsync, currentActiveNode, ct)
                            .ConfigureAwait(false);
                        if (recheckDelay is > 0)
                        {
                            confirmedDelayMs = recheckDelay;
                            latency = recheckDelay;
                            confirmedLag = recheckDelay.Value > WatchdogMaxHealthyDelayMs;
                        }
                        else
                        {
                            confirmedLag = probe.ElapsedMs is > WatchdogMaxHealthyProbeMs;
                        }
                    }
                    else
                    {
                        GeminiProbeResult recheckProbe = await prober.ProbeApiAsync(currentActiveNode, ct)
                            .ConfigureAwait(false);
                        if (recheckProbe.Verdict == GeminiProbeVerdict.Clean)
                        {
                            confirmedProbeMs = recheckProbe.ElapsedMs;
                            confirmedLag = recheckProbe.ElapsedMs is > WatchdogMaxHealthyProbeMs;
                        }
                    }

                    if (confirmedLag)
                    {
                        int currentMetricMs = confirmedDelayMs is > 0
                            ? confirmedDelayMs.Value
                            : (confirmedProbeMs ?? latency ?? int.MaxValue);

                        (string? fasterReserve, int? fasterLatencyMs) = await TrySelectFasterReserveAsync(
                            availableNames,
                            currentActiveNode,
                            currentMetricMs,
                            usingLiveDelay: confirmedDelayMs is > 0,
                            nodes,
                            measureDelayAsync,
                            ct).ConfigureAwait(false);

                        if (!string.IsNullOrWhiteSpace(fasterReserve))
                        {
                            await applyNodeAsync(fasterReserve, ct).ConfigureAwait(false);
                            DateTimeOffset switchedAt = DateTimeOffset.UtcNow;
                            int? newDisplayLatency = fasterLatencyMs is > 0
                                ? fasterLatencyMs
                                : ResolveDisplayLatencyMs(fasterReserve, nodes);
                            lock (_stateLock)
                            {
                                _activeNode = fasterReserve;
                                _activeNodePingMs = newDisplayLatency;
                                if (newDisplayLatency.HasValue)
                                {
                                    _nodeLatenciesMs[fasterReserve] = newDisplayLatency.Value;
                                }
                                _status = "ready";
                                _consecutiveNetworkErrors = 0;
                                _lastCheckedAt = switchedAt;
                                _lastSwitchedAt = switchedAt;
                                _lastError = null;
                            }

                            onProgress?.Invoke();
                            return GeminiWatchdogOutcome.FailedOverFromReserve;
                        }
                    }
                }

                lock (_stateLock)
                {
                    _activeNode = currentActiveNode;
                    _activeNodePingMs = latency;
                    if (latency.HasValue)
                    {
                        _nodeLatenciesMs[currentActiveNode] = latency.Value;
                    }
                    _status = "ready";
                    _consecutiveNetworkErrors = 0;
                    _lastCheckedAt = checkedAt;
                    _lastError = null;
                }

                onProgress?.Invoke();
                return GeminiWatchdogOutcome.Healthy;
            }

            // A previously clean reserve may have become blocked since calibration.
            RecordBlockedNode(currentActiveNode, checkedAt);

            if (await NextReserve(currentActiveNode).ConfigureAwait(false) is { } nextReserve)
            {
                await applyNodeAsync(nextReserve!, ct).ConfigureAwait(false);
                DateTimeOffset switchedAt = DateTimeOffset.UtcNow;
                int? latency = ResolveDisplayLatencyMs(nextReserve!, nodes);
                lock (_stateLock)
                {
                    _activeNode = nextReserve;
                    _activeNodePingMs = latency;
                    _status = "ready";
                    _consecutiveNetworkErrors = 0;
                    _lastCheckedAt = switchedAt;
                    _lastSwitchedAt = switchedAt;
                    _lastError = null;
                }

                onProgress?.Invoke();
                return GeminiWatchdogOutcome.FailedOverFromReserve;
            }

            // Hot reserve exhausted: recalibrate and refill the pool.
            CalibrationRunResult ok = await CalibrateInternalAsync(
                nodes,
                prober,
                applyNodeAsync,
                hotspotLteMode,
                onProgress,
                confirmFirstCandidateOnWeb,
                targetCleanPoolSize,
                maxCandidates,
                clearBlockedHistory: false,
                extraExcludeNode: null,
                preserveStateOnTotalNetworkOutage: false,
                fastReturnOnFirstClean: fastReturnOnFirstClean,
                ct).ConfigureAwait(false);
            return ok.FoundClean ? GeminiWatchdogOutcome.RefilledPool : GeminiWatchdogOutcome.NoCleanNodesFound;
        }
        finally
        {
            _calibrationLock.Release();
        }
    }

    private sealed record CalibrationRunResult(bool FoundClean, bool AllNetworkErrors);

    private async Task<CalibrationRunResult> CalibrateInternalAsync(
        IReadOnlyList<ServerNode> nodes,
        IGeminiNodeProber prober,
        Func<string, CancellationToken, Task> applyNodeAsync,
        bool hotspotLteMode,
        Action? onProgress,
        bool confirmFirstCandidateOnWeb,
        int targetCleanPoolSize,
        int maxCandidates,
        bool clearBlockedHistory,
        string? extraExcludeNode,
        bool preserveStateOnTotalNetworkOutage,
        bool fastReturnOnFirstClean,
        CancellationToken ct)
    {
        int clampedPoolTarget = Math.Clamp(targetCleanPoolSize, 1, 8);
        int clampedMaxCandidates = Math.Max(1, maxCandidates);

        HashSet<string>? excludeNodes = null;
        lock (_stateLock)
        {
            PruneExpiredCooldownsLocked(DateTimeOffset.UtcNow);
            if (clearBlockedHistory)
            {
                _recentlyBlocked.Clear();
                _recentlyFailed.Clear();
            }
            else if (_recentlyBlocked.Count > 0 || _recentlyFailed.Count > 0)
            {
                excludeNodes = new HashSet<string>(_recentlyBlocked.Keys, StringComparer.Ordinal);
                foreach (string failedKey in _recentlyFailed.Keys)
                {
                    excludeNodes.Add(failedKey);
                }
            }
        }

        if (!string.IsNullOrWhiteSpace(extraExcludeNode))
        {
            excludeNodes ??= new HashSet<string>(StringComparer.Ordinal);
            excludeNodes.Add(extraExcludeNode);
        }

        List<ServerNode> allCandidates = SelectCandidates(nodes, hotspotLteMode, excludeNodes);
        List<ServerNode> candidates = [.. allCandidates.Take(clampedMaxCandidates)];

        if (candidates.Count == 0)
        {
            if (!preserveStateOnTotalNetworkOutage)
            {
                lock (_stateLock)
                {
                    _status = "error";
                    _probedCount = 0;
                    _totalCandidates = 0;
                    _reserveNodes.Clear();
                    _lastCheckedAt = DateTimeOffset.UtcNow;
                    _lastError = AppLocalization.T("gemini.noEligibleNodesDetailed");
                }

                onProgress?.Invoke();
            }

            return new CalibrationRunResult(FoundClean: false, AllNetworkErrors: false);
        }

        string previousStatus;
        lock (_stateLock)
        {
            previousStatus = _status;
            _status = "calibrating";
            _probedCount = 0;
            _totalCandidates = candidates.Count;
            _lastError = null;
        }

        onProgress?.Invoke();

        List<CleanCandidateEntry> cleanPool = [];
        HashSet<string> cleanNames = new(StringComparer.Ordinal);
        object poolLock = new();
        bool webConfirmedAny = false;
        int probed = 0;
        int networkErrors = 0;
        int concurrency = Math.Clamp(prober.MaxConcurrency, 1, MihomoConfigGenerator.DefaultProbeSlotCount);

        try
        {
            for (int offset = 0; offset < candidates.Count; offset += concurrency)
            {
                ct.ThrowIfCancellationRequested();

                List<ServerNode> wave = [.. candidates.Skip(offset).Take(concurrency)];
                using CancellationTokenSource waveCts = CancellationTokenSource.CreateLinkedTokenSource(ct);

                async Task ProbeOneAsync(ServerNode candidate)
                {
                    if (waveCts.IsCancellationRequested)
                    {
                        return;
                    }

                    Stopwatch probeSw = Stopwatch.StartNew();
                    GeminiProbeResult apiResult;
                    try
                    {
                        apiResult = await prober.ProbeApiAsync(candidate.Name, waveCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        return;
                    }

                    probeSw.Stop();
                    int elapsedMs = apiResult.ElapsedMs is > 0
                        ? apiResult.ElapsedMs.Value
                        : Math.Max(1, (int)probeSw.ElapsedMilliseconds);
                    int currentProbed = Interlocked.Increment(ref probed);

                    if (apiResult.Verdict is GeminiProbeVerdict.NetworkError or GeminiProbeVerdict.Inconclusive)
                    {
                        Interlocked.Increment(ref networkErrors);
                    }
                    else if (apiResult.Verdict == GeminiProbeVerdict.GeoBlocked)
                    {
                        RecordBlockedNode(candidate.Name, DateTimeOffset.UtcNow);
                    }
                    else if (apiResult.Verdict == GeminiProbeVerdict.Clean)
                    {
                        bool shouldConfirmWeb = false;
                        bool addedName = false;
                        lock (poolLock)
                        {
                            if (cleanNames.Add(candidate.Name))
                            {
                                addedName = true;
                                if (confirmFirstCandidateOnWeb && !webConfirmedAny)
                                {
                                    shouldConfirmWeb = true;
                                }
                            }
                        }

                        if (addedName)
                        {
                            bool webRejected = false;
                            if (shouldConfirmWeb)
                            {
                                GeminiProbeVerdict webVerdict = await prober.ProbeWebAsync(candidate.Name, waveCts.Token)
                                    .ConfigureAwait(false);
                                if (webVerdict == GeminiProbeVerdict.GeoBlocked)
                                {
                                    webRejected = true;
                                    lock (poolLock)
                                    {
                                        cleanNames.Remove(candidate.Name);
                                    }

                                    RecordBlockedNode(candidate.Name, DateTimeOffset.UtcNow);
                                }
                                else
                                {
                                    lock (poolLock)
                                    {
                                        webConfirmedAny = true;
                                    }
                                }
                            }

                            if (!webRejected)
                            {
                                int scoreMs = ComputeSpeedScoreMs(candidate.PingMs, elapsedMs);
                                int displayLatencyMs = candidate.PingMs is > 0 ? candidate.PingMs.Value : elapsedMs;
                                CleanCandidateEntry entry = new(
                                    candidate.Name,
                                    candidate.PingMs,
                                    elapsedMs,
                                    scoreMs,
                                    displayLatencyMs);

                                List<CleanCandidateEntry> rankedSoFar;
                                bool shouldCancelWave = false;
                                lock (poolLock)
                                {
                                    cleanPool.Add(entry);
                                    rankedSoFar = RankCleanPool(cleanPool);
                                    if (fastReturnOnFirstClean && displayLatencyMs < FastCleanPingThresholdMs)
                                    {
                                        shouldCancelWave = true;
                                    }
                                    else if (!fastReturnOnFirstClean && cleanPool.Count >= clampedPoolTarget)
                                    {
                                        shouldCancelWave = true;
                                    }
                                }

                                lock (_stateLock)
                                {
                                    _nodeLatenciesMs[candidate.Name] = displayLatencyMs;
                                    _reserveNodes.Clear();
                                    foreach (CleanCandidateEntry reserveEntry in rankedSoFar.Skip(1))
                                    {
                                        _reserveNodes.Add(reserveEntry.Name);
                                    }
                                    _probedCount = currentProbed;
                                }

                                onProgress?.Invoke();

                                if (shouldCancelWave)
                                {
                                    BackgroundChecks.Cancel(waveCts);
                                }

                                return;
                            }
                        }
                    }

                    lock (_stateLock)
                    {
                        _probedCount = currentProbed;
                    }

                    onProgress?.Invoke();
                }

                if (wave.Count == 1)
                {
                    await ProbeOneAsync(wave[0]).ConfigureAwait(false);
                }
                else
                {
                    Task[] waveTasks = [.. wave.Select(ProbeOneAsync)];
                    try
                    {
                        await Task.WhenAll(waveTasks).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        // Wave cancelled early after finding a fast clean node or reaching target pool size.
                    }
                }

                int cleanCount;
                lock (poolLock)
                {
                    cleanCount = cleanPool.Count;
                }

                if (fastReturnOnFirstClean && cleanCount > 0)
                {
                    break;
                }

                if (!fastReturnOnFirstClean && cleanCount >= clampedPoolTarget)
                {
                    break;
                }
            }

            DateTimeOffset finishedAt = DateTimeOffset.UtcNow;
            if (cleanPool.Count > 0)
            {
                List<CleanCandidateEntry> ranked = RankCleanPool(cleanPool);
                CleanCandidateEntry fastest = ranked[0];
                List<string> orderedReserve = [.. ranked.Skip(1).Select(e => e.Name)];

                await applyNodeAsync(fastest.Name, ct).ConfigureAwait(false);

                lock (_stateLock)
                {
                    _status = "ready";
                    _activeNode = fastest.Name;
                    _activeNodePingMs = fastest.DisplayLatencyMs;
                    _reserveNodes.Clear();
                    _reserveNodes.AddRange(orderedReserve);
                    _probedCount = probed;
                    _consecutiveNetworkErrors = 0;
                    _lastCheckedAt = finishedAt;
                    _lastSwitchedAt = finishedAt;
                    _lastError = null;
                }

                onProgress?.Invoke();
                return new CalibrationRunResult(FoundClean: true, AllNetworkErrors: false);
            }

            bool allNetworkErrors = probed > 0 && networkErrors >= probed;
            if (allNetworkErrors && preserveStateOnTotalNetworkOutage)
            {
                lock (_stateLock)
                {
                    _status = _activeNode is not null ? "ready" : previousStatus;
                    _probedCount = probed;
                    _lastCheckedAt = finishedAt;
                }

                onProgress?.Invoke();
                return new CalibrationRunResult(FoundClean: false, AllNetworkErrors: true);
            }

            lock (_stateLock)
            {
                _status = "error";
                _reserveNodes.Clear();
                _probedCount = probed;
                _lastCheckedAt = finishedAt;
                _lastError = AppLocalization.F("gemini.noCleanNodes", probed);
            }

            onProgress?.Invoke();
            return new CalibrationRunResult(FoundClean: false, AllNetworkErrors: allNetworkErrors);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            lock (_stateLock)
            {
                _status = _activeNode is not null ? "ready" : "idle";
                _probedCount = probed;
            }

            onProgress?.Invoke();
            throw;
        }
        catch (Exception ex)
        {
            lock (_stateLock)
            {
                _status = "error";
                _probedCount = probed;
                _lastCheckedAt = DateTimeOffset.UtcNow;
                _lastError = MihomoConfigGenerator.SanitizeUiError(ex.Message);
            }

            onProgress?.Invoke();
            throw;
        }
    }

    private bool HasAvailableReserve(HashSet<string> availableNames, string? excludeNode)
    {
        lock (_stateLock)
        {
            foreach (string candidate in _reserveNodes)
            {
                if (!string.IsNullOrWhiteSpace(excludeNode) &&
                    string.Equals(candidate, excludeNode, StringComparison.Ordinal))
                {
                    continue;
                }

                if (availableNames.Contains(candidate))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private async Task<(string? NodeName, int? LatencyMs)> TrySelectFasterReserveAsync(
        HashSet<string> availableNames,
        string currentActiveNode,
        int currentMetricMs,
        bool usingLiveDelay,
        IReadOnlyList<ServerNode> nodes,
        Func<string, CancellationToken, Task<int?>>? measureDelayAsync,
        CancellationToken ct)
    {
        List<string> reserveSnapshot;
        lock (_stateLock)
        {
            reserveSnapshot =
            [
                .. _reserveNodes.Where(n =>
                    !string.Equals(n, currentActiveNode, StringComparison.Ordinal) &&
                    availableNames.Contains(n))
            ];
        }

        foreach (string candidate in reserveSnapshot)
        {
            int? candidateMs = measureDelayAsync is not null
                ? await SafeMeasureDelayAsync(measureDelayAsync, candidate, ct).ConfigureAwait(false)
                : ResolveDisplayLatencyMs(candidate, nodes);

            if (candidateMs is not > 0)
            {
                continue;
            }

            bool isFaster = usingLiveDelay
                ? candidateMs.Value < currentMetricMs && candidateMs.Value <= WatchdogMaxHealthyDelayMs
                : candidateMs.Value < currentMetricMs;

            if (isFaster)
            {
                lock (_stateLock)
                {
                    _reserveNodes.RemoveAll(n => string.Equals(n, candidate, StringComparison.Ordinal));
                }

                return (candidate, candidateMs);
            }
        }

        return (null, null);
    }

    private static async Task<int?> SafeMeasureDelayAsync(
        Func<string, CancellationToken, Task<int?>> measureDelayAsync,
        string nodeName,
        CancellationToken ct)
    {
        try
        {
            int? delay = await measureDelayAsync(nodeName, ct).ConfigureAwait(false);
            return delay is > 0 ? delay : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private void SortReserveNodesLocked(IReadOnlyList<ServerNode> nodes)
    {
        Dictionary<string, int?> nodePings = new(StringComparer.Ordinal);
        foreach (ServerNode n in nodes)
        {
            nodePings.TryAdd(n.Name, n.PingMs);
        }

        _reserveNodes.Sort((a, b) =>
        {
            int latA = _nodeLatenciesMs.TryGetValue(a, out int ca) && ca > 0
                ? ca
                : (nodePings.TryGetValue(a, out int? pa) && pa is > 0 ? pa.Value : int.MaxValue);
            int latB = _nodeLatenciesMs.TryGetValue(b, out int cb) && cb > 0
                ? cb
                : (nodePings.TryGetValue(b, out int? pb) && pb is > 0 ? pb.Value : int.MaxValue);
            return latA.CompareTo(latB);
        });
    }

    private bool TryDequeueReserveNode(
        HashSet<string> availableNames,
        string? excludeNode,
        out string? nextNode)
    {
        lock (_stateLock)
        {
            while (_reserveNodes.Count > 0)
            {
                string candidate = _reserveNodes[0];
                _reserveNodes.RemoveAt(0);
                if (!string.IsNullOrWhiteSpace(excludeNode) &&
                    string.Equals(candidate, excludeNode, StringComparison.Ordinal))
                {
                    continue;
                }

                if (availableNames.Contains(candidate))
                {
                    nextNode = candidate;
                    return true;
                }
            }
        }

        nextNode = null;
        return false;
    }

    private void RecordBlockedNode(string nodeName, DateTimeOffset now)
    {
        lock (_stateLock)
        {
            _recentlyBlocked[nodeName] = now;
            _reserveNodes.RemoveAll(n => string.Equals(n, nodeName, StringComparison.Ordinal));
            PruneExpiredCooldownsLocked(now);
        }
    }

    private void RecordFailedNode(string nodeName, DateTimeOffset now)
    {
        lock (_stateLock)
        {
            _recentlyFailed[nodeName] = now;
            _reserveNodes.RemoveAll(n => string.Equals(n, nodeName, StringComparison.Ordinal));
            PruneExpiredCooldownsLocked(now);
        }
    }

    private void PruneExpiredCooldownsLocked(DateTimeOffset now)
    {
        PruneExpiredMap(_recentlyBlocked, BlockedNodeCooldown, now);
        PruneExpiredMap(_recentlyFailed, FailedNodeCooldown, now);
    }

    private static void PruneExpiredMap(
        Dictionary<string, DateTimeOffset> map,
        TimeSpan ttl,
        DateTimeOffset now)
    {
        List<string>? expired = null;
        foreach (KeyValuePair<string, DateTimeOffset> entry in map)
        {
            if (now - entry.Value >= ttl)
            {
                expired ??= [];
                expired.Add(entry.Key);
            }
        }

        if (expired is not null)
        {
            foreach (string key in expired)
            {
                map.Remove(key);
            }
        }
    }

    private static List<CleanCandidateEntry> RankCleanPool(List<CleanCandidateEntry> pool) =>
        [
            .. pool
                .OrderBy(e => e.ScoreMs)
                .ThenBy(e => e.KnownPingMs is > 0 ? e.KnownPingMs.Value : int.MaxValue)
                .ThenBy(e => e.ProbeElapsedMs)
        ];

    private int? ResolveDisplayLatencyMs(string nodeName, IReadOnlyList<ServerNode> nodes, int? measuredProbeMs = null)
    {
        ServerNode? node = nodes.FirstOrDefault(n => string.Equals(n.Name, nodeName, StringComparison.Ordinal));
        if (node?.PingMs is > 0)
        {
            return node.PingMs.Value;
        }

        if (measuredProbeMs is > 0)
        {
            return measuredProbeMs.Value;
        }

        lock (_stateLock)
        {
            return _nodeLatenciesMs.TryGetValue(nodeName, out int cached) && cached > 0
                ? cached
                : null;
        }
    }

    private sealed record CleanCandidateEntry(
        string Name,
        int? KnownPingMs,
        int ProbeElapsedMs,
        int ScoreMs,
        int DisplayLatencyMs);

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _calibrationLock.Dispose();
    }
}
