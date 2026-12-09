using System.Diagnostics;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public enum GeminiProbeVerdict
{
    Clean,
    GeoBlocked,
    NetworkError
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
    Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct);
    Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct);
}

/// <summary>
/// Probes individual subscription nodes for Google Gemini / Generative Language API geo-blocks
/// via Mihomo's isolated loopback HTTP listener bound to PROBE-SELECT, never touching MAIN-VPN
/// or active user tunnels.
/// </summary>
public sealed class MihomoGeminiNodeProber : IGeminiNodeProber, IDisposable
{
    public const int MaxApiBodyBytes = 512 * 1024;
    private const int MaxWebBodyBytes = 64 * 1024;
    private const string ChromeUserAgent =
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    private readonly MihomoApiClient _api;
    private readonly TimeSpan _probeTimeout;
    private readonly SemaphoreSlim _probeSelectLock = new(1, 1);
    private readonly HttpClient _apiHttp;
    private readonly HttpClient _webHttp;
    private bool _disposed;

    public MihomoGeminiNodeProber(
        MihomoApiClient api,
        int probePort,
        TimeSpan? probeTimeout = null)
    {
        _api = api ?? throw new ArgumentNullException(nameof(api));
        if (probePort is <= 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(probePort), "Probe port must be in 1..65535.");
        }

        _probeTimeout = probeTimeout is { TotalMilliseconds: >= 500 } t
            ? t
            : GeminiCalibrationService.DefaultProbeTimeout;

        WebProxy loopbackProxy = new($"http://127.0.0.1:{probePort}")
        {
            BypassProxyOnLocal = false
        };

        // PooledConnectionLifetime = TimeSpan.Zero ensures every probe opens a fresh HTTP CONNECT
        // tunnel through 127.0.0.1:<probePort> so Mihomo routes it via the newly selected PROBE-SELECT node.
        SocketsHttpHandler apiHandler = new()
        {
            UseProxy = true,
            Proxy = loopbackProxy,
            UseCookies = false,
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = _probeTimeout
        };
        _apiHttp = new HttpClient(apiHandler)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };

        SocketsHttpHandler webHandler = new()
        {
            UseProxy = true,
            Proxy = loopbackProxy,
            UseCookies = false,
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
            PooledConnectionLifetime = TimeSpan.Zero,
            ConnectTimeout = _probeTimeout
        };
        _webHttp = new HttpClient(webHandler)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };
    }

    public async Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (string.IsNullOrWhiteSpace(nodeName))
        {
            return new GeminiProbeResult(GeminiProbeVerdict.NetworkError, Detail: "Empty node name.");
        }

        await _probeSelectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(_probeTimeout);

            await _api.SelectProxyAsync(MihomoConfigGenerator.ProbeSelectGroupName, nodeName, timeoutCts.Token)
                .ConfigureAwait(false);

            using HttpRequestMessage req = new(HttpMethod.Get, GeminiCalibrationService.ApiProbeUrl);
            req.Headers.ConnectionClose = true;
            req.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8");
            req.Headers.TryAddWithoutValidation("Accept-Language", "en-US,en;q=0.9");
            req.Headers.TryAddWithoutValidation("User-Agent", ChromeUserAgent);

            Stopwatch sw = Stopwatch.StartNew();
            using HttpResponseMessage resp = await _apiHttp
                .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                .ConfigureAwait(false);

            string body = await ReadBoundedTextAsync(resp.Content, MaxApiBodyBytes, timeoutCts.Token)
                .ConfigureAwait(false);
            sw.Stop();
            int elapsedMs = Math.Max(1, (int)sw.ElapsedMilliseconds);

            GeminiProbeResult classified = GeminiCalibrationService.ClassifyGeminiApiResponse((int)resp.StatusCode, body);
            return classified with { ElapsedMs = elapsedMs };
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new GeminiProbeResult(GeminiProbeVerdict.NetworkError, Detail: "Probe timed out.");
        }
        catch (Exception ex)
        {
            return new GeminiProbeResult(GeminiProbeVerdict.NetworkError, Detail: ex.Message);
        }
        finally
        {
            _probeSelectLock.Release();
        }
    }

    public async Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (string.IsNullOrWhiteSpace(nodeName))
        {
            return GeminiProbeVerdict.NetworkError;
        }

        await _probeSelectLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(_probeTimeout);

            await _api.SelectProxyAsync(MihomoConfigGenerator.ProbeSelectGroupName, nodeName, timeoutCts.Token)
                .ConfigureAwait(false);

            using HttpRequestMessage req = new(HttpMethod.Get, GeminiCalibrationService.WebConfirmUrl);
            req.Headers.ConnectionClose = true;
            req.Headers.TryAddWithoutValidation("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8");
            req.Headers.TryAddWithoutValidation("Accept-Language", "en-US,en;q=0.9");
            req.Headers.TryAddWithoutValidation("User-Agent", ChromeUserAgent);

            using HttpResponseMessage resp = await _webHttp
                .SendAsync(req, HttpCompletionOption.ResponseHeadersRead, timeoutCts.Token)
                .ConfigureAwait(false);

            string? finalUrl = resp.RequestMessage?.RequestUri?.AbsoluteUri
                ?? resp.Headers.Location?.ToString();
            string body = await ReadBoundedTextAsync(resp.Content, MaxWebBodyBytes, timeoutCts.Token)
                .ConfigureAwait(false);

            return GeminiCalibrationService.ClassifyGeminiWebResponse((int)resp.StatusCode, finalUrl, body);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch
        {
            return GeminiProbeVerdict.NetworkError;
        }
        finally
        {
            _probeSelectLock.Release();
        }
    }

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
        _apiHttp.Dispose();
        _webHttp.Dispose();
        _probeSelectLock.Dispose();
    }
}

/// <summary>
/// Selects static non-RU candidate nodes, verifies Google Gemini / Generative Language API
/// availability without geo-blocking, maintains an in-memory hot reserve of 3-5 clean nodes,
/// and performs instant failover when the active tunnel node becomes geo-blocked.
/// </summary>
public sealed partial class GeminiCalibrationService : IDisposable
{
    public const string ApiProbeUrl = "https://www.google.com/";
    public const string WebConfirmUrl = "https://gemini.google.com/";
    public const int TargetCleanPoolSize = 5; // 1 active + up to 4 standby reserve nodes
    public const int MaxCandidatesPerRun = 60;
    public const int NodesPerCountryPerRound = 2;

    public static readonly TimeSpan DefaultProbeTimeout = TimeSpan.FromMilliseconds(3500);
    public static readonly TimeSpan DefaultWatchdogInterval = TimeSpan.FromMinutes(10);
    private static readonly TimeSpan BlockedNodeCooldown = TimeSpan.FromMinutes(30);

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
        "не поддерживается в вашей стране",
        "недоступен в вашей стране",
        "недоступно в вашей стране"
    ];

    private readonly SemaphoreSlim _calibrationLock = new(1, 1);
    private readonly object _stateLock = new();
    private readonly List<string> _reserveNodes = [];
    private readonly Dictionary<string, int> _nodeLatenciesMs = new(StringComparer.Ordinal);
    private readonly Dictionary<string, DateTimeOffset> _recentlyBlocked = new(StringComparer.Ordinal);

    private string _status = "idle";
    private string? _activeNode;
    private int? _activeNodePingMs;
    private int _probedCount;
    private int _totalCandidates;
    private DateTimeOffset? _lastCheckedAt;
    private DateTimeOffset? _lastSwitchedAt;
    private string? _lastError;
    private bool _disposed;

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
            _probedCount = 0;
            _totalCandidates = 0;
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

        string name = node.Name;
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

            firstCleanCountry ??= code;
        }

        return new GeminiProbeResult(GeminiProbeVerdict.Clean, statusCode, firstCleanCountry);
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
        CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(nodes);
        ArgumentNullException.ThrowIfNull(prober);
        ArgumentNullException.ThrowIfNull(applyNodeAsync);

        await _calibrationLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await CalibrateInternalAsync(
                nodes,
                prober,
                applyNodeAsync,
                hotspotLteMode,
                onProgress,
                confirmFirstCandidateOnWeb,
                targetCleanPoolSize,
                maxCandidates,
                clearBlockedHistory: true,
                ct).ConfigureAwait(false);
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
        CancellationToken ct = default)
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

            if (string.IsNullOrWhiteSpace(currentActiveNode) || !availableNames.Contains(currentActiveNode))
            {
                if (TryDequeueReserveNode(availableNames, excludeNode: null, out string? reserveCandidate))
                {
                    await applyNodeAsync(reserveCandidate!, ct).ConfigureAwait(false);
                    DateTimeOffset now = DateTimeOffset.UtcNow;
                    int? latency = ResolveDisplayLatencyMs(reserveCandidate!, nodes);
                    lock (_stateLock)
                    {
                        _activeNode = reserveCandidate;
                        _activeNodePingMs = latency;
                        _status = "ready";
                        _lastCheckedAt = now;
                        _lastSwitchedAt = now;
                        _lastError = null;
                    }

                    onProgress?.Invoke();
                    return GeminiWatchdogOutcome.FailedOverFromReserve;
                }

                bool refilled = await CalibrateInternalAsync(
                    nodes,
                    prober,
                    applyNodeAsync,
                    hotspotLteMode,
                    onProgress,
                    confirmFirstCandidateOnWeb,
                    targetCleanPoolSize,
                    maxCandidates,
                    clearBlockedHistory: false,
                    ct).ConfigureAwait(false);
                return refilled ? GeminiWatchdogOutcome.RefilledPool : GeminiWatchdogOutcome.NoCleanNodesFound;
            }

            // Single lightweight (~300 byte) health check against the currently active tunnel node.
            GeminiProbeResult probe = await prober.ProbeApiAsync(currentActiveNode, ct).ConfigureAwait(false);
            DateTimeOffset checkedAt = DateTimeOffset.UtcNow;

            if (probe.Verdict == GeminiProbeVerdict.Clean)
            {
                int? latency = ResolveDisplayLatencyMs(currentActiveNode, nodes, probe.ElapsedMs);
                lock (_stateLock)
                {
                    _activeNode = currentActiveNode;
                    _activeNodePingMs = latency;
                    if (latency.HasValue)
                    {
                        _nodeLatenciesMs[currentActiveNode] = latency.Value;
                    }
                    _status = "ready";
                    _lastCheckedAt = checkedAt;
                    _lastError = null;
                }

                onProgress?.Invoke();
                return GeminiWatchdogOutcome.Healthy;
            }

            if (probe.Verdict == GeminiProbeVerdict.NetworkError)
            {
                lock (_stateLock)
                {
                    _lastCheckedAt = checkedAt;
                }

                onProgress?.Invoke();
                return GeminiWatchdogOutcome.TransientNetworkError;
            }

            // ACCESS_DENIED / geo-blocked detected on current active node: instant failover to hot reserve.
            RecordBlockedNode(currentActiveNode, checkedAt);

            if (TryDequeueReserveNode(availableNames, excludeNode: currentActiveNode, out string? nextReserve))
            {
                await applyNodeAsync(nextReserve!, ct).ConfigureAwait(false);
                DateTimeOffset switchedAt = DateTimeOffset.UtcNow;
                int? latency = ResolveDisplayLatencyMs(nextReserve!, nodes);
                lock (_stateLock)
                {
                    _activeNode = nextReserve;
                    _activeNodePingMs = latency;
                    _status = "ready";
                    _lastCheckedAt = switchedAt;
                    _lastSwitchedAt = switchedAt;
                    _lastError = null;
                }

                onProgress?.Invoke();
                return GeminiWatchdogOutcome.FailedOverFromReserve;
            }

            // Hot reserve exhausted: recalibrate and refill the pool.
            bool ok = await CalibrateInternalAsync(
                nodes,
                prober,
                applyNodeAsync,
                hotspotLteMode,
                onProgress,
                confirmFirstCandidateOnWeb,
                targetCleanPoolSize,
                maxCandidates,
                clearBlockedHistory: false,
                ct).ConfigureAwait(false);
            return ok ? GeminiWatchdogOutcome.RefilledPool : GeminiWatchdogOutcome.NoCleanNodesFound;
        }
        finally
        {
            _calibrationLock.Release();
        }
    }

    private async Task<bool> CalibrateInternalAsync(
        IReadOnlyList<ServerNode> nodes,
        IGeminiNodeProber prober,
        Func<string, CancellationToken, Task> applyNodeAsync,
        bool hotspotLteMode,
        Action? onProgress,
        bool confirmFirstCandidateOnWeb,
        int targetCleanPoolSize,
        int maxCandidates,
        bool clearBlockedHistory,
        CancellationToken ct)
    {
        int clampedPoolTarget = Math.Clamp(targetCleanPoolSize, 1, 8);
        int clampedMaxCandidates = Math.Max(1, maxCandidates);

        HashSet<string>? excludeBlocked = null;
        lock (_stateLock)
        {
            PruneExpiredBlockedLocked(DateTimeOffset.UtcNow);
            if (clearBlockedHistory)
            {
                _recentlyBlocked.Clear();
            }
            else if (_recentlyBlocked.Count > 0)
            {
                excludeBlocked = new HashSet<string>(_recentlyBlocked.Keys, StringComparer.Ordinal);
            }
        }

        List<ServerNode> allCandidates = SelectCandidates(nodes, hotspotLteMode, excludeBlocked);
        List<ServerNode> candidates = [.. allCandidates.Take(clampedMaxCandidates)];

        if (candidates.Count == 0)
        {
            lock (_stateLock)
            {
                _status = "error";
                _probedCount = 0;
                _totalCandidates = 0;
                _reserveNodes.Clear();
                _lastCheckedAt = DateTimeOffset.UtcNow;
                _lastError = "В подписке нет подходящих статичных серверов (кроме RU, мостов и автовыбора).";
            }

            onProgress?.Invoke();
            return false;
        }

        lock (_stateLock)
        {
            _status = "calibrating";
            _probedCount = 0;
            _totalCandidates = candidates.Count;
            _lastError = null;
        }

        onProgress?.Invoke();

        List<CleanCandidateEntry> cleanPool = [];
        HashSet<string> cleanNames = new(StringComparer.Ordinal);
        bool webConfirmedAny = false;
        int probed = 0;

        try
        {
            foreach (ServerNode candidate in candidates)
            {
                ct.ThrowIfCancellationRequested();

                Stopwatch probeSw = Stopwatch.StartNew();
                GeminiProbeResult apiResult = await prober.ProbeApiAsync(candidate.Name, ct).ConfigureAwait(false);
                probeSw.Stop();
                int elapsedMs = apiResult.ElapsedMs is > 0
                    ? apiResult.ElapsedMs.Value
                    : Math.Max(1, (int)probeSw.ElapsedMilliseconds);
                probed++;

                if (apiResult.Verdict == GeminiProbeVerdict.GeoBlocked)
                {
                    RecordBlockedNode(candidate.Name, DateTimeOffset.UtcNow);
                }
                else if (apiResult.Verdict == GeminiProbeVerdict.Clean && cleanNames.Add(candidate.Name))
                {
                    bool webRejected = false;
                    if (confirmFirstCandidateOnWeb && !webConfirmedAny)
                    {
                        GeminiProbeVerdict webVerdict = await prober.ProbeWebAsync(candidate.Name, ct).ConfigureAwait(false);
                        if (webVerdict == GeminiProbeVerdict.GeoBlocked)
                        {
                            webRejected = true;
                            cleanNames.Remove(candidate.Name);
                            RecordBlockedNode(candidate.Name, DateTimeOffset.UtcNow);
                        }
                        else
                        {
                            webConfirmedAny = true;
                        }
                    }

                    if (!webRejected)
                    {
                        int scoreMs = ComputeSpeedScoreMs(candidate.PingMs, elapsedMs);
                        int displayLatencyMs = candidate.PingMs is > 0 ? candidate.PingMs.Value : elapsedMs;
                        cleanPool.Add(new CleanCandidateEntry(
                            candidate.Name,
                            candidate.PingMs,
                            elapsedMs,
                            scoreMs,
                            displayLatencyMs));

                        List<CleanCandidateEntry> rankedSoFar = RankCleanPool(cleanPool);
                        lock (_stateLock)
                        {
                            _nodeLatenciesMs[candidate.Name] = displayLatencyMs;
                            _reserveNodes.Clear();
                            foreach (CleanCandidateEntry reserveEntry in rankedSoFar.Skip(1))
                            {
                                _reserveNodes.Add(reserveEntry.Name);
                            }
                            _probedCount = probed;
                        }

                        onProgress?.Invoke();

                        if (cleanPool.Count >= clampedPoolTarget)
                        {
                            break;
                        }

                        continue;
                    }
                }

                lock (_stateLock)
                {
                    _probedCount = probed;
                }

                onProgress?.Invoke();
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
                    _lastCheckedAt = finishedAt;
                    _lastSwitchedAt = finishedAt;
                    _lastError = null;
                }

                onProgress?.Invoke();
                return true;
            }

            lock (_stateLock)
            {
                _status = "error";
                _reserveNodes.Clear();
                _probedCount = probed;
                _lastCheckedAt = finishedAt;
                _lastError = $"Чистые серверы для Google Gemini не найдены (проверено {probed} узлов).";
            }

            onProgress?.Invoke();
            return false;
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
                _lastError = ex.Message;
            }

            onProgress?.Invoke();
            throw;
        }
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
            PruneExpiredBlockedLocked(now);
        }
    }

    private void PruneExpiredBlockedLocked(DateTimeOffset now)
    {
        List<string>? expired = null;
        foreach (KeyValuePair<string, DateTimeOffset> entry in _recentlyBlocked)
        {
            if (now - entry.Value >= BlockedNodeCooldown)
            {
                expired ??= [];
                expired.Add(entry.Key);
            }
        }

        if (expired is not null)
        {
            foreach (string key in expired)
            {
                _recentlyBlocked.Remove(key);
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
