using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class RadarServiceHost
{
    public required Func<bool> IsPreviewMode { get; init; }
    public required Func<bool> IsPreviewSimulatedRunning { get; init; }
    public required Func<bool> IsCoreRunning { get; init; }
    public required Func<MihomoApiClient?> GetLiveApiClient { get; init; }
    public required Func<AppConfig> GetConfig { get; init; }
    public required Func<IReadOnlyList<ServerNode>> GetNodes { get; init; }
    public required Func<string?, string> HumanizeTargetName { get; init; }
    public required Action<IReadOnlyDictionary<string, int>> UpdateTunnelConnectionCounts { get; init; }
    public required Func<CancellationToken, Task> CollectTrafficTickAsync { get; init; }
    public required Func<bool> IsMainConfirmed { get; init; }
    public required Func<CancellationToken, Task<bool>> TryAcquireOpLockZeroAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Func<CancellationToken, Task<bool>> RefreshActiveNodeTickAsync { get; init; }
    public required Action EmitState { get; init; }
    public required Func<long?, long, long, long, long, object> BuildTelemetryPayload { get; init; }
}

/// <summary>
/// Aggregates live mihomo connections for the Flow Manager (Radar), computes speed/traffic telemetry deltas,
/// provides preview-mode items, and drives the 2-second live polling loop.
/// </summary>
internal sealed class RadarService : IDisposable
{
    internal static readonly TimeSpan DefaultActiveUiPollInterval = TimeSpan.FromSeconds(2);
    internal static readonly TimeSpan DefaultActiveNodeConfirmInterval = TimeSpan.FromSeconds(2);
    internal static readonly TimeSpan DefaultActiveNodeUiInterval = TimeSpan.FromSeconds(10);
    internal static readonly TimeSpan DefaultHiddenBackgroundInterval = TimeSpan.FromSeconds(60);

    private readonly RadarServiceHost _host;
    private readonly object _radarLock = new();
    private readonly object _pollingLock = new();

    private DateTimeOffset _lastRadarSampleAt = DateTimeOffset.MinValue;
    private long _prevTotalUpload;
    private long _prevTotalDownload;
    private Dictionary<string, long> _prevItemDownloadBytes = new(StringComparer.Ordinal);
    private bool _hasTrafficSample;

    private long _totalUploadBytes;
    private long _totalDownloadBytes;
    private long _uploadSpeedBps;
    private long _downloadSpeedBps;

    private CancellationTokenSource? _radarPollingCts;
    private SemaphoreSlim? _wakeSignal;
    private Task? _radarPollingTask;
    private volatile bool _uiStreamingActive = true;
    private volatile bool _routeRefreshRequested;
    private long _backgroundLoopWakeCount;
    private volatile bool _disposed;

    public RadarService(RadarServiceHost host)
    {
        _host = host;
    }

    internal TimeSpan ActiveUiPollInterval { get; set; } = DefaultActiveUiPollInterval;
    internal TimeSpan ActiveNodeConfirmInterval { get; set; } = DefaultActiveNodeConfirmInterval;
    internal TimeSpan ActiveNodeUiInterval { get; set; } = DefaultActiveNodeUiInterval;
    internal TimeSpan HiddenBackgroundInterval { get; set; } = DefaultHiddenBackgroundInterval;
    internal long BackgroundLoopWakeCountForTests => Interlocked.Read(ref _backgroundLoopWakeCount);

    public event Action<List<RadarItem>>? RadarUpdated;
    public event Action<object>? TelemetryUpdated;

    public bool IsUiStreamingActive => _uiStreamingActive;

    public void SetUiStreamingActive(bool active)
    {
        bool previous = _uiStreamingActive;
        _uiStreamingActive = active;
        if (active && !previous)
        {
            TrySignalWake();
        }
    }

    public void NotifyRouteChanged()
    {
        _routeRefreshRequested = true;
        TrySignalWake();
    }

    private void TrySignalWake()
    {
        SemaphoreSlim? signal = _wakeSignal;
        if (signal is null)
        {
            return;
        }

        try
        {
            if (signal.CurrentCount == 0)
            {
                signal.Release();
            }
        }
        catch (ObjectDisposedException)
        {
            // Polling already stopped.
        }
        catch (SemaphoreFullException)
        {
            // Wakeup already queued.
        }
    }

    public long TotalUploadBytes => _totalUploadBytes;
    public long TotalDownloadBytes => _totalDownloadBytes;
    public long UploadSpeedBps => _uploadSpeedBps;
    public long DownloadSpeedBps => _downloadSpeedBps;

    public void ResetSpeeds()
    {
        _uploadSpeedBps = 0;
        _downloadSpeedBps = 0;
    }

    public async Task<List<RadarItem>> GetRadarAsync(CancellationToken ct = default)
    {
        if (_host.IsPreviewMode())
        {
            if (!_host.IsPreviewSimulatedRunning())
            {
                return [];
            }

            return BuildPreviewRadarItems();
        }

        MihomoApiClient? api = _host.GetLiveApiClient();
        if (api is null || !_host.IsCoreRunning())
        {
            return [];
        }

        MihomoConnectionsSnapshot snap = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
        return AggregateConnections(snap, DateTimeOffset.UtcNow);
    }

    internal List<RadarItem> AggregateConnections(MihomoConnectionsSnapshot snap, DateTimeOffset now)
    {
        var displayNames = _host.GetNodes().ToDictionary(n => n.Name, n => n.DisplayName, StringComparer.Ordinal);
        Dictionary<string, RadarAggregate> grouped = new(StringComparer.Ordinal);
        Dictionary<string, int> tunnelConnectionCounts = new(StringComparer.Ordinal);

        foreach (MihomoConnectionItem conn in snap.Connections ?? [])
        {
            if (conn.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup))
            {
                continue;
            }

            string procName = MihomoConfigGenerator.NormalizeProcessName(conn.Metadata.Process);
            string procPath = conn.Metadata.ProcessPath ?? string.Empty;
            if (string.IsNullOrWhiteSpace(procName) && !string.IsNullOrWhiteSpace(procPath))
            {
                procName = Path.GetFileName(procPath);
            }

            string host = !string.IsNullOrWhiteSpace(conn.Metadata.Host)
                ? conn.Metadata.Host.Trim()
                : conn.Metadata.DestinationIP.Trim();

            // The raw chain distinguishes equal display names across subscriptions.
            // Hash the unambiguous tuple so internal node IDs never enter the UI key.
            var meta = conn.Metadata;
            string key = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new object[]
                {
                    procName, procPath, host, meta.DestinationIP, meta.Network, meta.DestinationPort,
                    meta.DnsMode, conn.Rule, conn.RulePayload, conn.Chains
                })));
            string chain = conn.Chains.Count > 0 ? string.Join(" -> ", conn.Chains.AsEnumerable().Reverse()
                .Select(hop => displayNames.GetValueOrDefault(hop, hop))) : "";
            string matchedTunnelId = ResolveMatchedTunnelId(conn.Chains);

            if (!string.IsNullOrEmpty(matchedTunnelId))
            {
                tunnelConnectionCounts[matchedTunnelId] = tunnelConnectionCounts.GetValueOrDefault(matchedTunnelId) + 1;
            }

            if (!grouped.TryGetValue(key, out RadarAggregate? agg))
            {
                agg = new RadarAggregate
                {
                    Key = key,
                    Network = meta.Network,
                    DestinationPort = meta.DestinationPort,
                    DnsMode = meta.DnsMode,
                    ProcessName = procName,
                    ProcessPath = procPath,
                    Host = host,
                    DestinationIp = conn.Metadata.DestinationIP,
                    CurrentChain = chain,
                    MatchedRule = string.IsNullOrWhiteSpace(conn.RulePayload) ? conn.Rule : $"{conn.Rule}:{conn.RulePayload}",
                    MatchedTunnelId = matchedTunnelId
                };
                grouped[key] = agg;
            }

            agg.UploadBytes += conn.Upload;
            agg.DownloadBytes += conn.Download;
            agg.ConnectionCount++;
        }

        List<RadarItem> items = new(grouped.Count);
        lock (_radarLock)
        {
            double elapsedSec = _lastRadarSampleAt == DateTimeOffset.MinValue
                ? 0
                : Math.Max(0.2, (now - _lastRadarSampleAt).TotalSeconds);

            _hasTrafficSample = elapsedSec > 0 && elapsedSec < 6 && snap.UploadTotal >= _prevTotalUpload && snap.DownloadTotal >= _prevTotalDownload;
            if (_hasTrafficSample)
            {
                _uploadSpeedBps = Math.Max(0, (long)((snap.UploadTotal - _prevTotalUpload) / elapsedSec));
                _downloadSpeedBps = Math.Max(0, (long)((snap.DownloadTotal - _prevTotalDownload) / elapsedSec));
            }

            _totalUploadBytes = snap.UploadTotal;
            _totalDownloadBytes = snap.DownloadTotal;
            _prevTotalUpload = snap.UploadTotal;
            _prevTotalDownload = snap.DownloadTotal;
            _lastRadarSampleAt = now;

            Dictionary<string, long> nextDownloadMap = new(StringComparer.Ordinal);
            foreach (RadarAggregate agg in grouped.Values)
            {
                nextDownloadMap[agg.Key] = agg.DownloadBytes;
                long speed = 0;
                if (elapsedSec > 0 && _prevItemDownloadBytes.TryGetValue(agg.Key, out long prevDl) && agg.DownloadBytes >= prevDl)
                {
                    speed = (long)((agg.DownloadBytes - prevDl) / elapsedSec);
                }

                items.Add(new RadarItem
                {
                    Key = agg.Key,
                    Network = agg.Network,
                    DestinationPort = agg.DestinationPort,
                    DnsMode = agg.DnsMode,
                    ProcessName = agg.ProcessName,
                    ProcessPath = agg.ProcessPath,
                    IconBase64 = RunningAppsScanner.TryGetIconBase64(agg.ProcessPath),
                    Host = agg.Host,
                    DestinationIp = agg.DestinationIp,
                    CurrentChain = agg.CurrentChain,
                    MatchedRule = agg.MatchedRule,
                    MatchedTunnelId = agg.MatchedTunnelId,
                    UploadBytes = agg.UploadBytes,
                    DownloadBytes = agg.DownloadBytes,
                    DownloadSpeedBps = speed,
                    ConnectionCount = agg.ConnectionCount
                });
            }

            _prevItemDownloadBytes = nextDownloadMap;
        }

        _host.UpdateTunnelConnectionCounts(tunnelConnectionCounts);

        return
        [
            .. items
                .OrderByDescending(i => i.DownloadSpeedBps)
                .ThenByDescending(i => i.DownloadBytes + i.UploadBytes)
        ];
    }

    public void StartPolling()
    {
        StopPolling();
        if (_disposed)
        {
            return;
        }

        lock (_radarLock)
        {
            _lastRadarSampleAt = DateTimeOffset.MinValue;
            _hasTrafficSample = false;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        SemaphoreSlim wakeSignal = new(0, 1);

        lock (_pollingLock)
        {
            if (_disposed)
            {
                cts.Dispose();
                wakeSignal.Dispose();
                return;
            }

            _radarPollingCts = cts;
            _wakeSignal = wakeSignal;
            _radarPollingTask = Task.Run(async () =>
            {
                long startMs = Environment.TickCount64;
                long hiddenMs = Math.Max(50, (long)HiddenBackgroundInterval.TotalMilliseconds);
                long uiMs = Math.Max(50, (long)ActiveUiPollInterval.TotalMilliseconds);
                long confirmMs = Math.Max(50, (long)ActiveNodeConfirmInterval.TotalMilliseconds);
                long uiNodeMs = Math.Max(50, (long)ActiveNodeUiInterval.TotalMilliseconds);

                long nextUiTickMs = startMs + uiMs;
                long nextTrafficMs = startMs + (_uiStreamingActive ? uiMs : hiddenMs);
                long nextActiveNodeMs = startMs + (_host.IsMainConfirmed()
                    ? (_uiStreamingActive ? uiNodeMs : hiddenMs)
                    : confirmMs);

                try
                {
                    while (!token.IsCancellationRequested)
                    {
                        long nowBeforeWait = Environment.TickCount64;
                        bool uiActiveBeforeWait = _uiStreamingActive;
                        bool confirmedBeforeWait = _host.IsMainConfirmed();

                        long nextDeadlineMs;
                        if (uiActiveBeforeWait)
                        {
                            nextDeadlineMs = Math.Min(nextUiTickMs, Math.Min(nextTrafficMs, nextActiveNodeMs));
                        }
                        else
                        {
                            // In background/deep tray: sleep until the single coalesced background tick
                            // (or short confirm interval only while exit node is still unconfirmed).
                            long effectiveNodeDeadline = confirmedBeforeWait
                                ? nextActiveNodeMs
                                : Math.Min(nextActiveNodeMs, nowBeforeWait + confirmMs);
                            nextDeadlineMs = Math.Min(nextTrafficMs, effectiveNodeDeadline);
                        }

                        long waitMs = Math.Max(1, nextDeadlineMs - nowBeforeWait);
                        bool wokenBySignal = await wakeSignal.WaitAsync(TimeSpan.FromMilliseconds(waitMs), token).ConfigureAwait(false);
                        if (token.IsCancellationRequested || !_host.IsCoreRunning())
                        {
                            break;
                        }

                        Interlocked.Increment(ref _backgroundLoopWakeCount);

                        try
                        {
                            long nowMs = Environment.TickCount64;
                            bool uiActive = _uiStreamingActive;
                            bool routeChanged = _routeRefreshRequested;
                            _routeRefreshRequested = false;

                            hiddenMs = Math.Max(50, (long)HiddenBackgroundInterval.TotalMilliseconds);
                            uiMs = Math.Max(50, (long)ActiveUiPollInterval.TotalMilliseconds);
                            confirmMs = Math.Max(50, (long)ActiveNodeConfirmInterval.TotalMilliseconds);
                            uiNodeMs = Math.Max(50, (long)ActiveNodeUiInterval.TotalMilliseconds);

                            bool trafficDue = uiActive || nowMs >= nextTrafficMs || wokenBySignal;
                            if (trafficDue)
                            {
                                await _host.CollectTrafficTickAsync(token).ConfigureAwait(false);
                                nextTrafficMs = nowMs + (uiActive ? uiMs : hiddenMs);
                            }

                            if (uiActive)
                            {
                                List<RadarItem> items = await GetRadarAsync(token).ConfigureAwait(false);
                                if (_uiStreamingActive)
                                {
                                    RadarUpdated?.Invoke(items);
                                }
                                nextUiTickMs = nowMs + uiMs;
                            }

                            bool mainConfirmed = _host.IsMainConfirmed();
                            bool activeNodeDue = !mainConfirmed || routeChanged || nowMs >= nextActiveNodeMs;
                            if (activeNodeDue && await _host.TryAcquireOpLockZeroAsync(token).ConfigureAwait(false))
                            {
                                try
                                {
                                    using var refresh = CancellationTokenSource.CreateLinkedTokenSource(token);
                                    refresh.CancelAfter(900);
                                    if (await _host.RefreshActiveNodeTickAsync(refresh.Token).ConfigureAwait(false))
                                        _host.EmitState(); // Compact TrayState update when an automatic selector switches.
                                }
                                finally { _host.ReleaseOpLock(); }

                                bool confirmedAfter = _host.IsMainConfirmed();
                                nextActiveNodeMs = nowMs + (confirmedAfter
                                    ? (uiActive ? uiNodeMs : hiddenMs)
                                    : confirmMs);
                            }
                            else if (activeNodeDue)
                            {
                                // OpLock was busy; retry briefly only if unconfirmed or UI is active.
                                nextActiveNodeMs = nowMs + (mainConfirmed && !uiActive ? hiddenMs : confirmMs);
                            }

                            // Keep hidden traffic and active-node deadlines coalesced into a single wakeup.
                            if (!uiActive && _host.IsMainConfirmed())
                            {
                                long coalesced = Math.Max(nextTrafficMs, nextActiveNodeMs);
                                nextTrafficMs = coalesced;
                                nextActiveNodeMs = coalesced;
                            }

                            token.ThrowIfCancellationRequested();
                            if (_uiStreamingActive)
                            {
                                long? sampledAt;
                                lock (_radarLock)
                                {
                                    sampledAt = _hasTrafficSample ? _lastRadarSampleAt.ToUnixTimeMilliseconds() : (long?)null;
                                }

                                TelemetryUpdated?.Invoke(_host.BuildTelemetryPayload(
                                    sampledAt,
                                    _uploadSpeedBps,
                                    _downloadSpeedBps,
                                    _totalUploadBytes,
                                    _totalDownloadBytes));
                            }
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            break;
                        }
                        catch
                        {
                            // Ignore transient API polling errors and avoid tight retries.
                            long errNow = Environment.TickCount64;
                            if (!_uiStreamingActive)
                            {
                                nextTrafficMs = Math.Max(nextTrafficMs, errNow + hiddenMs);
                                nextActiveNodeMs = Math.Max(nextActiveNodeMs, errNow + (_host.IsMainConfirmed() ? hiddenMs : confirmMs));
                            }
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    // Expected on stop.
                }
                finally
                {
                    lock (_pollingLock)
                    {
                        if (ReferenceEquals(_wakeSignal, wakeSignal))
                        {
                            _wakeSignal = null;
                        }
                    }
                    wakeSignal.Dispose();
                }
            });
        }
    }

    public void StopPolling()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_pollingLock)
        {
            cts = _radarPollingCts;
            task = _radarPollingTask;
            _radarPollingCts = null;
            _radarPollingTask = null;
            _wakeSignal = null;
        }

        if (cts is null)
        {
            return;
        }

        try
        {
            cts.Cancel();
            task?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore task cancellation wait errors.
        }
        finally
        {
            cts.Dispose();
        }
    }

    public static string ResolveMatchedTunnelId(List<string> chains)
    {
        for (int i = chains.Count - 1; i >= 0; i--)
        {
            string c = chains[i];
            if (c.StartsWith("TUNNEL_", StringComparison.Ordinal))
            {
                return c["TUNNEL_".Length..];
            }
        }

        for (int i = chains.Count - 1; i >= 0; i--)
        {
            string c = chains[i];
            if (string.Equals(c, "MAIN-VPN", StringComparison.Ordinal))
            {
                return "main";
            }

            if (string.Equals(c, "DIRECT", StringComparison.Ordinal))
            {
                return "direct";
            }

            if (string.Equals(c, "REJECT", StringComparison.Ordinal))
            {
                return "reject";
            }
        }

        return string.Empty;
    }

    public void Dispose()
    {
        _disposed = true;
        StopPolling();
    }

    private List<RadarItem> BuildPreviewRadarItems()
    {
        AppConfig config = _host.GetConfig();
        string mainChain = config.MainVpnEnabled
            ? $"MAIN-VPN -> {_host.HumanizeTargetName($"COUNTRY_{config.MainCountryCode}")}"
            : "DIRECT";
        string mainTunnelId = config.MainVpnEnabled ? "main" : "direct";

        List<RadarItem> items =
        [
            new RadarItem
            {
                Key = "browser.exe|example.com",
                ProcessName = "browser.exe",
                Host = "example.com",
                DestinationIp = "93.184.216.34",
                CurrentChain = mainChain,
                MatchedRule = "DOMAIN-SUFFIX:example.com",
                MatchedTunnelId = mainTunnelId,
                UploadBytes = 128_400,
                DownloadBytes = 1_450_200,
                DownloadSpeedBps = 24_500,
                ConnectionCount = 2
            },
            new RadarItem
            {
                Key = "app.exe|api.example.org",
                ProcessName = "app.exe",
                Host = "api.example.org",
                DestinationIp = "198.51.100.42",
                CurrentChain = "DIRECT",
                MatchedRule = "PROCESS-NAME:app.exe",
                MatchedTunnelId = "direct",
                UploadBytes = 42_100,
                DownloadBytes = 685_000,
                DownloadSpeedBps = 12_800,
                ConnectionCount = 3
            },
            new RadarItem
            {
                Key = "browser.exe|docs.example.net",
                ProcessName = "browser.exe",
                Host = "docs.example.net",
                DestinationIp = "203.0.113.15",
                CurrentChain = mainChain,
                MatchedRule = "MATCH",
                MatchedTunnelId = mainTunnelId,
                UploadBytes = 84_500,
                DownloadBytes = 1_920_000,
                DownloadSpeedBps = 48_200,
                ConnectionCount = 4
            }
        ];

        foreach (RunningAppInfo app in RunningAppsScanner.Scan().Take(2))
        {
            if (items.Any(i => string.Equals(i.ProcessName, app.ProcessName, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            items.Add(new RadarItem
            {
                Key = $"{app.ProcessName}|preview-demo",
                ProcessName = app.ProcessName,
                ProcessPath = app.ExecutablePath ?? string.Empty,
                IconBase64 = app.IconBase64,
                Host = "api.github.com",
                DestinationIp = "140.82.121.6",
                CurrentChain = mainChain,
                MatchedRule = AppLocalization.T("radar.previewRule"),
                MatchedTunnelId = mainTunnelId,
                UploadBytes = 15_200,
                DownloadBytes = 210_400,
                DownloadSpeedBps = 6_400,
                ConnectionCount = 1
            });
        }

        return items;
    }

    private sealed class RadarAggregate
    {
        public string Key { get; set; } = string.Empty;
        public string ProcessName { get; set; } = string.Empty;
        public string ProcessPath { get; set; } = string.Empty;
        public string Host { get; set; } = string.Empty;
        public string DestinationIp { get; set; } = string.Empty;
        public string Network { get; set; } = "";
        public string DestinationPort { get; set; } = "";
        public string DnsMode { get; set; } = "";
        public string CurrentChain { get; set; } = string.Empty;
        public string MatchedRule { get; set; } = string.Empty;
        public string MatchedTunnelId { get; set; } = string.Empty;
        public long UploadBytes { get; set; }
        public long DownloadBytes { get; set; }
        public int ConnectionCount { get; set; }
    }
}
