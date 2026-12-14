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
    private readonly RadarServiceHost _host;
    private readonly object _radarLock = new();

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

    public RadarService(RadarServiceHost host)
    {
        _host = host;
    }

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
        Dictionary<string, RadarAggregate> grouped = new(StringComparer.OrdinalIgnoreCase);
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

            string key = $"{procName}|{host}";
            string chain = conn.Chains.Count > 0 ? string.Join(" -> ", conn.Chains.AsEnumerable().Reverse()
                .Select(hop => displayNames.GetValueOrDefault(hop, hop))) : "DIRECT";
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
                .Take(50)
        ];
    }

    public void StartPolling()
    {
        StopPolling();
        lock (_radarLock)
        {
            _lastRadarSampleAt = DateTimeOffset.MinValue;
            _hasTrafficSample = false;
        }

        _radarPollingCts = new CancellationTokenSource();
        CancellationToken token = _radarPollingCts.Token;
        SemaphoreSlim wakeSignal = new(0, 1);
        _wakeSignal = wakeSignal;

        _radarPollingTask = Task.Run(async () =>
        {
            int ticks = 0;
            try
            {
                while (!token.IsCancellationRequested)
                {
                    bool wokenByUi = await wakeSignal.WaitAsync(TimeSpan.FromSeconds(2), token).ConfigureAwait(false);
                    if (token.IsCancellationRequested || !_host.IsCoreRunning())
                    {
                        break;
                    }

                    try
                    {
                        bool uiActive = _uiStreamingActive;
                        if (!wokenByUi)
                        {
                            ticks++;
                        }

                        // Persist daily counters every tick when visible, or lazily (~30s) when hidden in tray.
                        if (uiActive || ticks % 15 == 0)
                        {
                            await _host.CollectTrafficTickAsync(token).ConfigureAwait(false);
                        }

                        if (uiActive)
                        {
                            List<RadarItem> items = await GetRadarAsync(token).ConfigureAwait(false);
                            if (_uiStreamingActive)
                            {
                                RadarUpdated?.Invoke(items);
                            }
                        }

                        if ((!wokenByUi && (ticks % 5 == 0 || !_host.IsMainConfirmed())) &&
                            await _host.TryAcquireOpLockZeroAsync(token).ConfigureAwait(false))
                        {
                            try
                            {
                                using var refresh = CancellationTokenSource.CreateLinkedTokenSource(token);
                                refresh.CancelAfter(900);
                                if (await _host.RefreshActiveNodeTickAsync(refresh.Token).ConfigureAwait(false))
                                    _host.EmitState(); // Also refresh the native tray when an automatic selector switches.
                            }
                            finally { _host.ReleaseOpLock(); }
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
                        // Ignore transient API polling errors.
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Expected on stop.
            }
            finally
            {
                if (ReferenceEquals(_wakeSignal, wakeSignal))
                {
                    _wakeSignal = null;
                }
                wakeSignal.Dispose();
            }
        }, token);
    }

    public void StopPolling()
    {
        if (_radarPollingCts is null)
        {
            return;
        }

        try
        {
            _radarPollingCts.Cancel();
            _radarPollingTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore task cancellation wait errors.
        }
        finally
        {
            _radarPollingCts.Dispose();
            _radarPollingCts = null;
            _radarPollingTask = null;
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

    public void Dispose() => StopPolling();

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
        public string CurrentChain { get; set; } = string.Empty;
        public string MatchedRule { get; set; } = string.Empty;
        public string MatchedTunnelId { get; set; } = string.Empty;
        public long UploadBytes { get; set; }
        public long DownloadBytes { get; set; }
        public int ConnectionCount { get; set; }
    }
}
