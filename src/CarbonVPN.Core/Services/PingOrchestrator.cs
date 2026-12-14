using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class PingOrchestratorHost
{
    public required Func<bool> IsDisposed { get; init; }
    public required Action ThrowIfDisposed { get; init; }
    public required Func<bool> IsPreviewMode { get; init; }
    public required Func<bool> IsSelfTestMode { get; init; }
    public required Func<bool> IsCoreRunning { get; init; }
    public required Func<MihomoApiClient?> GetLiveApiClient { get; init; }
    public required Func<string> GetMihomoExePath { get; init; }
    public required Func<string> GetProbeWorkDir { get; init; }
    public required Func<AppConfig> GetConfig { get; init; }
    public required Func<List<ServerNode>> GetNodes { get; init; }
    public required Func<List<CountrySummary>> GetCountries { get; init; }
    public required Func<string?> GetActiveMainNode { get; init; }
    public required Func<bool> IsPreferredHotspotInterfaceUp { get; init; }
    public required Action<List<AdapterCandidate>> UpdateAdapters { get; init; }
    public required Func<CancellationToken, Task<bool>> TryAcquireOpLockZeroAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Action<IReadOnlyList<ServerNode>> OnPingsCommitted { get; init; }
    public required Func<AppStateSnapshot> GetSnapshot { get; init; }
}

/// <summary>
/// Orchestrates manual single/batch/country server pings, background auto-ping loop,
/// headless no-TUN probe mihomo supervisor with idle shutdown, and direct TCP fallback ping.
/// </summary>
internal sealed class PingOrchestrator : IDisposable
{
    public static readonly TimeSpan DefaultAutoPingInterval = TimeSpan.FromMinutes(20);
    private const int AutoPingFullThreshold = 60;
    private const int AutoPingFallbackTopCount = 40;

    private sealed record AutoPingSummary(DateTimeOffset At, int Count);

    private readonly PingOrchestratorHost _host;
    private readonly MihomoProcessSupervisor _probeSupervisor = new();
    private readonly SemaphoreSlim _probeLock = new(1, 1);
    private readonly SemaphoreSlim _manualSlots = new(10, 10);
    private readonly SemaphoreSlim _autoPingRunLock = new(1, 1);
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly object _autoPingLoopLock = new();
    private readonly object _probeTimerLock = new();

    private string _probeNodesSignature = string.Empty;
    private volatile PingRun? _pingRun;
    private int _manualPingInFlight;
    private int _manualPingVersion;
    private CancellationTokenSource? _autoPingCts;
    private Task? _autoPingTask;
    private volatile AutoPingSummary? _autoPingSummary;
    private CancellationTokenSource? _probeIdleCts;
    private volatile bool _disposed;

    public PingOrchestrator(PingOrchestratorHost host)
    {
        _host = host;
    }

    public event Action<PingProgress>? PingUpdated;

    public TimeSpan AutoPingInterval { get; set; } = DefaultAutoPingInterval;
    public int? ProbeProcessId => _probeSupervisor.ProcessId;
    public DateTimeOffset? LastAutoPingAt => _autoPingSummary?.At;
    public int LastAutoPingCount => _autoPingSummary?.Count ?? 0;

    public PingProgress? GetPingRunStatus() => _pingRun?.Status();

    public async Task<string> StartPingRunAsync(string runId, string[] names)
        => (await BeginPingAsync(runId, names, default).ConfigureAwait(false)).Id;

    public void CancelPingRun(string runId)
    {
        if (_pingRun is { } run && run.Id == runId) run.Cancel(AppLocalization.T("ping.cancelled"));
    }

    public void CancelActiveRunNonBlocking(string reason) => _pingRun?.Cancel(reason);

    public Task EndPingAsync(string reason)
    {
        var run = _pingRun;
        run?.Cancel(reason);
        return run?.Completion ?? Task.CompletedTask;
    }

    public async Task PrepareForCatalogReloadAsync(string reason)
    {
        await EndPingAsync(reason).ConfigureAwait(false);
        _pingRun = null;
        _probeNodesSignature = string.Empty;
        await StopProbeSupervisorAsync().ConfigureAwait(false);
    }

    public async Task<int?> PingServerAsync(string name, CancellationToken ct = default)
    {
        if (_disposed || _host.IsDisposed() || string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        if (_pingRun?.Join(name) is { } pending) return await pending.WaitAsync(ct).ConfigureAwait(false);
        CancellationToken disposeToken;
        try { disposeToken = _disposeCts.Token; }
        catch (ObjectDisposedException) { return null; }

        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct, disposeToken);
        deadline.CancelAfter(TimeSpan.FromSeconds(8));
        try { return await MeasureSingleAsync(name, deadline.Token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return null; }
        catch (ObjectDisposedException) when (_disposed) { return null; }
    }

    public async Task<AppStateSnapshot> PingCountryServersAsync(string? countryCode = null, CancellationToken ct = default)
    {
        List<ServerNode> nodes = _host.GetNodes();
        List<ServerNode> targets;
        if (!string.IsNullOrWhiteSpace(countryCode))
        {
            targets =
            [
                .. nodes
                    .Where(n => string.Equals(n.CountryCode, countryCode.Trim(), StringComparison.OrdinalIgnoreCase))
                    .Take(16)
            ];
        }
        else
        {
            HashSet<string> targetNames = new(StringComparer.Ordinal);
            foreach (CountrySummary c in _host.GetCountries())
            {
                if (!string.IsNullOrWhiteSpace(c.RecommendedServer))
                {
                    targetNames.Add(c.RecommendedServer);
                }

                if (!string.IsNullOrWhiteSpace(c.RecommendedLteServer))
                {
                    targetNames.Add(c.RecommendedLteServer);
                }
            }

            AppConfig config = _host.GetConfig();
            foreach (TunnelRule t in config.Tunnels.Where(t => t.RouteMode == TunnelRouteMode.PinnedServer && !string.IsNullOrWhiteSpace(t.TargetKey)))
            {
                targetNames.Add(t.TargetKey);
            }

            targets = [.. nodes.Where(n => targetNames.Contains(n.Name))];
        }

        return await PingTargetNodesAsync(targets, ct).ConfigureAwait(false);
    }

    public async Task<AppStateSnapshot> PingServersBatchAsync(IReadOnlyList<string> names, CancellationToken ct = default)
    {
        if (names is null || names.Count == 0)
        {
            return _host.GetSnapshot();
        }

        HashSet<string> set = new(names.Where(n => !string.IsNullOrWhiteSpace(n)), StringComparer.Ordinal);
        List<ServerNode> targets = [.. _host.GetNodes().Where(n => set.Contains(n.Name))];
        return await PingTargetNodesAsync(targets, ct).ConfigureAwait(false);
    }

    public void StartAutoPingLoop()
    {
        StopAutoPingLoop();
        AppConfig config = _host.GetConfig();
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() || !config.AutoPingEnabled || !_host.IsCoreRunning())
        {
            return;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        TimeSpan interval = AutoPingInterval > TimeSpan.Zero ? AutoPingInterval : DefaultAutoPingInterval;

        lock (_autoPingLoopLock)
        {
            if (_disposed || _host.IsDisposed())
            {
                cts.Dispose();
                return;
            }

            _autoPingCts = cts;
            _autoPingSummary = null;
            _autoPingTask = Task.Run(() => BackgroundChecks.RunPingLoopAsync(interval,
                () => !_disposed && !_host.IsDisposed() && _host.IsCoreRunning() && _host.GetConfig().AutoPingEnabled,
                RunAutoPingTickAsync, token), token);
        }
    }

    public void StopAutoPingLoop()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_autoPingLoopLock)
        {
            cts = _autoPingCts;
            task = _autoPingTask;
            _autoPingCts = null;
            _autoPingTask = null;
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
            // Ignore cancellation wait errors.
        }
        finally
        {
            cts.Dispose();
        }
    }

    public async Task StopProbeSupervisorAsync()
    {
        CancelProbeIdleTimer();
        try
        {
            await _probeLock.WaitAsync().ConfigureAwait(false);
        }
        catch (ObjectDisposedException) when (_disposed)
        {
            return;
        }

        try
        {
            _probeNodesSignature = string.Empty;
            await _probeSupervisor.StopAsync().ConfigureAwait(false);
        }
        finally
        {
            try { _probeLock.Release(); } catch (ObjectDisposedException) { }
        }
    }

    public static List<ServerNode> SelectAutoPingTargets(
        IReadOnlyList<ServerNode> nodes,
        IReadOnlyList<string> favoriteServers,
        string? activeMainNode,
        string? mainPinnedServer,
        int fullPingThreshold = AutoPingFullThreshold,
        int fallbackTopCount = AutoPingFallbackTopCount)
    {
        if (nodes is null || nodes.Count == 0)
        {
            return [];
        }

        if (nodes.Count <= fullPingThreshold)
        {
            return [.. nodes];
        }

        Dictionary<string, ServerNode> byName = new(StringComparer.Ordinal);
        foreach (ServerNode node in nodes)
        {
            byName.TryAdd(node.Name, node);
        }

        HashSet<string> added = new(StringComparer.Ordinal);
        List<ServerNode> selected = [];

        void TryAddByName(string? name)
        {
            if (string.IsNullOrWhiteSpace(name))
            {
                return;
            }

            string trimmed = name.Trim();
            if (byName.TryGetValue(trimmed, out ServerNode? match) && added.Add(match.Name))
            {
                selected.Add(match);
            }
        }

        if (favoriteServers is not null)
        {
            foreach (string fav in favoriteServers)
            {
                TryAddByName(fav);
            }
        }

        TryAddByName(activeMainNode);
        TryAddByName(mainPinnedServer);

        foreach (ServerNode node in nodes.Take(Math.Max(0, fallbackTopCount)))
        {
            if (added.Add(node.Name))
            {
                selected.Add(node);
            }
        }

        return selected;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try { _disposeCts.Cancel(); } catch { }
        try { EndPingAsync(AppLocalization.T("ping.appClosing")).Wait(TimeSpan.FromSeconds(2)); } catch { }
        CancelProbeIdleTimer();
        StopAutoPingLoop();

        long drainDeadline = Environment.TickCount64 + 1500;
        while (Volatile.Read(ref _manualPingInFlight) > 0 && Environment.TickCount64 < drainDeadline)
        {
            Thread.Sleep(15);
        }

        _probeSupervisor.Dispose();
        _manualSlots.Dispose();
        _probeLock.Dispose();
        _autoPingRunLock.Dispose();
        _disposeCts.Dispose();
    }

    private async Task<PingRun> BeginPingAsync(string id, string[] names, CancellationToken ct)
    {
        if (!await _host.TryAcquireOpLockZeroAsync(ct).ConfigureAwait(false))
            throw new InvalidOperationException(AppLocalization.T("ping.waitNetworkOrSettings"));
        try
        {
            _host.ThrowIfDisposed();
            if (_pingRun is { Ended: false }) throw new InvalidOperationException(AppLocalization.T("ping.alreadyRunning"));
            if (_host.IsPreviewMode() || _host.IsSelfTestMode()) throw new InvalidOperationException(AppLocalization.T("ping.disabledInPreview"));
            var catalog = _host.GetNodes();
            var byName = catalog.ToDictionary(n => n.Name, StringComparer.Ordinal);
            var targets = names.Distinct(StringComparer.Ordinal).Where(byName.ContainsKey).ToArray();
            if (targets.Length == 0) throw new InvalidOperationException(AppLocalization.T("ping.serverListChanged"));
            var run = new PingRun(id, targets, value => PingUpdated?.Invoke(value));
            _pingRun = run;
            Interlocked.Increment(ref _manualPingInFlight);
            Interlocked.Increment(ref _manualPingVersion);
            run.Completion = Task.Run(async () =>
            {
                try
                {
                    await run.ExecuteAsync(async token =>
                    {
                        token.ThrowIfCancellationRequested();
                        var api = _host.IsCoreRunning() && _host.GetLiveApiClient() is { } live
                            ? live : await EnsureProbeApiAsync(token).ConfigureAwait(false);
                        token.ThrowIfCancellationRequested();
                        string? bind = api == null ? await GetBestPhysicalIpv4Async(token).ConfigureAwait(false) : null;
                        return async (name, request) =>
                        {
                            await _manualSlots.WaitAsync(request).ConfigureAwait(false);
                            try
                            {
                                var node = byName[name];
                                return api != null
                                    ? await api.MeasureServerDelayAsync(name, request).ConfigureAwait(false)
                                    : await MeasureTcpPingAsync(node.Server, node.Port, bind, 2500, request).ConfigureAwait(false);
                            }
                            finally
                            {
                                try { _manualSlots.Release(); } catch (ObjectDisposedException) { }
                            }
                        };
                    }, results =>
                    {
                        if (_disposed || _host.IsDisposed() || catalog != _host.GetNodes() || results.Count == 0) return;
                        foreach (var result in results) byName[result.Name].PingMs = result.PingMs;
                        _host.OnPingsCommitted(catalog);
                    }, timeoutMs: 6200).ConfigureAwait(false);
                }
                finally
                {
                    if (!_disposed && !_host.IsDisposed() && !_host.IsCoreRunning() && _probeSupervisor.IsRunning) ResetProbeIdleTimer();
                    Interlocked.Decrement(ref _manualPingInFlight);
                }
            });
            return run;
        }
        finally { _host.ReleaseOpLock(); }
    }

    private async Task<int?> MeasureSingleAsync(string name, CancellationToken ct)
    {
        await _manualSlots.WaitAsync(ct).ConfigureAwait(false);
        Interlocked.Increment(ref _manualPingInFlight);
        Interlocked.Increment(ref _manualPingVersion);
        try
        {
            int? delay;
            string? resolvedNodeName = ResolvePingTargetNodeName(name);
            MihomoApiClient? api = _host.IsCoreRunning() && _host.GetLiveApiClient() is { } liveApi
                ? liveApi
                : await EnsureProbeApiAsync(ct).ConfigureAwait(false);

            List<ServerNode> nodes = _host.GetNodes();
            if (api is not null)
            {
                delay = await api.MeasureServerDelayAsync(name, ct).ConfigureAwait(false);
                if (!delay.HasValue && !string.IsNullOrWhiteSpace(resolvedNodeName) && resolvedNodeName != name)
                {
                    delay = await api.MeasureServerDelayAsync(resolvedNodeName, ct).ConfigureAwait(false);
                }

                if (!_host.IsCoreRunning() && _probeSupervisor.IsRunning)
                {
                    ResetProbeIdleTimer();
                }
            }
            else
            {
                string lookupName = resolvedNodeName ?? name;
                ServerNode? node = nodes.FirstOrDefault(n => string.Equals(n.Name, lookupName, StringComparison.Ordinal));
                if (node is null)
                {
                    return null;
                }

                string? localBindIp = await GetBestPhysicalIpv4Async(ct).ConfigureAwait(false);
                delay = await MeasureTcpPingAsync(node.Server, node.Port, localBindIp, 2500, ct).ConfigureAwait(false);
            }

            string targetName = resolvedNodeName ?? name;
            List<ServerNode> currentNodes = _host.GetNodes();
            ServerNode? target = currentNodes.FirstOrDefault(n => string.Equals(n.Name, targetName, StringComparison.Ordinal));
            if (target is not null)
            {
                target.PingMs = delay;
                _host.OnPingsCommitted(currentNodes);
            }

            return delay;
        }
        finally
        {
            try { _manualSlots.Release(); } catch (ObjectDisposedException) { }
            Interlocked.Decrement(ref _manualPingInFlight);
        }
    }

    private async Task<AppStateSnapshot> PingTargetNodesAsync(List<ServerNode> targets, CancellationToken ct)
    {
        if (targets.Count == 0)
        {
            return _host.GetSnapshot();
        }

        var run = await BeginPingAsync(Guid.NewGuid().ToString("N"), targets.Select(n => n.Name).ToArray(), ct).ConfigureAwait(false);
        using var reg = ct.Register(() => run.Cancel(AppLocalization.T("ping.cancelled")));
        await run.Completion.ConfigureAwait(false);
        ct.ThrowIfCancellationRequested();
        return _host.GetSnapshot();
    }

    private string? ResolvePingTargetNodeName(string nameOrGroup)
    {
        List<ServerNode> nodes = _host.GetNodes();
        List<CountrySummary> countries = _host.GetCountries();
        AppConfig config = _host.GetConfig();

        if (string.Equals(nameOrGroup, "MOSCOW-AUTO", StringComparison.OrdinalIgnoreCase))
        {
            return NodeCatalog.GetCleanMoscowNodes(nodes, config.HotspotLteMode).FirstOrDefault()?.Name;
        }

        if (nameOrGroup.StartsWith("COUNTRY_LTE_", StringComparison.OrdinalIgnoreCase))
        {
            string cc = nameOrGroup["COUNTRY_LTE_".Length..];
            CountrySummary? c = countries.FirstOrDefault(x => string.Equals(x.CountryCode, cc, StringComparison.OrdinalIgnoreCase));
            return c?.RecommendedLteServer ?? c?.RecommendedServer;
        }

        if (nameOrGroup.StartsWith("COUNTRY_", StringComparison.OrdinalIgnoreCase))
        {
            string cc = nameOrGroup["COUNTRY_".Length..];
            CountrySummary? c = countries.FirstOrDefault(x => string.Equals(x.CountryCode, cc, StringComparison.OrdinalIgnoreCase));
            return config.HotspotLteMode ? (c?.RecommendedLteServer ?? c?.RecommendedServer) : c?.RecommendedServer;
        }

        return nodes.FirstOrDefault(n => string.Equals(n.Name, nameOrGroup, StringComparison.Ordinal))?.Name;
    }

    private async Task<bool> RunAutoPingTickAsync(CancellationToken ct)
    {
        if (_host.GetLiveApiClient() is not { } api || !await _autoPingRunLock.WaitAsync(0, ct).ConfigureAwait(false))
            return false;
        try
        {
            var catalog = _host.GetNodes();
            var version = Volatile.Read(ref _manualPingVersion);
            bool Superseded() => _disposed || _host.IsDisposed() || ct.IsCancellationRequested ||
                !_host.GetConfig().AutoPingEnabled || !_host.IsCoreRunning() || catalog != _host.GetNodes() ||
                Volatile.Read(ref _manualPingInFlight) > 0 || Volatile.Read(ref _manualPingVersion) != version;

            if (Superseded()) return false;
            AppConfig config = _host.GetConfig();
            var targets = SelectAutoPingTargets(catalog, [.. config.FavoriteServers], _host.GetActiveMainNode(), config.MainPinnedServer);
            if (targets.Count == 0) return false;

            var results = await BackgroundChecks.MeasureAsync(targets, Superseded,
                api.MeasureServerDelayAsync, ct).ConfigureAwait(false);
            if (results is null || !await _host.TryAcquireOpLockZeroAsync(ct).ConfigureAwait(false)) return false;
            try
            {
                if (Superseded()) return false;
                for (int i = 0; i < targets.Count; i++) targets[i].PingMs = results[i];
                _autoPingSummary = new(DateTimeOffset.UtcNow, targets.Count);
                _host.OnPingsCommitted(catalog);
                return true;
            }
            finally { _host.ReleaseOpLock(); }
        }
        finally { _autoPingRunLock.Release(); }
    }

    private async Task<MihomoApiClient?> EnsureProbeApiAsync(CancellationToken ct)
    {
        List<ServerNode> nodes = _host.GetNodes();
        if (_disposed || _host.IsDisposed() || nodes.Count == 0)
        {
            return null;
        }

        string mihomoExe = _host.GetMihomoExePath();
        if (!File.Exists(mihomoExe))
        {
            return null;
        }

        AppConfig config = _host.GetConfig();
        string sig = $"{nodes.Count}:{nodes[0].Name}:{nodes[^1].Name}:{config.HotspotLteMode}:{config.PreferredHotspotInterface}";

        await _probeLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_probeSupervisor.IsRunning &&
                _probeSupervisor.ApiClient is { } existing &&
                string.Equals(_probeNodesSignature, sig, StringComparison.Ordinal))
            {
                ResetProbeIdleTimer();
                return existing;
            }

            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(config.RegionalDnsPreset, ct).ConfigureAwait(false);
            _host.UpdateAdapters(adapters);
            string? uplinkName = config.HotspotLteMode && !string.IsNullOrWhiteSpace(config.PreferredHotspotInterface)
                ? config.PreferredHotspotInterface
                : (adapters.FirstOrDefault(a => a.HasInternetAccess)?.Name
                   ?? adapters.FirstOrDefault(a => a.IsUp)?.Name);

            int probeApiPort = CoreSessionService.GetFreeLoopbackPort();
            string probeApiSecret = CoreSessionService.GenerateEphemeralApiSecret();
            string probeWorkDir = _host.GetProbeWorkDir();
            Directory.CreateDirectory(probeWorkDir);

            GeneratedMihomoConfig probeCfg = MihomoConfigGenerator.Generate(
                config,
                nodes,
                enableTun: false,
                overrideMixedPort: 0,
                overrideApiPort: probeApiPort,
                overrideInterfaceName: uplinkName,
                preferredInterfaceIsUp: _host.IsPreferredHotspotInterfaceUp(),
                overrideProbePort: 0,
                overrideApiSecret: probeApiSecret);

            await _probeSupervisor.StartAsync(
                probeCfg.Yaml,
                probeWorkDir,
                mihomoExe,
                probeApiPort,
                probeApiSecret,
                ct).ConfigureAwait(false);

            _probeNodesSignature = sig;
            ResetProbeIdleTimer();
            return _probeSupervisor.ApiClient;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch
        {
            return null;
        }
        finally
        {
            try { _probeLock.Release(); } catch (ObjectDisposedException) { }
        }
    }

    private void ResetProbeIdleTimer()
    {
        CancellationTokenSource nextCts = new();
        CancellationTokenSource? prevCts;
        lock (_probeTimerLock)
        {
            if (_disposed || _host.IsDisposed())
            {
                nextCts.Dispose();
                return;
            }

            prevCts = _probeIdleCts;
            _probeIdleCts = nextCts;
        }

        try { prevCts?.Cancel(); } catch { }
        prevCts?.Dispose();

        CancellationToken token = nextCts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                do
                {
                    await Task.Delay(TimeSpan.FromSeconds(60), token).ConfigureAwait(false);
                } while (Volatile.Read(ref _manualPingInFlight) > 0);
                if (!token.IsCancellationRequested && !_disposed && !_host.IsDisposed())
                {
                    await StopProbeSupervisorAsync().ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                // Expected when reset or disposed.
            }
            catch
            {
                // Ignore idle cleanup failures.
            }
        }, token);
    }

    private void CancelProbeIdleTimer()
    {
        CancellationTokenSource? prevCts;
        lock (_probeTimerLock)
        {
            prevCts = _probeIdleCts;
            _probeIdleCts = null;
        }

        try { prevCts?.Cancel(); } catch { }
        prevCts?.Dispose();
    }

    private async Task<string?> GetBestPhysicalIpv4Async(CancellationToken ct)
    {
        List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync(_host.GetConfig().RegionalDnsPreset, ct).ConfigureAwait(false);
        _host.UpdateAdapters(adapters);
        return adapters
            .FirstOrDefault(a => a.IsUp && a.HasDefaultGateway && !string.IsNullOrWhiteSpace(a.IpAddress))
            ?.IpAddress;
    }

    private static async Task<int?> MeasureTcpPingAsync(
        string host,
        int port,
        string? localBindIp,
        int timeoutMs,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(host) || port is <= 0 or > 65535)
        {
            return null;
        }

        try
        {
            IPAddress? targetIp = null;
            if (!IPAddress.TryParse(host, out targetIp))
            {
                IPAddress[] resolved = await Dns.GetHostAddressesAsync(host, AddressFamily.InterNetwork, ct).ConfigureAwait(false);
                targetIp = resolved.FirstOrDefault();
            }

            if (targetIp is null)
            {
                return null;
            }

            using Socket socket = new(targetIp.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            if (!string.IsNullOrWhiteSpace(localBindIp) &&
                IPAddress.TryParse(localBindIp, out IPAddress? bindIp) &&
                bindIp.AddressFamily == targetIp.AddressFamily)
            {
                socket.Bind(new IPEndPoint(bindIp, 0));
            }

            using CancellationTokenSource cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(timeoutMs);

            Stopwatch sw = Stopwatch.StartNew();
            await socket.ConnectAsync(targetIp, port, cts.Token).ConfigureAwait(false);
            sw.Stop();
            return Math.Max(1, (int)sw.ElapsedMilliseconds);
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
}
