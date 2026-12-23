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
    public required Func<RecoveryRoute[]> GetRecoveryRoutes { get; init; }
    public required Func<int> NetworkEpoch { get; init; }
    public required Func<bool> AllowPlannedChecks { get; init; }
    public required Func<bool> IsPreferredHotspotInterfaceUp { get; init; }
    public required Action<List<AdapterCandidate>> UpdateAdapters { get; init; }
    public required Func<CancellationToken, Task<bool>> TryAcquireOpLockZeroAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Action<IReadOnlyList<ServerNode>> OnPingsCommitted { get; init; }
    public required Func<AppStateSnapshot> GetSnapshot { get; init; }
}

/// <summary>
/// Orchestrates manual single/batch/country server pings, background auto-ping loop,
/// and the headless no-TUN probe core with idle shutdown.
/// </summary>
internal sealed class PingOrchestrator : IDisposable
{
    public static readonly TimeSpan DefaultAutoPingInterval = TimeSpan.FromMinutes(20);
    private const int StandbysPerRoute = 2;
    private uint _autoPingCycle;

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
        if (!_host.IsCoreRunning()) StopAutoPingLoop();
        await EndPingAsync(reason).ConfigureAwait(false);
        _pingRun = null;
        _probeNodesSignature = string.Empty;
        await StopProbeSupervisorAsync().ConfigureAwait(false);
    }

    public async Task<int?> PingServerAsync(string name, CancellationToken ct = default)
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() || _host.IsSelfTestMode() ||
            string.IsNullOrWhiteSpace(name) || ResolvePingTargetNodeName(name) == null)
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

    public void StartAutoPingLoop(bool standalone = false)
    {
        bool Enabled() => !_disposed && !_host.IsDisposed() && !_host.IsPreviewMode() &&
            _host.GetConfig().AutoPingEnabled && (standalone
                ? !_host.IsCoreRunning() && !_host.IsSelfTestMode() && !_host.GetConfig().GuardEnabled
                : _host.IsCoreRunning());
        if (standalone && (!Enabled() || _autoPingSummary != null || _host.GetNodes().Count == 0)) return;
        StopAutoPingLoop();
        if (!Enabled()) return;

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
            bool immediate = _autoPingSummary == null;
            _autoPingTask = Task.Run(() => BackgroundChecks.RunPingLoopAsync(interval, Enabled,
                ct => RunAutoPingTickAsync(standalone, ct), token, immediate, once: standalone), token);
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

        BackgroundChecks.StopLoop(cts, task);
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

    // Use the selectors actually installed in the running core. A favourite is
    // only a tiebreaker inside its route, never permission to contact another
    // source. A manually locked main route has no standbys.
    internal static List<ServerNode> SelectAutoPingTargets(
        IReadOnlyList<RecoveryRoute> routes, ServerNode? activeMain,
        IReadOnlyList<string> favorites, uint cycle)
    {
        HashSet<string> seen = new(StringComparer.Ordinal);
        HashSet<string> preferred = new(favorites, StringComparer.Ordinal);
        List<ServerNode> targets = [];
        void Add(ServerNode? node)
        {
            if (node != null && seen.Add(node.Name)) targets.Add(node);
        }

        if (!routes.Any(r => r.Group == "MAIN-VPN")) Add(activeMain);
        foreach (var route in routes)
        {
            if (route.Selected is not { } current) continue;
            Add(current);
            if (!route.Policy.Enabled || route.Eligible.Length < 2) continue;
            var pool = route.Eligible.Where(n => n.Name != current.Name)
                .OrderByDescending(n => preferred.Contains(n.Name)).ToArray();
            if (pool.Length == 0) continue;
            int start = (int)((ulong)cycle * StandbysPerRoute % (uint)pool.Length);
            for (int i = 0; i < Math.Min(StandbysPerRoute, pool.Length); i++)
                Add(pool[(start + i) % pool.Length]);
        }
        return targets;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        BackgroundChecks.Cancel(_disposeCts);
        BackgroundChecks.WaitForStop(EndPingAsync(AppLocalization.T("ping.appClosing")), TimeSpan.FromSeconds(2));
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
                        if (api == null) throw new InvalidOperationException();
                        return async (name, request) =>
                        {
                            await _manualSlots.WaitAsync(request).ConfigureAwait(false);
                            try
                            {
                                return await api.MeasureServerDelayAsync(name, request).ConfigureAwait(false);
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
            }, CancellationToken.None);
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

            // Bare TCP would bypass mandatory hops and is not an exit check.
            if (api == null || resolvedNodeName == null) return null;
            delay = await api.MeasureServerDelayAsync(name, ct).ConfigureAwait(false);
            if (!delay.HasValue && resolvedNodeName != name)
                delay = await api.MeasureServerDelayAsync(resolvedNodeName, ct).ConfigureAwait(false);
            if (!_host.IsCoreRunning() && _probeSupervisor.IsRunning) ResetProbeIdleTimer();

            string targetName = resolvedNodeName;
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

    private async Task<bool> RunAutoPingTickAsync(bool standalone, CancellationToken ct)
    {
        var api = standalone ? null : _host.GetLiveApiClient();
        if ((!standalone && api == null) || !await _autoPingRunLock.WaitAsync(0, ct).ConfigureAwait(false))
            return false;
        try
        {
            if (!_host.AllowPlannedChecks()) return true; // An intentional skip is not a busy retry.
            var catalog = _host.GetNodes();
            var routes = _host.GetRecoveryRoutes();
            var network = _host.NetworkEpoch();
            var version = Volatile.Read(ref _manualPingVersion);
            bool Superseded() => _disposed || _host.IsDisposed() || ct.IsCancellationRequested ||
                !_host.GetConfig().AutoPingEnabled || catalog != _host.GetNodes() ||
                (standalone ? _host.IsCoreRunning() || _host.GetConfig().GuardEnabled
                    : !_host.IsCoreRunning() || api != _host.GetLiveApiClient()) ||
                routes != _host.GetRecoveryRoutes() || network != _host.NetworkEpoch() ||
                Volatile.Read(ref _manualPingInFlight) > 0 || Volatile.Read(ref _manualPingVersion) != version;

            if (!await _host.TryAcquireOpLockZeroAsync(ct).ConfigureAwait(false)) return false;
            List<ServerNode> targets;
            try
            {
                if (Superseded()) return false;
                var config = _host.GetConfig();
                var active = config.MainVpnEnabled ? _host.GetActiveMainNode() : null;
                targets = SelectAutoPingTargets(routes, catalog.FirstOrDefault(n => n.Name == active),
                    config.FavoriteServers, _autoPingCycle);
                if (targets.Count == 0) return true;
            }
            finally { _host.ReleaseOpLock(); }

            // Only a launch without VPN may use the same no-TUN core as a manual ping.
            if (standalone) api = await EnsureProbeApiAsync(ct).ConfigureAwait(false);
            if (api == null || Superseded()) return true;
            var results = await BackgroundChecks.MeasureAsync(targets, Superseded,
                api.MeasureServerDelayAsync, ct).ConfigureAwait(false);
            if (results is null || !await _host.TryAcquireOpLockZeroAsync(ct).ConfigureAwait(false)) return false;
            try
            {
                if (Superseded()) return false;
                for (int i = 0; i < targets.Count; i++) targets[i].PingMs = results[i];
                _autoPingCycle++;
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

            List<AdapterCandidate> adapters = HotspotNetworkAdvisor.GetAdapters();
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

        BackgroundChecks.Cancel(prevCts);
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

        BackgroundChecks.Cancel(prevCts);
        prevCts?.Dispose();
    }
}
