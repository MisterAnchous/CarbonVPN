using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class GeminiCalibrationCoordinatorHost
{
    public required Func<bool> IsDisposed { get; init; }
    public required Func<bool> IsPreviewMode { get; init; }
    public required Func<bool> IsSelfTestMode { get; init; }
    public required Func<AppConfig> GetConfig { get; init; }
    public Func<bool, CancellationToken, Task<AppStateSnapshot>>? SetManagedAsync { get; init; }
    public Action? RequestManagedCheck { get; init; }
    public Func<bool>? ProbeAllowed { get; init; }
    public required Action SaveConfig { get; init; }
    public required Func<List<ServerNode>> GetNodes { get; init; }
    public required Func<string?, string> NodeLabel { get; init; }
    public required Func<bool> IsCoreRunning { get; init; }
    public required Func<MihomoApiClient?> GetLiveApiClient { get; init; }
    public required Func<IReadOnlyList<int>> GetActiveProbePorts { get; init; }
    public required Func<int> GetActivePrimaryProbePort { get; init; }
    public required Func<CancellationToken, Task> AcquireOpLockAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Func<GeneratedMihomoConfig> GenerateConfigForCurrentRuntime { get; init; }
    public required Action UpdatePreviewStatus { get; init; }
    public required Func<CancellationToken, GeneratedMihomoConfig?, Task<GeneratedMihomoConfig>> RegenerateAndHotReloadAsync { get; init; }
    public required Func<string, CancellationToken, Task> SwitchSmartGoogleAiSelectorAsync { get; init; }
    public required Func<Task> FailClosedAsync { get; init; }
    public required Func<GeneratedMihomoConfig, CancellationToken, Task> UpdateGeneratedAndRefreshActiveAsync { get; init; }
    public required Func<bool, CancellationToken, Task> CloseSmartGoogleAiConnectionsAsync { get; init; }
    public required Func<AppStateSnapshot> EmitState { get; init; }
    public Action? NotifyStateChanged { get; init; }
    public required Action<string, string> EmitToast { get; init; }
}

/// <summary>
/// Orchestrates Gemini smart auto-calibration: ping pre-filtering,
/// multi-port loopback probing, hot reserve refills, watchdog failover loop,
/// and SMART_GOOGLE_AI selector/hot-reload application.
/// </summary>
internal sealed class GeminiCalibrationCoordinator : IDisposable
{
    private readonly GeminiCalibrationService _geminiCalibration = new();
    private readonly GeminiCalibrationCoordinatorHost _host;
    private readonly CancellationTokenSource _disposeCts = new();
    private readonly object _watchdogLoopLock = new();
    private readonly object _runLock = new();
    private readonly object _reserveLock = new();

    private CancellationTokenSource? _watchdogCts;
    private SemaphoreSlim? _wakeWatchdog;
    private Task? _watchdogTask;
    private CancellationTokenSource? _runCts;
    private CancellationTokenSource? _reserveCts;
    private Task? _reserveTask;
    private Task? _backgroundCalibrationTask;
    private volatile bool _disposed;

    public GeminiCalibrationCoordinator(GeminiCalibrationCoordinatorHost host)
    {
        _host = host;
    }

    private void NotifyState()
    {
        if (_host.NotifyStateChanged is { } notify)
        {
            notify();
        }
        else
        {
            _host.EmitState();
        }
    }

    public TimeSpan WatchdogInterval { get; set; } = GeminiCalibrationService.DefaultWatchdogInterval;
    public TimeSpan StartupReserveDelay { get; set; } = TimeSpan.FromSeconds(25);
    public TimeSpan WatchdogRetryDelay
    {
        get => _geminiCalibration.WatchdogRetryDelay;
        set => _geminiCalibration.WatchdogRetryDelay = value;
    }
    public bool EnableStartupReserveCheckInSelfTest { get; set; }
    public bool EnableFastCalibrationReturnInSelfTest { get; set; }
    public Func<MihomoApiClient, int, IGeminiNodeProber>? ProberFactory { get; set; }
    public Func<MihomoApiClient, IReadOnlyList<int>, IGeminiNodeProber>? MultiPortProberFactory { get; set; }
    public Func<string, CancellationToken, Task<int?>>? DelayMeasurer { get; set; }

    public GeminiCalibrationStatus BuildStatusSnapshot(bool enabled) =>
        _geminiCalibration.BuildStatusSnapshot(enabled);

    public void RestorePersistedActiveNodeOnStartup(AppConfig config, IReadOnlyList<ServerNode> nodes, ConfigStore? configStore)
    {
        if (string.IsNullOrWhiteSpace(config.GeminiCalibrationActiveNode) || nodes.Count == 0)
        {
            return;
        }

        ServerNode? persistedSmartNode = nodes.FirstOrDefault(n =>
            string.Equals(n.Name, config.GeminiCalibrationActiveNode, StringComparison.Ordinal));
        if (persistedSmartNode is not null)
        {
            _geminiCalibration.RestorePersistedActiveNode(persistedSmartNode.Name, persistedSmartNode.PingMs);
        }
        else
        {
            config.GeminiCalibrationActiveNode = null;
            configStore?.Save(config);
        }
    }

    public void PruneUnavailableNodes(IReadOnlyList<ServerNode> nodes)
    {
        CancelReserveRefill();
        CancelActiveCalibration();
        _geminiCalibration.PruneUnavailableNodes(nodes);
    }

    public (bool TriggerInitial, bool ScheduleStartupReserve) OnCoreStarted(AppConfig config)
    {
        if (config.ManagedGoogle || !config.GeminiCalibrationEnabled)
        {
            return (false, false);
        }

        StartWatchdogLoop();
        if (!_host.IsSelfTestMode() && NeedsInitialCalibration())
        {
            return (true, false);
        }

        if ((!_host.IsSelfTestMode() || EnableStartupReserveCheckInSelfTest) &&
            _geminiCalibration.BuildStatusSnapshot(true).ReserveCount < 2)
        {
            return (false, true);
        }

        return (false, false);
    }

    public void ExecutePostStartActions(bool triggerInitial, bool scheduleStartupReserve)
    {
        if (triggerInitial)
        {
            TriggerBackgroundCalibration();
        }
        else if (scheduleStartupReserve)
        {
            ScheduleStartupReserveCheck();
        }
    }

    public void OnCoreStoppedOrCrashed()
    {
        StopWatchdogLoop();
        CancelReserveRefill();
        CancelActiveCalibration();
    }

    public void SyncAfterBackupRestore()
    {
        AppConfig config = _host.GetConfig();
        if (config.ManagedGoogle)
        {
            OnCoreStoppedOrCrashed();
            return;
        }
        SyncWatchdogForCurrentConfig();
        if (config.GeminiCalibrationEnabled && _host.IsCoreRunning() && !_host.IsSelfTestMode() && NeedsInitialCalibration())
        {
            TriggerBackgroundCalibration();
        }
    }

    public async Task<AppStateSnapshot> SetSettingsAsync(bool enabled, CancellationToken ct = default)
    {
        bool shouldTriggerInitialCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;
        bool shouldTriggerPreviewCalibration = false;

        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            AppConfig config = _host.GetConfig();
            List<ServerNode> nodes = _host.GetNodes();
            if (config.ManagedGoogle && _host.SetManagedAsync != null)
                return await _host.SetManagedAsync(enabled, ct).ConfigureAwait(false);
            bool wasEnabled = config.GeminiCalibrationEnabled;

            if (enabled)
            {
                if (string.IsNullOrWhiteSpace(config.SubscriptionUrl) && nodes.Count == 0)
                {
                    throw new InvalidOperationException(AppLocalization.T("gemini.addSubscriptionFirst"));
                }

                // Restore previously verified node from in-memory hot reserve if still present in subscription.
                GeminiCalibrationStatus cachedStatus = _geminiCalibration.BuildStatusSnapshot(true);
                if (!string.IsNullOrWhiteSpace(cachedStatus.ActiveNode) &&
                    nodes.Any(n => string.Equals(n.Name, cachedStatus.ActiveNode, StringComparison.Ordinal)))
                {
                    config.GeminiCalibrationActiveNode = cachedStatus.ActiveNode;
                }
                else if (!string.IsNullOrWhiteSpace(config.GeminiCalibrationActiveNode) &&
                         nodes.FirstOrDefault(n => string.Equals(n.Name, config.GeminiCalibrationActiveNode, StringComparison.Ordinal)) is { } persistedNode)
                {
                    _geminiCalibration.RestorePersistedActiveNode(persistedNode.Name, persistedNode.PingMs);
                }
                else
                {
                    config.GeminiCalibrationActiveNode = null;
                }

                config.GeminiCalibrationEnabled = true;
            }
            else
            {
                config.GeminiCalibrationEnabled = false;
                OnCoreStoppedOrCrashed();
                // Preserve in-memory hot reserve so re-enabling is instant.
            }

            _host.SaveConfig();

            bool enabledChanged = wasEnabled != config.GeminiCalibrationEnabled;
            if (!_host.IsPreviewMode() && _host.IsCoreRunning() && enabledChanged)
            {
                await _host.RegenerateAndHotReloadAsync(ct, null).ConfigureAwait(false);
                await _host.CloseSmartGoogleAiConnectionsAsync(true, ct).ConfigureAwait(false);
            }
            else if (!_host.IsCoreRunning() || _host.IsPreviewMode())
            {
                _host.UpdatePreviewStatus();
            }

            if (_host.IsPreviewMode())
            {
                if (config.GeminiCalibrationEnabled && NeedsInitialCalibration())
                {
                    shouldTriggerPreviewCalibration = true;
                }
            }
            else
            {
                SyncWatchdogForCurrentConfig();
                if (!_host.IsSelfTestMode() &&
                    config.GeminiCalibrationEnabled &&
                    _host.IsCoreRunning() &&
                    NeedsInitialCalibration())
                {
                    shouldTriggerInitialCalibration = true;
                }
                else if ((!_host.IsSelfTestMode() || EnableStartupReserveCheckInSelfTest) &&
                         config.GeminiCalibrationEnabled &&
                         _host.IsCoreRunning() &&
                         _geminiCalibration.BuildStatusSnapshot(true).ReserveCount < 2)
                {
                    shouldScheduleStartupReserveCheck = true;
                }
            }

            return _host.EmitState();
        }
        finally
        {
            _host.ReleaseOpLock();
            if (shouldTriggerInitialCalibration)
            {
                TriggerBackgroundCalibration();
            }
            else if (shouldScheduleStartupReserveCheck)
            {
                ScheduleStartupReserveCheck();
            }
            else if (shouldTriggerPreviewCalibration)
            {
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await RunPreviewCalibrationAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Preview calibration errors are recorded in GeminiCalibration.LastError.
                    }
                }, CancellationToken.None);
            }
        }
    }

    public async Task<AppStateSnapshot> RunCalibrationNowAsync(CancellationToken ct = default)
    {
        if (_disposed || _host.IsDisposed())
        {
            throw new OperationCanceledException(ct);
        }

        if (_host.IsPreviewMode())
        {
            return await RunPreviewCalibrationAsync(ct).ConfigureAwait(false);
        }

        CancelReserveRefill();
        using CancellationTokenSource runCts = CreateRunCts(ct);

        List<ServerNode> nodesSnapshot;
        bool hotspotLteMode;
        MihomoApiClient? api;
        List<int> probePorts;
        bool fastReturn = !_host.IsSelfTestMode() || EnableFastCalibrationReturnInSelfTest;
        bool shouldRefillReserveInBackground = false;
        IGeminiNodeProber? prober = null;
        bool ownsProber = false;

        try
        {
            await _host.AcquireOpLockAsync(runCts.Token).ConfigureAwait(false);
            try
            {
                runCts.Token.ThrowIfCancellationRequested();
                AppConfig config = _host.GetConfig();
                if (!config.GeminiCalibrationEnabled)
                {
                    throw new InvalidOperationException(AppLocalization.T("gemini.enableFirst"));
                }

                if (!_host.IsCoreRunning() || _host.GetLiveApiClient() is null || _host.GetActivePrimaryProbePort() <= 0)
                {
                    throw new InvalidOperationException(AppLocalization.T("gemini.startCoreFirst"));
                }

                if (config.ManagedGoogle)
                {
                    _host.RequestManagedCheck?.Invoke();
                    return _host.EmitState();
                }
                if (_host.ProbeAllowed?.Invoke() == false) return _host.EmitState();
                List<ServerNode> nodes = _host.GetNodes();
                if (nodes.Count == 0)
                {
                    throw new InvalidOperationException(AppLocalization.T("gemini.emptyServerList"));
                }

                nodesSnapshot = [.. nodes];
                hotspotLteMode = config.HotspotLteMode;
                api = _host.GetLiveApiClient();
                probePorts = [.. _host.GetActiveProbePorts()];
            }
            finally
            {
                _host.ReleaseOpLock();
            }

            (prober, ownsProber) = CreateProber(api!, probePorts);

            List<ServerNode> candidateNodes = await PreFilterCandidatesByPingAsync(
                nodesSnapshot,
                hotspotLteMode,
                runCts.Token).ConfigureAwait(false);

            bool foundClean = await _geminiCalibration.CalibrateAsync(
                candidateNodes,
                prober,
                ApplyCalibratedNodeToSmartGoogleAiAsync,
                hotspotLteMode,
                onProgress: NotifyState,
                fastReturnOnFirstClean: fastReturn,
                ct: runCts.Token).ConfigureAwait(false);

            GeminiCalibrationStatus status = _geminiCalibration.BuildStatusSnapshot(_host.GetConfig().GeminiCalibrationEnabled);

            if (foundClean && !string.IsNullOrWhiteSpace(status.ActiveNode))
            {
                if (fastReturn && status.ReserveCount < GeminiCalibrationService.TargetCleanPoolSize - 1)
                {
                    shouldRefillReserveInBackground = true;
                }

                _host.EmitToast("success", AppLocalization.F("gemini.toastReady", _host.NodeLabel(status.ActiveNode), status.ReserveCount));
            }
            else if (!string.IsNullOrWhiteSpace(status.LastError))
            {
                _host.EmitToast("warning", status.LastError);
            }

            return _host.EmitState();
        }
        finally
        {
            if (ownsProber && prober is IDisposable disposableProber)
            {
                disposableProber.Dispose();
            }

            ClearRunCts(runCts);
            if (shouldRefillReserveInBackground && !_disposed && !_host.IsDisposed() &&
                _host.GetConfig().GeminiCalibrationEnabled && _host.IsCoreRunning())
            {
                TriggerBackgroundReserveRefill();
            }
        }
    }

    public async Task<GeminiWatchdogOutcome> RunWatchdogTickAsync(CancellationToken ct = default)
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() || !_host.GetConfig().GeminiCalibrationEnabled)
        {
            return GeminiWatchdogOutcome.Skipped;
        }

        List<ServerNode> nodesSnapshot;
        bool hotspotLteMode;
        MihomoApiClient? api;
        List<int> probePorts;

        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            AppConfig config = _host.GetConfig();
            List<ServerNode> nodes = _host.GetNodes();
            if (config.ManagedGoogle || !config.GeminiCalibrationEnabled || _host.ProbeAllowed?.Invoke() == false ||
                !_host.IsCoreRunning() ||
                _host.GetLiveApiClient() is null ||
                _host.GetActivePrimaryProbePort() <= 0 ||
                nodes.Count == 0)
            {
                return GeminiWatchdogOutcome.Skipped;
            }

            nodesSnapshot = [.. nodes];
            hotspotLteMode = config.HotspotLteMode;
            api = _host.GetLiveApiClient();
            probePorts = [.. _host.GetActiveProbePorts()];
        }
        finally
        {
            _host.ReleaseOpLock();
        }

        string? currentLeafNode = await RoutingEngine.ResolveCurrentGroupLeafNodeAsync(
            api!,
            MihomoConfigGenerator.SmartGoogleAiGroupName,
            ct).ConfigureAwait(false);

        (IGeminiNodeProber prober, bool ownsProber) = CreateProber(api!, probePorts);
        Func<string, CancellationToken, Task<int?>>? delayMeasurer = DelayMeasurer;
        bool fastReturn = !_host.IsSelfTestMode() || EnableFastCalibrationReturnInSelfTest;
        bool shouldRefillReserve = false;
        try
        {
            GeminiWatchdogOutcome outcome = await _geminiCalibration.CheckCurrentAndFailoverAsync(
                currentLeafNode,
                nodesSnapshot,
                prober,
                ApplyCalibratedNodeToSmartGoogleAiAsync,
                hotspotLteMode,
                onProgress: NotifyState,
                measureDelayAsync: delayMeasurer,
                fastReturnOnFirstClean: fastReturn,
                verifyReserve: true,
                ct: ct).ConfigureAwait(false);

            GeminiCalibrationStatus st = _geminiCalibration.BuildStatusSnapshot(_host.GetConfig().GeminiCalibrationEnabled);
            if (outcome is GeminiWatchdogOutcome.FailedOverFromReserve or GeminiWatchdogOutcome.RefilledPool)
            {
                if (!string.IsNullOrWhiteSpace(st.ActiveNode))
                {
                    _host.EmitToast("info", AppLocalization.F("gemini.toastSwitched", _host.NodeLabel(st.ActiveNode)));
                }
            }

            if ((outcome == GeminiWatchdogOutcome.Healthy && st.ReserveCount < 2) ||
                (outcome == GeminiWatchdogOutcome.RefilledPool && fastReturn && st.ReserveCount < GeminiCalibrationService.TargetCleanPoolSize - 1))
            {
                shouldRefillReserve = true;
            }

            NotifyState();
            return outcome;
        }
        finally
        {
            if (ownsProber && prober is IDisposable disposableProber)
            {
                disposableProber.Dispose();
            }

            if (shouldRefillReserve && !_disposed && !_host.IsDisposed() &&
                _host.GetConfig().GeminiCalibrationEnabled && _host.IsCoreRunning())
            {
                TriggerBackgroundReserveRefill();
            }
        }
    }

    public async Task<int> RunReserveRefillAsync(CancellationToken ct = default)
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() || !_host.GetConfig().GeminiCalibrationEnabled)
        {
            return 0;
        }

        List<ServerNode> nodesSnapshot;
        bool hotspotLteMode;
        MihomoApiClient? api;
        List<int> probePorts;

        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            AppConfig config = _host.GetConfig();
            List<ServerNode> nodes = _host.GetNodes();
            if (config.ManagedGoogle || !config.GeminiCalibrationEnabled || _host.ProbeAllowed?.Invoke() == false ||
                !_host.IsCoreRunning() ||
                _host.GetLiveApiClient() is null ||
                _host.GetActivePrimaryProbePort() <= 0 ||
                nodes.Count == 0)
            {
                return 0;
            }

            if (_geminiCalibration.BuildStatusSnapshot(true).ReserveCount >= GeminiCalibrationService.TargetCleanPoolSize - 1)
            {
                return 0;
            }

            nodesSnapshot = [.. nodes];
            hotspotLteMode = config.HotspotLteMode;
            api = _host.GetLiveApiClient();
            probePorts = [.. _host.GetActiveProbePorts()];
        }
        finally
        {
            _host.ReleaseOpLock();
        }

        string? currentLeafNode = await RoutingEngine.ResolveCurrentGroupLeafNodeAsync(
            api!,
            MihomoConfigGenerator.SmartGoogleAiGroupName,
            ct).ConfigureAwait(false);

        (IGeminiNodeProber prober, bool ownsProber) = CreateProber(api!, probePorts);
        try
        {
            List<ServerNode> candidateNodes = await PreFilterCandidatesByPingAsync(
                nodesSnapshot,
                hotspotLteMode,
                ct).ConfigureAwait(false);

            // Preserve existing in-memory reserve nodes in the available set so a single 1200ms pre-filter miss doesn't drop them.
            GeminiCalibrationStatus currentStatus = _geminiCalibration.BuildStatusSnapshot(true);
            if (currentStatus.ReserveNodes.Count > 0 && candidateNodes.Count < nodesSnapshot.Count)
            {
                HashSet<string> candidateNames = new(candidateNodes.Select(n => n.Name), StringComparer.Ordinal);
                foreach (string reserveName in currentStatus.ReserveNodes)
                {
                    if (!candidateNames.Contains(reserveName) &&
                        nodesSnapshot.FirstOrDefault(n => string.Equals(n.Name, reserveName, StringComparison.Ordinal)) is { } reserveNode)
                    {
                        candidateNodes.Add(reserveNode);
                        candidateNames.Add(reserveName);
                    }
                }
            }

            int added = await _geminiCalibration.RefillReserveAsync(
                currentLeafNode,
                candidateNodes,
                prober,
                hotspotLteMode,
                onProgress: NotifyState,
                ct: ct).ConfigureAwait(false);

            if (added > 0)
            {
                NotifyState();
            }

            return added;
        }
        finally
        {
            if (ownsProber && prober is IDisposable disposableProber)
            {
                disposableProber.Dispose();
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        BackgroundChecks.Cancel(_disposeCts);
        OnCoreStoppedOrCrashed();

        Task? bgTask;
        lock (_runLock) { bgTask = _backgroundCalibrationTask; }
        Task? reserveTask;
        lock (_reserveLock) { reserveTask = _reserveTask; }

        BackgroundChecks.WaitForStop(bgTask, TimeSpan.FromSeconds(1.5));
        BackgroundChecks.WaitForStop(reserveTask, TimeSpan.FromSeconds(1.5));

        _geminiCalibration.Dispose();
        _disposeCts.Dispose();
    }

    private async Task<AppStateSnapshot> RunPreviewCalibrationAsync(CancellationToken ct)
    {
        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            AppConfig config = _host.GetConfig();
            if (!config.GeminiCalibrationEnabled)
            {
                throw new InvalidOperationException(AppLocalization.T("gemini.enableFirst"));
            }

            List<ServerNode> nodes = _host.GetNodes();
            List<ServerNode> candidates = GeminiCalibrationService.SelectCandidates(nodes, config.HotspotLteMode);
            if (candidates.Count == 0)
            {
                throw new InvalidOperationException(AppLocalization.T("gemini.noEligibleNodes"));
            }

            PreviewStaticProber previewProber = new();
            await _geminiCalibration.CalibrateAsync(
                nodes,
                previewProber,
                (nodeName, _) =>
                {
                    config.GeminiCalibrationActiveNode = nodeName;
                    return Task.CompletedTask;
                },
                config.HotspotLteMode,
                onProgress: NotifyState,
                confirmFirstCandidateOnWeb: false,
                ct: ct).ConfigureAwait(false);

            return _host.EmitState();
        }
        finally
        {
            _host.ReleaseOpLock();
        }
    }

    private async Task ApplyCalibratedNodeToSmartGoogleAiAsync(string cleanNodeName, CancellationToken ct)
    {
        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            AppConfig config = _host.GetConfig();
            if (config.ManagedGoogle || !config.GeminiCalibrationEnabled || _host.ProbeAllowed?.Invoke() == false)
            {
                return;
            }

            List<ServerNode> nodes = _host.GetNodes();
            bool hadValidNode = !string.IsNullOrWhiteSpace(config.GeminiCalibrationActiveNode) &&
                nodes.Any(n => string.Equals(n.Name, config.GeminiCalibrationActiveNode, StringComparison.Ordinal));

            if (!nodes.Any(n => n.Name == cleanNodeName && n.Chain == null))
                throw new InvalidOperationException(AppLocalization.T("recovery.unavailable"));
            string? before = config.GeminiCalibrationActiveNode;
            var api = _host.GetLiveApiClient();
            if (!_host.IsCoreRunning() || api == null) throw new OperationCanceledException(ct);
            const string group = MihomoConfigGenerator.SmartGoogleAiGroupName;
            bool attempted = false;
            try
            {
                ct.ThrowIfCancellationRequested();
                attempted = true;
                if (hadValidNode)
                    await _host.SwitchSmartGoogleAiSelectorAsync(cleanNodeName, ct).ConfigureAwait(false);
                config.GeminiCalibrationActiveNode = cleanNodeName;
                var generated = _host.GenerateConfigForCurrentRuntime();
                if (!hadValidNode)
                    await _host.RegenerateAndHotReloadAsync(ct, generated).ConfigureAwait(false);
                if (await api.SelectorAsync(group, ct).ConfigureAwait(false) != cleanNodeName ||
                    !_host.IsSelfTestMode() && !await api.CheckRouteAsync(group, ct).ConfigureAwait(false) ||
                    _host.GetLiveApiClient() != api || !_host.IsCoreRunning() ||
                    await api.SelectorAsync(group, ct).ConfigureAwait(false) != cleanNodeName)
                    throw new InvalidOperationException(AppLocalization.T("recovery.failed"));
                await _host.UpdateGeneratedAndRefreshActiveAsync(generated, ct).ConfigureAwait(false);
                ct.ThrowIfCancellationRequested();
                _host.SaveConfig();
            }
            catch
            {
                config.GeminiCalibrationActiveNode = before;
                if (attempted)
                {
                    using var rollback = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                    try
                    {
                        var restored = _host.GenerateConfigForCurrentRuntime();
                        if (hadValidNode)
                            await _host.SwitchSmartGoogleAiSelectorAsync(before!, rollback.Token).ConfigureAwait(false);
                        else
                            await _host.RegenerateAndHotReloadAsync(rollback.Token, restored).ConfigureAwait(false);
                        if (await api.SelectorAsync(group, rollback.Token).ConfigureAwait(false) != restored.ActiveSmartGoogleAiNode)
                            throw new InvalidOperationException();
                        await _host.UpdateGeneratedAndRefreshActiveAsync(restored, rollback.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        await _host.FailClosedAsync().ConfigureAwait(false);
                        throw new InvalidOperationException(AppLocalization.T("recovery.restore"));
                    }
                }
                throw;
            }

            await _host.CloseSmartGoogleAiConnectionsAsync(!hadValidNode, ct).ConfigureAwait(false);
            NotifyState();
        }
        finally
        {
            _host.ReleaseOpLock();
        }
    }

    private bool NeedsInitialCalibration()
    {
        GeminiCalibrationStatus snapshot = _geminiCalibration.BuildStatusSnapshot(_host.GetConfig().GeminiCalibrationEnabled);
        if (string.IsNullOrWhiteSpace(snapshot.ActiveNode))
        {
            return true;
        }

        return !_host.GetNodes().Any(n => string.Equals(n.Name, snapshot.ActiveNode, StringComparison.Ordinal));
    }

    private void TriggerBackgroundCalibration()
    {
        if (_disposed || _host.IsDisposed())
        {
            return;
        }

        CancellationToken disposeToken;
        try { disposeToken = _disposeCts.Token; }
        catch (ObjectDisposedException) { return; }

        Task task = Task.Run(async () =>
        {
            try
            {
                await RunCalibrationNowAsync(disposeToken).ConfigureAwait(false);
            }
            catch
            {
                // Background initial calibration errors are recorded in GeminiCalibration.LastError.
            }
        });
        lock (_runLock)
        {
            _backgroundCalibrationTask = task;
        }
    }

    private void SyncWatchdogForCurrentConfig()
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode())
        {
            return;
        }

        if (_host.GetConfig().GeminiCalibrationEnabled && _host.IsCoreRunning())
        {
            StartWatchdogLoop();
        }
        else
        {
            StopWatchdogLoop();
        }
    }

    internal void RequestWatchdog()
    {
        lock (_watchdogLoopLock)
        {
            if (_wakeWatchdog is { CurrentCount: 0 } wake) wake.Release();
        }
    }

    private void StartWatchdogLoop()
    {
        StopWatchdogLoop();
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() ||
            !_host.GetConfig().GeminiCalibrationEnabled || !_host.IsCoreRunning())
        {
            return;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        TimeSpan interval = WatchdogInterval > TimeSpan.Zero
            ? WatchdogInterval
            : GeminiCalibrationService.DefaultWatchdogInterval;

        lock (_watchdogLoopLock)
        {
            if (_disposed || _host.IsDisposed())
            {
                cts.Dispose();
                return;
            }

            _watchdogCts = cts;
            var wake = _wakeWatchdog = new SemaphoreSlim(0, 1);
            _watchdogTask = Task.Run(async () =>
            {
                try
                {
                    long nextSignal = 0;
                    while (!token.IsCancellationRequested)
                    {
                        bool signalled = await wake.WaitAsync(interval, token).ConfigureAwait(false);
                        if (signalled && Environment.TickCount64 < nextSignal) continue;
                        if (_disposed || _host.IsDisposed() || !_host.IsCoreRunning() || !_host.GetConfig().GeminiCalibrationEnabled)
                        {
                            break;
                        }

                        try
                        {
                            await RunWatchdogTickAsync(token).ConfigureAwait(false);
                            nextSignal = Environment.TickCount64 + 5000;
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            break;
                        }
                        catch
                        {
                            // Watchdog is best-effort and must not crash the core loop.
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    // Expected on stop or disable.
                }
            });
        }
    }

    private void StopWatchdogLoop()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_watchdogLoopLock)
        {
            cts = _watchdogCts;
            task = _watchdogTask;
            _watchdogCts = null;
            _wakeWatchdog = null;
            _watchdogTask = null;
        }

        if (cts is null)
        {
            return;
        }

        BackgroundChecks.StopLoop(cts, task);
    }

    private CancellationTokenSource CreateRunCts(CancellationToken callerCt)
    {
        CancellationTokenSource linked;
        CancellationTokenSource? previous;
        lock (_runLock)
        {
            if (_disposed)
            {
                linked = new CancellationTokenSource();
                linked.Cancel();
                return linked;
            }

            linked = CancellationTokenSource.CreateLinkedTokenSource(callerCt, _disposeCts.Token);
            previous = _runCts;
            _runCts = linked;
        }

        BackgroundChecks.Cancel(previous);
        return linked;
    }

    private void ClearRunCts(CancellationTokenSource current)
    {
        lock (_runLock)
        {
            if (ReferenceEquals(_runCts, current))
            {
                _runCts = null;
            }
        }
    }

    private void CancelActiveCalibration()
    {
        CancellationTokenSource? active;
        lock (_runLock)
        {
            active = _runCts;
            _runCts = null;
        }

        BackgroundChecks.Cancel(active);
    }

    private (IGeminiNodeProber Prober, bool OwnsProber) CreateProber(
        MihomoApiClient api,
        IReadOnlyList<int> probePorts)
    {
        if (MultiPortProberFactory is not null)
        {
            return (MultiPortProberFactory(api, probePorts), false);
        }

        if (ProberFactory is not null)
        {
            return (ProberFactory(api, probePorts[0]), false);
        }

        return (new MihomoGeminiNodeProber(api, probePorts), true);
    }

    private async Task<List<ServerNode>> PreFilterCandidatesByPingAsync(
        List<ServerNode> nodesSnapshot,
        bool hotspotLteMode,
        CancellationToken ct)
    {
        Func<string, CancellationToken, Task<int?>>? delayMeasurer = DelayMeasurer;
        // A shared /delay measurement changes the country url-test winner.
        // Production ranks by isolated response time only.
        if (delayMeasurer is null) return [.. nodesSnapshot.Select(n => n.ForProbe(null))];

        List<ServerNode> candidates =
        [
            .. GeminiCalibrationService
                .SelectCandidates(nodesSnapshot, hotspotLteMode)
                .Take(GeminiCalibrationService.MaxCandidatesPerRun)
        ];
        if (candidates.Count == 0)
        {
            return nodesSnapshot;
        }

        List<ServerNode> alive = [];
        object aliveLock = new();
        using SemaphoreSlim gate = new(14, 14);

        Task[] tasks = [.. candidates.Select(async node =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                int? delay = await delayMeasurer(node.Name, ct).ConfigureAwait(false);
                if (delay is > 0)
                {
                    lock (aliveLock)
                    {
                        alive.Add(node.ForProbe(delay));
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Non-fatal per-node pre-filter failure.
            }
            finally
            {
                gate.Release();
            }
        })];

        await Task.WhenAll(tasks).ConfigureAwait(false);

        // A missing latency sample cannot veto a service check.
        return alive.Count > 0 ? alive : nodesSnapshot;
    }

    private CancellationTokenSource? TryReplaceReserveCts()
    {
        CancellationTokenSource next;
        CancellationTokenSource? previous;
        lock (_reserveLock)
        {
            if (_disposed)
            {
                return null;
            }

            next = CancellationTokenSource.CreateLinkedTokenSource(_disposeCts.Token);
            previous = _reserveCts;
            _reserveCts = next;
        }

        BackgroundChecks.Cancel(previous);
        return next;
    }

    private void ClearReserveCts(CancellationTokenSource current)
    {
        lock (_reserveLock)
        {
            if (ReferenceEquals(_reserveCts, current))
            {
                _reserveCts = null;
            }
        }
    }

    private void CancelReserveRefill()
    {
        CancellationTokenSource? active;
        lock (_reserveLock)
        {
            active = _reserveCts;
            _reserveCts = null;
        }

        BackgroundChecks.Cancel(active);
    }

    private void ScheduleStartupReserveCheck()
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() ||
            !_host.GetConfig().GeminiCalibrationEnabled || !_host.IsCoreRunning())
        {
            return;
        }

        CancellationTokenSource? cts = TryReplaceReserveCts();
        if (cts is null)
        {
            return;
        }

        CancellationToken token = cts.Token;
        TimeSpan delay = StartupReserveDelay > TimeSpan.Zero
            ? StartupReserveDelay
            : TimeSpan.FromSeconds(25);

        Task task = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(delay, token).ConfigureAwait(false);
                if (token.IsCancellationRequested ||
                    _disposed ||
                    _host.IsDisposed() ||
                    !_host.IsCoreRunning() ||
                    !_host.GetConfig().GeminiCalibrationEnabled)
                {
                    return;
                }

                // First verify current active node via watchdog: if dead/geo-blocked, failover immediately;
                // if healthy and ReserveCount < 2, watchdog triggers silent reserve refill without touching SMART_GOOGLE_AI.
                await RunWatchdogTickAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when cancelled by StopCore, disable, or manual calibration.
            }
            catch
            {
                // Best-effort startup check must not crash background thread.
            }
            finally
            {
                ClearReserveCts(cts);
                cts.Dispose();
            }
        });
        lock (_reserveLock) { _reserveTask = task; }
    }

    private void TriggerBackgroundReserveRefill()
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() ||
            !_host.GetConfig().GeminiCalibrationEnabled || !_host.IsCoreRunning())
        {
            return;
        }

        CancellationTokenSource? cts = TryReplaceReserveCts();
        if (cts is null)
        {
            return;
        }

        CancellationToken token = cts.Token;

        Task task = Task.Run(async () =>
        {
            try
            {
                await RunReserveRefillAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected when cancelled by StopCore, disable, or manual calibration.
            }
            catch
            {
                // Background reserve refill is best-effort.
            }
            finally
            {
                ClearReserveCts(cts);
                cts.Dispose();
            }
        });
        lock (_reserveLock) { _reserveTask = task; }
    }

    private sealed class PreviewStaticProber : IGeminiNodeProber
    {
        public Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct) =>
            Task.FromResult(new GeminiProbeResult(GeminiProbeVerdict.Clean, 403, "Preview clean"));

        public Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct) =>
            Task.FromResult(GeminiProbeVerdict.Clean);
    }
}
