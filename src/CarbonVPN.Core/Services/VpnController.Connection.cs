using System.Net.NetworkInformation;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public enum ConnectionStage { Start, Blocked, Profiles, CoreStart, Route, Ready, StartFailed, Stop, CoreExit }

public sealed partial class VpnController
{
    private int _connectionRequests;
    private SemaphoreSlim? _startupWake;

    private static void WakeStartup(SemaphoreSlim? signal)
    {
        try { signal?.Release(); }
        catch (Exception ex) when (ex is SemaphoreFullException or ObjectDisposedException) { }
    }

    // An explicit stop or another start supersedes the pending logon retry.
    public async Task RetryOfflineStartupAsync(CancellationToken ct)
    {
        int initial = Volatile.Read(ref _connectionRequests);
        if (_config.SimpleMode)
        {
            // Capture the request generation before the asynchronous adapter
            // check, so a manual Stop during enumeration still wins.
            if (await Task.Run(UplinkAvailable, ct).ConfigureAwait(false) ||
                initial != Volatile.Read(ref _connectionRequests) || IsCoreEffectivelyRunning || _disposed) return;
            using var wake = new SemaphoreSlim(0, 1);
            if (Interlocked.CompareExchange(ref _startupWake, wake, null) != null) return;
            void Online(object? _, EventArgs e) => WakeStartup(wake);
            try
            {
                NetworkChange.NetworkAvailabilityChanged += Online;
                NetworkChange.NetworkAddressChanged += Online;
                NotifyStateChanged();
                while (initial == Volatile.Read(ref _connectionRequests) && !IsCoreEffectivelyRunning && !_disposed)
                {
                    if (!UplinkAvailable())
                    {
                        await wake.WaitAsync(RouteRecovery.RetryMs, ct).ConfigureAwait(false);
                        continue;
                    }
                    try { await StartCoreCoreAsync(false, ct, initial).ConfigureAwait(false); }
                    catch (Exception ex) when (ex is not OperationCanceledException && !UplinkAvailable())
                    {
                        if (Volatile.Read(ref _connectionRequests) != initial + 1) return;
                        initial++;
                        continue;
                    }
                    return;
                }
            }
            finally
            {
                NetworkChange.NetworkAddressChanged -= Online;
                NetworkChange.NetworkAvailabilityChanged -= Online;
                if (Interlocked.CompareExchange(ref _startupWake, null, wake) == wake && !_disposed)
                    NotifyStateChanged();
            }
            return;
        }
        if (NetworkInterface.GetIsNetworkAvailable()) return;
        foreach (int seconds in new[] { 2, 4, 8, 16, 30 })
        {
            await Task.Delay(TimeSpan.FromSeconds(seconds), ct).ConfigureAwait(false);
            if (initial != Volatile.Read(ref _connectionRequests) || IsCoreEffectivelyRunning || _disposed) return;
            if (!System.Net.NetworkInformation.NetworkInterface.GetIsNetworkAvailable()) continue;
            try { await StartCoreCoreAsync(false, ct, initial).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                // StartCoreCoreAsync already records and reports the failure.
            }
            return;
        }
    }

    public Task<AppStateSnapshot> StartCoreAsync(bool bypassForeignCheck = false, CancellationToken ct = default) =>
        StartCoreCoreAsync(bypassForeignCheck, ct).ContinueWith(
            t =>
            {
                t.GetAwaiter().GetResult();
                return GetSnapshot();
            },
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default);

    public async Task<TrayState> StartCoreForTrayAsync(bool bypassForeignCheck = false, CancellationToken ct = default)
    {
        await StartCoreCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task StartCoreCoreAsync(bool bypassForeignCheck, CancellationToken ct, int? retryFor = null, bool lockHeld = false)
    {
        bool shouldTriggerInitialGeminiCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;

        if (!lockHeld) await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (retryFor.HasValue && retryFor != Volatile.Read(ref _connectionRequests)) return;
            Interlocked.Increment(ref _connectionRequests);
            if (!retryFor.HasValue) WakeStartup(Interlocked.Exchange(ref _startupWake, null));
            if (IsPreviewMode)
            {
                _core.StartPreview(_config);
                _lastError = null;
                EmitToast("info", AppLocalization.T("controller.previewStarted"));
                NotifyStateChanged();
                return;
            }

            if (_core.IsRunning)
            {
                NotifyStateChanged();
                return;
            }

            ConnectionProgress?.Invoke(ConnectionStage.Start, 0, null);
            _core.EnsureSelfTestBackendIfNeeded();
            RunInStateLock(() => _lastError = null);
            _core.ClearFallbackSuggestion();
            List<AdapterCandidate> adapters = await ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning foreignVpn = ForeignVpnDetector.Detect(_core.ProcessId, _core.RuntimeDir);
            RunInStateLock(() =>
            {
                _adapters = adapters;
                _foreignVpn = foreignVpn;
            });

            if (_foreignVpn.BlocksStart(bypassForeignCheck, enableTun: EffectiveEnableTun))
            {
                ConnectionProgress?.Invoke(ConnectionStage.Blocked, 0, null);
                RunInStateLock(() => _lastError = _foreignVpn.Summary);
                EmitToast("warning", _foreignVpn.Summary);
                NotifyStateChanged();
                return;
            }

            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStarting")).ConfigureAwait(false);
            await _ping.StopProbeSupervisorAsync().ConfigureAwait(false);
            if (!IsSelfTestMode) _core.CleanupOrphanedOwnMihomoProcesses(_ping.ProbeProcessId);

            ConnectionProgress?.Invoke(ConnectionStage.Profiles, 0, null);
            await _subscriptions.EnsureNodesLoadedForStartAsync(ct).ConfigureAwait(false);

            ConnectionProgress?.Invoke(ConnectionStage.CoreStart, 0, null);
            (_, bool useSystemProxy) = await _core.StartCoreProcessAsync(
                _config,
                _subscriptions.Nodes,
                IsPreferredHotspotInterfaceUp(),
                generated => _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries),
                ct).ConfigureAwait(false);

            ConnectionProgress?.Invoke(ConnectionStage.Route, 0, null);
            await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
                .ConfigureAwait(false);
            _guard.Start();
            _radar.StartPolling();
            if (_config.AutoPingEnabled)
            {
                _ping.StartAutoPingLoop();
            }

            (shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck) = _gemini.OnCoreStarted(_config);
            StartRecovery();
            StartGamePriority();

            ConnectionProgress?.Invoke(ConnectionStage.Ready, 0, null);
            EmitToast("success", IsSelfTestMode
                ? AppLocalization.T("controller.startedSelfTest")
                : useSystemProxy
                    ? AppLocalization.T("controller.startedSystemProxy")
                    : AppLocalization.T("controller.startedTun"));
            NotifyStateChanged();
        }
        catch (Exception ex)
        {
            ConnectionProgress?.Invoke(ConnectionStage.StartFailed, 0, ex);
            string safeErr = CoreErrorSanitizer.SanitizeUiError(ex.Message);
            RunInStateLock(() => _lastError = safeErr);
            _core.RecordStartFailure(_config, ex);
            if (!retryFor.HasValue || Volatile.Read(ref _startupWake) == null || UplinkAvailable())
                EmitToast("error", AppLocalization.F("controller.startFailed", safeErr));
            NotifyStateChanged();
            throw;
        }
        finally
        {
            if (!lockHeld) _opLock.Release();
            _gemini.ExecutePostStartActions(shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck);
        }
    }

    public async Task<AppStateSnapshot> StopCoreAsync(CancellationToken ct = default)
    {
        await StopCoreCoreAsync(ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> StopCoreForTrayAsync(CancellationToken ct = default)
    {
        await StopCoreCoreAsync(ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task StopCoreCoreAsync(CancellationToken ct, bool lockHeld = false)
    {
        Interlocked.Increment(ref _connectionRequests);
        var waiting = Interlocked.Exchange(ref _startupWake, null);
        WakeStartup(waiting);
        if (!lockHeld) await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (waiting != null && !IsCoreEffectivelyRunning)
            {
                // Cancelling a pending logon has no effect on Guard or the Windows proxy.
                _lastError = null;
                NotifyStateChanged();
                return;
            }
            if (IsPreviewMode)
            {
                _core.StopPreview();
                _radar.ResetSpeeds();
                _lastError = null;
                EmitToast("info", AppLocalization.T("controller.previewStopped"));
                NotifyStateChanged();
                return;
            }

            ConnectionProgress?.Invoke(ConnectionStage.Stop, 0, null);
            // Restore Windows System Proxy BEFORE stopping mihomo so apps never hit a dead loopback port.
            try { _core.RestoreSystemProxy(); }
            catch (InvalidOperationException failure)
            {
                RunInStateLock(() => _lastError = failure.Message);
                EmitToast("error", failure.Message);
                NotifyStateChanged();
                throw;
            }
            await _guard.StopAsync().ConfigureAwait(false);
            StopRecovery();
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStopped")).ConfigureAwait(false);
            _gemini.OnCoreStoppedOrCrashed();
            _ping.StopAutoPingLoop();
            _radar.StopPolling();
            await _insights.CollectTrafficAsync(CancellationToken.None, final: true).ConfigureAwait(false);
            try { await _core.StopCoreProcessAsync().ConfigureAwait(false); }
            catch (Exception ex)
            {
                _lastError = AppLocalization.T("controller.stopFailed");
                if (_core.IsRunning)
                {
                    _guard.Start();
                    StartRecovery();
                    _radar.StartPolling();
                    if (_config.AutoPingEnabled) _ping.StartAutoPingLoop();
                }
                NotifyStateChanged();
                throw new InvalidOperationException(_lastError, ex);
            }
            _radar.ResetSpeeds();
            _lastError = null;
            EmitToast("info", AppLocalization.T("controller.stopped"));
            NotifyStateChanged();
        }
        finally
        {
            if (!lockHeld) _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ToggleMainVpnAsync(bool enabled, CancellationToken ct = default)
    {
        await ToggleMainVpnCoreAsync(enabled, ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> ToggleMainVpnForTrayAsync(bool enabled, CancellationToken ct = default)
    {
        await ToggleMainVpnCoreAsync(enabled, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task ToggleMainVpnCoreAsync(bool enabled, CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var draft = _config.CopyForSettings();
            draft.MainVpnEnabled = enabled;
            await ApplyMainSelectionAsync(draft, ct).ConfigureAwait(false);
            _core.UpdateConnectedSince(_config);

            EmitToast("info", enabled ? AppLocalization.T("controller.mainVpnOn") : _config.GuardEnabled
                ? AppLocalization.T("controller.mainVpnOffGuard")
                : AppLocalization.T("controller.mainVpnOffDirect"));
            NotifyStateChanged();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SelectMainCountryAsync(
        string countryCode,
        string? pinnedServer = null,
        CancellationToken ct = default)
    {
        await SelectMainCountryCoreAsync(countryCode, pinnedServer, ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> SelectMainCountryForTrayAsync(
        string countryCode,
        string? pinnedServer = null,
        CancellationToken ct = default)
    {
        await SelectMainCountryCoreAsync(countryCode, pinnedServer, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    public async Task<TrayState> RefreshSubscriptionForTrayAsync(CancellationToken ct = default)
    {
        await _subscriptions.RefreshFromTrayAsync(ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task SelectMainCountryCoreAsync(
        string countryCode,
        string? pinnedServer,
        CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? selection = string.IsNullOrWhiteSpace(pinnedServer)
                ? null
                : _subscriptions.ResolveServerKey(pinnedServer.Trim());
            var draft = _config.CopyForSettings();
            draft.MainVpnEnabled = true;
            draft.MainCountryCode = string.IsNullOrWhiteSpace(countryCode) ? "DE" : countryCode.Trim().ToUpperInvariant();
            draft.MainSelectionMode = selection is null ? "CountryAuto" : "PinnedServer";
            draft.MainPinnedServer = selection;
            draft.MainRecovery = draft.MainRecovery with { Current = null };
            await ApplyMainSelectionAsync(draft, ct).ConfigureAwait(false);
            _core.UpdateConnectedSince(_config);

            if (!string.IsNullOrWhiteSpace(pinnedServer))
            {
                EmitToast("info", AppLocalization.F("controller.mainExit", NodeLabel(_routing.ActiveMainNode)));
            }
            else
            {
                string countryRu = _subscriptions.Countries
                    .FirstOrDefault(c => string.Equals(c.CountryCode, _config.MainCountryCode, StringComparison.OrdinalIgnoreCase))
                    ?.CountryNameRu ?? _config.MainCountryCode;
                string countryName = AppLocalization.CountryName(_config.MainCountryCode, countryRu);
                EmitToast("info", AppLocalization.F("controller.mainCountry", countryName));
            }

            NotifyStateChanged();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> ToggleHotspotLteAsync(
        bool enabled,
        string? interfaceName = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var adapters = await ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            var draft = _config.CopyForSettings();
            bool needsReload = RoutingEngine.ApplyHotspotLte(draft, adapters, enabled, interfaceName);
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.adapterChanged")).ConfigureAwait(false);
            bool interfaceUp = RoutingEngine.IsPreferredHotspotInterfaceUp(draft, adapters);
            var generated = await CommitRoutingSettingsAsync(draft, ct, interfaceUp).ConfigureAwait(false);
            RunInStateLock(() => _adapters = adapters);
            if (!needsReload) return EmitState();
            await _routing.CloseMainConnectionsBestEffortAsync(
                _core.ApiClient,
                _core.IsRunning,
                _config,
                generated.AllSelectorTargets(_config.Tunnels),
                ct).ConfigureAwait(false);
            EmitToast("info", enabled ? AppLocalization.T("controller.lteOn") : AppLocalization.T("controller.lteOff"));
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetConnectionModeAsync(
        string mode,
        bool startCore = false,
        bool bypassForeignCheck = false,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(mode) ||
            (!string.Equals(mode.Trim(), ConnectionModes.Tun, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(mode.Trim(), ConnectionModes.SystemProxy, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException(AppLocalization.T("controller.unknownConnectionMode"), nameof(mode));
        }

        string normalized = ConnectionModes.Normalize(mode);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (normalized == ConnectionModes.SystemProxy && _config.GuardEnabled)
            {
                throw new InvalidOperationException(AppLocalization.T("controller.disableGuardForProxy"));
            }

            if (IsPreviewMode)
            {
                _core.ApplyPreviewConnectionMode(_config, normalized, startCore);
                _lastError = null;
                EmitToast("info", normalized == ConnectionModes.SystemProxy
                    ? AppLocalization.T("controller.modeSystemProxy")
                    : AppLocalization.T("controller.modeTun"));
                return EmitState();
            }

            var previous = _config.ConnectionMode;
            bool running = _core.IsRunning;
            if (previous == normalized && (running || !startCore)) return EmitState();
            if (running) await StopCoreCoreAsync(ct, lockHeld: true).ConfigureAwait(false);
            try
            {
                ct.ThrowIfCancellationRequested();
                RunInStateLock(() => _config.ConnectionMode = normalized);
                _core.ClearFallbackSuggestion();
                _lastError = null;
                if (running || startCore)
                {
                    await StartCoreCoreAsync(bypassForeignCheck, ct, lockHeld: true).ConfigureAwait(false);
                    if (!_core.IsRunning) throw new InvalidOperationException(_lastError);
                }
                else UpdatePreviewGeneratedStatus();
                _configStore.SaveProfileJson(_config);
            }
            catch (Exception failure)
            {
                var message = CoreErrorSanitizer.SanitizeUiError(failure.Message);
                try
                {
                    if (_core.IsRunning) await StopCoreCoreAsync(CancellationToken.None, lockHeld: true).ConfigureAwait(false);
                    RunInStateLock(() => _config.ConnectionMode = previous);
                    if (running)
                    {
                        await StartCoreCoreAsync(bypassForeignCheck, CancellationToken.None, lockHeld: true).ConfigureAwait(false);
                        if (!_core.IsRunning) throw new InvalidOperationException(_lastError);
                    }
                    else UpdatePreviewGeneratedStatus();
                }
                catch (Exception rollback)
                {
                    _lastError = AppLocalization.T("controller.modeRollbackFailed");
                    NotifyStateChanged();
                    throw new InvalidOperationException(_lastError, new AggregateException(failure, rollback));
                }
                _lastError = message;
                NotifyStateChanged();
                throw;
            }
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private async Task<GeneratedMihomoConfig> CommitRoutingSettingsAsync(AppConfig draft, CancellationToken ct,
        bool? interfaceUp = null)
    {
        var next = GenerateConfigForCurrentRuntime(draft, interfaceUp);
        bool running = _core.IsRunning;
        bool oldInterface = _core.RunningPreferredHotspotInterfaceIsUp;
        var previous = running ? GenerateConfigForCurrentRuntime() : null;
        bool attempted = false;
        string[] affected = [];
        bool monitoring = _guard.IsMonitoring;
        try
        {
            if (running)
            {
                if (monitoring) await _guard.StopAsync(required: true).ConfigureAwait(false);
                attempted = true;
                // A personal VPS pair has a narrower selector even with general
                // failover disabled. Also rebuild a pinned game rule when the
                // new main route requires another hop or blocks that exit.
                bool gameChanged = draft.GameServer != null && previous!.Plan.GameTarget != next.Plan.GameTarget;
                if (interfaceUp.HasValue || gameChanged ||
                    previous!.RecoveryRoutes.Any(r => r.Group == "MAIN-VPN") ||
                    next.RecoveryRoutes.Any(r => r.Group == "MAIN-VPN") ||
                    _config.Tunnels.Any(t => t.Recovery.Enabled && !t.AlwaysOn) ||
                    _routing.NeedsFullReloadForMainSelection(draft, next, _core.CoreStartedWithVpnDns))
                {
                    async Task ObserveGameAsync()
                    {
                        var sockets = await _core.ApiClient!.GetConnectionsAsync(ct).ConfigureAwait(false);
                        var old = new RouteAnalyzer(previous!.Plan);
                        affected = [.. old.Changes(new(next.Plan), sockets.Connections.Where(c =>
                            GameRoutes.IsCs2(c.Metadata.Process))).Select(x => x.Id).Distinct()];
                    }
                    await ReloadRoutesAsync(draft, next, gameChanged ? ObserveGameAsync : null, ct, interfaceUp)
                        .ConfigureAwait(false);
                }
                else
                {
                    var targets = next.MainSelectorTargets(draft.Tunnels);
                    var api = _core.ApiClient ?? throw new InvalidOperationException();
                    foreach (var (group, target) in targets)
                        await _core.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
                    var actual = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
                    if (!_core.IsRunning || targets.Any(pair => actual.GetValueOrDefault(pair.Key) != pair.Value))
                        throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
                }
            }
            ct.ThrowIfCancellationRequested();
            _configStore.SaveProfileJson(draft);
        }
        catch (Exception failure)
        {
            if (attempted)
            {
                try { await ReloadRoutesAsync(_config, previous!, null, CancellationToken.None, oldInterface).ConfigureAwait(false); }
                catch (Exception rollback)
                {
                    await FailClosedAsync().ConfigureAwait(false);
                    throw new InvalidOperationException(_lastError, new AggregateException(failure, rollback));
                }
            }
            if (monitoring) _guard.Start();
            throw;
        }

        RunInStateLock(() =>
        {
            _config.MainVpnEnabled = draft.MainVpnEnabled;
            _config.MainCountryCode = draft.MainCountryCode;
            _config.MainSelectionMode = draft.MainSelectionMode;
            _config.MainPinnedServer = draft.MainPinnedServer;
            _config.MainRecovery = draft.MainRecovery;
            _config.HotspotLteMode = draft.HotspotLteMode;
            _config.PreferredHotspotInterface = draft.PreferredHotspotInterface;
            _config.ChromeCompatibilityEnabled = draft.ChromeCompatibilityEnabled;
        });
        _routing.UpdateGeneratedStatus(next, draft, _subscriptions.Nodes, _subscriptions.Countries);
        if (running)
        {
            _guard.Start();
            await _routing.RefreshActiveNodeFromApiAsync(_core, draft, _subscriptions.Nodes, _subscriptions.Countries,
                CancellationToken.None).ConfigureAwait(false);
            await CloseAffectedRoutesAsync(affected).ConfigureAwait(false);
        }
        return next;
    }

    public void RestoreSystemProxySyncBestEffort() => _core.RestoreSystemProxyBestEffort();

    private async Task ApplyMainSelectionAsync(AppConfig draft, CancellationToken ct)
    {
        var generated = await CommitRoutingSettingsAsync(draft, ct).ConfigureAwait(false);
        if (!_core.IsRunning) return;
        var targets = generated.MainSelectorTargets(draft.Tunnels);
        await _routing.CloseMainConnectionsBestEffortAsync(_core.ApiClient, _core.IsRunning, _config, targets, ct)
            .ConfigureAwait(false);
        _radar.NotifyRouteChanged();
    }
}
