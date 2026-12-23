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

    private int _connectedRequest = -1;
    private long? _lastCrashRestart;
    private CancellationTokenSource? _startCancellation;
    private TaskCompletionSource? _pendingStop;
    private Task PendingStop => Volatile.Read(ref _pendingStop)?.Task ?? Task.CompletedTask;
    private int _scheduledRestart = -1;
    private string? _crashMessage;

    private bool WaitingForNetwork => Volatile.Read(ref _startupWake) != null && Volatile.Read(ref _startCancellation) == null;

    private bool Starting => Volatile.Read(ref _startCancellation) != null ||
        Volatile.Read(ref _scheduledRestart) == Volatile.Read(ref _connectionRequests);

    // Capture intent before enumerating adapters. A manual stop must win even
    // if Windows only delivers a network event after the stop has completed.
    public Task RetryOfflineStartupAsync(CancellationToken ct) =>
        WaitForNetworkAsync(Volatile.Read(ref _connectionRequests), ct, startIfOnline: false);

    public Task StartAtLogonAsync(CancellationToken ct, Action? waitingForNetwork = null) =>
        WaitForNetworkAsync(Volatile.Read(ref _connectionRequests), ct, startIfOnline: true,
            waitingForNetwork: waitingForNetwork);

    private async Task WaitForNetworkAsync(int initial, CancellationToken ct, bool startIfOnline,
        bool unattended = false, Action? waitingForNetwork = null)
    {
        bool online = await Task.Run(UplinkAvailable, ct).ConfigureAwait(false);
        if (initial != Volatile.Read(ref _connectionRequests) || IsCoreEffectivelyRunning || _disposed) return;
        if (online)
        {
            if (startIfOnline) await StartCoreCoreAsync(false, ct, initial, unattended: unattended).ConfigureAwait(false);
            return;
        }
        using var wake = new SemaphoreSlim(0, 1);
        if (Interlocked.CompareExchange(ref _startupWake, wake, null) != null) return;
        void Online(object? _, EventArgs e) => WakeStartup(wake);
        try
        {
            NetworkChange.NetworkAvailabilityChanged += Online;
            NetworkChange.NetworkAddressChanged += Online;
            NotifyStateChanged();
            waitingForNetwork?.Invoke();
            while (initial == Volatile.Read(ref _connectionRequests) && !IsCoreEffectivelyRunning && !_disposed)
            {
                if (!UplinkAvailable())
                {
                    await wake.WaitAsync(RouteRecovery.RetryMs, ct).ConfigureAwait(false);
                    continue;
                }
                try { await StartCoreCoreAsync(false, ct, initial, unattended: unattended).ConfigureAwait(false); }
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
    }

    public async Task<AppStateSnapshot> StartCoreAsync(bool bypassForeignCheck = false, CancellationToken ct = default)
    {
        await StartCoreCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        await PendingStop.ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> StartCoreForTrayAsync(bool bypassForeignCheck = false, CancellationToken ct = default)
    {
        await StartCoreCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        await PendingStop.ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task StartCoreCoreAsync(bool bypassForeignCheck, CancellationToken ct, int? retryFor = null,
        int? modeRequest = null, bool unattended = false)
    {
        bool shouldTriggerInitialGeminiCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;

        // A start queued behind another operation must not resurrect a session
        // after a newer Stop. Claim the request before exposing cancellation.
        int previous = retryFor ?? Volatile.Read(ref _connectionRequests);
        bool lockHeld = modeRequest.HasValue;
        int request = modeRequest ?? unchecked(previous + 1);
        using var start = CancellationTokenSource.CreateLinkedTokenSource(ct, _lifecycleCts.Token);
        ct = start.Token;
        using var profile = lockHeld ? null : await _subscriptions.LockProfilesAsync(ct).ConfigureAwait(false);
        if (!lockHeld) await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!lockHeld && Interlocked.CompareExchange(ref _connectionRequests, request, previous) != previous) return;
            if (request != Volatile.Read(ref _connectionRequests)) return;
            _crashMessage = null;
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
                _connectedRequest = request;
                NotifyStateChanged();
                return;
            }

            Volatile.Write(ref _startCancellation, start);
            if (request != Volatile.Read(ref _connectionRequests)) return;
            ConnectionProgress?.Invoke(ConnectionStage.Start, 0, null);
            _core.EnsureSelfTestBackendIfNeeded();
            RunInStateLock(() => _lastError = null);
            _core.ClearFallbackSuggestion();
            NotifyStateChanged();
            List<AdapterCandidate> adapters = await ProbeAdaptersAsync(_config.RegionalDnsPreset, ct).ConfigureAwait(false);
            ForeignVpnWarning foreignVpn = DetectForeignVpn();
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

            _ping.StopAutoPingLoop();
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStarting")).ConfigureAwait(false);
            await _ping.StopProbeSupervisorAsync().ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (!IsSelfTestMode) _core.CleanupOrphanedOwnMihomoProcesses(_ping.ProbeProcessId);

            ConnectionProgress?.Invoke(ConnectionStage.Profiles, 0, null);
            await _subscriptions.EnsureNodesLoadedForStartAsync(ct).ConfigureAwait(false);

            ct.ThrowIfCancellationRequested();
            // Starting already reserves enabled tunnels. Narrow standalone zapret
            // under the same lock before the first packet can enter the core.
            if (_config.RunningZapret != 0 && EffectiveZapretMode(_config.RunningZapret) != _config.RunningZapret)
                await CheckZapretAsync(false, ct).ConfigureAwait(false);
            ConnectionProgress?.Invoke(ConnectionStage.CoreStart, 0, null);
            if (!IsPreviewMode) _config.Google = new();
            var (generated, useSystemProxy) = await _core.StartCoreProcessAsync(
                _config,
                _subscriptions.Nodes,
                IsPreferredHotspotInterfaceUp(),
                generated => _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries),
                ct, allowElevation: !unattended).ConfigureAwait(false);
            if (_verifyUpdatedCore)
            {
                try
                {
                    await VerifyLivePlanAsync(_config, generated, syncSelectors: false, ct).ConfigureAwait(false);
                    _verifyUpdatedCore = false;
                }
                catch
                {
                    await FailClosedAsync().ConfigureAwait(false);
                    throw;
                }
            }
            if (request != Volatile.Read(ref _connectionRequests)) return;
            _connectedRequest = request;

            ConnectionProgress?.Invoke(ConnectionStage.Route, 0, null);
            ct.ThrowIfCancellationRequested();
            await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
                .ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (request != Volatile.Read(ref _connectionRequests)) return;
            _guard.Start();
            _radar.StartPolling();
            if (_config.AutoPingEnabled)
            {
                _ping.StartAutoPingLoop();
            }

            (shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck) = _gemini.OnCoreStarted(_config);
            StartRecovery();
            StartGamePriority();

            ct.ThrowIfCancellationRequested();
            if (request != Volatile.Read(ref _connectionRequests)) return;
            ConnectionProgress?.Invoke(ConnectionStage.Ready, 0, null);
            if (IsSelfTestMode || !_config.MainVpnEnabled)
                EmitToast("info", AppLocalization.T(IsSelfTestMode ? "controller.startedSelfTest" :
                    useSystemProxy ? "controller.startedSystemProxy" : "controller.startedTun"));
        }
        catch (OperationCanceledException) when (request != Volatile.Read(ref _connectionRequests))
        {
            // The newer Stop owns any cleanup required after process startup.
            shouldTriggerInitialGeminiCalibration = shouldScheduleStartupReserveCheck = false;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            shouldTriggerInitialGeminiCalibration = shouldScheduleStartupReserveCheck = false;
            if (_core.IsRunning || _core.IsSystemProxyApplied)
                await StopCoreCoreAsync(CancellationToken.None, lockHeld: true).ConfigureAwait(false);
            throw;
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
            bool publish = Interlocked.CompareExchange(ref _startCancellation, null, start) == start;
            if (!lockHeld) _opLock.Release();
            if (publish && !_disposed && request == Volatile.Read(ref _connectionRequests))
            {
                if (!lockHeld) NotifyStateChanged();
                _gemini.ExecutePostStartActions(shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck);
            }
        }
    }

    public async Task<AppStateSnapshot> StopCoreAsync(CancellationToken ct = default)
    {
        await RequestStopAsync(ct).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> StopCoreForTrayAsync(CancellationToken ct = default)
    {
        await RequestStopAsync(ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task RequestStopAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        // Publish the handoff before cancelling startup. Its reply must describe
        // the actual outcome of Stop, including a failure to restore the proxy.
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Volatile.Write(ref _pendingStop, done);
        try { await StopCoreCoreAsync(ct).ConfigureAwait(false); }
        finally
        {
            done.TrySetResult();
            Interlocked.CompareExchange(ref _pendingStop, null, done);
        }
    }

    private async Task StopCoreCoreAsync(CancellationToken ct, bool lockHeld = false)
    {
        ct.ThrowIfCancellationRequested();
        // Once accepted, Stop owns cleanup. Do not abandon it after cancelling
        // a start or recovery that may already have published a process.
        // Stopping the old core inside a mode change is part of that same request.
        if (!lockHeld) Interlocked.Increment(ref _connectionRequests);
        var waiting = Interlocked.Exchange(ref _startupWake, null);
        WakeStartup(waiting);
        if (!lockHeld)
        {
            // The selector transaction owns its rollback token.
            BackgroundChecks.Cancel(Volatile.Read(ref _startCancellation));
            BackgroundChecks.Cancel(Volatile.Read(ref _recoveryCts));
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
        }
        try
        {
            _crashMessage = null;
            _connectedRequest = -1;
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
                if (_core.IsRunning) StartRecovery();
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

    public async Task<AppStateSnapshot> ToggleMainVpnAsync(bool enabled, CancellationToken ct = default, bool? expectedGuard = null)
    {
        await ToggleMainVpnCoreAsync(enabled, ct, expectedGuard).ConfigureAwait(false);
        return GetSnapshot();
    }

    public async Task<TrayState> ToggleMainVpnForTrayAsync(bool enabled, CancellationToken ct = default)
    {
        await ToggleMainVpnCoreAsync(enabled, ct).ConfigureAwait(false);
        return GetTrayState();
    }

    private async Task ToggleMainVpnCoreAsync(bool enabled, CancellationToken ct, bool? expectedGuard = null)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            // The confirmation for blocking the PC cannot authorize exposing
            // the normal IP, or vice versa, if the policy changed in flight.
            if (!enabled && expectedGuard.HasValue && expectedGuard != _config.GuardEnabled)
                throw new InvalidOperationException(AppLocalization.T("routing.guardChanged"));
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

    public async Task<TrayRefreshUpdate> RefreshSubscriptionForTrayWithResultAsync(CancellationToken ct = default)
    {
        Interlocked.Increment(ref _trayRefreshInFlight);
        SubscriptionRefreshUpdated?.Invoke(new TrayRefreshUpdate(TrayRefreshOutcomeKind.Started));
        try
        {
            TrayRefreshUpdate result = await _subscriptions.RefreshFromTrayAsync(ct).ConfigureAwait(false);
            Interlocked.Decrement(ref _trayRefreshInFlight);
            SubscriptionRefreshUpdated?.Invoke(result);
            return result;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            Interlocked.Decrement(ref _trayRefreshInFlight);
            SubscriptionRefreshUpdated?.Invoke(new TrayRefreshUpdate(TrayRefreshOutcomeKind.Failed));
            throw;
        }
        catch (Exception ex)
        {
            Interlocked.Decrement(ref _trayRefreshInFlight);
            string safe = MihomoConfigGenerator.SanitizeUiError(ex.Message);
            var failed = new TrayRefreshUpdate(TrayRefreshOutcomeKind.Failed, safe, OpenProfiles: true);
            SubscriptionRefreshUpdated?.Invoke(failed);
            return failed;
        }
    }

    public async Task<TrayState> RefreshSubscriptionForTrayAsync(CancellationToken ct = default)
    {
        await RefreshSubscriptionForTrayWithResultAsync(ct).ConfigureAwait(false);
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
            draft.LastVerifiedAutoServer = null;
            var policy = draft.MainRecovery with { Current = null };
            // Picking a server explicitly starts in its subscription. Never carry
            // an unrelated implicit country scope over to a new provider.
            if (selection != null && UserChains.IsLeaf(selection) &&
                policy.ProfileIds?.Contains(selection[5..37]) != true)
                policy = policy with { ProfileIds = null };
            if (selection == null && policy.ProfileIds == null && UserChains.IsLeaf(_config.MainPinnedServer))
                policy = policy with { ProfileIds = [_config.MainPinnedServer![5..37]] };
            draft.MainRecovery = selection == null ? policy.BindCountry(draft.Profiles) : policy;
            RecoveryRoute.ValidateMainChain(draft, _subscriptions.Nodes);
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
            if (!enabled) RecheckPausedMaintenance("cost");
            if (!needsReload) return EmitState();
            await _routing.CloseMainConnectionsBestEffortAsync(
                _core.ApiClient,
                _core.IsRunning,
                _config,
                generated.AllSelectorTargets(_config.Tunnels),
                CancellationToken.None).ConfigureAwait(false);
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
        var result = await TrySetConnectionModeAsync(mode, startCore, bypassForeignCheck, ct).ConfigureAwait(false);
        if (result != null) return result;
        // Stop needs the operation lock we just released.
        await PendingStop.ConfigureAwait(false);
        return GetSnapshot();
    }

    private async Task<AppStateSnapshot?> TrySetConnectionModeAsync(
        string mode, bool startCore, bool bypassForeignCheck, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(mode) ||
            (!string.Equals(mode.Trim(), ConnectionModes.Tun, StringComparison.OrdinalIgnoreCase) &&
             !string.Equals(mode.Trim(), ConnectionModes.SystemProxy, StringComparison.OrdinalIgnoreCase)))
        {
            throw new ArgumentException(AppLocalization.T("controller.unknownConnectionMode"), nameof(mode));
        }

        string normalized = ConnectionModes.Normalize(mode);

        int previousRequest = Volatile.Read(ref _connectionRequests);
        using var profile = await _subscriptions.LockProfilesAsync(ct).ConfigureAwait(false);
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

            // A restart and its possible rollback are one intent. Neither may
            // outlive a Stop issued while waiting for the profile or the core.
            int request = unchecked(previousRequest + 1);
            if ((running || startCore) &&
                Interlocked.CompareExchange(ref _connectionRequests, request, previousRequest) != previousRequest)
                return null;
            if (running) await StopCoreCoreAsync(ct, lockHeld: true).ConfigureAwait(false);
            try
            {
                ct.ThrowIfCancellationRequested();
                RunInStateLock(() => _config.ConnectionMode = normalized);
                _core.ClearFallbackSuggestion();
                _lastError = null;
                if (running || startCore)
                {
                    await StartCoreCoreAsync(bypassForeignCheck, ct, modeRequest: request).ConfigureAwait(false);
                    if (request != Volatile.Read(ref _connectionRequests))
                    {
                        RunInStateLock(() => _config.ConnectionMode = previous);
                        return null;
                    }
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
                    if (running && request == Volatile.Read(ref _connectionRequests))
                    {
                        await StartCoreCoreAsync(bypassForeignCheck, CancellationToken.None, modeRequest: request).ConfigureAwait(false);
                        if (!_core.IsRunning && request == Volatile.Read(ref _connectionRequests))
                            throw new InvalidOperationException(_lastError);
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
        List<ServerNode>? serviceNodes = draft.ManagedGoogle || draft.GeminiCalibrationEnabled || draft.FaceitMoscowWhitelistEnabled
            ? RecoveryRoute.AutomaticServices(draft, _subscriptions.Nodes) : null;
        bool serviceScopeChanged = serviceNodes != null && !serviceNodes.SequenceEqual(
            RecoveryRoute.AutomaticServices(_config, _subscriptions.Nodes), ReferenceEqualityComparer.Instance);
        bool modeChanged = draft.ManagedGoogle != _config.ManagedGoogle;
        bool mainChanged = draft.MainPinnedServer != _config.MainPinnedServer ||
            draft.MainSelectionMode != _config.MainSelectionMode || draft.MainCountryCode != _config.MainCountryCode ||
            draft.MainVpnEnabled != _config.MainVpnEnabled || draft.MainRecovery != _config.MainRecovery;
        if ((serviceScopeChanged || modeChanged || mainChanged && draft.ManagedGoogle) && !IsPreviewMode) draft.Google = new();
        if (serviceScopeChanged && draft.GeminiCalibrationEnabled &&
            !serviceNodes!.Any(n => n.Name == draft.GeminiCalibrationActiveNode)) draft.GeminiCalibrationActiveNode = null;
        var next = GenerateConfigForCurrentRuntime(draft, interfaceUp);
        bool running = _core.IsRunning;
        bool oldInterface = _core.RunningPreferredHotspotInterfaceIsUp;
        var previous = running ? GenerateConfigForCurrentRuntime() : null;
        bool attempted = false;
        string[] affected = [];
        bool monitoring = _guard.IsMonitoring;
        // The file is the commit boundary for cancellation. A busy index or a
        // competing writer must never put even one datagram on the draft exit.
        ct.ThrowIfCancellationRequested();
        try { _configStore.SaveProfileJson(draft, ct); }
        catch (ConfigConflictException)
        {
            _configStore.AdoptDisplayChange(_config);
            if (running)
            {
                try { await VerifyLivePlanAsync(_config, previous!, true, CancellationToken.None).ConfigureAwait(false); }
                catch { await FailClosedAsync().ConfigureAwait(false); throw; }
            }
            throw;
        }
        using var commit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        ct = commit.Token;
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
                bool chromeRulesChanged = draft.ChromeCompatibilityEnabled != _config.ChromeCompatibilityEnabled;
                if (interfaceUp.HasValue || gameChanged || modeChanged || serviceScopeChanged || chromeRulesChanged ||
                    mainChanged && draft.ManagedGoogle && _config.Google != draft.Google ||
                    !previous!.AutoTestGroups.SequenceEqual(next.AutoTestGroups) ||
                    next.ActiveMainNode.StartsWith("AUTO_", StringComparison.Ordinal) ||
                    previous!.ActiveMainNode.StartsWith("AUTO_", StringComparison.Ordinal) ||
                    next.ActiveMainNode == "REJECT" && previous.ActiveMainNode != "REJECT" ||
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
                    if (next.Plan.RequiresSocketCheck)
                        await VerifyStrictRoutesAsync(next.Plan, ct).ConfigureAwait(false);
                }
            }
        }
        catch (Exception failure)
        {
            try
            {
                _configStore.SaveProfileJson(_config);
                if (attempted)
                    await ReloadRoutesAsync(_config, previous!, null, CancellationToken.None, oldInterface).ConfigureAwait(false);
            }
            catch (Exception rollback)
            {
                await FailClosedAsync().ConfigureAwait(false);
                throw new InvalidOperationException(_lastError, new AggregateException(failure, rollback));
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
            _config.LastVerifiedAutoServer = draft.LastVerifiedAutoServer;
            _config.MainRecovery = draft.MainRecovery;
            _config.Google = draft.Google;
            _config.GeminiCalibrationActiveNode = draft.GeminiCalibrationActiveNode;
            _config.HotspotLteMode = draft.HotspotLteMode;
            _config.PreferredHotspotInterface = draft.PreferredHotspotInterface;
            _config.ChromeCompatibilityEnabled = draft.ChromeCompatibilityEnabled;
        });
        _routing.UpdateGeneratedStatus(next, draft, _subscriptions.Nodes, _subscriptions.Countries);
        if ((modeChanged || serviceScopeChanged) && draft.GeminiCalibrationEnabled)
        {
            _gemini.PruneUnavailableNodes(serviceNodes!);
            _gemini.SyncAfterBackupRestore();
        }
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
        var previousError = RunInStateLock(() => _lastError);
        var generated = await CommitRoutingSettingsAsync(draft, ct).ConfigureAwait(false);
        RunInStateLock(() =>
        {
            if (ReferenceEquals(previousError, _lastError)) _lastError = null;
        });
        if (!_core.IsRunning) return;
        var targets = generated.MainSelectorTargets(draft.Tunnels);
        await _routing.CloseMainConnectionsBestEffortAsync(_core.ApiClient, _core.IsRunning, _config, targets, CancellationToken.None)
            .ConfigureAwait(false);
        _radar.NotifyRouteChanged();
    }
}
