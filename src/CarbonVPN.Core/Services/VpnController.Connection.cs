using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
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

    private async Task StartCoreCoreAsync(bool bypassForeignCheck, CancellationToken ct)
    {
        bool shouldTriggerInitialGeminiCalibration = false;
        bool shouldScheduleStartupReserveCheck = false;

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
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
                RunInStateLock(() => _lastError = _foreignVpn.Summary);
                EmitToast("warning", _foreignVpn.Summary);
                NotifyStateChanged();
                return;
            }

            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStarting")).ConfigureAwait(false);
            await _ping.StopProbeSupervisorAsync().ConfigureAwait(false);
            if (!IsSelfTestMode) _core.CleanupOrphanedOwnMihomoProcesses(_ping.ProbeProcessId);

            await _subscriptions.EnsureNodesLoadedForStartAsync(ct).ConfigureAwait(false);

            (_, bool useSystemProxy) = await _core.StartCoreProcessAsync(
                _config,
                _subscriptions.Nodes,
                IsPreferredHotspotInterfaceUp(),
                generated => _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries),
                ct).ConfigureAwait(false);

            await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
                .ConfigureAwait(false);
            _guard.Start();
            _radar.StartPolling();
            if (_config.AutoPingEnabled)
            {
                _ping.StartAutoPingLoop();
            }

            (shouldTriggerInitialGeminiCalibration, shouldScheduleStartupReserveCheck) = _gemini.OnCoreStarted(_config);

            EmitToast("success", IsSelfTestMode
                ? AppLocalization.T("controller.startedSelfTest")
                : useSystemProxy
                    ? AppLocalization.T("controller.startedSystemProxy")
                    : AppLocalization.T("controller.startedTun"));
            NotifyStateChanged();
        }
        catch (Exception ex)
        {
            string safeErr = CoreErrorSanitizer.SanitizeUiError(ex.Message);
            RunInStateLock(() => _lastError = safeErr);
            _core.RecordStartFailure(_config, ex);
            EmitToast("error", AppLocalization.F("controller.startFailed", safeErr));
            NotifyStateChanged();
            throw;
        }
        finally
        {
            _opLock.Release();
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

    private async Task StopCoreCoreAsync(CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode)
            {
                _core.StopPreview();
                _radar.ResetSpeeds();
                _lastError = null;
                EmitToast("info", AppLocalization.T("controller.previewStopped"));
                NotifyStateChanged();
                return;
            }

            // Restore Windows System Proxy BEFORE stopping mihomo so apps never hit a dead loopback port.
            _core.RestoreSystemProxyBestEffort();
            await _guard.StopAsync().ConfigureAwait(false);
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.coreStopped")).ConfigureAwait(false);
            _gemini.OnCoreStoppedOrCrashed();
            _ping.StopAutoPingLoop();
            _radar.StopPolling();
            await _insights.CollectTrafficAsync(CancellationToken.None, final: true).ConfigureAwait(false);
            await _core.StopCoreProcessAsync().ConfigureAwait(false);
            _radar.ResetSpeeds();
            _lastError = null;
            EmitToast("info", AppLocalization.T("controller.stopped"));
            NotifyStateChanged();
        }
        finally
        {
            _opLock.Release();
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
            _configStore.SaveProfileJson(draft);
            RunInStateLock(() =>
            {
                _adapters = adapters;
                _config.HotspotLteMode = draft.HotspotLteMode;
                _config.PreferredHotspotInterface = draft.PreferredHotspotInterface;
            });
            await _ping.EndPingAsync(AppLocalization.T("ping.reason.adapterChanged")).ConfigureAwait(false);

            if (!needsReload)
            {
                return EmitState();
            }

            GeneratedMihomoConfig generated = await RegenerateAndHotReloadIfRunningAsync(
                ct,
                reprobeTunInterface: true).ConfigureAwait(false);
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
        bool restartCore = false;
        bool shouldStartCore = false;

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

            string currentMode = ConnectionModes.Normalize(_config.ConnectionMode);
            bool modeChanged = !string.Equals(currentMode, normalized, StringComparison.Ordinal);

            if (!modeChanged && !startCore)
            {
                if (normalized == ConnectionModes.SystemProxy)
                {
                    _core.ClearFallbackSuggestion();
                }

                return EmitState();
            }

            if (_core.IsRunning)
            {
                if (!modeChanged)
                {
                    return EmitState();
                }

                restartCore = true;
            }
            else
            {
                SaveSetting(config => config.ConnectionMode = normalized);
                _core.ClearFallbackSuggestion();
                _lastError = null;
                UpdatePreviewGeneratedStatus();
                if (!startCore)
                {
                    EmitToast("info", normalized == ConnectionModes.SystemProxy
                        ? AppLocalization.T("controller.modeSystemProxy")
                        : AppLocalization.T("controller.modeTun"));
                    return EmitState();
                }

                shouldStartCore = true;
            }
        }
        finally
        {
            _opLock.Release();
        }

        if (restartCore)
        {
            await StopCoreAsync(ct).ConfigureAwait(false);
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                SaveSetting(config => config.ConnectionMode = normalized);
                _core.ClearFallbackSuggestion();
                _lastError = null;
                EmitState();
            }
            finally
            {
                _opLock.Release();
            }

            return await StartCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        }

        if (shouldStartCore)
        {
            return await StartCoreAsync(bypassForeignCheck, ct).ConfigureAwait(false);
        }

        return GetSnapshot();
    }

    public void RestoreSystemProxySyncBestEffort() => _core.RestoreSystemProxyBestEffort();

    private async Task ApplyMainSelectionAsync(AppConfig draft, CancellationToken ct)
    {
        bool wasMonitoring = _guard.IsMonitoring;
        await _guard.StopAsync(required: true).ConfigureAwait(false);
        try
        {
            _configStore.SaveProfileJson(draft);
        }
        catch
        {
            if (wasMonitoring) _guard.Start();
            throw;
        }

        RunInStateLock(() =>
        {
            _config.MainVpnEnabled = draft.MainVpnEnabled;
            _config.MainCountryCode = draft.MainCountryCode;
            _config.MainSelectionMode = draft.MainSelectionMode;
            _config.MainPinnedServer = draft.MainPinnedServer;
        });
        GeneratedMihomoConfig generated = GenerateConfigForCurrentRuntime();
        if (!_core.IsRunning)
        {
            _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries);
            return;
        }

        Dictionary<string, string> targets = generated.MainSelectorTargets(_config.Tunnels);
        bool needsReload = _routing.NeedsFullReloadForMainSelection(_config, generated, _core.CoreStartedWithVpnDns);
        if (!needsReload)
        {
            try
            {
                foreach ((string group, string target) in targets)
                {
                    await _core.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
                }
            }
            catch (InvalidOperationException) when (!ct.IsCancellationRequested)
            {
                // A selector may lack a new option until the full config is applied.
                needsReload = true;
            }
        }

        if (needsReload)
        {
            await RegenerateAndHotReloadIfRunningAsync(ct, generated).ConfigureAwait(false);
        }
        else
        {
            await UpdateGeneratedAndRefreshActiveAsync(generated, ct).ConfigureAwait(false);
        }

        _guard.Start();
        await _routing.CloseMainConnectionsBestEffortAsync(_core.ApiClient, _core.IsRunning, _config, targets, ct)
            .ConfigureAwait(false);
        _radar.NotifyRouteChanged();
    }
}
