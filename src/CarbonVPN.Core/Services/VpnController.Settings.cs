using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    public async Task<AppStateSnapshot> SetFavoriteServersAsync(IReadOnlyList<string> serverNames, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(serverNames);

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var draft = _config.CopyForSettings();
            RoutingEngine.ApplySetFavoriteServers(draft, serverNames, _subscriptions.ResolveServerKey);
            _configStore.SaveProfileJson(draft);
            RunInStateLock(() => _config.FavoriteServers = draft.FavoriteServers);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    // Called with _opLock held. Only replay simple assignments, never side effects.
    // Preserve the live profile identity used by undo and the background services.
    private void SaveSetting(Action<AppConfig> assign)
    {
        var draft = _config.CopyForSettings();
        assign(draft);
        try { _configStore.SaveProfileJson(draft); }
        catch (ConfigConflictException) when (!IsCoreEffectivelyRunning)
        {
            // Only replay the requested scalar setting. Never rebase a stale
            // profile deletion, route edit or running core on an external save.
            var latest = _configStore.Load();
            if (latest.Profiles == null || _config.GuardEnabled && ConnectionModes.IsSystemProxy(latest.ConnectionMode))
                throw;
            assign(latest);
            _configStore.SaveProfileJson(latest);
            latest.GuardEnabled = _config.GuardEnabled;
            latest.RunningZapret = _config.RunningZapret;
            latest.SmartLists = _config.SmartLists;
            latest.ApiSecret = _config.ApiSecret;
            if (!IsPreviewMode) latest.Google = new();
            RunInStateLock(() =>
            {
                _config = latest;
                _subscriptions.LoadCatalog(_configStore);
            });
            RescheduleBackgroundMaintenance();
            return;
        }
        RunInStateLock(() => assign(_config));
    }

    public async Task<AppStateSnapshot> SetAutostartAsync(
        bool enabled,
        bool startMinimized,
        CancellationToken ct = default,
        bool moveExisting = false)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (IsPreviewMode || IsSelfTestMode)
            {
                EmitToast("info", AppLocalization.T("controller.previewAutostartIgnored"));
                return EmitState();
            }

            var registration = _autostart;
            if (moveExisting && (!enabled || !registration.IsOther || startMinimized != registration.Minimized))
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
            bool unprivilegedUserMode = IsSystemProxyMode;
            bool useServiceMode = !unprivilegedUserMode &&
                                  CoreServiceClient.IsInstalledInProgramFiles() &&
                                  CoreServiceClient.IsServiceRegistered();
            var previous = _config.CopyForSettings();
            var draft = _config.CopyForSettings();
            draft.AutostartEnabled = enabled;
            if (!enabled && draft.AppMaintenance == "boot") draft.AppMaintenance = "prepare";
            draft.StartMinimizedToTray = startMinimized;
            _configStore.SaveProfileJson(draft);
            try
            {
                _autostart = await Task.Run(() =>
                {
                    if (moveExisting)
                        AutostartService.MoveToCurrent(registration, useServiceMode, unprivilegedUserMode);
                    else
                        AutostartService.SetAutostart(enabled, startMinimized,
                            useServiceMode: useServiceMode, unprivilegedUserMode: unprivilegedUserMode);
                    var actual = AutostartService.ReadRegistration();
                    if (enabled ? !actual.IsCurrent || actual.Minimized != startMinimized : actual.Status != "off")
                        throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
                    return actual;
                }, ct).ConfigureAwait(false);
            }
            catch
            {
                _autostart = await Task.Run(AutostartService.ReadRegistration).ConfigureAwait(false);
                _configStore.SaveProfileJson(previous);
                throw;
            }
            _config.AutostartEnabled = enabled;
            _config.AppMaintenance = draft.AppMaintenance;
            _config.StartMinimizedToTray = startMinimized;
            if (!enabled) _updates.CancelSchedule();
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetLanguageAsync(string language, CancellationToken ct = default)
    {
        if (!AppLanguages.TryNormalize(language, out string normalized))
        {
            throw new ArgumentException(AppLocalization.T("controller.unknownLanguage"), nameof(language));
        }

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!string.Equals(_config.Language, normalized, StringComparison.Ordinal))
                SaveSetting(config => config.Language = normalized);

            AppLocalization.SetDefaultLanguage(normalized);
            RunInStateLock(() =>
            {
                string? previousConflict = _foreignVpn.Summary;
                _foreignVpn = ForeignVpnDetector.RebuildSummary(_foreignVpn);
                if (!string.IsNullOrEmpty(previousConflict) &&
                    string.Equals(_lastError, previousConflict, StringComparison.Ordinal))
                {
                    _lastError = _foreignVpn.Summary;
                }
                else
                {
                    _lastError = null;
                    _crashMessage = null;
                }
            });

            // Re-localize warnings, tunnel targets, special routes, and active main node
            // purely in memory without touching the running core or dropping any connection.
            GeneratedMihomoConfig preview = GenerateConfigForCurrentRuntime();
            _routing.RefreshLocalizedMetadata(preview, _config, _subscriptions.Nodes, _subscriptions.Countries);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetProviderRulesAsync(bool enabled, CancellationToken ct = default, string[]? reviewed = null)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var available = _subscriptions.AvailableRuleFingerprints();
            // The switch enables reviewed offers. A missing review grants no
            // permission, even for an in-process caller or after an undo.
            string[] approvals = enabled ? reviewed ?? [] : [];
            if (approvals.Length > available.Length || approvals.Distinct().Count() != approvals.Length ||
                approvals.Any(key => key is not { Length: 64 } || !available.Contains(key, StringComparer.Ordinal)))
                throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
            bool previous = _config.ProviderRulesEnabled;
            var old = _config.ProviderRuleApprovals;
            if (previous == enabled && (old ?? []).SequenceEqual(approvals)) return EmitState();
            void Apply(bool value, string[]? fingerprints)
            {
                _config.ProviderRulesEnabled = value;
                _config.ProviderRuleApprovals = fingerprints;
            }
            RunInStateLock(() => Apply(enabled, [.. approvals]));
            await ReloadAndSaveLockedAsync(() => Apply(previous, old), AppLocalization.T("controller.rollbackRoutesFailed"),
                ct, AppLocalization.T("controller.applyProviderRulesFailed")).ConfigureAwait(false);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    public async Task<AppStateSnapshot> SetDnsSettingsAsync(
        string? dnsPreset,
        IReadOnlyList<string>? customServers = null,
        string? regionalDnsPreset = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            DnsSettingsMutation mutation = RoutingEngine.PrepareDnsSettingsChange(
                _config,
                dnsPreset,
                customServers,
                regionalDnsPreset);
            if (!mutation.Changed)
            {
                return EmitState();
            }

            RunInStateLock(() => mutation.Apply(_config));
            await ReloadAndSaveLockedAsync(
                () => mutation.Revert(_config),
                AppLocalization.T("controller.rollbackDnsFailed"), ct,
                AppLocalization.T("controller.applyDnsFailed")).ConfigureAwait(false);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public Task<AppStateSnapshot> SetDnsFakeIpAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.DnsFakeIpEnabled != enabled,
            apply: () => _config.DnsFakeIpEnabled = enabled,
            revert: () => _config.DnsFakeIpEnabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackDnsModeFailed"),
            applyError: AppLocalization.T("controller.toggleFakeIpFailed"),
            ct: ct);

    public Task<AppStateSnapshot> SetIpv6EnabledAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.Ipv6Enabled != enabled,
            apply: () => _config.Ipv6Enabled = enabled,
            revert: () => _config.Ipv6Enabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackIpv6Failed"),
            applyError: AppLocalization.T("controller.toggleIpv6Failed"),
            ct: ct);

    public Task<AppStateSnapshot> SetAllowLanAsync(bool enabled, CancellationToken ct = default) =>
        ApplyReloadableConfigChangeAsync(
            isChanged: () => _config.AllowLanEnabled != enabled,
            apply: () => _config.AllowLanEnabled = enabled,
            revert: () => _config.AllowLanEnabled = !enabled,
            rollbackError: AppLocalization.T("controller.rollbackLanFailed"),
            applyError: AppLocalization.T("controller.toggleLanFailed"),
            // Mihomo only rebinds mixed-port / allow-lan listeners when PUT /configs uses force=true.
            force: true,
            ct: ct);

    public async Task<AppStateSnapshot> ResumeSubscriptionRequestsAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.SubscriptionRequestsPaused)
                SaveSetting(config => config.SubscriptionRequestsPaused = false);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    // Only the report transport uses this listener. It must remain pinned to a verified exit.
    public async Task<bool> VerifyReportRouteAsync(Uri url, int port, CancellationToken ct)
    {
        const int slot = MihomoConfigGenerator.DefaultProbeSlotCount;
        if (!_core.IsRunning || url.IsLoopback || url.Scheme != "https") return false;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_core.ReportsEnabled ||
                !_config.MainVpnEnabled || !MainConfirmedForDisplay || _routing.MainBlocked || _routing.MainDirect ||
                _config.GuardEnabled && _guard.State != "connected" || _core.ApiClient is not { } api ||
                port != GetPrivatePort()) return false;
            var plan = GenerateConfigForCurrentRuntime().Plan;
            var route = new RouteAnalyzer(plan).Predict(new(ProcessName: "CarbonVPN.exe", ProcessPath: Environment.ProcessPath ?? "",
                Host: url.IdnHost, Network: "tcp", DestinationPort: url.Port.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            var live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
            string exit = RoutingEngine.ResolveLiveSelector("MAIN-VPN", live);
            if (exit != _routing.MainSelector || !_subscriptions.Nodes.Any(n => n.Name == exit) ||
                route.Target is "DIRECT" or "REJECT" || RoutingEngine.ResolveLiveSelector(route.Target, live) != exit)
                return false;
            string group = MihomoConfigGenerator.GetProbeSelectGroupName(slot);
            if (live.GetValueOrDefault(group) != exit) await _core.SwitchSelectorAsync(group, exit, ct).ConfigureAwait(false);
            return await api.SelectorAsync(group, ct).ConfigureAwait(false) == exit && MainConfirmedForDisplay;
        }
        finally { _opLock.Release(); }
    }

    public async Task<AppStateSnapshot> SetHideDeviceHwidAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.HideDeviceHwid == enabled) return EmitState();
            SaveSetting(config => config.HideDeviceHwid = enabled);
            if (enabled) _subscriptions.CancelPendingFetches();
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetAntiDpiSettingsAsync(
        bool? tlsFragmentEnabled = null,
        string? tlsFragmentPreset = null,
        string? tlsFragmentLength = null,
        string? tlsFragmentInterval = null,
        bool? echEnabled = null,
        string? echQueryServerName = null,
        string? echConfig = null,
        bool? smuxEnabled = null,
        string? smuxProtocol = null,
        int? smuxMaxConnections = null,
        bool? smuxPadding = null,
        bool? smuxOnlyTcp = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            AntiDpiSettingsMutation mutation = RoutingEngine.PrepareAntiDpiSettingsChange(
                _config,
                tlsFragmentEnabled,
                tlsFragmentPreset,
                tlsFragmentLength,
                tlsFragmentInterval,
                echEnabled,
                echQueryServerName,
                echConfig,
                smuxEnabled,
                smuxProtocol,
                smuxMaxConnections,
                smuxPadding,
                smuxOnlyTcp);
            if (!mutation.Changed)
            {
                return EmitState();
            }

            RunInStateLock(() => mutation.Apply(_config));
            await ReloadAndSaveLockedAsync(
                () => mutation.Revert(_config),
                AppLocalization.T("controller.rollbackAntiDpiFailed"), ct,
                AppLocalization.T("controller.applyAntiDpiFailed")).ConfigureAwait(false);
            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetChromeCompatibilityAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            bool previous = _config.ChromeCompatibilityEnabled;
            if (previous == enabled) return EmitState();

            var draft = _config.CopyForSettings();
            draft.ChromeCompatibilityEnabled = enabled;
            await CommitRoutingSettingsAsync(draft, ct).ConfigureAwait(false);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    public async Task<AppStateSnapshot> SetAutoPingEnabledAsync(bool enabled, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            SaveSetting(config => config.AutoPingEnabled = enabled);

            if (!IsPreviewMode)
            {
                if (enabled && _core.IsRunning)
                {
                    _ping.StartAutoPingLoop();
                }
                else if (!enabled)
                {
                    _ping.StopAutoPingLoop();
                }
            }

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    public async Task<AppStateSnapshot> SetFaceitRoutingSettingsAsync(
        bool enabled,
        string? moscowServer = null,
        string? farServer = null,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            string? normalizedMoscow = _subscriptions.ResolveServerKey(MihomoConfigGenerator.NormalizeFaceitMoscowServer(moscowServer));
            string? normalizedFar = _subscriptions.ResolveServerKey(MihomoConfigGenerator.NormalizeFaceitFarServer(farServer));

            bool prevEnabled = _config.FaceitMoscowWhitelistEnabled;
            string? prevMoscow = _config.FaceitMoscowServer;
            string? prevFar = _config.FaceitFarServer;

            if (prevEnabled == enabled &&
                string.Equals(prevMoscow, normalizedMoscow, StringComparison.Ordinal) &&
                string.Equals(prevFar, normalizedFar, StringComparison.Ordinal))
            {
                return EmitState();
            }

            RunInStateLock(() =>
            {
                _config.FaceitMoscowWhitelistEnabled = enabled;
                _config.FaceitMoscowServer = normalizedMoscow;
                _config.FaceitFarServer = normalizedFar;
            });

            bool hotReloaded = !IsPreviewMode && _core.IsRunning;
            await ReloadAndSaveLockedAsync(() =>
            {
                _config.FaceitMoscowWhitelistEnabled = prevEnabled;
                _config.FaceitMoscowServer = prevMoscow;
                _config.FaceitFarServer = prevFar;
            }, AppLocalization.T("controller.rollbackRoutesFailed"), ct).ConfigureAwait(false);

            if (hotReloaded)
            {
                bool siteRouteChanged = prevEnabled != enabled ||
                    (enabled && !string.Equals(prevMoscow, normalizedMoscow, StringComparison.Ordinal));
                await _routing.CloseFaceitMoscowWhitelistConnectionsBestEffortAsync(
                    _core.ApiClient,
                    _core.IsRunning,
                    siteRouteChanged,
                    CancellationToken.None).ConfigureAwait(false);
            }

            EmitToast("info", prevEnabled != enabled
                ? (enabled ? AppLocalization.T("controller.faceitEnabled") : AppLocalization.T("controller.faceitDisabled"))
                : AppLocalization.T("controller.faceitUpdated"));

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    private async Task<AppStateSnapshot> ApplyReloadableConfigChangeAsync(
        Func<bool> isChanged,
        Action apply,
        Action revert,
        string rollbackError,
        string applyError,
        bool force = false,
        CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!isChanged()) return EmitState();
            RunInStateLock(apply);
            await ReloadAndSaveLockedAsync(revert, rollbackError, ct, applyError, force).ConfigureAwait(false);

            return EmitState();
        }
        finally
        {
            _opLock.Release();
        }
    }

    // Hold _opLock through save and reload so another change cannot overwrite a rollback.
    // Validate and commit the profile before touching the live core so a busy file
    // never drops existing streams or transiently routes packets on uncommitted settings.
    private async Task ReloadAndSaveLockedAsync(
        Action revert, string rollbackError, CancellationToken ct, string? applyError = null, bool force = false)
    {
        bool saved = false;
        bool reloading = false;
        try
        {
            _ = GenerateConfigForCurrentRuntime();
            _configStore.Save(_config);
            saved = true;
            reloading = _core.IsRunning;
            await RegenerateAndHotReloadIfRunningAsync(ct, force: force).ConfigureAwait(false);
        }
        catch (Exception failure)
        {
            RunInStateLock(revert);
            try
            {
                if (saved) _configStore.Save(_config);
                if (reloading)
                    await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None, force: force).ConfigureAwait(false);
            }
            catch (Exception rollbackFailure)
            {
                if (_core.IsRunning) await FailClosedAsync().ConfigureAwait(false);
                RunInStateLock(() => _lastError = rollbackError);
                NotifyStateChanged();
                throw new InvalidOperationException(rollbackError, new AggregateException(failure, rollbackFailure));
            }

            if (applyError is null || failure is OperationCanceledException) throw;
            throw new InvalidOperationException(RunInStateLock(() => _lastError) ?? applyError, failure);
        }
    }
}
