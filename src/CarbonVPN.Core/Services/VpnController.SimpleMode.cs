using System.Text.Json.Serialization;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed record SimpleModeSettings(
    bool Enabled, bool Express = false, bool? Autostart = null, bool? AutoUpdate = null,
    RecoveryPolicy? Recovery = null, bool? RuDirect = null);

public sealed partial class VpnController
{
    internal Func<bool, bool, Task<AutostartRegistration>>? TestStartupRegistration { get; set; }

    internal static CatalogEntry[] ConfigureSimpleMode(AppConfig draft, CatalogEntry[] entries, SimpleModeSettings request)
    {
        if (request.Recovery != null && !RecoveryPolicy.Valid(request.Recovery))
            throw new ArgumentException(AppLocalization.T("recovery.invalid"));
        draft.SimpleMode = request.Enabled;
        if (!request.Enabled) return entries;
        if (!entries.Any(e => e.CanRoute && e.Nodes.Count > 0))
            throw new InvalidOperationException(AppLocalization.T("sub.emptyListHint"));
        // --start-on-launch starts the saved mode. The wizard explicitly
        // offers to connect the main VPN even from a tunnels-only session.
        if (request.Express || request.Autostart == true) draft.MainVpnEnabled = true;
        if (request.Express)
        {
            if (!UserChains.MainRequiresHop(draft, entries.Where(e => e.CanRoute).SelectMany(e => e.Nodes)))
                draft.MainRecovery = draft.MainRecovery with { Enabled = true };
        }
        else
        {
            if (request.Recovery is { } policy && !draft.MainRecovery.SameRules(policy))
                draft.MainRecovery = policy.Copy() with { Current = null };
            if (request.RuDirect is { } direct && !draft.GuardEnabled) draft.RuDirectEnabled = direct;
        }
        bool? auto = request.Express ? true : request.AutoUpdate;
        if (auto == null) return entries;
        return [.. entries.Select(entry => entry.Profile.Enabled && entry.Source?.Url.Length > 0
            ? entry with { Profile = entry.Profile with { AutoUpdate = auto.Value } } : entry)];
    }

    private async Task<AutostartRegistration> RegisterSimpleStartupAsync(bool enabled, bool minimized,
        Action? writing = null)
    {
        if (IsSelfTestMode || IsPreviewMode)
        {
            if (IsSelfTestMode && TestStartupRegistration is { } test)
            {
                writing?.Invoke();
                return await test(enabled, minimized).ConfigureAwait(false);
            }
            writing?.Invoke();
            return new(enabled ? "current" : "off", minimized);
        }
        bool proxy = IsSystemProxyMode;
        return await Task.Run(() =>
        {
            var current = AutostartService.ReadRegistration();
            if (current.Status is not ("current" or "off") || current != _autostart)
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
            bool service = !proxy && CoreServiceClient.IsInstalledInProgramFiles() && CoreServiceClient.IsServiceRegistered();
            writing?.Invoke();
            AutostartService.SetAutostart(enabled, minimized, useServiceMode: service, unprivilegedUserMode: proxy);
            return AutostartService.ReadRegistration();
        }).ConfigureAwait(false);
    }

    public Task<AppStateSnapshot> SetSimpleModeAsync(SimpleModeSettings request, CancellationToken ct = default) =>
        _subscriptions.ExecuteWithProfileLockAsync(async () =>
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                // A view change must work before import and while a source is unavailable.
                // Keep it independent of the legacy express setup and routing transaction.
                if (!request.Enabled || request is { Express: false, Autostart: null, AutoUpdate: null, Recovery: null, RuDirect: null })
                {
                    if (_config.SimpleMode != request.Enabled) SaveSetting(c => c.SimpleMode = request.Enabled);
                    return EmitState();
                }
                var draft = SubscriptionCoordinator.CopyConfig(_config);
                draft.GuardEnabled = _config.GuardEnabled;
                draft.ApiSecret = _config.ApiSecret;
                if (IsPreviewMode && _subscriptions.Profiles.Length == 0)
                {
                    ConfigureSimpleMode(draft, [new(new(), null, _subscriptions.Nodes)], request);
                    RunInStateLock(() => _config = draft);
                    UpdatePreviewGeneratedStatus();
                    return EmitState();
                }
                var entries = ConfigureSimpleMode(draft, _subscriptions.Profiles, request);
                bool enablingMain = !_config.MainVpnEnabled && draft.MainVpnEnabled;
                bool reload = enablingMain || !_config.MainRecovery.SameRules(draft.MainRecovery) ||
                    _config.RuDirectEnabled != draft.RuDirectEnabled;
                bool queueRule = draft.RuDirectEnabled && !_config.RuDirectEnabled;
                var before = _autostart;
                bool enable = request.Express || (request.Autostart ?? before.IsCurrent);
                bool change = enable != before.IsCurrent;
                bool attempted = false;
                if (!enable && draft.AppMaintenance == "boot") draft.AppMaintenance = "prepare";
                if (change && before.Status is not ("off" or "current"))
                    throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
                try
                {
                    ct.ThrowIfCancellationRequested();
                    if (change)
                    {
                        draft.AutostartEnabled = enable;
                        if (enable) draft.StartMinimizedToTray = true;
                        _autostart = await RegisterSimpleStartupAsync(enable, draft.StartMinimizedToTray,
                            () => attempted = true).ConfigureAwait(false);
                        if (enable ? !_autostart.IsCurrent || !_autostart.Minimized : _autostart.Status != "off")
                            throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
                    }
                    await _subscriptions.CommitCatalogAsync(entries, reload, ct, draft).ConfigureAwait(false);
                    if (enablingMain) _core.UpdateConnectedSince(_config);
                }
                catch (Exception failure)
                {
                    if (attempted)
                    {
                        try
                        {
                            if (!IsPreviewMode && !IsSelfTestMode)
                                _autostart = await Task.Run(AutostartService.ReadRegistration).ConfigureAwait(false);
                            if (_autostart.Status != before.Status && (enable
                                ? _autostart.IsCurrent && _autostart.Minimized == draft.StartMinimizedToTray
                                : _autostart.Status == "off"))
                                _autostart = await RegisterSimpleStartupAsync(before.IsCurrent, before.Minimized).ConfigureAwait(false);
                            if (_autostart.Status != before.Status || before.IsCurrent && _autostart.Minimized != before.Minimized)
                                throw new InvalidOperationException();
                        }
                        catch (Exception rollback)
                        {
                            throw new InvalidOperationException(AppLocalization.T("autostart.rollbackFailed"),
                                new AggregateException(failure, rollback));
                        }
                    }
                    throw;
                }
                if (!enable) _updates.CancelSchedule();
                if (queueRule) QueueSmartUpdate(_ruDirect);
                RescheduleBackgroundMaintenance();
                WakeRecovery();
                return EmitState();
            }
            finally { _opLock.Release(); }
        }, ct);
}
