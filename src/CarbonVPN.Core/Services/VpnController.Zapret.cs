using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private readonly SemaphoreSlim _zapretGate = new(1, 1);
    private CancellationTokenSource? _zapretAction;
    private Task? _zapretRestore, _zapretWatch;
    private sealed record ZapretView(string State = "off", bool Installed = false,
        bool? Video = null, bool? Voice = null, int Revision = 0);
    private volatile ZapretView _zapretView = new();
    private readonly IZapretBackend _zapretService = new ZapretBackend();
    internal IZapretBackend? TestZapret { get; init; }
    private IZapretBackend ZapretService => IsSelfTestMode
        ? TestZapret ?? throw new InvalidOperationException()
        : !IsPreviewMode ? _zapretService : throw new InvalidOperationException();

    private int ZapretConflicts() => ZapretAccess.Conflicts(_config, standalone:
        !IsCoreEffectivelyRunning && !_core.IsSystemProxyApplied && !Starting && !WaitingForNetwork);

    private int EffectiveZapretMode(int choice) => ZapretAccess.EffectiveMode(_config, choice, ZapretConflicts());

    private ZapretStatus GetZapretStatus(bool available)
    {
        var view = _zapretView;
        bool usable = IsSelfTestMode ? TestZapret != null : !IsPreviewMode && available;
        int conflicts = ZapretConflicts();
        int running = ZapretAccess.EffectiveMode(_config, _config.RunningZapret, conflicts) & 7;
        string state = _config.GuardEnabled ? "guard" : !usable ? "unavailable" :
            running == 0 && view.State == "running" ? "stopped" : view.State;
        return new(state, _config.ZapretPreference, running,
            conflicts, view.Installed, usable, view.Video, view.Voice,
            view.Revision, _config.ZapretCatalog?.CanRollback == true, _config.ZapretPendingAction);
    }

    public Task<AppStateSnapshot> ChangeZapretAsync(ZapretChange change, CancellationToken ct = default)
    {
        if (change.Action == "cancel")
        {
            BackgroundChecks.Cancel(Volatile.Read(ref _zapretAction));
            return Task.FromResult(GetSnapshot());
        }
        if (change.Action is not ("status" or "install" or "enable" or "auto" or "test" or
            "disable" or "remove" or "update" or "rollback") ||
            (change.Action is "auto" or "enable" ? !change.ConfirmDirect || change.Mode is < 1 or > 3
                : change.Mode != 0 || change.ConfirmDirect) ||
            (change.Action == "update" ? change.Catalog is not { Length: > 0 and <= 8192 } : change.Catalog != null))
            throw new ArgumentException();
        return RunZapretAsync(change, ct);
    }

    private async Task<AppStateSnapshot> RunZapretAsync(ZapretChange change, CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(_lifecycleCts.Token, ct);
        limit.CancelAfter(TimeSpan.FromSeconds(change.Action == "install" ? 65 : 28));
        if (!await _zapretGate.WaitAsync(0, ct).ConfigureAwait(false))
        {
            if (change.Action is not ("disable" or "remove"))
            {
                var snapshot = GetSnapshot();
                if (snapshot.Zapret is { State: "off" or "ready" } previous)
                    snapshot.Zapret = previous with { State = "checking" };
                return snapshot;
            }
            BackgroundChecks.Cancel(Volatile.Read(ref _zapretAction));
            await _zapretGate.WaitAsync(limit.Token).ConfigureAwait(false);
        }
        Volatile.Write(ref _zapretAction, limit);
        try
        {
            await PerformZapretAsync(change, limit.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!_disposed)
                _zapretView = _zapretView with { State = ex is ZapretRollbackException ? "rollbackFailed" :
                    limit.IsCancellationRequested ? "cancelled" :
                    ex is ZapretServiceException service ? service.State :
                    change.Action is "install" or "status" or "disable" or "remove" ? ex switch
                    {
                        IOException or TimeoutException or OperationCanceledException or UnauthorizedAccessException
                            or InvalidOperationException => "serviceFailed",
                        _ when change.Action != "install" => "failed",
                        HttpRequestException => "downloadFailed",
                        ZapretVerificationException => "verifyFailed",
                        _ => "installFailed"
                    } :
                    change.Action is "update" or "rollback" ? "catalogFailed" :
                    "failed" };
        }
        finally
        {
            Volatile.Write(ref _zapretAction, null);
            _zapretGate.Release();
        }
        return _disposed ? new() : EmitState();
    }

    private async Task PerformZapretAsync(ZapretChange change, CancellationToken ct)
    {
        var action = change.Action;
        int original = 0, choice = 0;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.ZapretPendingAction != null && action is not ("disable" or "remove"))
            {
                _zapretView = _zapretView with { State = "stopFailed" };
                return;
            }
            var catalog = _config.ZapretCatalog ?? ZapretCatalog.BuiltIn;
            if (action is "update" or "rollback")
            {
                if (_config.RunningZapret != 0 || _config.ZapretPreference != 0) throw new InvalidOperationException();
                var next = action == "update" ? catalog.Import(change.Catalog!) : catalog.Rollback();
                SaveSetting(c => c.ZapretCatalog = next);
                _zapretView = _zapretView with { Revision = next.Revision, State = "updated" };
                return;
            }
            if (action is "disable" or "remove")
            {
                // Keep the last confirmed choice visible until the service acknowledges.
                // Persist the withdrawal separately so a lost reply cannot re-enable it on startup.
                try
                {
                    if (_config.ZapretPendingAction != action) SaveSetting(c => c.ZapretPendingAction = action);
                }
                catch
                {
                    RunInStateLock(() => _config.ZapretPendingAction = action);
                    throw;
                }
                finally
                {
                    try { await RevokeZapretRoutesAsync().ConfigureAwait(false); }
                    finally { await StopZapretAsync(action == "remove", ct).ConfigureAwait(false); }
                }
                SaveSetting(c => { c.ZapretPreference = 0; c.ZapretVideoProfile = 0; c.ZapretPendingAction = null; });
                _zapretView = new("off", action != "remove" && _zapretView.Installed, Revision: _zapretView.Revision);
                return;
            }
            if (_config.GuardEnabled) return;
            if (!catalog.TryReadCurrent(out var preset))
            {
                _zapretView = _zapretView with { State = "catalogFailed" };
                return;
            }
            _zapretView = _zapretView with { Revision = preset?.Revision ?? 0 };
            if (action == "install")
            {
                if (_config.RunningZapret != 0) throw new InvalidOperationException();
                _zapretView = _zapretView with { State = "installing" };
            }
            else if (action is "status" or "watch")
            {
                await CheckZapretAsync(action == "status", ct).ConfigureAwait(false);
                return;
            }
            else
            {
                original = _config.RunningZapret;
                choice = action switch
                {
                    "resume" => preset?.Select(_config.ZapretPreference, false) ?? _config.ZapretPreference,
                    "test" => original,
                    _ => preset?.Select(change.Mode, action == "auto") ?? change.Mode
                };
                // A saved choice must not opt a newly tunnelled site into standalone
                // access during startup. Only an explicit selection can do that.
                if (action == "resume")
                {
                    if ((choice & ZapretBundle.Video) != 0) choice |= _config.ZapretVideoProfile << ZapretBundle.VideoProfileShift;
                    choice = ZapretAccess.EffectiveMode(_config, choice);
                }
                if (EffectiveZapretMode(choice) == 0)
                {
                    _zapretView = _zapretView with { State = "conflict" };
                    return;
                }
            }
        }
        finally { _opLock.Release(); }

        if (action == "install")
        {
            NotifyStateChanged();
            // The first snapshot after restart may predate the service inventory.
            var status = await ZapretService.CommandAsync(CoreCommand.ZapretStatus, 0, ct).ConfigureAwait(false);
            if (status.Mode != 0) throw new ZapretServiceException("BUSY");
            if (!status.Installed) await ZapretService.InstallAsync(GetRunningMixedPortOrNull(), ct).ConfigureAwait(false);
            _zapretView = _zapretView with { State = "ready", Installed = true };
            return;
        }

        bool settled = false;
        try
        {
            int attempts = action != "auto" ? 1 : (choice & ZapretBundle.Video) != 0 ? 4 : 2;
            int voiceChoice = choice & ZapretBundle.Alternate;
            for (int i = 0; i < attempts; i++)
            {
                // Both new profiles leave the last verified Discord strategy in place.
                int candidate = i switch
                {
                    0 => choice,
                    1 => choice ^ ZapretBundle.Alternate,
                    _ => (choice & ~ZapretBundle.Alternate) | voiceChoice |
                        (i == 2 ? ZapretBundle.VideoOverlap : ZapretBundle.VideoCombined)
                };
                int effective = await SwitchZapretAsync(candidate, ct).ConfigureAwait(false);
                bool? video = null, voice = null;
                if (action is "test" or "auto")
                {
                    _zapretView = _zapretView with { State = "testing", Video = null, Voice = null };
                    NotifyStateChanged();
                    (video, voice) = await ZapretService.TestAsync(effective, GetRunningMixedPortOrNull(), ct).ConfigureAwait(false);
                    if (action == "auto" && (video == false || voice == false))
                    {
                        if (voice == true) voiceChoice = candidate & ZapretBundle.Alternate;
                        if (i >= 1 && video == null) break;
                        continue;
                    }
                }

                await _opLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var status = await ZapretService.CommandAsync(CoreCommand.ZapretStatus, 0, ct).ConfigureAwait(false);
                    if (!status.Installed || status.Mode != effective || _config.RunningZapret != effective ||
                        EffectiveZapretMode(candidate) != effective) throw new InvalidOperationException();
                    ct.ThrowIfCancellationRequested();
                    if (action is "enable" or "auto") SaveSetting(c =>
                    {
                        c.ZapretPreference = candidate & 7;
                        c.ZapretVideoProfile = (byte)((effective & ZapretBundle.VideoProfileMask) >> ZapretBundle.VideoProfileShift);
                    });
                    _zapretView = new("running", true, video, voice, _zapretView.Revision);
                    settled = true;
                    if (!IsSelfTestMode && (_zapretWatch == null || _zapretWatch.IsCompleted))
                        _zapretWatch = Task.Run(() => WatchZapretAsync(_lifecycleCts.Token));
                    return;
                }
                finally { _opLock.Release(); }
            }
            _zapretView = _zapretView with { State = "noMatch" };
        }
        finally
        {
            if (!settled && !_disposed)
            {
                using var rollback = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                try { await SwitchZapretAsync(original, rollback.Token, rollback: true).ConfigureAwait(false); }
                catch
                {
                    // Even a lost pipe or failed restart of the previous preset
                    // must not leave the trial's direct exceptions in force.
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                    await _opLock.WaitAsync(cleanup.Token).ConfigureAwait(false);
                    try
                    {
                        await RevokeZapretRoutesAsync().ConfigureAwait(false);
                        try { await StopZapretAsync(false, cleanup.Token).ConfigureAwait(false); }
                        catch { /* Report the rollback failure below. */ }
                    }
                    finally { _opLock.Release(); }
                    throw new ZapretRollbackException();
                }
            }
        }
    }

    private async Task StopZapretAsync(bool remove, CancellationToken ct)
    {
        var result = await ZapretService.CommandAsync(remove ? CoreCommand.ZapretRemove : CoreCommand.ZapretStop,
            0, ct).ConfigureAwait(false);
        if (result.Mode != 0 || remove && result.Installed) throw new ZapretServiceException("COMPONENT_STOP");
    }

    private sealed class ZapretRollbackException : Exception;

    private async Task<int> SwitchZapretAsync(int desired, CancellationToken ct, bool rollback = false)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            int target = EffectiveZapretMode(desired);
            if (!rollback && target == 0) throw new InvalidOperationException();
            if (target != _config.RunningZapret) await RevokeZapretRoutesAsync().ConfigureAwait(false);
            var active = await ZapretService.CommandAsync(CoreCommand.ZapretStatus, 0, ct).ConfigureAwait(false);
            _zapretView = _zapretView with { Installed = active.Installed };
            if (active.Mode != target) await RevokeZapretRoutesAsync().ConfigureAwait(false);
            if (active.Mode != target && active.Mode != 0)
                await StopZapretAsync(false, ct).ConfigureAwait(false);
            if (target != 0 && active.Mode != target)
                active = await ZapretService.CommandAsync(CoreCommand.ZapretStart, target, ct).ConfigureAwait(false);
            if (target != 0 && (active.Mode != target || !active.Installed)) throw new InvalidDataException();
            await SetZapretRoutesAsync(target, ct).ConfigureAwait(false);
            return target;
        }
        finally { _opLock.Release(); }
    }

    // _opLock held. Withdrawal is independent of an expired test or user cancellation.
    private async Task RevokeZapretRoutesAsync()
    {
        if (_config.RunningZapret == 0) return;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        try { await SetZapretRoutesAsync(0, limit.Token).ConfigureAwait(false); }
        catch
        {
            RunInStateLock(() => _config.RunningZapret = 0);
            if (_core.IsRunning) await FailClosedAsync().ConfigureAwait(false);
            throw new ZapretRollbackException();
        }
    }

    // _opLock held. Runtime state must never be restored from a copied config.
    private async Task SetZapretRoutesAsync(int mode, CancellationToken ct)
    {
        if (mode == _config.RunningZapret) return;
        if (_core.IsRunning)
        {
            var draft = _config.CopyForSettings();
            draft.RunningZapret = mode;
            await CommitRoutesAsync(draft, false, ct, RouteChange.Zapret).ConfigureAwait(false);
        }
        else RunInStateLock(() => _config.RunningZapret = mode);
    }

    private async Task CheckZapretAsync(bool manual, CancellationToken ct)
    {
        int expected = _config.RunningZapret;
        int permitted = EffectiveZapretMode(expected);
        try
        {
            var status = await ZapretService.CommandAsync(CoreCommand.ZapretStatus, 0, ct).ConfigureAwait(false);
            if (status.Mode != expected || permitted != expected || expected != 0 && !status.Installed)
            {
                // A lost process or a newly overlapping tunnel revokes the exception.
                await RevokeZapretRoutesAsync().ConfigureAwait(false);
                if (status.Mode != 0)
                    await StopZapretAsync(false, ct).ConfigureAwait(false);
                if (permitted != 0 && status.Installed && status.Mode == expected)
                {
                    var narrowed = await ZapretService.CommandAsync(CoreCommand.ZapretStart, permitted, ct).ConfigureAwait(false);
                    if (!narrowed.Installed || narrowed.Mode != permitted) throw new InvalidOperationException();
                    await SetZapretRoutesAsync(permitted, ct).ConfigureAwait(false);
                    _zapretView = new("running", true, Revision: _zapretView.Revision);
                    return;
                }
                _zapretView = new(permitted != expected ? "conflict" : "stopped", status.Installed, Revision: _zapretView.Revision);
            }
            else if (manual)
                _zapretView = _zapretView with { Installed = status.Installed,
                    State = expected != 0 ? "running" : status.Installed ? "ready" : "off" };
        }
        catch when (expected != 0 && !_disposed)
        {
            try { await RevokeZapretRoutesAsync().ConfigureAwait(false); }
            finally
            {
                try
                {
                    using var cleanup = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                    await StopZapretAsync(false, cleanup.Token).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Preserve the original failure (for example ZapretRollbackException).
                }
            }
            throw;
        }
    }

    private async Task WatchZapretAsync(CancellationToken ct)
    {
        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
                if (!await _zapretGate.WaitAsync(0, ct).ConfigureAwait(false)) continue;
                try
                {
                    await _opLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (_config.RunningZapret == 0) return;
                        var before = _zapretView;
                        try { await CheckZapretAsync(false, ct).ConfigureAwait(false); }
                        catch (Exception e) when (!ct.IsCancellationRequested)
                        { _zapretView = before with { State = e is ZapretRollbackException ? "rollbackFailed" :
                            e is ZapretServiceException service ? service.State : "serviceFailed", Video = null, Voice = null }; }
                        if (_zapretView != before) NotifyStateChanged();
                    }
                    finally { _opLock.Release(); }
                }
                finally { _zapretGate.Release(); }
            }
        }
        catch (Exception ex) when (ct.IsCancellationRequested && ex is OperationCanceledException or ObjectDisposedException) { }
    }
}
