using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    // Reuse the maintenance wake-up, but never let a package transfer delay a
    // profile renewal, a connection or a manual change. No timer restarts the app.
    private Task? _appMaintenanceTask;
    private CancellationTokenSource? _appMaintenanceCts;
    private volatile string? _appMaintenancePaused;
    private long _nextAppCheck = Environment.TickCount64 + 120_000;
    internal Func<string, CancellationToken, Task>? TestAppMaintenance { get; init; }
    internal Func<bool>? TestUnmetered { get; init; }
    private bool AppMaintenanceScheduled =>
        !IsPreviewMode && (!IsSelfTestMode || TestAppMaintenance != null) &&
        !_config.InitialSetupPending && _config.AppMaintenance is "check" or "prepare" or "boot";

    public async Task<AppStateSnapshot> SetAppMaintenanceAsync(string mode, CancellationToken ct = default)
    {
        if (mode is not ("manual" or "check" or "prepare" or "boot")) throw new ArgumentException(nameof(mode));
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (mode == "boot" && !_autostart.IsCurrent)
                throw new InvalidOperationException(AppLocalization.T("autostart.conflict"));
            bool changed = _config.AppMaintenance != mode;
            if (!changed && !_config.OfferAppMaintenance) return EmitState();
            var previous = _config.AppMaintenance;
            var offered = _config.OfferAppMaintenance;
            SaveSetting(c =>
            {
                c.AppMaintenance = mode;
                c.OfferAppMaintenance = false;
            });
            if (!changed) return EmitState();
            CancelAppMaintenance();
            try
            {
                if (mode == "boot") _updates.ScheduleWhenReady();
                else if (previous == "boot") _updates.CancelSchedule();
            }
            catch
            {
                SaveSetting(c => { c.AppMaintenance = previous; c.OfferAppMaintenance = offered; });
                throw;
            }
            _appMaintenancePaused = null;
            Interlocked.Exchange(ref _nextAppCheck, Environment.TickCount64);
            RescheduleBackgroundMaintenance();
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    internal static TimeSpan AppMaintenanceRetry(AppUpdateInfo result) =>
        result.Status is "error" or "checking" or "downloading" or "verifying" || result.CheckUnavailable || result.Error != null
            ? TimeSpan.FromHours(2) : TimeSpan.FromHours(24);

    private async Task<AppStateSnapshot> DownloadAndScheduleAsync(CancellationToken ct, bool background)
    {
        var result = await _updates.DownloadAsync(ct, background).ConfigureAwait(false);
        if (result.AppUpdate.Status != "ready" || _config.AppMaintenance != "boot") return result;
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.AppMaintenance == "boot" && _autostart.IsCurrent) _updates.ScheduleWhenReady();
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private void CancelAppMaintenance() => BackgroundChecks.Cancel(Volatile.Read(ref _appMaintenanceCts));

    private void RecheckPausedMaintenance(string? reason = null)
    {
        if (_appMaintenancePaused is not { } current || reason != null && reason != current) return;
        _appMaintenancePaused = null;
        Interlocked.Exchange(ref _nextAppCheck, Environment.TickCount64 + 1000);
        TrySignalMaintenance(_maintenanceSignal);
    }

    private TimeSpan? AppCheckDelay() => !AppMaintenanceScheduled ? null :
        TimeSpan.FromMilliseconds(Math.Max(0, Interlocked.Read(ref _nextAppCheck) - Environment.TickCount64));

    private bool Unmetered() => !_config.HotspotLteMode &&
        (IsSelfTestMode ? TestUnmetered?.Invoke() == true : WindowsNetworkCost.IsUnrestricted());
    private bool GameInProgress() => _gamePriorityActive || ProcessRunning("cs2");

    internal bool AllowPlannedChecks() => Unmetered() && !GameInProgress() && UplinkAvailable();

    private string? AppMaintenanceBlocker()
    {
        if (!Unmetered()) return "cost";
        if (GameInProgress()) return "game";
        if (!IsSelfTestMode && (!IsCoreEffectivelyRunning || !_config.MainVpnEnabled || !MainConfirmedForDisplay ||
            _routing.MainBlocked || _routing.MainDirect || GetRunningMixedPortOrNull() == null)) return "vpn";
        return null;
    }

    private void QueueAppMaintenance(CancellationToken token)
    {
        if (AppCheckDelay() != TimeSpan.Zero || token.IsCancellationRequested) return;
        // Set a future deadline before returning to the loop, even if a previous
        // job is still finishing after a rapid off/on.
        if (_appMaintenanceTask is { IsCompleted: false })
        {
            Interlocked.Exchange(ref _nextAppCheck, Environment.TickCount64 + 1000);
            return;
        }
        Interlocked.Exchange(ref _nextAppCheck, Environment.TickCount64 + 60_000);
        var job = CancellationTokenSource.CreateLinkedTokenSource(token, _lifecycleCts.Token);
        Volatile.Write(ref _appMaintenanceCts, job);
        _appMaintenanceTask = Task.Run(async () =>
        {
            TimeSpan next = TimeSpan.FromHours(24);
            try
            {
                if (!AppMaintenanceScheduled || job.IsCancellationRequested) return;
                string mode = _config.AppMaintenance;
                _appMaintenancePaused = AppMaintenanceBlocker();
                if (_appMaintenancePaused != null)
                {
                    next = TimeSpan.FromMinutes(15);
                    return;
                }
                if (IsSelfTestMode)
                {
                    await TestAppMaintenance!(mode, job.Token).ConfigureAwait(false);
                    return;
                }
                var result = await _updates.CheckForUpdatesAsync(job.Token, background: true).ConfigureAwait(false);
                job.Token.ThrowIfCancellationRequested();
                next = AppMaintenanceRetry(result.AppUpdate);
                if (mode is not ("prepare" or "boot") || _config.AppMaintenance != mode || result.AppUpdate.Status is not ("available" or "ready") ||
                    !result.AppUpdate.UpdateAvailable) return;
                _appMaintenancePaused = AppMaintenanceBlocker();
                if (_appMaintenancePaused != null) { next = TimeSpan.FromMinutes(15); return; }
                var downloaded = await DownloadAndScheduleAsync(job.Token, background: true).ConfigureAwait(false);
                next = AppMaintenanceRetry(downloaded.AppUpdate);
            }
            catch (OperationCanceledException) when (job.IsCancellationRequested) { }
            catch (Exception) { next = TimeSpan.FromHours(2); }
            finally
            {
                if (!job.IsCancellationRequested && (next != TimeSpan.FromMinutes(15) || _appMaintenancePaused != null))
                    Interlocked.Exchange(ref _nextAppCheck, Environment.TickCount64 + (long)next.TotalMilliseconds);
                Interlocked.CompareExchange(ref _appMaintenanceCts, null, job);
                job.Dispose();
                if (!_disposed)
                {
                    TrySignalMaintenance(_maintenanceSignal);
                    NotifyStateChanged();
                }
            }
        });
    }
}
