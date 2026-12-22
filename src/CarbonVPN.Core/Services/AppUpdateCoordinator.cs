using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Manages self-update check, staged download with progress reporting, and failure state transitions.
/// </summary>
internal sealed class AppUpdateCoordinator : IDisposable
{
    private readonly AppUpdateService _updateService;
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly Func<bool> _isPreviewMode;
    private readonly Func<bool> _isSelfTestMode;
    private readonly Func<bool> _isCoreRunning;
    private readonly Func<int?> _getRunningMixedPort;
    private readonly Func<AppStateSnapshot> _emitState;

    private AppUpdateInfo _appUpdate = new() { CurrentVersion = AppUpdateService.GetCurrentVersion() };
    // The semaphore serializes long operations. Keep snapshots, consent and
    // short UI actions atomic under _schedule. Never emit or await under it.
    private AppUpdateInfo? _verifiedCache;
    private bool _scheduleOnCompletion;
    private readonly Func<bool> _canStartOnBoot;
    private bool _disposed;
    private CancellationTokenSource? _transfer;
    private readonly string _cache;
    private readonly UpdateSchedule _schedule;
    private static string Mode => AppUpdateService.DetectInstallMode(AppContext.BaseDirectory);

    public async Task RestoreAsync(CancellationToken ct)
    {
        if (_isPreviewMode() || _isSelfTestMode()) return;
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return;
        try
        {
            var restored = await _updateService.RestoreAsync(_cache, AppUpdateService.GetCurrentVersion(), Mode, ct)
                .ConfigureAwait(false);
            if (restored != null) RestoreChoice(restored);
            else CancelSchedule();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Access to an optional update must not prevent the client from opening.
            lock (_schedule) FailLocked(AppLocalization.T("update.checkFailed"));
        }
        finally { _updateLock.Release(); }
    }

    public AppUpdateCoordinator(
        Func<bool> isPreviewMode,
        Func<bool> isSelfTestMode,
        Func<bool> isCoreRunning,
        Func<int?> getRunningMixedPort,
        Func<AppStateSnapshot> emitState,
        string? dataDirectory = null,
        AppUpdateService? updateService = null,
        Func<bool>? canStartOnBoot = null)
    {
        _updateService = updateService ?? new AppUpdateService();
        string directory = Path.Combine(dataDirectory ?? ConfigStore.ResolveDefaultDataDirectory(), "updates");
        _cache = Path.Combine(directory, "ready");
        _schedule = new UpdateSchedule(directory, AppContext.BaseDirectory);
        _isPreviewMode = isPreviewMode;
        _isSelfTestMode = isSelfTestMode;
        _isCoreRunning = isCoreRunning;
        _canStartOnBoot = canStartOnBoot ?? (() => false);
        _getRunningMixedPort = getRunningMixedPort;
        _emitState = emitState;
    }

    internal string? ReadyVersion
    {
        get { lock (_schedule) return _appUpdate.Status == "ready" && _appUpdate.ManifestExpiresAt > _updateService.UtcNow
            ? _appUpdate.LatestVersion : null; }
    }

    internal bool Scheduled { get { lock (_schedule) return _appUpdate.InstallAtBoot && ReadyVersion != null; } }

    internal void ScheduleWhenReady()
    {
        lock (_schedule)
        {
            _scheduleOnCompletion = _appUpdate.Status is "checking" or "downloading" or "verifying";
            if (ReadyVersion is { } version && _appUpdate == _verifiedCache &&
                !_appUpdate.InstallAtBoot && !_appUpdate.BootInstallAttempted)
                _schedule.Change(_appUpdate, true, version, _appUpdate.ExpectedSha256!, true, _updateService.UtcNow);
        }
    }

    internal async Task<AppStateSnapshot> ScheduleAsync(bool enabled, string version, string digest,
        bool autostart, CancellationToken ct)
    {
        if (_isPreviewMode() || _isSelfTestMode())
            throw new InvalidOperationException(AppLocalization.T("update.disabledInPreview"));
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false))
            throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
        try
        {
            lock (_schedule) _schedule.Change(_appUpdate, enabled, version, digest, autostart, _updateService.UtcNow);
            return _emitState();
        }
        finally { _updateLock.Release(); }
    }

    internal void CancelSchedule()
    {
        lock (_schedule)
        {
            _scheduleOnCompletion = false;
            _schedule.CancelPending();
            _appUpdate.InstallAtBoot = false;
        }
    }

    private void RestoreChoice(AppUpdateInfo info)
    {
        // Autostart can be disabled while a package check is in flight.
        // Never restore its cached boot choice over a more recent cancellation.
        lock (_schedule)
        {
            if (info.Status == "ready")
            {
                _verifiedCache = info;
                _schedule.Inspect(info, _updateService.UtcNow);
            }
            _appUpdate = info;
            if (_scheduleOnCompletion) ScheduleWhenReady();
        }
    }

    public AppUpdateInfo GetSnapshot()
    {
        AppUpdateInfo info;
        lock (_schedule) info = _appUpdate.Clone();
        if (info.UpdateAvailable && info.Status is ("available" or "ready" or "error") &&
            info.ManifestExpiresAt is { } deadline && deadline <= _updateService.UtcNow)
        {
            info.Status = "error";
            info.UpdateAvailable = info.InstallAtBoot = false;
            info.Error = AppLocalization.F("update.manifestExpired",
                deadline.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture));
        }
        return info;
    }

    private static bool SamePackage(AppUpdateInfo cached, AppUpdateInfo discovered) =>
        discovered.UpdateAvailable && discovered.LatestVersion == cached.LatestVersion &&
        discovered.AssetKind == cached.AssetKind && discovered.ExpectedSha256 == cached.ExpectedSha256;

    public async Task<AppStateSnapshot> CheckForUpdatesAsync(CancellationToken ct = default, bool background = false)
    {
        if (_isPreviewMode() || _isSelfTestMode())
            return MarkUpdateFailed(AppLocalization.T("update.disabledInPreview"));
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return _emitState();
        AppUpdateInfo previous;
        string currentVersion = AppUpdateService.GetCurrentVersion();
        lock (_schedule)
        {
            previous = _appUpdate;
            if (previous.Status != "installing")
                _appUpdate = new AppUpdateInfo { CurrentVersion = currentVersion, Status = "checking" };
        }
        try
        {
            if (previous.Status == "installing") return _emitState();
            _emitState();

            int? localPort = _getRunningMixedPort();
            var result = await _updateService
                .CheckForUpdatesAsync(currentVersion, AppContext.BaseDirectory, localPort, ct, proxyOnly: background)
                .ConfigureAwait(false);
            if (previous.Status == "ready" && previous.ManifestExpiresAt > _updateService.UtcNow &&
                (result.Status == "error" || SamePackage(previous, result)))
            {
                previous.CheckUnavailable = false;
                previous.Error = result.Error;
                previous.CheckedAt = result.CheckedAt;
                RestoreChoice(previous);
            }
            else
            {
                // Preparation can have failed since this cache was verified.
                if (result.Status == "available" && _verifiedCache is { } validCache &&
                    SamePackage(validCache, result) && validCache.ManifestExpiresAt > _updateService.UtcNow)
                {
                    validCache.CheckUnavailable = false;
                    validCache.Error = null;
                    validCache.CheckedAt = result.CheckedAt;
                    RestoreChoice(validCache);
                    return _emitState();
                }
                if (result.Status is ("available" or "up_to_date") && (_verifiedCache is not { } cached ||
                    !SamePackage(cached, result) || cached.ManifestExpiresAt <= _updateService.UtcNow))
                {
                    // A cleanup error must not put a withdrawn package back into
                    // the ready state. Cancel boot consent even if files are busy.
                    try
                    {
                        try { _updateService.RetireSuperseded(_cache, Mode, _verifiedCache, result); }
                        finally { CancelSchedule(); }
                        lock (_schedule) _verifiedCache = null;
                    }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
                        InvalidDataException or ReleaseVerificationException or System.Security.SecurityException)
                    {
                        return MarkUpdateFailed(AppLocalization.T("update.cacheCleanupFailed"));
                    }
                }
                RestoreChoice(result);
            }
            return _emitState();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            RestoreChoice(previous);
            _emitState();
            throw;
        }
        catch (Exception ex)
        {
            // A missed version check says nothing about the health of the installed app.
            bool unavailable = ex is HttpRequestException or
                InvalidOperationException { InnerException: HttpRequestException or OperationCanceledException };
            if (previous.Status == "ready" && previous.ManifestExpiresAt > _updateService.UtcNow)
            {
                previous.CheckUnavailable = unavailable;
                RestoreChoice(previous);
                return unavailable ? _emitState() : RetryInstall(MihomoConfigGenerator.SanitizeUiError(ex.Message));
            }
            RestoreChoice(new AppUpdateInfo
            {
                CurrentVersion = AppUpdateService.GetCurrentVersion(),
                Status = "error",
                CheckedAt = previous.CheckedAt,
                CheckUnavailable = unavailable,
                Error = unavailable ? null : MihomoConfigGenerator.SanitizeUiError(ex.Message)
            });
            return _emitState();
        }
        finally
        {
            _updateLock.Release();
        }
    }

    public AppStateSnapshot CancelDownload()
    {
        try { Volatile.Read(ref _transfer)?.Cancel(); }
        catch (ObjectDisposedException) { /* completion won the race */ }
        return _emitState();
    }

    public async Task<AppStateSnapshot> DownloadAsync(CancellationToken ct, bool background = false)
    {
        if (_isPreviewMode() || _isSelfTestMode())
            return MarkUpdateFailed(AppLocalization.T("update.disabledInPreview"));
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return _emitState();
        using var transfer = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            AppUpdateInfo? request = null;
            lock (_schedule)
            {
                if (_appUpdate.Status is not ("ready" or "installing"))
                {
                    if (!_appUpdate.UpdateAvailable) throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
                    Volatile.Write(ref _transfer, transfer);
                    _appUpdate.Status = "downloading";
                    _appUpdate.CheckUnavailable = false;
                    _appUpdate.Error = null;
                    _appUpdate.DownloadProgress = 0;
                    _appUpdate.DownloadedBytes = 0;
                    request = _appUpdate.Clone();
                }
            }
            if (request == null) return _emitState();
            _emitState();
            await _updateService.DownloadToCacheAsync(request, _cache, Mode,
                _getRunningMixedPort(), (pct, bytes, total) =>
                {
                    lock (_schedule)
                    {
                        _appUpdate.DownloadProgress = pct;
                        _appUpdate.DownloadedBytes = bytes;
                        _appUpdate.TotalBytes = total;
                        if (pct == 100) _appUpdate.Status = "verifying";
                    }
                    _emitState();
                }, transfer.Token, proxyOnly: background).ConfigureAwait(false);
            lock (_schedule)
            {
                _appUpdate.Status = "ready";
                RestoreChoice(_appUpdate);
            }
            return _emitState();
        }
        catch (OperationCanceledException) when (transfer.IsCancellationRequested)
        {
            lock (_schedule)
            {
                _appUpdate.Status = "available";
                _appUpdate.DownloadProgress = null;
                _appUpdate.DownloadedBytes = 0;
            }
            return _emitState();
        }
        catch (Exception ex)
        {
            bool unavailable = background && ex is HttpRequestException or IOException or TimeoutException or
                InvalidOperationException { InnerException: HttpRequestException or IOException or OperationCanceledException };
            if (unavailable)
            {
                lock (_schedule)
                {
                    _appUpdate.Status = "available";
                    _appUpdate.CheckUnavailable = true;
                    _appUpdate.Error = null;
                    _appUpdate.DownloadProgress = null;
                    _appUpdate.DownloadedBytes = 0;
                }
                return _emitState();
            }
            return MarkUpdateFailed(MihomoConfigGenerator.SanitizeUiError(ex.Message));
        }
        finally
        {
            Volatile.Write(ref _transfer, null);
            _updateLock.Release();
        }
    }

    public async Task<PreparedAppUpdate?> PrepareAppUpdateAsync(CancellationToken ct = default, long? startup = null,
        UpdatePackage? selected = null)
    {
        if (_isPreviewMode() || _isSelfTestMode())
        {
            MarkUpdateFailed(AppLocalization.T("update.disabledInPreview"));
            return null;
        }
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return null;
        AppUpdateInfo? request = null;
        PreparedAppUpdate? prepared = null;
        try
        {
            bool running = _isCoreRunning();
            lock (_schedule)
            {
                if (_appUpdate.Status == "installing") return null;
                if (_appUpdate.Status != "ready" || _appUpdate.AssetName is null || _appUpdate != _verifiedCache)
                    throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
                if (startup is long boot)
                {
                    if (!_schedule.CanBegin(_appUpdate, _updateService.UtcNow, boot, !running)) return null;
                }
                else if (selected == null || selected.Version != _appUpdate.LatestVersion ||
                    selected.Sha256 != _appUpdate.ExpectedSha256)
                    throw new InvalidOperationException(AppLocalization.T("update.packageChanged"));

                request = _appUpdate.Clone();
                _appUpdate.CheckUnavailable = false;
                _appUpdate.Error = null;
                _appUpdate.Status = "installing";
            }
            _emitState();
            AppUpdateService.RequireSpace(AppContext.BaseDirectory, Math.Max(512L << 20, request.TotalBytes * 6));
            prepared = await _updateService.PrepareAsync(request, AppContext.BaseDirectory,
                running || startup.HasValue && _canStartOnBoot(), Environment.ProcessId, _getRunningMixedPort(), null,
                Path.Combine(_cache, request.AssetName!), ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            bool stillOffline = !_isCoreRunning();
            bool abortedSchedule = false;
            lock (_schedule)
            {
                if (startup is long boot)
                {
                    if (!_schedule.TryBegin(request, _updateService.UtcNow, boot, stillOffline))
                    {
                        _appUpdate.Status = "ready";
                        _schedule.Inspect(_appUpdate, _updateService.UtcNow);
                        abortedSchedule = true;
                    }
                }
                else _schedule.BeginManual(request, _updateService.UtcNow);
                if (!abortedSchedule)
                {
                    _appUpdate.BootInstallAttempted = request.BootInstallAttempted;
                    _appUpdate.InstallAtBoot = request.InstallAtBoot;
                }
            }
            if (abortedSchedule)
            {
                _emitState();
                return null;
            }
            var result = prepared;
            prepared = null; // ownership passes to the handoff
            return result;
        }
        catch (Exception ex) when (request != null)
        {
            string error = MihomoConfigGenerator.SanitizeUiError(ex.Message);
            var valid = await _updateService.RestoreAsync(_cache, request.CurrentVersion, Mode, CancellationToken.None)
                .ConfigureAwait(false);
            if (valid != null && SamePackage(request, valid)) RetryInstall(error);
            else MarkUpdateFailed(error);
            throw;
        }
        finally
        {
            if (prepared != null) AppUpdateService.DeleteStagingDirectory(prepared.WorkingDirectory);
            _updateLock.Release();
        }
    }

    public AppStateSnapshot RetryInstall(string error)
    {
        lock (_schedule)
        {
            if (_appUpdate == _verifiedCache && _appUpdate.Status is "ready" or "installing")
            {
                _appUpdate.Status = "ready";
                _appUpdate.Error = error;
            }
            else if (_appUpdate.Status is not ("checking" or "downloading" or "verifying"))
                FailLocked(error);
        }
        return _emitState();
    }

    private void FailLocked(string error)
    {
        _appUpdate.Status = "error";
        _appUpdate.DownloadProgress = null;
        _appUpdate.CheckUnavailable = false;
        _appUpdate.Error = error;
    }

    public AppStateSnapshot MarkUpdateFailed(string errorMessage)
    {
        lock (_schedule) FailLocked(errorMessage);
        return _emitState();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try { Volatile.Read(ref _transfer)?.Cancel(); }
        catch (ObjectDisposedException) { /* download already completed */ }
        _updateService.Dispose();
    }
}
