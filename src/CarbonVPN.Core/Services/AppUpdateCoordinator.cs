using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Manages self-update check, staged download with progress reporting, and failure state transitions.
/// </summary>
internal sealed class AppUpdateCoordinator : IDisposable
{
    private readonly AppUpdateService _updateService = new();
    private readonly SemaphoreSlim _updateLock = new(1, 1);
    private readonly Func<bool> _isPreviewMode;
    private readonly Func<bool> _isSelfTestMode;
    private readonly Func<bool> _isCoreRunning;
    private readonly Func<int?> _getRunningMixedPort;
    private readonly Func<AppStateSnapshot> _emitState;

    private AppUpdateInfo _appUpdate = new() { CurrentVersion = AppUpdateService.GetCurrentVersion() };
    private bool _disposed;
    private CancellationTokenSource? _transfer;
    private readonly string _cache;
    private static string Mode => AppUpdateService.DetectInstallMode(AppContext.BaseDirectory);

    public async Task RestoreAsync(CancellationToken ct)
    {
        if (_isPreviewMode() || _isSelfTestMode() || !Directory.Exists(_cache)) return;
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return;
        try
        {
            var restored = await _updateService.RestoreAsync(_cache, AppUpdateService.GetCurrentVersion(), Mode, ct)
                .ConfigureAwait(false);
            if (restored != null) _appUpdate = restored;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            // Access to an optional update must not prevent the client from opening.
            _appUpdate.Status = "error";
            _appUpdate.Error = AppLocalization.T("update.checkFailed");
        }
        finally { _updateLock.Release(); }
    }

    public AppUpdateCoordinator(
        Func<bool> isPreviewMode,
        Func<bool> isSelfTestMode,
        Func<bool> isCoreRunning,
        Func<int?> getRunningMixedPort,
        Func<AppStateSnapshot> emitState,
        string? dataDirectory = null)
    {
        _cache = Path.Combine(dataDirectory ?? ConfigStore.ResolveDefaultDataDirectory(), "updates", "ready");
        _isPreviewMode = isPreviewMode;
        _isSelfTestMode = isSelfTestMode;
        _isCoreRunning = isCoreRunning;
        _getRunningMixedPort = getRunningMixedPort;
        _emitState = emitState;
    }

    public AppUpdateInfo GetSnapshot() => _appUpdate.Clone();

    public async Task<AppStateSnapshot> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return _emitState();
        var previous = _appUpdate;
        try
        {
            if (_appUpdate.Status is "downloading" or "installing")
            {
                return _emitState();
            }

            string currentVersion = AppUpdateService.GetCurrentVersion();
            _appUpdate = new AppUpdateInfo
            {
                CurrentVersion = currentVersion,
                Status = "checking"
            };
            _emitState();

            int? localPort = _getRunningMixedPort();
            var result = await _updateService
                .CheckForUpdatesAsync(currentVersion, AppContext.BaseDirectory, localPort, ct)
                .ConfigureAwait(false);
            if (previous.Status == "ready" && (result.Status == "error" ||
                result.UpdateAvailable && result.ExpectedSha256 == previous.ExpectedSha256))
            {
                previous.Error = result.Error;
                previous.CheckedAt = result.CheckedAt;
                _appUpdate = previous;
            }
            else _appUpdate = result;
            return _emitState();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _appUpdate = previous;
            _emitState();
            throw;
        }
        catch (Exception ex)
        {
            if (previous.Status == "ready")
            {
                _appUpdate = previous;
                return RetryInstall(ex.Message);
            }
            _appUpdate = new AppUpdateInfo
            {
                CurrentVersion = AppUpdateService.GetCurrentVersion(),
                Status = "error",
                CheckedAt = DateTimeOffset.UtcNow,
                Error = ex.Message
            };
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

    public async Task<AppStateSnapshot> DownloadAsync(CancellationToken ct)
    {
        if (_isPreviewMode() || _isSelfTestMode())
            return MarkUpdateFailed(AppLocalization.T("update.disabledInPreview"));
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return _emitState();
        using var transfer = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            if (_appUpdate.Status is "ready" or "installing") return _emitState();
            if (!_appUpdate.UpdateAvailable) throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
            Volatile.Write(ref _transfer, transfer);
            _appUpdate.Status = "downloading";
            _appUpdate.Error = null;
            _appUpdate.DownloadProgress = 0;
            _appUpdate.DownloadedBytes = 0;
            _emitState();
            await _updateService.DownloadToCacheAsync(_appUpdate.Clone(), _cache, Mode,
                _getRunningMixedPort(), (pct, bytes, total) =>
                {
                    _appUpdate.DownloadProgress = pct;
                    _appUpdate.DownloadedBytes = bytes;
                    _appUpdate.TotalBytes = total;
                    if (pct == 100) _appUpdate.Status = "verifying";
                    _emitState();
                }, transfer.Token).ConfigureAwait(false);
            _appUpdate.Status = "ready";
            return _emitState();
        }
        catch (OperationCanceledException) when (transfer.IsCancellationRequested)
        {
            _appUpdate.Status = "available";
            _appUpdate.DownloadProgress = null;
            return _emitState();
        }
        catch (Exception ex) { return MarkUpdateFailed(ex.Message); }
        finally
        {
            Volatile.Write(ref _transfer, null);
            _updateLock.Release();
        }
    }

    public async Task<PreparedAppUpdate?> PrepareAppUpdateAsync(CancellationToken ct = default)
    {
        if (_isPreviewMode() || _isSelfTestMode())
        {
            MarkUpdateFailed(AppLocalization.T("update.disabledInPreview"));
            return null;
        }
        if (!await _updateLock.WaitAsync(0, ct).ConfigureAwait(false)) return null;
        try
        {
            if (_appUpdate.Status == "installing") return null;
            if (_appUpdate.Status != "ready" || _appUpdate.AssetName is null)
                throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
            _appUpdate.Error = null;
            _appUpdate.Status = "installing";
            _emitState();
            AppUpdateService.RequireSpace(AppContext.BaseDirectory, Math.Max(512L << 20, _appUpdate.TotalBytes * 6));
            return await _updateService.PrepareAsync(_appUpdate.Clone(), AppContext.BaseDirectory,
                _isCoreRunning(), Environment.ProcessId, _getRunningMixedPort(), null,
                Path.Combine(_cache, _appUpdate.AssetName), ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            MarkUpdateFailed(ex.Message);
            throw;
        }
        finally { _updateLock.Release(); }
    }

    public AppStateSnapshot RetryInstall(string error)
    {
        _appUpdate.Status = "ready";
        _appUpdate.Error = error;
        return _emitState();
    }

    public AppStateSnapshot MarkUpdateFailed(string errorMessage)
    {
        _appUpdate.Status = "error";
        _appUpdate.DownloadProgress = null;
        _appUpdate.Error = errorMessage;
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
