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

    public AppUpdateCoordinator(
        Func<bool> isPreviewMode,
        Func<bool> isSelfTestMode,
        Func<bool> isCoreRunning,
        Func<int?> getRunningMixedPort,
        Func<AppStateSnapshot> emitState)
    {
        _isPreviewMode = isPreviewMode;
        _isSelfTestMode = isSelfTestMode;
        _isCoreRunning = isCoreRunning;
        _getRunningMixedPort = getRunningMixedPort;
        _emitState = emitState;
    }

    public AppUpdateInfo GetSnapshot() => _appUpdate.Clone();

    public async Task<AppStateSnapshot> CheckForUpdatesAsync(CancellationToken ct = default)
    {
        await _updateLock.WaitAsync(ct).ConfigureAwait(false);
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
            _appUpdate = await _updateService
                .CheckForUpdatesAsync(currentVersion, AppContext.BaseDirectory, localPort, ct)
                .ConfigureAwait(false);
            return _emitState();
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex)
        {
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

    public async Task<PreparedAppUpdate?> PrepareAppUpdateAsync(CancellationToken ct = default)
    {
        if (_isPreviewMode() || _isSelfTestMode())
        {
            _appUpdate.Status = "error";
            _appUpdate.Error = AppLocalization.T("update.disabledInPreview");
            _emitState();
            return null;
        }

        await _updateLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_appUpdate.UpdateAvailable || string.IsNullOrWhiteSpace(_appUpdate.DownloadUrl))
            {
                throw new InvalidOperationException(AppLocalization.T("update.noneCheckFirst"));
            }

            AppUpdateInfo targetUpdate = _appUpdate.Clone();
            _appUpdate.Status = "downloading";
            _appUpdate.DownloadProgress = 0;
            _appUpdate.DownloadedBytes = 0;
            _appUpdate.Error = null;
            _emitState();

            int? localPort = _getRunningMixedPort();
            bool coreWasRunning = _isCoreRunning();

            PreparedAppUpdate prepared = await _updateService.DownloadAndPrepareUpdateAsync(
                targetUpdate,
                AppContext.BaseDirectory,
                coreWasRunning,
                Environment.ProcessId,
                localPort,
                (pct, downloaded, total) =>
                {
                    _appUpdate.DownloadProgress = pct;
                    _appUpdate.DownloadedBytes = downloaded;
                    if (total > 0)
                    {
                        _appUpdate.TotalBytes = total;
                    }

                    _emitState();
                },
                ct).ConfigureAwait(false);

            _appUpdate.Status = "installing";
            _appUpdate.DownloadProgress = 100;
            _emitState();
            return prepared;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            _appUpdate.Status = _appUpdate.UpdateAvailable ? "available" : "idle";
            _appUpdate.DownloadProgress = null;
            _emitState();
            throw;
        }
        catch (Exception ex)
        {
            _appUpdate.Status = "error";
            _appUpdate.DownloadProgress = null;
            _appUpdate.Error = ex.Message;
            _emitState();
            throw;
        }
        finally
        {
            _updateLock.Release();
        }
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
        _updateLock.Dispose();
    }
}
