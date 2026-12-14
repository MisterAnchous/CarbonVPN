using System.IO;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;

namespace CarbonVPN.App;

/// <summary>
/// Application-scoped staging area for deep links, QR imports, and pending backup restores.
/// Lives outside MainWindow so links and QR scans are handled safely even while the UI is
/// not yet created (cold tray) or unloaded in deep sleep.
/// </summary>
internal sealed class AppImportSession
{
    private readonly QrImport _qrImport = new();
    private readonly object _gate = new();

    private ImportPreview? _pendingImportPreview;
    private string? _pendingImportError;
    private SettingsBackup? _pendingRestore;
    private string? _pendingRestoreSource;

    internal bool HasPendingImport
    {
        get
        {
            lock (_gate)
            {
                return _pendingImportPreview is not null || !string.IsNullOrWhiteSpace(_pendingImportError);
            }
        }
    }

    internal (ImportPreview? Preview, string? Error) StageDeepLink(string rawUri)
    {
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            return (null, null);
        }

        try
        {
            ImportPreview preview = _qrImport.StageDeepLink(rawUri);
            lock (_gate)
            {
                _pendingImportPreview = preview;
                _pendingImportError = null;
            }
            return (preview, null);
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
        {
            lock (_gate)
            {
                _pendingImportPreview = null;
                _pendingImportError = ex.Message;
            }
            return (null, ex.Message);
        }
    }

    internal (ImportPreview? Preview, string? Error) StageQrPixels(byte[] pixels, int width, int height)
    {
        try
        {
            ImportPreview? preview = _qrImport.Decode(pixels, width, height);
            if (preview is null)
            {
                string notFound = AppLocalization.T("app.qr.notFound");
                lock (_gate)
                {
                    _pendingImportPreview = null;
                    _pendingImportError = notFound;
                }
                return (null, notFound);
            }

            lock (_gate)
            {
                _pendingImportPreview = preview;
                _pendingImportError = null;
            }
            return (preview, null);
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
        {
            lock (_gate)
            {
                _pendingImportPreview = null;
                _pendingImportError = ex.Message;
            }
            return (null, ex.Message);
        }
    }

    internal void StageError(string errorMessage)
    {
        if (string.IsNullOrWhiteSpace(errorMessage))
        {
            return;
        }

        lock (_gate)
        {
            _pendingImportPreview = null;
            _pendingImportError = errorMessage;
        }
    }

    internal ImportPreview? DecodeQrPixels(byte[] pixels, int width, int height) =>
        _qrImport.Decode(pixels, width, height);

    internal ImportPreview StageLocalConfig(string rawContent, string? suggestedTitle = null) =>
        _qrImport.StageLocalConfig(rawContent, suggestedTitle);

    internal ImportPreview StageSource(string source) => _qrImport.StageSource(source);

    internal string ResolveImportToken(string token) =>
        _qrImport.Resolve(token);

    internal void ForgetQr() =>
        _qrImport.Forget();

    internal (ImportPreview? Preview, string? Error) ConsumePendingImport()
    {
        lock (_gate)
        {
            ImportPreview? preview = _pendingImportPreview;
            string? error = _pendingImportError;
            _pendingImportPreview = null;
            _pendingImportError = null;
            return (preview, error);
        }
    }

    internal object ConsumePendingImportDto()
    {
        var (preview, error) = ConsumePendingImport();
        return new { preview, error };
    }

    internal void SetPendingRestore(SettingsBackup? backup, string? source)
    {
        lock (_gate)
        {
            _pendingRestore = backup;
            _pendingRestoreSource = source;
        }
    }

    internal (SettingsBackup? Backup, string? Source) TakePendingRestore()
    {
        lock (_gate)
        {
            SettingsBackup? backup = _pendingRestore;
            string? source = _pendingRestoreSource;
            _pendingRestore = null;
            _pendingRestoreSource = null;
            return (backup, source);
        }
    }

    internal void ClearPendingRestore()
    {
        lock (_gate)
        {
            _pendingRestore = null;
            _pendingRestoreSource = null;
        }
    }
}
