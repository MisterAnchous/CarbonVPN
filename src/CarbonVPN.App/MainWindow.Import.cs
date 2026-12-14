using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;

namespace CarbonVPN.App;

public partial class MainWindow
{
    private readonly QrImport _qrImport = new();
    private SettingsBackup? _pendingRestore;
    private string? _pendingRestoreSource;
    private ImportPreview? _pendingDeepLinkPreview;
    private string? _pendingDeepLinkError;
    private DateTimeOffset _cameraPermitUntil;
    private static string BackupFilter => AppLocalization.T("app.backup.fileFilter");

    public void HandleIncomingDeepLink(string rawUri)
    {
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            return;
        }

        try
        {
            ImportPreview preview = _qrImport.StageDeepLink(rawUri);
            _pendingDeepLinkError = null;
            if (UiReadyReceived)
            {
                _pendingDeepLinkPreview = null;
                PostIpcEvent("deepLinkImport", preview);
            }
            else
            {
                _pendingDeepLinkPreview = preview;
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
        {
            _pendingDeepLinkPreview = null;
            if (UiReadyReceived)
            {
                _pendingDeepLinkError = null;
                PostIpcEvent("toast", new { kind = "error", message = ex.Message });
            }
            else
            {
                _pendingDeepLinkError = ex.Message;
            }
        }
    }

    private object ConsumePendingDeepLink()
    {
        ImportPreview? preview = Interlocked.Exchange(ref _pendingDeepLinkPreview, null);
        string? error = Interlocked.Exchange(ref _pendingDeepLinkError, null);
        return new { preview, error };
    }

    private object OpenSubscriptionExternalUrl(JsonElement payload)
    {
        string id = GetRequiredString(payload, "id");
        string kind = GetRequiredString(payload, "kind").Trim().ToLowerInvariant();
        if (kind is not ("renew" or "support"))
        {
            throw new ArgumentException(AppLocalization.T("app.unknownExternalUrlKind"));
        }

        AppStateSnapshot snapshot = _controller.GetSnapshot();
        SubscriptionView? view = snapshot.Subscriptions.FirstOrDefault(s => string.Equals(s.Id, id, StringComparison.Ordinal));
        string? rawUrl = kind == "renew"
            ? (view?.Meta.ProviderWebPageUrl ?? (id == "default" ? snapshot.Subscription.ProviderWebPageUrl : null))
            : (view?.Meta.SupportUrl ?? (id == "default" ? snapshot.Subscription.SupportUrl : null));

        string? safeUrl = SubscriptionService.SanitizeExternalUrl(rawUrl, allowTelegram: kind == "support");
        if (string.IsNullOrWhiteSpace(safeUrl))
        {
            throw new InvalidOperationException(AppLocalization.T("app.missingProviderUrl"));
        }

        if (!_controller.IsPreviewMode && !_controller.IsSelfTestMode)
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(safeUrl)
            {
                UseShellExecute = true
            });
        }

        return new { ok = true };
    }

    private ProtocolRegistrationStatus GetProtocolRegistrationStatus()
    {
        if (_controller.IsPreviewMode || _controller.IsSelfTestMode)
        {
            return new ProtocolRegistrationStatus(true, true, false, null);
        }

        return ProtocolRegistrationService.GetStatus(Environment.ProcessPath);
    }

    private ProtocolRegistrationStatus RegisterProtocolHandlers(JsonElement payload)
    {
        bool includeClash = GetOptionalBool(payload, "includeClash") ?? true;
        if (_controller.IsPreviewMode || _controller.IsSelfTestMode)
        {
            return new ProtocolRegistrationStatus(true, includeClash, false, null);
        }

        return ProtocolRegistrationService.RegisterSchemes(Environment.ProcessPath, includeClash);
    }

    private void OnPermissionRequested(object? sender, CoreWebView2PermissionRequestedEventArgs e)
    {
        bool local = WindowActive && Uri.TryCreate(e.Uri, UriKind.Absolute, out var u) &&
            u.GetLeftPart(UriPartial.Authority) == $"https://{VirtualHostName}";
        bool allow = local && (e.PermissionKind == CoreWebView2PermissionKind.Camera &&
            DateTimeOffset.UtcNow < _cameraPermitUntil ||
            e.PermissionKind == CoreWebView2PermissionKind.ClipboardRead && e.IsUserInitiated);
        e.SavesInProfile = false;
        e.State = allow ? CoreWebView2PermissionState.Allow : CoreWebView2PermissionState.Deny;
        if (e.PermissionKind == CoreWebView2PermissionKind.Camera) _cameraPermitUntil = default;
    }

    private static (byte[] Pixels, int Width, int Height) ReadPixels(BitmapSource source)
    {
        int width = source.PixelWidth, height = source.PixelHeight;
        if ((long)width * height > 24_000_000) throw new InvalidDataException(AppLocalization.T("app.qr.maxMegapixels"));
        var pixels = new byte[checked(width * height * 4)];
        new FormatConvertedBitmap(source, PixelFormats.Bgra32, null, 0).CopyPixels(pixels, width * 4, 0);
        return (pixels, width, height);
    }

    private static (byte[] Pixels, int Width, int Height) ReadQrFile(Stream stream)
    {
        if (stream.Length is 0 or > 20_000_000) throw new InvalidDataException(AppLocalization.T("app.qr.maxSize"));
        try
        {
            var decoder = BitmapDecoder.Create(stream, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnDemand);
            return ReadPixels(decoder.Frames[0]);
        }
        catch (Exception ex) when (ex is not InvalidDataException)
        {
            throw new InvalidDataException(AppLocalization.T("app.qr.readImageFailed"));
        }
    }

    private async Task<ImportPreview?> ScanQrAsync(JsonElement payload)
    {
        var mode = GetRequiredString(payload, "mode");
        (byte[] Pixels, int Width, int Height) data;
        switch (mode)
        {
            case "file":
                var open = new Microsoft.Win32.OpenFileDialog { Filter = AppLocalization.T("app.qr.openFilter"), Title = AppLocalization.T("app.qr.openTitle") };
                if (open.ShowDialog(this) != true) return null;
                using (var stream = open.OpenFile()) data = ReadQrFile(stream);
                break;
            case "clipboard":
                var image = System.Windows.Clipboard.GetImage() ??
                    throw new InvalidDataException(AppLocalization.T("app.qr.clipboardEmpty"));
                data = ReadPixels(image);
                break;
            case "screen":
                Hide();
                try
                {
                    await Task.Delay(170);
                    var selection = await QrRegion.PickAsync();
                    if (selection == null) return null;
                    data = selection.Value;
                }
                finally { Show(); Activate(); }
                break;
            case "camera":
                var frame = GetRequiredString(payload, "frame");
                if (!WindowActive || frame.Length > 4_000_000) return null;
                using (var stream = new MemoryStream(Convert.FromBase64String(frame))) data = ReadQrFile(stream);
                break;
            default: throw new InvalidOperationException(AppLocalization.T("app.qr.selectSource"));
        }
        var preview = await Task.Run(() => _qrImport.Decode(data.Pixels, data.Width, data.Height));
        if (preview == null && mode != "camera")
            throw new InvalidDataException(AppLocalization.T("app.qr.notFound"));
        return preview;
    }

    private async Task<bool> ExportBackupAsync()
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Filter = BackupFilter, DefaultExt = ".carbonbackup", AddExtension = true,
            FileName = $"CarbonVPN-{DateTime.Now:yyyy-MM-dd-HHmm}.carbonbackup", Title = AppLocalization.T("app.backup.saveTitle")
        };
        if (dialog.ShowDialog(this) != true) return false;
        await _controller.ExportBackupAsync(dialog.FileName);
        return true;
    }

    private BackupSummary? PreviewBackup(bool undo)
    {
        _pendingRestore = null;
        _pendingRestoreSource = null;
        string? path = null;
        if (!undo)
        {
            var dialog = new Microsoft.Win32.OpenFileDialog { Filter = BackupFilter, Title = AppLocalization.T("app.backup.openTitle") };
            if (dialog.ShowDialog(this) != true) return null;
            path = dialog.FileName;
        }
        var (backup, summary) = _controller.InspectBackup(path);
        _pendingRestore = backup;
        _pendingRestoreSource = undo ? "undo" : "file";
        return summary;
    }

    private async Task<BackupSummary> PreviewCloudBackupAsync()
    {
        _pendingRestore = null;
        _pendingRestoreSource = null;
        var (backup, summary) = await _controller.InspectCloudBackupAsync();
        _pendingRestore = backup;
        _pendingRestoreSource = "cloud";
        return summary;
    }

    private async Task<AppStateSnapshot> ApplyBackupAsync()
    {
        var backup = Interlocked.Exchange(ref _pendingRestore, null)
            ?? throw new InvalidOperationException(AppLocalization.T("app.backup.selectFirst"));
        var source = Interlocked.Exchange(ref _pendingRestoreSource, null);
        var snapshot = string.Equals(source, "cloud", StringComparison.Ordinal)
            ? await _controller.RestoreCloudBackupAsync(backup)
            : await _controller.RestoreBackupAsync(backup);
        _preferences = _preferencesStore.Read();
        ApplyAccent(UiPreferences.ColorOf(_preferences.Accent)!);
        ApplyLocalizedChrome();
        UpdatePresentation();
        return snapshot;
    }

    private static CloudBackupSaveRequest ParseCloudBackupSaveRequest(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException(AppLocalization.T("app.webdav.invalidPayload"));
        }

        return new CloudBackupSaveRequest(
            Provider: GetOptionalString(payload, "provider"),
            ServerUrl: GetOptionalString(payload, "serverUrl") ?? string.Empty,
            RemotePath: GetOptionalString(payload, "remotePath"),
            Username: GetOptionalString(payload, "username"),
            Password: GetOptionalString(payload, "password"),
            EncryptionPassword: GetOptionalString(payload, "encryptionPassword"));
    }

    private static CloudBackupSaveRequest? TryParseOptionalCloudBackupRequest(JsonElement payload)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty("serverUrl", out var urlProp) ||
            urlProp.ValueKind != JsonValueKind.String ||
            string.IsNullOrWhiteSpace(urlProp.GetString()))
        {
            return null;
        }

        return ParseCloudBackupSaveRequest(payload);
    }
}
