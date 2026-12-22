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
    private DateTimeOffset _cameraPermitUntil;
    private static string BackupFilter => AppLocalization.T("app.backup.fileFilter");

    public void HandleIncomingDeepLink(string rawUri)
    {
        if (string.IsNullOrWhiteSpace(rawUri))
        {
            return;
        }

        _importSession.StageDeepLink(rawUri);
        if (UiReadyReceived)
        {
            var (preview, error) = _importSession.ConsumePendingImport();
            DeliverPendingImport(preview, error);
        }
    }

    internal void DeliverPendingImport(ImportPreview? preview, string? error)
    {
        if (_closingDisposed || !UiReadyReceived)
        {
            return;
        }

        if (preview is not null)
        {
            PostIpcEvent("deepLinkImport", preview);
        }
        else if (!string.IsNullOrWhiteSpace(error))
        {
            PostIpcEvent("toast", new { kind = "error", message = error }, reliable: true);
        }
    }

    private object ConsumePendingDeepLink() => _importSession.ConsumePendingImportDto();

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
        string? origin = kind == "renew" ? view?.Meta.ProviderOrigin : view?.Meta.SupportOrigin;
        if (id == "default" && snapshot.Subscriptions.Count == 0)
            origin = kind == "renew" ? snapshot.Subscription.ProviderOrigin : snapshot.Subscription.SupportOrigin;
        if (string.IsNullOrWhiteSpace(safeUrl) || string.IsNullOrEmpty(origin) ||
            !string.Equals(origin, GetRequiredString(payload, "origin"), StringComparison.Ordinal))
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

    internal static (byte[] Pixels, int Width, int Height) ReadPixels(BitmapSource source)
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

    internal static (byte[] Pixels, int Width, int Height) ReadCameraFrame(string frame)
    {
        try
        {
            using var stream = new MemoryStream(Convert.FromBase64String(frame));
            return ReadQrFile(stream);
        }
        catch (FormatException)
        {
            throw new InvalidDataException(AppLocalization.T("app.qr.readImageFailed"));
        }
    }

    private async Task<ImportPreview?> ScanQrAsync(JsonElement payload)
    {
        var mode = GetRequiredString(payload, "mode");
        (byte[] Pixels, int Width, int Height) data;
        using var modalScope = mode is "file" or "screen" ? EnterNativeModalScope() : null;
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
                finally
                {
                    if (!_closingDisposed)
                    {
                        Show();
                        Activate();
                    }
                }
                break;
            case "camera":
                var frame = GetRequiredString(payload, "frame");
                if (!WindowActive || frame.Length > 4_000_000) return null;
                data = ReadCameraFrame(frame);
                break;
            default: throw new InvalidOperationException(AppLocalization.T("app.qr.selectSource"));
        }
        var preview = await Task.Run(() => _importSession.DecodeQrPixels(data.Pixels, data.Width, data.Height));
        if (preview == null && mode != "camera")
            throw new InvalidDataException(AppLocalization.T("app.qr.notFound"));
        return preview;
    }

    private string? ChooseExecutable()
    {
        using var modalScope = EnterNativeModalScope();
        var open = new Microsoft.Win32.OpenFileDialog
        {
            Filter = "*.exe|*.exe", Title = AppLocalization.T("routing.chooseExecutable"),
            CheckFileExists = true, AddToRecent = false
        };
        if (open.ShowDialog(this) != true) return null;
        var path = open.FileName;
        if (CarbonVPN.Core.Services.MihomoConfigGenerator.NormalizeProcessPath(path).Length == 0)
            throw new ArgumentException(AppLocalization.T("routing.invalidProcessEntry"));
        return path;
    }

    private async Task<ImportPreview?> ImportConfigFileAsync()
    {
        using var modalScope = EnterNativeModalScope();
        var open = new Microsoft.Win32.OpenFileDialog
        {
            Filter = AppLocalization.T("app.import.openFilter"),
            Title = AppLocalization.T("app.import.openTitle")
        };
        if (open.ShowDialog(this) != true)
        {
            return null;
        }

        string filePath = open.FileName;
        string suggestedTitle = Path.GetFileNameWithoutExtension(filePath);
        return await Task.Run(() =>
        {
            FileInfo info = new(filePath);
            if (!info.Exists || info.Length == 0)
            {
                throw new InvalidDataException(AppLocalization.T("app.import.readFileFailed"));
            }

            if (info.Length > QrImport.MaxLocalConfigBytes)
            {
                throw new SubscriptionSizeLimitException("local", AppLocalization.T("sub.payloadTooLarge"));
            }

            string text;
            try
            {
                text = File.ReadAllText(filePath, System.Text.Encoding.UTF8);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new InvalidDataException(AppLocalization.T("app.import.readFileFailed"));
            }

            return _importSession.StageLocalConfig(text, suggestedTitle);
        });
    }

    private string? _lastSupportFile;
    private bool _exportingSupportFile;

    private async Task<bool> ShowSupportFileAsync(bool create)
    {
        if (_controller.IsPreviewMode || _controller.IsSelfTestMode || _exportingSupportFile) return false;
        _exportingSupportFile = true;
        try
        {
            if (create || !File.Exists(_lastSupportFile))
            {
                var report = SafeDiagnostics.Render(_controller.GetSnapshot());
                var root = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
                if (!Path.IsPathFullyQualified(root)) return false;
                string folder = Path.Combine(root, "CarbonVPN", "Reports");
                string path = Path.Combine(folder, $"CarbonVPN-{DateTime.Now:yyyy-MM-dd-HHmmss-fff}.json");
                Directory.CreateDirectory(folder);
                await using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, true))
                    await file.WriteAsync(System.Text.Encoding.UTF8.GetBytes(report));
                _lastSupportFile = path;
            }
            // Explorer receives only a path generated here, never a renderer-supplied path.
            var start = new System.Diagnostics.ProcessStartInfo(
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"))
            {
                UseShellExecute = false,
                Arguments = $"/select,\"{_lastSupportFile}\""
            };
            using var explorer = System.Diagnostics.Process.Start(start);
            return true;
        }
        finally { _exportingSupportFile = false; }
    }

    private async Task<bool> SaveDiagnosticsAsync()
    {
        if (_diagnostics is not { } report) return false;
        using var modalScope = EnterNativeModalScope();
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Filter = "JSON (*.json)|*.json", DefaultExt = ".json",
            FileName = "CarbonVPN-diagnostics.json", OverwritePrompt = true
        };
        if (dialog.ShowDialog(this) != true) return false;
        await System.IO.File.WriteAllTextAsync(dialog.FileName, report);
        _diagnostics = null;
        return true;
    }

    private async Task<bool> ExportBackupAsync()
    {
        using var modalScope = EnterNativeModalScope();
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
        _importSession.ClearPendingRestore();
        string? path = null;
        if (!undo)
        {
            using var modalScope = EnterNativeModalScope();
            var dialog = new Microsoft.Win32.OpenFileDialog { Filter = BackupFilter, Title = AppLocalization.T("app.backup.openTitle") };
            if (dialog.ShowDialog(this) != true) return null;
            path = dialog.FileName;
        }
        var (backup, summary) = _controller.InspectBackup(path);
        _importSession.SetPendingRestore(backup, undo ? "undo" : "file");
        return summary;
    }

    private async Task<BackupSummary> PreviewCloudBackupAsync()
    {
        _importSession.ClearPendingRestore();
        var (backup, summary) = await _controller.InspectCloudBackupAsync();
        _importSession.SetPendingRestore(backup, "cloud");
        return summary;
    }

    private async Task<AppStateSnapshot> ApplyBackupAsync()
    {
        var (backup, source) = _importSession.TakePendingRestore();
        if (backup is null)
        {
            throw new InvalidOperationException(AppLocalization.T("app.backup.selectFirst"));
        }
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
