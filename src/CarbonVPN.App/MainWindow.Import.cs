using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;

namespace CarbonVPN.App;

public partial class MainWindow
{
    private readonly QrImport _qrImport = new();
    private SettingsBackup? _pendingRestore;
    private DateTimeOffset _cameraPermitUntil;
    private const string BackupFilter = "Резервная копия CarbonVPN (*.carbonbackup)|*.carbonbackup";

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
        if ((long)width * height > 24_000_000) throw new InvalidDataException("Выберите изображение до 24 мегапикселей.");
        var pixels = new byte[checked(width * height * 4)];
        new FormatConvertedBitmap(source, PixelFormats.Bgra32, null, 0).CopyPixels(pixels, width * 4, 0);
        return (pixels, width, height);
    }

    private static (byte[] Pixels, int Width, int Height) ReadQrFile(Stream stream)
    {
        if (stream.Length is 0 or > 20_000_000) throw new InvalidDataException("Выберите изображение до 20 МБ.");
        try
        {
            var decoder = BitmapDecoder.Create(stream, BitmapCreateOptions.IgnoreColorProfile, BitmapCacheOption.OnDemand);
            return ReadPixels(decoder.Frames[0]);
        }
        catch (Exception ex) when (ex is not InvalidDataException)
        {
            throw new InvalidDataException("Не удалось прочитать изображение. Выберите PNG, JPEG или BMP.");
        }
    }

    private async Task<ImportPreview?> ScanQrAsync(JsonElement payload)
    {
        var mode = GetRequiredString(payload, "mode");
        (byte[] Pixels, int Width, int Height) data;
        switch (mode)
        {
            case "file":
                var open = new Microsoft.Win32.OpenFileDialog { Filter = "Изображения|*.png;*.jpg;*.jpeg;*.bmp", Title = "Выберите QR-код" };
                if (open.ShowDialog(this) != true) return null;
                using (var stream = open.OpenFile()) data = ReadQrFile(stream);
                break;
            case "clipboard":
                var image = System.Windows.Clipboard.GetImage() ??
                    throw new InvalidDataException("В буфере обмена нет изображения. Скопируйте скриншот с QR-кодом.");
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
            default: throw new InvalidOperationException("Выберите источник QR-кода.");
        }
        var preview = await Task.Run(() => _qrImport.Decode(data.Pixels, data.Width, data.Height));
        if (preview == null && mode != "camera")
            throw new InvalidDataException("QR-код не найден. Попробуйте увеличить изображение.");
        return preview;
    }

    private async Task<bool> ExportBackupAsync()
    {
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Filter = BackupFilter, DefaultExt = ".carbonbackup", AddExtension = true,
            FileName = $"CarbonVPN-{DateTime.Now:yyyy-MM-dd-HHmm}.carbonbackup", Title = "Сохранить настройки"
        };
        if (dialog.ShowDialog(this) != true) return false;
        await _controller.ExportBackupAsync(dialog.FileName);
        return true;
    }

    private BackupSummary? PreviewBackup(bool undo)
    {
        _pendingRestore = null;
        string? path = null;
        if (!undo)
        {
            var dialog = new Microsoft.Win32.OpenFileDialog { Filter = BackupFilter, Title = "Восстановить настройки" };
            if (dialog.ShowDialog(this) != true) return null;
            path = dialog.FileName;
        }
        var (backup, summary) = _controller.InspectBackup(path);
        _pendingRestore = backup;
        return summary;
    }

    private async Task<AppStateSnapshot> ApplyBackupAsync()
    {
        var backup = Interlocked.Exchange(ref _pendingRestore, null)
            ?? throw new InvalidOperationException("Сначала выберите резервную копию.");
        var snapshot = await _controller.RestoreBackupAsync(backup);
        _preferences = _preferencesStore.Read();
        ApplyAccent(UiPreferences.ColorOf(_preferences.Accent)!);
        UpdatePresentation();
        return snapshot;
    }
}
