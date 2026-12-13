using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Threading;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace CarbonVPN.App;

public sealed class TrayController : IDisposable
{
    private enum TrayIconState
    {
        Stopped,
        CoreOnly,
        MainActive
    }

    private readonly VpnController _controller;
    private readonly Dispatcher _dispatcher;

    private readonly NativeTrayIcon _notifyIcon;

    private readonly Drawing.Icon _emeraldIcon;
    private readonly Drawing.Icon _cyanIcon;
    private readonly Drawing.Icon _grayIcon;

    private bool _disposed;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public TrayController(
        VpnController controller,
        Dispatcher dispatcher,
        Action showWindowAction,
        Func<Task> exitApplicationAction)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        ArgumentNullException.ThrowIfNull(showWindowAction);
        ArgumentNullException.ThrowIfNull(exitApplicationAction);

        _emeraldIcon = CreateShieldIcon(TrayIconState.MainActive);
        _cyanIcon = CreateShieldIcon(TrayIconState.CoreOnly);
        _grayIcon = CreateShieldIcon(TrayIconState.Stopped);

        _notifyIcon = new NativeTrayIcon(_grayIcon, showWindowAction, command =>
        {
            switch (command)
            {
                case TrayMenu.RefreshSubscription:
                    _ = RunTrayActionAsync(() => _controller.RefreshSubscriptionAsync());
                    break;
                case TrayMenu.Exit:
                    if (_controller.GetSnapshot().GuardEnabled && System.Windows.MessageBox.Show(
                        "После выхода усиленная защита заблокирует интернет на всём компьютере. Выйти из CarbonVPN?",
                        "CarbonVPN", System.Windows.MessageBoxButton.YesNo, System.Windows.MessageBoxImage.Warning,
                        System.Windows.MessageBoxResult.No) != System.Windows.MessageBoxResult.Yes) break;
                    _ = RunTrayActionAsync(exitApplicationAction);
                    break;
            }
        });

        ApplySnapshot(_controller.GetSnapshot());

        _controller.StateChanged += OnControllerStateChanged;
    }

    private void OnControllerStateChanged(AppStateSnapshot snapshot)
    {
        if (_disposed)
        {
            return;
        }

        _dispatcher.BeginInvoke(() =>
        {
            if (!_disposed)
            {
                ApplySnapshot(snapshot);
            }
        });
    }

    private async Task RunTrayActionAsync(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            ShowBalloon("CarbonVPN", ex.Message, Forms.ToolTipIcon.Warning);
        }
    }

    private void ApplySnapshot(AppStateSnapshot snapshot)
    {
        bool guardLocked = snapshot.GuardEnabled && snapshot.GuardState != "connected";
        var nextIconState = guardLocked || !snapshot.CoreRunning || snapshot.MainBlocked || !snapshot.MainConfirmed
            ? TrayIconState.Stopped
            : !snapshot.MainDirect && snapshot.MainVpnEnabled
                ? TrayIconState.MainActive
                : TrayIconState.CoreOnly;

        var icon = nextIconState switch
        {
            TrayIconState.MainActive => _emeraldIcon,
            TrayIconState.CoreOnly => _cyanIcon,
            _ => _grayIcon
        };

        var countryLabel = snapshot.Servers.FirstOrDefault(node => node.Id == snapshot.ActiveMainNode)
            ?.CountryNameRu ?? snapshot.MainCountryCode;

        var statusText = guardLocked
            ? snapshot.GuardState == "error" ? "CarbonVPN · Проверьте службу защиты" : "CarbonVPN · Интернет заблокирован защитой"
            : !snapshot.CoreRunning
            ? "CarbonVPN: Ядро остановлено"
            : snapshot.MainBlocked ? "CarbonVPN: Основной трафик заблокирован"
            : !snapshot.MainConfirmed ? "CarbonVPN: Проверяем выход"
            : snapshot.MainDirect && snapshot.MainVpnEnabled ? "CarbonVPN: Основной трафик идёт напрямую"
            : snapshot.MainVpnEnabled
                ? $"CarbonVPN: Активен • {countryLabel}"
                : "CarbonVPN: Только туннели";

        _notifyIcon.Update(icon, statusText);
    }

    public void ShowBalloon(string title, string message, Forms.ToolTipIcon icon = Forms.ToolTipIcon.Info)
    {
        if (_disposed || string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        _notifyIcon.ShowBalloon(title, message, icon);
    }

    private static Drawing.Icon CreateShieldIcon(TrayIconState state)
    {
        var (primary, secondary, border) = state switch
        {
            TrayIconState.MainActive => (
                Drawing.Color.FromArgb(34, 34, 40),
                Drawing.Color.FromArgb(17, 17, 21),
                Drawing.Color.FromArgb(228, 228, 231)),
            TrayIconState.CoreOnly => (
                Drawing.Color.FromArgb(30, 30, 36),
                Drawing.Color.FromArgb(16, 16, 20),
                Drawing.Color.FromArgb(212, 212, 216)),
            _ => (
                Drawing.Color.FromArgb(52, 52, 58),
                Drawing.Color.FromArgb(32, 32, 36),
                Drawing.Color.FromArgb(113, 113, 122))
        };

        using var bitmap = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bitmap);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Drawing.Color.Transparent);

        using var shieldPath = new GraphicsPath();
        shieldPath.AddPolygon(
        [
            new PointF(16f, 2f),
            new PointF(28f, 6.5f),
            new PointF(27f, 17f),
            new PointF(16f, 30f),
            new PointF(5f, 17f),
            new PointF(4f, 6.5f)
        ]);

        using (var brush = new LinearGradientBrush(
                   new RectangleF(4f, 2f, 24f, 28f),
                   primary,
                   secondary,
                   LinearGradientMode.Vertical))
        {
            g.FillPath(brush, shieldPath);
        }

        using (var borderPen = new Pen(border, 1.8f))
        {
            g.DrawPath(borderPen, shieldPath);
        }

        if (state == TrayIconState.MainActive)
        {
            using var corePen = new Pen(Drawing.Color.FromArgb(244, 244, 245), 2.5f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round,
                LineJoin = LineJoin.Round
            };
            g.DrawLines(corePen,
            [
                new PointF(10f, 16f),
                new PointF(14.2f, 20.2f),
                new PointF(22f, 11.5f)
            ]);

            using var statusBg = new SolidBrush(Drawing.Color.FromArgb(16, 16, 20));
            using var emeraldBrush = new SolidBrush(Drawing.Color.FromArgb(16, 185, 129));
            g.FillEllipse(statusBg, 20f, 20f, 11f, 11f);
            g.FillEllipse(emeraldBrush, 21.5f, 21.5f, 8f, 8f);
        }
        else if (state == TrayIconState.CoreOnly)
        {
            using var dotBrush = new SolidBrush(Drawing.Color.FromArgb(228, 228, 231));
            g.FillEllipse(dotBrush, 11.5f, 11.5f, 9f, 9f);
        }
        else
        {
            using var dashPen = new Pen(Drawing.Color.FromArgb(161, 161, 170), 2.4f)
            {
                StartCap = LineCap.Round,
                EndCap = LineCap.Round
            };
            g.DrawLine(dashPen, 10.5f, 16f, 21.5f, 16f);
        }

        IntPtr hIcon = bitmap.GetHicon();
        try
        {
            using var temp = Drawing.Icon.FromHandle(hIcon);
            return (Drawing.Icon)temp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _controller.StateChanged -= OnControllerStateChanged;

        _notifyIcon.Dispose();
        _emeraldIcon.Dispose();
        _cyanIcon.Dispose();
        _grayIcon.Dispose();
    }
}
