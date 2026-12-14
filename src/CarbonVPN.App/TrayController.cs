using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;
using WpfColor = System.Windows.Media.Color;
using WpfSolidColorBrush = System.Windows.Media.SolidColorBrush;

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
    private readonly Action _showWindowAction;
    private readonly Func<bool, Task<AppStateSnapshot>> _startCoreAction;
    private readonly Func<Task> _exitApplicationAction;

    private readonly NativeTrayIcon _notifyIcon;

    private readonly Drawing.Icon _emeraldIcon;
    private readonly Drawing.Icon _cyanIcon;
    private readonly Drawing.Icon _grayIcon;

    private bool _vpnActionBusy;
    private Window? _activeGuardConfirmWindow;
    private bool _disposed;

    [DllImport("user32.dll", SetLastError = true)]
    private static extern bool DestroyIcon(IntPtr hIcon);

    public TrayController(
        VpnController controller,
        Dispatcher dispatcher,
        Action showWindowAction,
        Func<bool, Task<AppStateSnapshot>> startCoreAction,
        Func<Task> exitApplicationAction)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _showWindowAction = showWindowAction ?? throw new ArgumentNullException(nameof(showWindowAction));
        _startCoreAction = startCoreAction ?? throw new ArgumentNullException(nameof(startCoreAction));
        _exitApplicationAction = exitApplicationAction ?? throw new ArgumentNullException(nameof(exitApplicationAction));

        _emeraldIcon = CreateShieldIcon(TrayIconState.MainActive);
        _cyanIcon = CreateShieldIcon(TrayIconState.CoreOnly);
        _grayIcon = CreateShieldIcon(TrayIconState.Stopped);

        _notifyIcon = new NativeTrayIcon(
            _grayIcon,
            () => _dispatcher.BeginInvoke(() =>
            {
                if (!_disposed)
                {
                    _showWindowAction();
                }
            }),
            BuildMenuState,
            command => _dispatcher.BeginInvoke(() =>
            {
                if (!_disposed)
                {
                    HandleMenuCommand(command);
                }
            }));

        ApplySnapshot(_controller.GetSnapshot());

        _controller.StateChanged += OnControllerStateChanged;
    }

    private TrayMenuState BuildMenuState()
    {
        var snapshot = _controller.GetSnapshot();
        return new TrayMenuState(snapshot.CoreRunning, snapshot.MainVpnEnabled, _vpnActionBusy);
    }

    private void HandleMenuCommand(uint command)
    {
        switch (command)
        {
            case TrayMenu.OpenWindow:
                _showWindowAction();
                break;

            case TrayMenu.ConnectVpn:
                _ = ConnectFromTrayAsync();
                break;

            case TrayMenu.DisconnectVpn:
                _ = DisconnectFromTrayAsync();
                break;

            case TrayMenu.RefreshSubscription:
                _ = RunTrayActionAsync(() => _controller.RefreshSubscriptionAsync());
                break;

            case TrayMenu.Exit:
                _ = ExitFromTrayAsync();
                break;
        }
    }

    private async Task ConnectFromTrayAsync()
    {
        if (_vpnActionBusy || _disposed)
        {
            return;
        }

        _vpnActionBusy = true;
        try
        {
            var snapshot = _controller.GetSnapshot();
            AppStateSnapshot result;
            if (!snapshot.CoreRunning)
            {
                if (!snapshot.MainVpnEnabled)
                {
                    result = await _controller.ToggleMainVpnAsync(true);
                    if (!string.IsNullOrWhiteSpace(result.LastError))
                    {
                        ShowBalloon("CarbonVPN", result.LastError, Forms.ToolTipIcon.Warning);
                        return;
                    }
                }

                result = await _startCoreAction(false);
            }
            else if (!snapshot.MainVpnEnabled)
            {
                result = await _controller.ToggleMainVpnAsync(true);
            }
            else
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(result.LastError))
            {
                ShowBalloon("CarbonVPN", result.LastError, Forms.ToolTipIcon.Warning);
            }
        }
        catch (Exception ex)
        {
            ShowBalloon("CarbonVPN", ex.Message, Forms.ToolTipIcon.Warning);
        }
        finally
        {
            _vpnActionBusy = false;
        }
    }

    private async Task DisconnectFromTrayAsync()
    {
        if (_vpnActionBusy || _disposed)
        {
            return;
        }

        var snapshot = _controller.GetSnapshot();
        if (!snapshot.CoreRunning)
        {
            return;
        }

        if (snapshot.GuardEnabled)
        {
            bool confirmed = await ShowNonBlockingGuardConfirmationAsync(
                AppLocalization.T("app.tray.guardDisconnectPrompt"),
                AppLocalization.T("app.tray.confirmDisconnect"));
            if (!confirmed || _disposed)
            {
                return;
            }
        }

        if (_vpnActionBusy || _disposed)
        {
            return;
        }

        _vpnActionBusy = true;
        try
        {
            var result = await _controller.StopCoreAsync();
            if (!string.IsNullOrWhiteSpace(result.LastError))
            {
                ShowBalloon("CarbonVPN", result.LastError, Forms.ToolTipIcon.Warning);
            }
        }
        catch (Exception ex)
        {
            ShowBalloon("CarbonVPN", ex.Message, Forms.ToolTipIcon.Warning);
        }
        finally
        {
            _vpnActionBusy = false;
        }
    }

    private async Task ExitFromTrayAsync()
    {
        if (_disposed)
        {
            return;
        }

        if (_controller.GetSnapshot().GuardEnabled)
        {
            bool confirmed = await ShowNonBlockingGuardConfirmationAsync(
                AppLocalization.T("app.tray.guardExitPrompt"),
                AppLocalization.T("app.tray.confirmExit"));
            if (!confirmed || _disposed)
            {
                return;
            }
        }

        await RunTrayActionAsync(_exitApplicationAction);
    }

    // Modeless WPF confirmation window so neither Win32 WndProc nor MainWindow is ever blocked.
    private Task<bool> ShowNonBlockingGuardConfirmationAsync(string message, string confirmLabel)
    {
        if (_activeGuardConfirmWindow is { IsLoaded: true } existing)
        {
            existing.Activate();
            existing.Topmost = true;
            existing.Topmost = false;
            existing.Topmost = true;
            return Task.FromResult(false);
        }

        var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);

        var bgBrush = new WpfSolidColorBrush(WpfColor.FromRgb(17, 19, 24));
        var borderBrush = new WpfSolidColorBrush(WpfColor.FromRgb(48, 50, 58));
        var textPrimary = new WpfSolidColorBrush(WpfColor.FromRgb(244, 244, 245));
        var textMuted = new WpfSolidColorBrush(WpfColor.FromRgb(161, 161, 170));
        var dangerBg = new WpfSolidColorBrush(WpfColor.FromRgb(127, 29, 29));
        var dangerBorder = new WpfSolidColorBrush(WpfColor.FromRgb(185, 28, 28));
        var cancelBg = new WpfSolidColorBrush(WpfColor.FromRgb(28, 30, 36));
        var cancelBorder = new WpfSolidColorBrush(WpfColor.FromRgb(63, 63, 70));

        var dialog = new Window
        {
            Title = "CarbonVPN",
            Width = 420,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            ShowInTaskbar = true,
            Topmost = true,
            Background = bgBrush
        };

        var root = new Border
        {
            Background = bgBrush,
            BorderBrush = borderBrush,
            BorderThickness = new Thickness(1),
            Padding = new Thickness(20)
        };

        var stack = new StackPanel();
        stack.Children.Add(new TextBlock
        {
            Text = AppLocalization.T("app.tray.guardExitTitle"),
            Foreground = textPrimary,
            FontSize = 15,
            FontWeight = FontWeights.SemiBold,
            TextWrapping = TextWrapping.Wrap,
            Margin = new Thickness(0, 0, 0, 8)
        });
        stack.Children.Add(new TextBlock
        {
            Text = message,
            Foreground = textMuted,
            FontSize = 13,
            TextWrapping = TextWrapping.Wrap,
            LineHeight = 19,
            Margin = new Thickness(0, 0, 0, 18)
        });

        var buttons = new StackPanel
        {
            Orientation = System.Windows.Controls.Orientation.Horizontal,
            HorizontalAlignment = System.Windows.HorizontalAlignment.Right
        };

        var cancelButton = new System.Windows.Controls.Button
        {
            Content = AppLocalization.T("app.tray.cancel"),
            IsCancel = true,
            IsDefault = true,
            MinWidth = 92,
            Padding = new Thickness(14, 7, 14, 7),
            Margin = new Thickness(0, 0, 8, 0),
            Background = cancelBg,
            Foreground = textPrimary,
            BorderBrush = cancelBorder,
            BorderThickness = new Thickness(1),
            Cursor = System.Windows.Input.Cursors.Hand
        };
        cancelButton.Click += (_, _) =>
        {
            tcs.TrySetResult(false);
            dialog.Close();
        };

        var confirmButton = new System.Windows.Controls.Button
        {
            Content = confirmLabel,
            MinWidth = 112,
            Padding = new Thickness(14, 7, 14, 7),
            Background = dangerBg,
            Foreground = textPrimary,
            BorderBrush = dangerBorder,
            BorderThickness = new Thickness(1),
            Cursor = System.Windows.Input.Cursors.Hand
        };
        confirmButton.Click += (_, _) =>
        {
            tcs.TrySetResult(true);
            dialog.Close();
        };

        buttons.Children.Add(cancelButton);
        buttons.Children.Add(confirmButton);
        stack.Children.Add(buttons);
        root.Child = stack;
        dialog.Content = root;

        dialog.Closed += (_, _) =>
        {
            if (ReferenceEquals(_activeGuardConfirmWindow, dialog))
            {
                _activeGuardConfirmWindow = null;
            }
            tcs.TrySetResult(false);
        };

        _activeGuardConfirmWindow = dialog;
        dialog.Show();
        dialog.Activate();
        return tcs.Task;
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

        var activeNode = snapshot.Servers.FirstOrDefault(node => node.Id == snapshot.ActiveMainNode);
        var countryCode = activeNode?.CountryCode ?? snapshot.MainCountryCode;
        var countryLabel = AppLocalization.CountryName(countryCode, activeNode?.CountryNameRu ?? countryCode);

        bool isSystemProxy = string.Equals(snapshot.ConnectionMode, ConnectionModes.SystemProxy, StringComparison.OrdinalIgnoreCase);
        var modeSuffix = isSystemProxy ? AppLocalization.T("app.tray.proxySuffix") : string.Empty;

        var statusText = guardLocked
            ? snapshot.GuardState == "error"
                ? AppLocalization.T("app.tray.status.guardError")
                : AppLocalization.T("app.tray.status.guardLocked")
            : !snapshot.CoreRunning
            ? AppLocalization.T("app.tray.status.stopped")
            : snapshot.MainBlocked ? AppLocalization.T("app.tray.status.mainBlocked")
            : !snapshot.MainConfirmed ? AppLocalization.T("app.tray.status.verifying")
            : snapshot.MainDirect && snapshot.MainVpnEnabled ? AppLocalization.T("app.tray.status.direct")
            : snapshot.MainVpnEnabled
                ? AppLocalization.F("app.tray.status.active", modeSuffix, countryLabel)
                : AppLocalization.F("app.tray.status.tunnelsOnly", modeSuffix);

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

        if (_activeGuardConfirmWindow is { } confirmWindow)
        {
            _activeGuardConfirmWindow = null;
            try
            {
                if (_dispatcher.CheckAccess())
                {
                    confirmWindow.Close();
                }
                else
                {
                    _dispatcher.BeginInvoke(() => confirmWindow.Close());
                }
            }
            catch
            {
                // Ignore shutdown race.
            }
        }

        _notifyIcon.Dispose();
        _emeraldIcon.Dispose();
        _cyanIcon.Dispose();
        _grayIcon.Dispose();
    }
}
