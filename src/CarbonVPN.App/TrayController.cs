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
    internal Action? ShowHelp { get; init; }
    internal Action? ShowProfiles { get; init; }
    internal enum TrayIconState
    {
        Stopped,
        CoreOnly,
        MainActive
    }

    private readonly VpnController _controller;
    private readonly Dispatcher _dispatcher;
    private readonly Action _showWindowAction;
    private readonly Func<bool, Task<AppStateSnapshot>>? _startCoreAction;
    private readonly Func<bool, Task<TrayState>>? _startCoreForTrayAction;
    private readonly Func<Task> _exitApplicationAction;
    private readonly Func<string, string, Task<bool>>? _guardConfirmOverride;

    private readonly ITrayIconSurface _notifyIcon;

    private readonly Drawing.Icon _emeraldIcon;
    private readonly Drawing.Icon _cyanIcon;
    private readonly Drawing.Icon _grayIcon;

    private readonly TrayOutage _outage = new();
    private DispatcherTimer? _outageTimer;
    private bool _vpnActionBusy;
    private bool _stopping;
    private bool _refreshingSubscriptions;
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
        : this(controller, dispatcher, showWindowAction, startCoreAction, exitApplicationAction, iconSurface: null, guardConfirmOverride: null, startCoreForTrayAction: null)
    {
    }

    internal TrayController(
        VpnController controller,
        Dispatcher dispatcher,
        Action showWindowAction,
        Func<bool, Task<TrayState>> startCoreForTrayAction,
        Func<Task> exitApplicationAction,
        ITrayIconSurface? iconSurface = null,
        Func<string, string, Task<bool>>? guardConfirmOverride = null)
        : this(controller, dispatcher, showWindowAction, startCoreAction: null, exitApplicationAction, iconSurface, guardConfirmOverride, startCoreForTrayAction)
    {
    }

    internal TrayController(
        VpnController controller,
        Dispatcher dispatcher,
        Action showWindowAction,
        Func<bool, Task<AppStateSnapshot>>? startCoreAction,
        Func<Task> exitApplicationAction,
        ITrayIconSurface? iconSurface,
        Func<string, string, Task<bool>>? guardConfirmOverride = null,
        Func<bool, Task<TrayState>>? startCoreForTrayAction = null)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _showWindowAction = showWindowAction ?? throw new ArgumentNullException(nameof(showWindowAction));
        if (startCoreAction is null && startCoreForTrayAction is null)
        {
            throw new ArgumentNullException(nameof(startCoreAction));
        }
        _startCoreAction = startCoreAction;
        _startCoreForTrayAction = startCoreForTrayAction;
        _exitApplicationAction = exitApplicationAction ?? throw new ArgumentNullException(nameof(exitApplicationAction));
        _guardConfirmOverride = guardConfirmOverride;

        _emeraldIcon = CreateShieldIcon(TrayIconState.MainActive);
        _cyanIcon = CreateShieldIcon(TrayIconState.CoreOnly);
        _grayIcon = CreateShieldIcon(TrayIconState.Stopped);

        _notifyIcon = iconSurface ?? new NativeTrayIcon(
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

        ApplyTrayState(_controller.GetTrayState());

        _controller.TrayStateChanged += OnControllerTrayStateChanged;
        Microsoft.Win32.SystemEvents.PowerModeChanged += OnPowerModeChanged;
    }

    internal TrayMenuState BuildMenuState()
    {
        TrayState state = _controller.GetTrayState();
        return new TrayMenuState(state.CoreRunning, state.MainVpnEnabled, _vpnActionBusy || _stopping,
            state.SimpleMode, state.WaitingForNetwork || state.Starting, _stopping, _refreshingSubscriptions);
    }

    internal Task DispatchMenuCommandAsync(uint command)
    {
        if (_disposed)
        {
            return Task.CompletedTask;
        }

        switch (command)
        {
            case TrayMenu.OpenWindow:
                _showWindowAction();
                return Task.CompletedTask;

            case TrayMenu.ConnectVpn:
                return ConnectFromTrayAsync();

            case TrayMenu.DisconnectVpn:
                return DisconnectFromTrayAsync();

            case TrayMenu.RefreshSubscription:
                return RefreshSubscriptionsFromTrayAsync();

            case TrayMenu.Exit:
                return ExitFromTrayAsync();

            default:
                return Task.CompletedTask;
        }
    }

    private void HandleMenuCommand(uint command)
    {
        _ = DispatchMenuCommandAsync(command);
    }

    private async Task<string?> StartCoreViaCallbackAsync(bool bypassForeignCheck)
    {
        if (_startCoreForTrayAction is not null)
        {
            TrayState state = await _startCoreForTrayAction(bypassForeignCheck);
            return state.LastError;
        }

        AppStateSnapshot snap = await _startCoreAction!(bypassForeignCheck);
        return snap.LastError;
    }

    private async Task ConnectFromTrayAsync()
    {
        if (_vpnActionBusy || _stopping || _disposed)
        {
            return;
        }

        _vpnActionBusy = true;
        try
        {
            TrayState state = _controller.GetTrayState();
            string? lastError;
            if (!state.CoreRunning)
            {
                if (!state.MainVpnEnabled)
                {
                    TrayState toggled = await _controller.ToggleMainVpnForTrayAsync(true);
                    if (!string.IsNullOrWhiteSpace(toggled.LastError))
                    {
                        ShowBalloon("CarbonVPN", toggled.LastError, Forms.ToolTipIcon.Warning);
                        return;
                    }
                }

                lastError = await StartCoreViaCallbackAsync(false);
            }
            else if (!state.MainVpnEnabled)
            {
                lastError = (await _controller.ToggleMainVpnForTrayAsync(true)).LastError;
            }
            else
            {
                return;
            }

            if (!string.IsNullOrWhiteSpace(lastError))
            {
                ShowBalloon("CarbonVPN", lastError, Forms.ToolTipIcon.Warning);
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
        if (_stopping || _disposed)
        {
            return;
        }

        TrayState state = _controller.GetTrayState();
        if (!state.CoreRunning && !state.WaitingForNetwork && !state.Starting)
        {
            return;
        }

        if (state.CoreRunning && !await ConfirmStopAsync(state, exit: false)) return;

        if (state.CoreRunning && _vpnActionBusy || _stopping || _disposed)
        {
            return;
        }

        _stopping = true;
        try
        {
            TrayState result = await _controller.StopCoreForTrayAsync();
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
            _stopping = false;
        }
    }

    private async Task RefreshSubscriptionsFromTrayAsync()
    {
        if (_refreshingSubscriptions || _vpnActionBusy || _stopping || _disposed)
        {
            return;
        }

        _refreshingSubscriptions = true;
        try
        {
            TrayRefreshUpdate result = await _controller.RefreshSubscriptionForTrayWithResultAsync();
            if (_disposed || string.IsNullOrWhiteSpace(result.Message))
            {
                return;
            }

            Forms.ToolTipIcon icon = result.Kind == TrayRefreshOutcomeKind.Succeeded
                ? Forms.ToolTipIcon.Info
                : Forms.ToolTipIcon.Warning;
            if (result.OpenProfiles && _notifyIcon is NativeTrayIcon native && ShowProfiles != null)
            {
                native.ShowBalloon("CarbonVPN", MihomoConfigGenerator.SanitizeUiError(result.Message), icon, ShowProfiles);
            }
            else
            {
                ShowBalloon("CarbonVPN", result.Message, icon);
            }
        }
        catch (Exception ex)
        {
            if (!_disposed)
            {
                if (_notifyIcon is NativeTrayIcon native && ShowProfiles != null)
                {
                    native.ShowBalloon("CarbonVPN", MihomoConfigGenerator.SanitizeUiError(ex.Message), Forms.ToolTipIcon.Warning, ShowProfiles);
                }
                else
                {
                    ShowBalloon("CarbonVPN", ex.Message, Forms.ToolTipIcon.Warning);
                }
            }
        }
        finally
        {
            _refreshingSubscriptions = false;
        }
    }

    private async Task ExitFromTrayAsync()
    {
        if (_disposed)
        {
            return;
        }

        var state = _controller.GetTrayState();
        if ((state.GuardEnabled || state.CoreRunning) && !await ConfirmStopAsync(state, exit: true)) return;

        await RunTrayActionAsync(_exitApplicationAction);
    }

    internal static string NextStart(TrayState state) => AppLocalization.T(!state.AutostartEnabled
        ? "recovery.nextManual" : state.MainVpnEnabled ? "recovery.nextAuto" :
        state.GuardEnabled ? "recovery.nextLocked" : "recovery.nextTunnels");

    private async Task<bool> ConfirmStopAsync(TrayState state, bool exit)
    {
        string warning = !state.GuardEnabled ? "recovery.quit" :
            exit ? "app.tray.guardExitPrompt" : "app.tray.guardDisconnectPrompt";
        string nextStart = NextStart(state);
        bool confirmed = await ShowNonBlockingGuardConfirmationAsync(
            AppLocalization.T(warning) + " " + nextStart,
            AppLocalization.T(exit ? "app.tray.confirmExit" : "app.tray.confirmDisconnect"));
        if (!confirmed || _disposed) return false;
        if (_controller.GetTrayState().GuardEnabled == state.GuardEnabled) return true;
        ShowBalloon("CarbonVPN", AppLocalization.T("routing.guardChanged"), Forms.ToolTipIcon.Warning);
        return false;
    }

    // Modeless WPF confirmation window so neither Win32 WndProc nor MainWindow is ever blocked.
    private Task<bool> ShowNonBlockingGuardConfirmationAsync(string message, string confirmLabel)
    {
        if (_guardConfirmOverride is not null)
        {
            return _guardConfirmOverride(message, confirmLabel);
        }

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
            Text = _controller.GetTrayState().GuardEnabled ? AppLocalization.T("app.tray.guardExitTitle") : confirmLabel,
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

    private void OnPowerModeChanged(object sender, Microsoft.Win32.PowerModeChangedEventArgs args)
    {
        if (!_disposed && args.Mode == Microsoft.Win32.PowerModes.Resume) _controller.NetworkResumed();
    }

    private void OnControllerTrayStateChanged(TrayState state)
    {
        if (_disposed)
        {
            return;
        }

        _dispatcher.BeginInvoke(() =>
        {
            if (!_disposed)
            {
                ApplyTrayState(state);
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

    internal static (TrayIconState IconState, string StatusText) ComputeVisualState(TrayState state)
    {
        bool guardLocked = state.GuardEnabled && state.GuardState != "connected";
        bool missingProxy = state.CoreRunning && ConnectionModes.IsSystemProxy(state.ConnectionMode) && !state.SystemProxyActive;
        bool direct = state.MainDirect && state.MainVpnEnabled;
        var nextIconState = guardLocked || missingProxy || !state.CoreRunning || state.MainBlocked || direct ||
            !state.MainConfirmed || state.RecoveryIssue is "access" or "core" or "empty" or "offline" or "failed" or "retrying"
            ? TrayIconState.Stopped
            : state.MainVpnEnabled && state.RecoveryIssue != "tunnel"
                ? TrayIconState.MainActive
                : TrayIconState.CoreOnly;

        var countryLabel = AppLocalization.CountryName(state.ActiveCountryCode, state.ActiveCountryNameRu);

        bool isSystemProxy = string.Equals(state.ConnectionMode, ConnectionModes.SystemProxy, StringComparison.OrdinalIgnoreCase);
        var modeSuffix = isSystemProxy ? AppLocalization.T("app.tray.proxySuffix") : string.Empty;

        var statusText = guardLocked
            ? state.GuardState == "error"
                ? AppLocalization.T("app.tray.status.guardError")
                : AppLocalization.T("app.tray.status.guardLocked")
            : state.WaitingForNetwork || state.CoreRunning && state.RecoveryIssue == "offline" ? AppLocalization.T("app.tray.status.offline")
            : state.Starting ? AppLocalization.T("app.tray.status.verifying")
            : missingProxy ? AppLocalization.T("proxy.inactive")
            : state.RecoveryIssue == "access" ? AppLocalization.T("recovery.checkSubscription")
            : state.RecoveryIssue == "core" ? AppLocalization.T("recovery.checkCore")
            : state.RecoveryIssue == "empty" ? AppLocalization.T("recovery.checkRoute")
            : state.RecoveryIssue == "failed" ? AppLocalization.T("recovery.unconfirmed")
            : state.RecoveryIssue == "retrying" ? AppLocalization.T("recovery.retrying")
            : !state.CoreRunning
            ? AppLocalization.T("app.tray.status.stopped")
            : state.MainBlocked ? AppLocalization.T("app.tray.status.mainBlocked")
            : direct ? AppLocalization.T("app.tray.status.direct")
            : state.RecoveryIssue == "tunnel" ? AppLocalization.T("recovery.tunnel")
            : !state.MainConfirmed ? AppLocalization.T("app.tray.status.verifying")
            : state.MainVpnEnabled
                ? AppLocalization.F("app.tray.status.active", modeSuffix, countryLabel)
                : AppLocalization.F("app.tray.status.tunnelsOnly", modeSuffix);

        return (nextIconState, statusText);
    }

    private string? _lastNotifiedVersion;

    internal void ApplyTrayState(TrayState state)
    {
        var (nextIconState, statusText) = ComputeVisualState(state);

        var icon = nextIconState switch
        {
            TrayIconState.MainActive => _emeraldIcon,
            TrayIconState.CoreOnly => _cyanIcon,
            _ => _grayIcon
        };

        _notifyIcon.Update(icon, statusText);
        UpdateRecoveryNotification(state);
        if (state.UpdateReady is { } version && version != _lastNotifiedVersion && state.RecoveryIssue == null)
        {
            _lastNotifiedVersion = version;
            ShowBalloon("CarbonVPN", AppLocalization.F("tray.updateReady", version));
        }
    }

    private void UpdateRecoveryNotification(TrayState state)
    {
        _outageTimer?.Stop();
        var (key, remaining) = _outage.Update(state.RecoveryIssue, Environment.TickCount64);
        if (key != null)
        {
            if (_notifyIcon is NativeTrayIcon native && ShowHelp != null)
                native.ShowBalloon("CarbonVPN", AppLocalization.T(key), Forms.ToolTipIcon.Warning, ShowHelp);
            else ShowBalloon("CarbonVPN", AppLocalization.T(key), Forms.ToolTipIcon.Warning);
        }
        if (remaining <= 0) return;
        if (_outageTimer == null)
        {
            _outageTimer = new DispatcherTimer(DispatcherPriority.Background, _dispatcher);
            _outageTimer.Tick += (_, _) =>
            {
                if (!_disposed) UpdateRecoveryNotification(_controller.GetTrayState());
            };
        }
        _outageTimer.Interval = TimeSpan.FromMilliseconds(remaining);
        _outageTimer.Start();
    }

    internal void ShowExpiryReminder(string message, Action openProfiles)
    {
        if (_disposed) return;
        if (_notifyIcon is NativeTrayIcon native)
            native.ShowBalloon("CarbonVPN", message, Forms.ToolTipIcon.Info, openProfiles);
        else ShowBalloon("CarbonVPN", message);
    }

    public void ShowBalloon(string title, string message, Forms.ToolTipIcon icon = Forms.ToolTipIcon.Info)
    {
        if (_disposed || string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        _notifyIcon.ShowBalloon(title, MihomoConfigGenerator.SanitizeUiError(message), icon);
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
        _outageTimer?.Stop();
        Microsoft.Win32.SystemEvents.PowerModeChanged -= OnPowerModeChanged;
        _controller.TrayStateChanged -= OnControllerTrayStateChanged;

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
