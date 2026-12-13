using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Media.Animation;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;
using Drawing = System.Drawing;

namespace CarbonVPN.App;

public partial class MainWindow : Window
{
    private const string VirtualHostName = "app.carbonvpn.local";
    private const string EntryUrl = "https://app.carbonvpn.local/index.html";
    private const int WmNcLButtonDown = 0x00A1;
    private const int HtCaption = 0x0002;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly VpnController _controller;
    private readonly Func<bool, Task<AppStateSnapshot>> _startCoreHandler;
    private readonly Func<Task<AppStateSnapshot>> _installUpdateHandler;
    private readonly Task<CoreWebView2Environment>? _prewarmedEnvironmentTask;
    private readonly TaskCompletionSource<bool> _navigationCompletedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _firstGetStateTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _uiReadyTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _splashHiddenTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private DispatcherTimer? _splashFallbackTimer;
    private Task? _webViewInitTask;
    private readonly UiPreferencesStore _preferencesStore = new(ConfigStore.ResolveDefaultDataDirectory());
    private UiPreferences _preferences;
    private bool MotionAllowed => SystemParameters.ClientAreaAnimation;
    private bool WindowActive => IsVisible && WindowState != WindowState.Minimized;
    private bool _uiRevealed;
    private bool _closingDisposed;

    public bool AllowClose { get; set; }
    public bool SelfTestGetStateVerified { get; private set; }
    public bool UiReadyReceived { get; private set; }

    [DllImport("user32.dll")]
    private static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    [DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(IntPtr hwnd, int attribute, out int value, int size);

    [DllImport("user32.dll")]
    private static extern int GetWindowRgnBox(IntPtr hwnd, out Drawing.Rectangle bounds);

    internal string GetFrameMode()
    {
        var hwnd = new WindowInteropHelper(this).Handle;
        var region = GetWindowRgnBox(hwnd, out _);
        if (OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000) && region == 0 &&
            DwmGetWindowAttribute(hwnd, 33, out int preference, sizeof(int)) >= 0 && preference == 2)
            return "dwm-round";
        return region == 3 ? "rounded-region" : "system";
    }

    private void ApplyWindowCorners()
    {
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000) || WindowState == WindowState.Minimized)
            return;

        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == IntPtr.Zero) return;
        const int cornerPreference = 33; // DWMWA_WINDOW_CORNER_PREFERENCE
        int preference = WindowState == WindowState.Normal ? 2 : 1;
        // A non-zero glass margin keeps WindowChrome from setting a rectangular
        // region that would prevent DWM from rounding the native WebView2 host.
        // On older systems WindowChrome supplies the DPI-aware region instead.
        var chrome = System.Windows.Shell.WindowChrome.GetWindowChrome(this);
        if (chrome is not null)
            chrome.GlassFrameThickness = DwmSetWindowAttribute(hwnd, cornerPreference, ref preference, sizeof(int)) >= 0
                ? new Thickness(1) : new Thickness(0);
    }

    public MainWindow(
        VpnController controller,
        Func<bool, Task<AppStateSnapshot>> startCoreHandler,
        Func<Task<AppStateSnapshot>> installUpdateHandler,
        Task<CoreWebView2Environment>? prewarmedEnvironmentTask = null)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _startCoreHandler = startCoreHandler ?? throw new ArgumentNullException(nameof(startCoreHandler));
        _installUpdateHandler = installUpdateHandler ?? throw new ArgumentNullException(nameof(installUpdateHandler));
        _prewarmedEnvironmentTask = prewarmedEnvironmentTask;

        InitializeComponent();
        TryLoadWindowIcon();
        WebView.DefaultBackgroundColor = Drawing.Color.FromArgb(255, 11, 13, 16);
        _preferences = _preferencesStore.Read();
        ApplyAccent(UiPreferences.ColorOf(_preferences.Accent)!);
        var work = SystemParameters.WorkArea;
        MinWidth = Math.Min(MinWidth, work.Width);
        MinHeight = Math.Min(MinHeight, work.Height);
        Width = Math.Min(Width, work.Width);
        Height = Math.Min(Height, work.Height);
        IsVisibleChanged += (_, _) => UpdatePresentation();
        SystemParameters.StaticPropertyChanged += OnSystemPreferenceChanged;

        SourceInitialized += (_, _) => ApplyWindowCorners();
        StateChanged += OnWindowStateChanged;
        Loaded += OnWindowLoaded;
        Closed += OnWindowClosed;

        _controller.StateChanged += OnControllerStateChanged;
        _controller.RadarUpdated += OnControllerRadarUpdated;
        _controller.PingUpdated += OnPingUpdated;
        _controller.TelemetryUpdated += OnTelemetryUpdated;
        _controller.ToastEmitted += OnControllerToastEmitted;
    }

    public Task EnsureWebViewInitializedAsync()
    {
        if (_closingDisposed)
        {
            return Task.CompletedTask;
        }

        return _webViewInitTask ??= InitializeWebViewCoreAsync();
    }

    private async Task InitializeWebViewCoreAsync()
    {
        ArmSplashFallbackTimer(TimeSpan.FromSeconds(12));

        CoreWebView2Environment? env = null;
        if (_prewarmedEnvironmentTask is not null)
        {
            try
            {
                env = await _prewarmedEnvironmentTask;
            }
            catch
            {
                env = null;
            }
        }

        if (env is null)
        {
            var userDataFolder = App.GetWebViewUserDataFolder(_controller.IsSelfTestMode || _controller.IsPreviewMode);
            Directory.CreateDirectory(userDataFolder);
            env = await CoreWebView2Environment.CreateAsync(browserExecutableFolder: null, userDataFolder: userDataFolder);
        }

        await WebView.EnsureCoreWebView2Async(env);

        WebView.DefaultBackgroundColor = Drawing.Color.FromArgb(255, 11, 13, 16);

        var core = WebView.CoreWebView2;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.IsPasswordAutosaveEnabled = false;
        core.Settings.IsGeneralAutofillEnabled = false;
        core.Settings.IsZoomControlEnabled = false;
        core.Settings.AreBrowserAcceleratorKeysEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = false;
#if DEBUG
        core.Settings.AreDevToolsEnabled = true;
#else
        core.Settings.AreDevToolsEnabled = false;
#endif

        var wwwrootDir = ResolveWwwRootPath();
        core.SetVirtualHostNameToFolderMapping(
            VirtualHostName,
            wwwrootDir,
            CoreWebView2HostResourceAccessKind.Allow);

        core.WebMessageReceived += OnWebMessageReceived;
        core.NavigationStarting += (_, args) =>
        {
            if (!string.Equals(args.Uri, EntryUrl, StringComparison.OrdinalIgnoreCase)) args.Cancel = true;
        };
        core.PermissionRequested += OnPermissionRequested;
        core.NavigationCompleted += OnNavigationCompleted;
        core.NewWindowRequested += (_, args) =>
        {
            args.Handled = true;
        };

        core.Navigate(EntryUrl);
    }

    public void ShowAndActivate()
    {
        if (!IsVisible)
        {
            Show();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public void HideToTray()
    {
        Hide();
    }

    public async Task WaitForSelfTestReadyAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);

        await EnsureWebViewInitializedAsync().WaitAsync(cts.Token);

        var navSuccess = await _navigationCompletedTcs.Task.WaitAsync(cts.Token);
        if (!navSuccess)
        {
            throw new InvalidOperationException("WebView2 navigation to app.carbonvpn.local failed.");
        }

        await Task.WhenAll(
            _firstGetStateTcs.Task.WaitAsync(cts.Token),
            _uiReadyTcs.Task.WaitAsync(cts.Token),
            _splashHiddenTcs.Task.WaitAsync(cts.Token));

        while (!cts.Token.IsCancellationRequested)
        {
            var result = await WebView.CoreWebView2.ExecuteScriptAsync(
                "document.readyState === 'complete' && ((document.getElementById('root')?.childElementCount ?? 0) > 0)");
            if (string.Equals(result, "true", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            await Task.Delay(100, cts.Token);
        }

        // Allow fonts, Tailwind layout, and initial SVG charts to settle before capturing preview.
        await Task.Delay(350, cts.Token);
    }

    public async Task<long> CaptureScreenshotAsync(string outputPath)
    {
        if (WebView.CoreWebView2 is null)
        {
            throw new InvalidOperationException("CoreWebView2 is not initialized.");
        }

        var dir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrWhiteSpace(dir))
        {
            Directory.CreateDirectory(dir);
        }

        await using (var fs = new FileStream(outputPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            await WebView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, fs);
            await fs.FlushAsync();
        }

        return new FileInfo(outputPath).Length;
    }

    public async Task SwitchUiTabAndWaitAsync(string tabTextSubstring)
    {
        if (WebView.CoreWebView2 is null)
        {
            return;
        }

        var escaped = JsonSerializer.Serialize(tabTextSubstring);
        await WebView.CoreWebView2.ExecuteScriptAsync(
            $"(() => {{ const btns = Array.from(document.querySelectorAll('aside nav button')); const b = btns.find(x => x.textContent && x.textContent.includes({escaped})); if (b) b.click(); }})()");
        await Task.Delay(400);
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        if (AllowClose)
        {
            SplashCloseButton.ToolTip = "Закрыть";
        }

        try
        {
            await EnsureWebViewInitializedAsync();
        }
        catch (Exception ex)
        {
            _splashFallbackTimer?.Stop();
            _navigationCompletedTcs.TrySetException(ex);
            if (!_controller.IsSelfTestMode)
            {
                System.Windows.MessageBox.Show(
                    $"Не удалось инициализировать WebView2:\n{ex.Message}",
                    "CarbonVPN",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        ApplyWindowCorners();
        UpdatePresentation();
        RootGrid.Margin = WindowState == WindowState.Maximized
            ? new Thickness(7)
            : new Thickness(0);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        if (!AllowClose)
        {
            e.Cancel = true;
            HideToTray();
            return;
        }

        base.OnClosing(e);
    }

    private void OnWindowClosed(object? sender, EventArgs e)
    {
        SystemParameters.StaticPropertyChanged -= OnSystemPreferenceChanged;
        _closingDisposed = true;
        _splashFallbackTimer?.Stop();
        StopSplashLoadingAnimation();

        _navigationCompletedTcs.TrySetCanceled();
        _firstGetStateTcs.TrySetCanceled();
        _uiReadyTcs.TrySetCanceled();
        _splashHiddenTcs.TrySetCanceled();

        _controller.StateChanged -= OnControllerStateChanged;
        _controller.RadarUpdated -= OnControllerRadarUpdated;
        _controller.PingUpdated -= OnPingUpdated;
        _controller.TelemetryUpdated -= OnTelemetryUpdated;
        _controller.ToastEmitted -= OnControllerToastEmitted;

        if (WebView.CoreWebView2 is not null)
        {
            WebView.CoreWebView2.WebMessageReceived -= OnWebMessageReceived;
            WebView.CoreWebView2.NavigationCompleted -= OnNavigationCompleted;
        }

        WebView.Dispose();
    }

    private void OnNavigationCompleted(object? sender, CoreWebView2NavigationCompletedEventArgs e)
    {
        _navigationCompletedTcs.TrySetResult(e.IsSuccess);
        if (_uiRevealed || _closingDisposed)
        {
            return;
        }

        if (!e.IsSuccess)
        {
            RevealWebViewAndHideSplash();
            return;
        }

        // Guard against hung JS boot: always reveal WebView2 within 5.5s after navigation.
        ArmSplashFallbackTimer(TimeSpan.FromSeconds(5.5));
    }

    private void ApplyAccent(string value)
    {
        var color = (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(value);
        Resources["BrandColor"] = color;
        Resources["BrandTransparent"] = System.Windows.Media.Color.FromArgb(0, color.R, color.G, color.B);
    }

    private object PresentationState() => new
    {
        _preferences.Accent,
        systemAllowed = SystemParameters.ClientAreaAnimation,
        visible = WindowActive
    };

    private void OnSystemPreferenceChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.ClientAreaAnimation))
            Dispatcher.BeginInvoke(UpdatePresentation);
    }

    private void UpdatePresentation()
    {
        if (_closingDisposed) return;
        if (!_uiRevealed)
        {
            if (WindowActive && MotionAllowed) StartSplashLoadingAnimation();
            else StopSplashLoadingAnimation();
        }
        PostIpcEvent("presentation", PresentationState());
    }

    private void StartSplashLoadingAnimation()
    {
        if (SplashProgressThumb.HasAnimatedProperties) return;
        SplashShield.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty,
            new DoubleAnimation(60, 0, TimeSpan.FromMilliseconds(520))
            {
                EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
            });
        SplashGlint.BeginAnimation(System.Windows.Media.TranslateTransform.XProperty,
            new DoubleAnimation(-900, 900, TimeSpan.FromMilliseconds(770)) { FillBehavior = FillBehavior.Stop });
        var slideAnimation = new DoubleAnimation
        {
            From = -64,
            To = 168,
            Duration = TimeSpan.FromMilliseconds(1250),
            RepeatBehavior = RepeatBehavior.Forever,
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseInOut }
        };
        SplashProgressThumb.BeginAnimation(Canvas.LeftProperty, slideAnimation);
    }

    private void StopSplashLoadingAnimation()
    {
        SplashProgressThumb.BeginAnimation(Canvas.LeftProperty, null);
        SplashShield.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty, null);
        SplashGlint.BeginAnimation(System.Windows.Media.TranslateTransform.XProperty, null);
    }

    private void ArmSplashFallbackTimer(TimeSpan delay)
    {
        if (_uiRevealed || _closingDisposed)
        {
            return;
        }

        _splashFallbackTimer ??= new DispatcherTimer(DispatcherPriority.Normal, Dispatcher);
        _splashFallbackTimer.Stop();
        _splashFallbackTimer.Interval = delay;
        _splashFallbackTimer.Tick -= OnSplashFallbackTimerTick;
        _splashFallbackTimer.Tick += OnSplashFallbackTimerTick;
        _splashFallbackTimer.Start();
    }

    private void OnSplashFallbackTimerTick(object? sender, EventArgs e)
    {
        _splashFallbackTimer?.Stop();
        RevealWebViewAndHideSplash();
    }

    private void RevealWebViewAndHideSplash()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(RevealWebViewAndHideSplash);
            return;
        }

        if (_uiRevealed || _closingDisposed)
        {
            return;
        }

        _uiRevealed = true;
        _splashFallbackTimer?.Stop();
        _uiReadyTcs.TrySetResult(true);

        WebView.Margin = new Thickness(0);
        WebView.Visibility = Visibility.Visible;

        if (!MotionAllowed || !WindowActive || SplashOverlay.Visibility != Visibility.Visible)
        {
            SplashOverlay.Visibility = Visibility.Collapsed;
            StopSplashLoadingAnimation();
            _splashHiddenTcs.TrySetResult(true);
            return;
        }

        var fadeOut = new DoubleAnimation
        {
            From = SplashOverlay.Opacity,
            To = 0.0,
            Duration = TimeSpan.FromMilliseconds(200),
            EasingFunction = new CubicEase { EasingMode = EasingMode.EaseOut }
        };

        fadeOut.Completed += (_, _) =>
        {
            StopSplashLoadingAnimation();
            SplashOverlay.Visibility = Visibility.Collapsed;
            _splashHiddenTcs.TrySetResult(true);
        };

        SplashOverlay.BeginAnimation(OpacityProperty, fadeOut);
    }

    private void SplashOverlay_MouseLeftButtonDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton != MouseButton.Left)
        {
            return;
        }

        if (e.ClickCount == 2)
        {
            HandleWindowAction("maximize");
            return;
        }

        if (e.LeftButton == MouseButtonState.Pressed)
        {
            try
            {
                DragMove();
            }
            catch (InvalidOperationException)
            {
                // Ignore if mouse button was released before DragMove started.
            }
        }
    }

    private void SplashMinimizeButton_Click(object sender, RoutedEventArgs e)
    {
        HandleWindowAction("minimize");
    }

    private void SplashCloseButton_Click(object sender, RoutedEventArgs e)
    {
        HandleWindowAction("close");
    }

    private async void OnWebMessageReceived(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        if (!string.Equals(e.Source, EntryUrl, StringComparison.OrdinalIgnoreCase)) return;
        string id = string.Empty;
        try
        {
            var rawJson = e.TryGetWebMessageAsString();
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;

            id = root.TryGetProperty("id", out var idProp) ? idProp.GetString() ?? string.Empty : string.Empty;
            var action = root.TryGetProperty("action", out var actionProp) ? actionProp.GetString() ?? string.Empty : string.Empty;
            var payload = root.TryGetProperty("payload", out var payloadProp) ? payloadProp.Clone() : default;

            var result = await DispatchIpcActionAsync(action, payload);
            SendIpcResponse(id, ok: true, data: result, error: null);
        }
        catch (Exception ex)
        {
            if (!string.IsNullOrEmpty(id))
            {
                SendIpcResponse(id, ok: false, data: null, error: ex.Message);
            }
        }
    }

    private async Task<object?> DispatchIpcActionAsync(string action, JsonElement payload)
    {
        switch (action)
        {
            case "getUiPreferences":
                return PresentationState();

            case "setAccent":
            {
                var accent = GetRequiredString(payload, "accent");
                var color = UiPreferences.ColorOf(accent) ?? throw new ArgumentException("Неизвестный цвет");
                var next = new UiPreferences(accent);
                _preferencesStore.Save(next);
                _preferences = next;
                ApplyAccent(color);
                return PresentationState();
            }

            case "getState":
            {
                var snapshot = _controller.GetSnapshot();
                SelfTestGetStateVerified = true;
                _firstGetStateTcs.TrySetResult(true);
                return snapshot;
            }

            case "uiReady":
            {
                UiReadyReceived = true;
                RevealWebViewAndHideSplash();
                return new { ok = true };
            }

            case "startCore":
            {
                var bypass = GetOptionalBool(payload, "bypassForeignCheck") ?? false;
                return await _startCoreHandler(bypass);
            }

            case "stopCore":
                return await _controller.StopCoreAsync();

            case "recheckForeignVpn":
                return await _controller.RecheckEnvironmentAsync();

            case "toggleMainVpn":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                return await _controller.ToggleMainVpnAsync(enabled);
            }

            case "selectMainCountry":
            {
                var countryCode = GetRequiredString(payload, "countryCode");
                var pinnedServer = GetOptionalString(payload, "pinnedServer");
                return await _controller.SelectMainCountryAsync(countryCode, pinnedServer);
            }

            case "toggleHotspotLte":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                var interfaceName = GetOptionalString(payload, "interfaceName");
                return await _controller.ToggleHotspotLteAsync(enabled, interfaceName);
            }

            case "exportBackup": return await ExportBackupAsync();
            case "canUndoBackup": return _controller.CanUndoRestore;
            case "previewBackup": return PreviewBackup(GetOptionalBool(payload, "undo") ?? false);
            case "restoreBackup": return await ApplyBackupAsync();
            case "cancelRestore":
                _pendingRestore = null;
                return true;
            case "beginCamera":
                _cameraPermitUntil = DateTimeOffset.UtcNow.AddSeconds(12);
                return true;
            case "scanQr": return await ScanQrAsync(payload);
            case "forgetQr":
                _cameraPermitUntil = default;
                _qrImport.Forget();
                return true;
            case "manageSubscription":
            {
                var change = payload.Deserialize<SubscriptionChange>(JsonOptions)
                    ?? throw new InvalidDataException("Проверьте параметры подписки.");
                if (change.ImportToken != null) change = change with { Source = _qrImport.Resolve(change.ImportToken) };
                var result = await _controller.ManageSubscriptionAsync(change);
                _qrImport.Forget();
                return result;
            }

            case "refreshSubscription":
            {
                var subscriptionUrl = GetOptionalString(payload, "subscriptionUrl");
                return await _controller.RefreshSubscriptionAsync(subscriptionUrl);
            }

            case "saveTunnel":
            {
                var rule = payload.Deserialize<TunnelRule>(JsonOptions)
                    ?? throw new InvalidOperationException("Invalid tunnel rule payload.");
                return await _controller.SaveTunnelAsync(rule);
            }

            case "setTunnelFavorite":
            {
                var tunnelId = GetRequiredString(payload, "id");
                var isFavorite = GetRequiredBool(payload, "isFavorite");
                return await _controller.SetTunnelFavoriteAsync(tunnelId, isFavorite);
            }

            case "setFavoriteServers":
            {
                List<string> serverNames = [];
                if (payload.ValueKind == JsonValueKind.Object &&
                    payload.TryGetProperty("serverNames", out var serverNamesProp) &&
                    serverNamesProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in serverNamesProp.EnumerateArray())
                    {
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { Length: > 0 } name)
                        {
                            serverNames.Add(name);
                        }
                    }
                }
                return await _controller.SetFavoriteServersAsync(serverNames);
            }

            case "reorderTunnels":
            {
                List<string> tunnelIds = [];
                if (payload.ValueKind == JsonValueKind.Object &&
                    payload.TryGetProperty("tunnelIds", out var tunnelIdsProp) &&
                    tunnelIdsProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in tunnelIdsProp.EnumerateArray())
                    {
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { Length: > 0 } id)
                        {
                            tunnelIds.Add(id);
                        }
                    }
                }
                return await _controller.ReorderTunnelsAsync(tunnelIds);
            }

            case "setTunnelHidden":
            {
                var tunnelId = GetRequiredString(payload, "id");
                var isHidden = GetRequiredBool(payload, "isHidden");
                return await _controller.SetTunnelHiddenAsync(tunnelId, isHidden);
            }

            case "deleteTunnel":
            {
                var tunnelId = GetRequiredString(payload, "id");
                return await _controller.DeleteTunnelAsync(tunnelId);
            }

            case "cancelPingRun":
                _controller.CancelPingRun(GetRequiredString(payload, "runId"));
                return new { ok = true };
            case "getPingRunStatus":
                return _controller.GetPingRunStatus();
            case "pingServer":
            {
                var name = GetRequiredString(payload, "name");
                var pingMs = await _controller.PingServerAsync(name);
                return new { name, pingMs };
            }

            case "pingCountryServers":
            {
                var countryCode = GetOptionalString(payload, "countryCode");
                return await _controller.PingCountryServersAsync(countryCode);
            }

            case "startPingRun":
            case "pingServersBatch":
            {
                List<string> names = [];
                if (payload.ValueKind == JsonValueKind.Object &&
                    payload.TryGetProperty("names", out var namesProp) &&
                    namesProp.ValueKind == JsonValueKind.Array)
                {
                    foreach (var el in namesProp.EnumerateArray())
                    {
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { Length: > 0 } n)
                        {
                            names.Add(n);
                        }
                    }
                }
                if (action == "startPingRun")
                    return await _controller.StartPingRunAsync(GetRequiredString(payload, "runId"), names.ToArray());
                return await _controller.PingServersBatchAsync(names);
            }

            case "getRunningApps":
                return await _controller.GetRunningAppsAsync();

            case "getRadar":
                return await _controller.GetRadarAsync();

            case "getTraffic":
                return await _controller.GetTrafficAsync(payload.TryGetProperty("year", out var year) && year.GetBoolean());
            case "clearTraffic":
                await _controller.ClearTrafficAsync();
                return true;
            case "startDns":
                return await _controller.StartDnsAsync();
            case "getDns":
                return await _controller.GetDnsAsync(Guid.Parse(GetRequiredString(payload, "watch")),
                    payload.GetProperty("after").GetInt64());
            case "stopDns":
                await _controller.StopDnsAsync(Guid.Parse(GetRequiredString(payload, "watch")));
                return true;

            case "reassignRadarItem":
            {
                var processName = GetOptionalString(payload, "processName") ?? string.Empty;
                var host = GetOptionalString(payload, "host") ?? string.Empty;
                var targetTunnelId = GetRequiredString(payload, "targetTunnelId");
                var routeModeStr = GetOptionalString(payload, "routeMode");
                TunnelRouteMode? routeMode = null;
                if (!string.IsNullOrWhiteSpace(routeModeStr) &&
                    Enum.TryParse<TunnelRouteMode>(routeModeStr, ignoreCase: true, out var parsedMode))
                {
                    routeMode = parsedMode;
                }
                var targetKey = GetOptionalString(payload, "targetKey");
                var newTunnelName = GetOptionalString(payload, "newTunnelName");

                return await _controller.ReassignRadarItemAsync(
                    processName,
                    host,
                    targetTunnelId,
                    routeMode,
                    targetKey,
                    newTunnelName);
            }

            case "setAutostart":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                var startMinimized = GetOptionalBool(payload, "startMinimized") ?? true;
                return await _controller.SetAutostartAsync(enabled, startMinimized);
            }

            case "setGuard":
                return await _controller.SetGuardAsync(GetRequiredBool(payload, "enabled"));
            case "setChromeCompatibility":
                return await _controller.SetChromeCompatibilityAsync(GetRequiredBool(payload, "enabled"));

            case "setAutoPing":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                return await _controller.SetAutoPingEnabledAsync(enabled);
            }

            case "setAutoUpdateSubscription":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                int? intervalHours = payload.ValueKind == JsonValueKind.Object &&
                                     payload.TryGetProperty("intervalHours", out var intervalProp) &&
                                     intervalProp.ValueKind == JsonValueKind.Number &&
                                     intervalProp.TryGetInt32(out var parsedHours)
                    ? parsedHours
                    : null;
                return await _controller.SetAutoUpdateSubscriptionAsync(enabled, intervalHours);
            }

            case "setFaceitRoutingSettings":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                var moscowServer = GetOptionalString(payload, "moscowServer");
                var farServer = GetOptionalString(payload, "farServer");
                return await _controller.SetFaceitRoutingSettingsAsync(enabled, moscowServer, farServer);
            }

            case "setGeminiCalibrationSettings":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                return await _controller.SetGeminiCalibrationSettingsAsync(enabled);
            }

            case "runGeminiCalibration":
                return await _controller.RunGeminiCalibrationNowAsync();

            case "setSubscriptionUrl":
            {
                var url = GetRequiredString(payload, "url");
                return await _controller.SetSubscriptionUrlAsync(url);
            }

            case "checkAppUpdate":
                return await _controller.CheckForUpdatesAsync();

            case "installAppUpdate":
                return await _installUpdateHandler();

            case "openReleasePage":
            {
                var url = GetRequiredString(payload, "url");
                if (url.StartsWith("https://github.com/MisterAnchous/CarbonVPN/", StringComparison.OrdinalIgnoreCase))
                {
                    Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
                }
                return new { ok = true };
            }

            case "windowAction":
            {
                var winAction = GetRequiredString(payload, "action");
                HandleWindowAction(winAction);
                return new { ok = true };
            }

            default:
                throw new NotSupportedException($"Unknown IPC action: {action}");
        }
    }

    private void HandleWindowAction(string action)
    {
        switch (action)
        {
            case "minimize":
                WindowState = WindowState.Minimized;
                break;

            case "maximize":
                WindowState = WindowState == WindowState.Maximized
                    ? WindowState.Normal
                    : WindowState.Maximized;
                break;

            case "close":
                if (AllowClose)
                {
                    Close();
                }
                else
                {
                    HideToTray();
                }
                break;

            case "hideToTray":
                if (_controller.IsPreviewMode)
                {
                    WindowState = WindowState.Minimized;
                }
                else
                {
                    HideToTray();
                }
                break;

            case "drag":
            {
                var hwnd = new WindowInteropHelper(this).Handle;
                if (hwnd != IntPtr.Zero)
                {
                    ReleaseCapture();
                    SendMessage(hwnd, WmNcLButtonDown, (IntPtr)HtCaption, IntPtr.Zero);
                }
                break;
            }

            default:
                throw new NotSupportedException($"Unknown window action: {action}");
        }
    }

    private void OnTelemetryUpdated(object value) => PostIpcEvent("telemetry", value);
    private void OnPingUpdated(PingProgress value) =>
        PostIpcEvent(value.Phase is "finished" or "cancelled" or "failed" ? "pingRunFinished" : "pingRunProgress", value);

    private void OnControllerStateChanged(AppStateSnapshot snapshot)
    {
        PostIpcEvent("state", snapshot);
    }

    private void OnControllerRadarUpdated(List<RadarItem> items)
    {
        PostIpcEvent("radar", items);
    }

    private void OnControllerToastEmitted(string kind, string message)
    {
        PostIpcEvent("toast", new { kind, message });
    }

    private void SendIpcResponse(string id, bool ok, object? data, string? error)
    {
        if (_closingDisposed)
        {
            return;
        }

        var json = JsonSerializer.Serialize(new
        {
            type = "response",
            id,
            ok,
            data,
            error
        }, JsonOptions);

        PostJsonOnUiThread(json);
    }

    private void PostIpcEvent(string eventName, object? data)
    {
        if (_closingDisposed)
        {
            return;
        }

        var json = JsonSerializer.Serialize(new
        {
            type = "event",
            @event = eventName,
            data
        }, JsonOptions);

        PostJsonOnUiThread(json);
    }

    private void PostJsonOnUiThread(string json)
    {
        if (_closingDisposed)
        {
            return;
        }

        if (Dispatcher.CheckAccess())
        {
            if (!_closingDisposed && WebView.CoreWebView2 is not null)
            {
                WebView.CoreWebView2.PostWebMessageAsJson(json);
            }
            return;
        }

        Dispatcher.BeginInvoke(() =>
        {
            if (!_closingDisposed && WebView.CoreWebView2 is not null)
            {
                WebView.CoreWebView2.PostWebMessageAsJson(json);
            }
        });
    }

    private void TryLoadWindowIcon()
    {
        try
        {
            Icon = BitmapFrame.Create(new Uri("pack://application:,,,/Assets/CarbonVPN.ico", UriKind.Absolute));
            return;
        }
        catch
        {
            // Fallback to file on disk if pack URI unavailable.
        }

        try
        {
            var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "CarbonVPN.ico");
            if (File.Exists(iconPath))
            {
                Icon = BitmapFrame.Create(new Uri(iconPath, UriKind.Absolute));
            }
        }
        catch
        {
            // Ignore icon load failures cleanly.
        }
    }

    private static string ResolveWwwRootPath()
    {
        var baseDirWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
        if (File.Exists(Path.Combine(baseDirWwwRoot, "index.html")))
        {
            return baseDirWwwRoot;
        }

        var current = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 6 && current is not null; i++)
        {
            var candidate = Path.Combine(current.FullName, "src", "CarbonVPN.App", "wwwroot");
            if (File.Exists(Path.Combine(candidate, "index.html")))
            {
                return candidate;
            }
            current = current.Parent;
        }

        throw new FileNotFoundException(
            $"Не найден UI (wwwroot/index.html) по пути {baseDirWwwRoot}. Выполните сборку React UI.");
    }

    private static string GetRequiredString(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop) ||
            prop.ValueKind != JsonValueKind.String)
        {
            throw new ArgumentException($"Missing required string property '{propertyName}'.");
        }

        return prop.GetString() ?? string.Empty;
    }

    private static string? GetOptionalString(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop) ||
            prop.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            return null;
        }

        return prop.ValueKind == JsonValueKind.String ? prop.GetString() : prop.ToString();
    }

    private static bool GetRequiredBool(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop) ||
            prop.ValueKind is not (JsonValueKind.True or JsonValueKind.False))
        {
            throw new ArgumentException($"Missing required boolean property '{propertyName}'.");
        }

        return prop.GetBoolean();
    }

    private static bool? GetOptionalBool(JsonElement payload, string propertyName)
    {
        if (payload.ValueKind != JsonValueKind.Object ||
            !payload.TryGetProperty(propertyName, out var prop))
        {
            return null;
        }

        return prop.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            _ => null
        };
    }
}
