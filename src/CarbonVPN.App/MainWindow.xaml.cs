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
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;
using Drawing = System.Drawing;

namespace CarbonVPN.App;

public partial class MainWindow : Window
{
    private (string SourceToken, ReviewedImport Review)? _review;
    private string? _diagnostics;
    private DiagnosticReports? Reports => (System.Windows.Application.Current as App)?.Reports;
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

    private static System.Windows.Media.ImageSource? _cachedWindowIcon;

    private readonly VpnController _controller;
    private readonly Func<bool, Task<AppStateSnapshot>> _startCoreHandler;
    private readonly Func<UpdatePackage, Task<AppStateSnapshot>> _installUpdateHandler;
    private readonly UiPreferencesStore _preferencesStore;
    private readonly UiSessionState _sessionState;
    private readonly AppImportSession _importSession;
    private readonly MainWindowLifecycleCallbacks? _lifecycleCallbacks;
    private readonly TaskCompletionSource<bool> _navigationCompletedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _firstGetStateTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _uiReadyTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly TaskCompletionSource<bool> _splashHiddenTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

    private Task<CoreWebView2Environment>? _prewarmedEnvironmentTask;
    private DispatcherTimer? _splashFallbackTimer;
    private AnimationClock? _splashProgressClock;
    private Task? _webViewInitTask;
    private UiPreferences _preferences;
    private WindowPlacementPreferences? _lastNormalPlacement;
    internal System.Windows.Size DefaultWindowSize { get; }
    private string _appliedLanguage = string.Empty;
    private bool MotionAllowed => SystemParameters.ClientAreaAnimation;
    private bool WindowActive => IsVisible && WindowState != WindowState.Minimized;
    private bool _uiRevealed;
    private bool _uiFailed;
    private bool _closingDisposed;
    private volatile bool _ipcActive;
    private bool _lastWindowActive;
    private bool _wasInactive;
    private bool _pendingStateSync;
    private volatile bool _sentTrayRefreshBusy;
    private bool _subscribedFullState;
    private bool _webViewSuspended;
    private bool _webViewSuspending;
    private long _visibilitySeq;
    private int _inFlightCriticalOps;
    private int _browserProcessId;
    private CancellationTokenSource? _suspendCts;
    private readonly Queue<string> _deferredMessages = new();
    private int _deferredChars;
    internal Func<string, bool>? WebMessageSinkForTests { get; set; }

    public bool AllowClose { get; set; }
    public bool SelfTestGetStateVerified { get; private set; }
    internal string? UiFailureStage { get; private set; }
    public bool UiReadyReceived { get; private set; }
    internal int BrowserProcessId => Volatile.Read(ref _browserProcessId);
    internal bool HasInFlightCriticalOperation => Volatile.Read(ref _inFlightCriticalOps) > 0;
    internal bool SkipWebViewInitForTests { get; set; }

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
        if (WindowState == WindowState.Minimized)
            return;

        var chrome = System.Windows.Shell.WindowChrome.GetWindowChrome(this);
        // Keep the native WebView2 child HWND out of the system resize handles.
        RootGrid.Margin = WindowState == WindowState.Maximized
            ? new Thickness(7)
            : chrome?.ResizeBorderThickness ?? default;
        if (!OperatingSystem.IsWindowsVersionAtLeast(10, 0, 22000))
        {
            if (chrome is not null)
                chrome.CornerRadius = WindowState == WindowState.Maximized ? new CornerRadius(0) : new CornerRadius(9);
            return;
        }

        var hwnd = new WindowInteropHelper(this).Handle;
        if (hwnd == IntPtr.Zero) return;
        const int cornerPreference = 33; // DWMWA_WINDOW_CORNER_PREFERENCE
        int preference = WindowState == WindowState.Normal ? 2 : 1;
        // A non-zero glass margin keeps WindowChrome from setting a rectangular
        // region that would prevent DWM from rounding the native WebView2 host.
        // On older systems WindowChrome supplies the DPI-aware region instead.
        if (chrome is not null)
            chrome.GlassFrameThickness = DwmSetWindowAttribute(hwnd, cornerPreference, ref preference, sizeof(int)) >= 0
                ? new Thickness(1) : new Thickness(0);
    }

    public MainWindow(
        VpnController controller,
        Func<bool, Task<AppStateSnapshot>> startCoreHandler,
        Func<UpdatePackage, Task<AppStateSnapshot>> installUpdateHandler,
        Task<CoreWebView2Environment>? prewarmedEnvironmentTask = null,
        string? preferencesDataDir = null)
        : this(
            controller,
            startCoreHandler,
            installUpdateHandler,
            prewarmedEnvironmentTask,
            new UiPreferencesStore(
                string.IsNullOrWhiteSpace(preferencesDataDir) ? ConfigStore.ResolveDefaultDataDirectory() : preferencesDataDir),
            new UiSessionState(),
            new AppImportSession(),
            lifecycleCallbacks: null)
    {
    }

    internal MainWindow(
        VpnController controller,
        Func<bool, Task<AppStateSnapshot>> startCoreHandler,
        Func<UpdatePackage, Task<AppStateSnapshot>> installUpdateHandler,
        Task<CoreWebView2Environment>? prewarmedEnvironmentTask,
        UiPreferencesStore preferencesStore,
        UiSessionState sessionState,
        AppImportSession importSession,
        MainWindowLifecycleCallbacks? lifecycleCallbacks)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _startCoreHandler = startCoreHandler ?? throw new ArgumentNullException(nameof(startCoreHandler));
        _installUpdateHandler = installUpdateHandler ?? throw new ArgumentNullException(nameof(installUpdateHandler));
        _prewarmedEnvironmentTask = prewarmedEnvironmentTask;
        _preferencesStore = preferencesStore ?? throw new ArgumentNullException(nameof(preferencesStore));
        _sessionState = sessionState ?? throw new ArgumentNullException(nameof(sessionState));
        _importSession = importSession ?? throw new ArgumentNullException(nameof(importSession));
        _lifecycleCallbacks = lifecycleCallbacks;

        InitializeComponent();
        ApplyLocalizedChrome();
        TryLoadWindowIcon();
        WebView.DefaultBackgroundColor = Drawing.Color.FromArgb(255, 11, 13, 16);
        _preferences = _preferencesStore.Read();
        ApplyAccent(UiPreferences.ColorOf(_preferences.Accent)!);
        var work = SystemParameters.WorkArea;
        MinWidth = Math.Min(MinWidth, work.Width);
        MinHeight = Math.Min(MinHeight, work.Height);
        Width = Math.Min(Width, work.Width);
        Height = Math.Min(Height, work.Height);
        DefaultWindowSize = new(Width, Height);
        IsVisibleChanged += OnWindowIsVisibleChanged;
        SystemParameters.StaticPropertyChanged += OnSystemPreferenceChanged;

        SourceInitialized += OnWindowSourceInitialized;
        StateChanged += OnWindowStateChanged;
        LocationChanged += OnWindowLocationOrSizeChanged;
        SizeChanged += OnWindowLocationOrSizeChanged;
        Loaded += OnWindowLoaded;
        Closed += OnWindowClosed;

        _controller.SetUiStreamingActive(false);
        _controller.TrayStateChanged += OnControllerTrayStateChanged;
        _controller.RadarUpdated += OnControllerRadarUpdated;
        _controller.PingUpdated += OnPingUpdated;
        _controller.TelemetryUpdated += OnTelemetryUpdated;
        _controller.ToastEmitted += OnControllerToastEmitted;
        _controller.SubscriptionRefreshUpdated += OnControllerSubscriptionRefreshUpdated;
    }

    private void OnWindowIsVisibleChanged(object sender, DependencyPropertyChangedEventArgs e) =>
        HandleWindowActivityChanged();

    private void OnWindowSourceInitialized(object? sender, EventArgs e) =>
        ApplyWindowCorners();

    private void OnWindowLocationOrSizeChanged(object? sender, EventArgs e)
    {
        if (_closingDisposed || !IsLoaded || !IsVisible || WindowState != WindowState.Normal)
        {
            return;
        }

        double width = ActualWidth > 0 ? ActualWidth : Width;
        double height = ActualHeight > 0 ? ActualHeight : Height;
        var candidate = new WindowPlacementPreferences(Left, Top, width, height, Maximized: false);
        if (candidate.IsValid())
        {
            _lastNormalPlacement = candidate;
        }
    }

    internal WindowPlacementPreferences? CaptureCurrentPlacement()
    {
        if (WindowState == WindowState.Maximized)
        {
            Rect restore = RestoreBounds;
            if (!restore.IsEmpty && restore.Width >= 400 && restore.Height >= 300)
            {
                var fromRestore = new WindowPlacementPreferences(restore.Left, restore.Top, restore.Width, restore.Height, Maximized: true);
                if (fromRestore.IsValid())
                {
                    return fromRestore;
                }
            }

            if (_lastNormalPlacement is { } prev)
            {
                return prev with { Maximized = true };
            }
        }
        else if (WindowState == WindowState.Normal && !double.IsNaN(Left) && !double.IsNaN(Top))
        {
            double width = ActualWidth > 0 ? ActualWidth : Width;
            double height = ActualHeight > 0 ? ActualHeight : Height;
            var current = new WindowPlacementPreferences(Left, Top, width, height, Maximized: false);
            if (current.IsValid())
            {
                _lastNormalPlacement = current;
                return current;
            }
        }

        return _lastNormalPlacement;
    }

    private IDisposable EnterNativeModalScope()
    {
        _lifecycleCallbacks?.OnNativeModalChanged(this, +1);
        return new ActionOnDispose(() => _lifecycleCallbacks?.OnNativeModalChanged(this, -1));
    }

    private sealed class ActionOnDispose(Action onDispose) : IDisposable
    {
        private Action? _onDispose = onDispose;

        public void Dispose() => Interlocked.Exchange(ref _onDispose, null)?.Invoke();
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
        Reports?.Record(ReportKind.UiOpen);
        ArmSplashFallbackTimer(TimeSpan.FromSeconds(12));

        CoreWebView2Environment? env = null;
        Task<CoreWebView2Environment>? prewarmedTask = _prewarmedEnvironmentTask;
        _prewarmedEnvironmentTask = null;
        if (prewarmedTask is not null)
        {
            try
            {
                env = await prewarmedTask;
            }
            catch
            {
                env = null;
            }
        }

        if (_closingDisposed)
        {
            return;
        }

        if (env is null)
        {
            var userDataFolder = App.GetWebViewUserDataFolder(_controller.IsSelfTestMode || _controller.IsPreviewMode);
            Directory.CreateDirectory(userDataFolder);
            env = await CoreWebView2Environment.CreateAsync(browserExecutableFolder: null, userDataFolder: userDataFolder);
        }

        if (_closingDisposed)
        {
            return;
        }

        await WebView.EnsureCoreWebView2Async(env);
        if (_closingDisposed)
        {
            TryDisposeWebView();
            return;
        }

        WebView.DefaultBackgroundColor = Drawing.Color.FromArgb(255, 11, 13, 16);

        var core = WebView.CoreWebView2;
        if (Reports is { } reports && ushort.TryParse(env.BrowserVersionString.Split('.')[0], out var major))
            reports.WebView = major;
        try
        {
            int browserPid = checked((int)core.BrowserProcessId);
            if (browserPid > 0)
            {
                Volatile.Write(ref _browserProcessId, browserPid);
            }
        }
        catch
        {
            // Ignore transient PID read failure.
        }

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
            CoreWebView2HostResourceAccessKind.DenyCors);

        core.WebMessageReceived += OnWebMessageReceived;
        core.NavigationStarting += OnCoreNavigationStarting;
        core.PermissionRequested += OnPermissionRequested;
        core.NavigationCompleted += OnNavigationCompleted;
        core.ProcessFailed += OnProcessFailed;
        core.NewWindowRequested += OnCoreNewWindowRequested;

        core.Navigate(EntryUrl);
    }

    private static void OnCoreNavigationStarting(object? sender, CoreWebView2NavigationStartingEventArgs args)
    {
        if (!string.Equals(args.Uri, EntryUrl, StringComparison.OrdinalIgnoreCase))
        {
            args.Cancel = true;
        }
    }

    private static void OnCoreNewWindowRequested(object? sender, CoreWebView2NewWindowRequestedEventArgs args)
    {
        args.Handled = true;
    }

    private bool _backgroundTest;

    internal void PrepareForBackgroundTest()
    {
        // Keep a real WPF/WebView2 render target. Hide it in the compositor before the
        // first Show, including the native splash frame, rather than hiding it afterwards.
        if (IsVisible)
            throw new InvalidOperationException("Test window was already shown.");

        ShowActivated = false;
        ShowInTaskbar = false;
        var hwnd = new WindowInteropHelper(this).EnsureHandle();
        const int dwmwaCloak = 13;
        int enabled = 1;
        Marshal.ThrowExceptionForHR(DwmSetWindowAttribute(hwnd, dwmwaCloak, ref enabled, sizeof(int)));
        _backgroundTest = true;
    }

    public void ShowAndActivate()
    {
        if (_closingDisposed)
        {
            return;
        }

        if (!IsVisible)
        {
            Show();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        HandleWindowActivityChanged();

        if (_backgroundTest)
            return;

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public void HideToTray()
    {
        if (_closingDisposed)
        {
            return;
        }

        _lifecycleCallbacks?.OnPlacementChanged(this);
        Hide();
        HandleWindowActivityChanged();
        _lifecycleCallbacks?.OnHiddenToTray(this);
    }

    internal async Task WaitForUiReadyAsync(TimeSpan timeout, CancellationToken ct = default)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        await EnsureWebViewInitializedAsync().WaitAsync(cts.Token);
        if (!await _uiReadyTcs.Task.WaitAsync(cts.Token) || !UiReadyReceived || _uiFailed)
            throw new InvalidOperationException(AppLocalization.T("app.webview.failed"));
    }

    public async Task WaitForSelfTestReadyAsync(TimeSpan timeout)
    {
        using var cts = new CancellationTokenSource(timeout);
        await WaitForUiReadyAsync(timeout, cts.Token);
        await _splashHiddenTcs.Task.WaitAsync(cts.Token);

        while (!cts.Token.IsCancellationRequested)
        {
            var result = await WebView.CoreWebView2.ExecuteScriptAsync(
                "document.readyState === 'complete' && ((document.getElementById('root')?.childElementCount ?? 0) > 0)").WaitAsync(cts.Token);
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

        // A paused compositor might never return a frame. Do not truncate a
        // previous capture while waiting for the asynchronous WebView call.
        using var buffer = new MemoryStream();
        await WebView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png, buffer)
            .WaitAsync(TimeSpan.FromSeconds(15));
        if (buffer.Length == 0) throw new InvalidDataException("Empty WebView capture.");
        await File.WriteAllBytesAsync(outputPath, buffer.GetBuffer().AsMemory(0, checked((int)buffer.Length)));
        return buffer.Length;
    }

    internal async Task NavigateForCaptureAsync(string button, string destination)
    {
        if (!_controller.IsSelfTestMode || WebView.CoreWebView2 is not { } browser)
            throw new InvalidOperationException("The preview window is not ready.");
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        string click = $"(() => {{ const b = document.querySelector({JsonSerializer.Serialize(button)}); " +
            "if (!b || b.disabled || !b.getClientRects().length) return false; b.click(); return true; })()";
        if (await browser.ExecuteScriptAsync(click).WaitAsync(limit.Token) != "true")
            throw new InvalidOperationException($"Unavailable preview control {button}.");
        string ready = $"!!document.querySelector({JsonSerializer.Serialize(destination)})?.getClientRects().length";
        while (await browser.ExecuteScriptAsync(ready).WaitAsync(limit.Token) != "true")
            await Task.Delay(50, limit.Token);
        await Task.Delay(400, limit.Token); // Let the transition finish before the compositor capture.
    }

    private async void OnWindowLoaded(object sender, RoutedEventArgs e)
    {
        ApplyLocalizedChrome();
        if (SkipWebViewInitForTests)
        {
            return;
        }

        try
        {
            await EnsureWebViewInitializedAsync();
        }
        catch (WebView2RuntimeNotFoundException ex)
        {
            _splashFallbackTimer?.Stop();
            _navigationCompletedTcs.TrySetException(ex);
            if (!_controller.IsSelfTestMode)
            {
                var choice = System.Windows.MessageBox.Show(
                    AppLocalization.T("app.webview.missingBody"),
                    AppLocalization.T("app.webview.missingTitle"),
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Warning);
                if (choice == MessageBoxResult.Yes)
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo("https://developer.microsoft.com/microsoft-edge/webview2/")
                        {
                            UseShellExecute = true
                        });
                    }
                    catch
                    {
                        // Ignore browser launch errors.
                    }
                }
                AllowClose = true;
                Close();
            }
        }
        catch (Exception)
        {
            ShowUiFailure("initialize");
        }
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        ApplyWindowCorners();
        HandleWindowActivityChanged();
        if (IsVisible && WindowState == WindowState.Minimized)
        {
            _lifecycleCallbacks?.OnMinimized(this);
        }
        else if (IsVisible && WindowState != WindowState.Minimized)
        {
            _lifecycleCallbacks?.OnPlacementChanged(this);
        }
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
        Reports?.Record(ReportKind.UiClose);
        IsVisibleChanged -= OnWindowIsVisibleChanged;
        SourceInitialized -= OnWindowSourceInitialized;
        StateChanged -= OnWindowStateChanged;
        LocationChanged -= OnWindowLocationOrSizeChanged;
        SizeChanged -= OnWindowLocationOrSizeChanged;
        Loaded -= OnWindowLoaded;
        Closed -= OnWindowClosed;
        SystemParameters.StaticPropertyChanged -= OnSystemPreferenceChanged;

        _closingDisposed = true;
        _ipcActive = false;
        _suspendCts?.Cancel();
        _suspendCts?.Dispose();
        _suspendCts = null;
        _reviewCancellation?.Cancel();
        _review = null;
        ClearDeferredMessages();
        _controller.SetUiStreamingActive(false);

        if (_splashFallbackTimer is not null)
        {
            _splashFallbackTimer.Stop();
            _splashFallbackTimer.Tick -= OnSplashFallbackTimerTick;
            _splashFallbackTimer = null;
        }

        SplashOverlay.BeginAnimation(OpacityProperty, null);
        StopSplashLoadingAnimation();

        _navigationCompletedTcs.TrySetCanceled();
        _firstGetStateTcs.TrySetCanceled();
        _uiReadyTcs.TrySetCanceled();
        _splashHiddenTcs.TrySetCanceled();

        if (_subscribedFullState)
        {
            _controller.StateChanged -= OnControllerStateChanged;
            _subscribedFullState = false;
        }
        _controller.TrayStateChanged -= OnControllerTrayStateChanged;
        _controller.RadarUpdated -= OnControllerRadarUpdated;
        _controller.PingUpdated -= OnPingUpdated;
        _controller.TelemetryUpdated -= OnTelemetryUpdated;
        _controller.ToastEmitted -= OnControllerToastEmitted;
        _controller.SubscriptionRefreshUpdated -= OnControllerSubscriptionRefreshUpdated;

        TryDisposeWebView();
        _prewarmedEnvironmentTask = null;
        _webViewInitTask = null;

        _lifecycleCallbacks?.OnClosed(this);
    }

    private void TryDisposeWebView()
    {
        try
        {
            if (WebView.CoreWebView2 is { } core)
            {
                try
                {
                    int browserPid = checked((int)core.BrowserProcessId);
                    if (browserPid > 0)
                    {
                        Volatile.Write(ref _browserProcessId, browserPid);
                    }
                }
                catch { }

                core.WebMessageReceived -= OnWebMessageReceived;
                core.NavigationStarting -= OnCoreNavigationStarting;
                core.PermissionRequested -= OnPermissionRequested;
                core.NavigationCompleted -= OnNavigationCompleted;
                core.ProcessFailed -= OnProcessFailed;
                core.NewWindowRequested -= OnCoreNewWindowRequested;
            }
        }
        catch
        {
            // Ignore teardown race when WebView2 was never fully initialized.
        }

        try
        {
            WebView.Dispose();
        }
        catch
        {
            // Ignore double-dispose race during deep sleep teardown.
        }

        if (RootGrid.Children.Contains(WebView))
        {
            RootGrid.Children.Remove(WebView);
        }
    }

    private void OnNavigationCompleted(object? sender, CoreWebView2NavigationCompletedEventArgs e)
    {
        _navigationCompletedTcs.TrySetResult(e.IsSuccess);
        if (!e.IsSuccess) ShowUiFailure("navigate");
        else if (UiReadyReceived) RevealWebViewAndHideSplash();
        else ArmSplashFallbackTimer(TimeSpan.FromSeconds(15));
    }

    private void OnProcessFailed(object? sender, CoreWebView2ProcessFailedEventArgs e)
    {
        if (e.ProcessFailedKind is CoreWebView2ProcessFailedKind.BrowserProcessExited
            or CoreWebView2ProcessFailedKind.RenderProcessExited
            or CoreWebView2ProcessFailedKind.RenderProcessUnresponsive)
        {
            Reports?.Record(e.ProcessFailedKind switch
            {
                CoreWebView2ProcessFailedKind.BrowserProcessExited => ReportKind.BrowserExit,
                CoreWebView2ProcessFailedKind.RenderProcessExited => ReportKind.RenderExit,
                _ => ReportKind.RenderHang
            }, ReportArea.Window);
            ShowUiFailure(e.ProcessFailedKind.ToString());
        }
    }

    private object ShowUiFailure(string stage)
    {
        if (!_closingDisposed && !_uiFailed)
        {
            Reports?.Record(ReportKind.UiFailed, ReportArea.Window);
            UiFailureStage = stage;
            _uiFailed = true;
            ClearDeferredMessages();
            _uiRevealed = false;
            UiReadyReceived = false;
            _splashFallbackTimer?.Stop();
            _uiReadyTcs.TrySetResult(false);
            _splashHiddenTcs.TrySetResult(false);
            WebView.Visibility = Visibility.Hidden;
            SplashOverlay.BeginAnimation(OpacityProperty, null);
            StopSplashLoadingAnimation();
            SplashOverlay.Visibility = Visibility.Visible;
            SplashProgress.Visibility = SplashLoadingText.Visibility = Visibility.Collapsed;
            RecoveryPanel.Visibility = Visibility.Visible;
        }
        return new { ok = true };
    }

    private void RetryUiButton_Click(object sender, RoutedEventArgs e) => _lifecycleCallbacks?.OnRetry(this);

    private void ApplyAccent(string value)
    {
        var color = (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(value);
        Resources["BrandColor"] = color;
        Resources["BrandTransparent"] = System.Windows.Media.Color.FromArgb(0, color.R, color.G, color.B);
    }

    private void ApplyLocalizedChrome()
    {
        _appliedLanguage = _controller.Language;
        RetryUiButton.Content = AppLocalization.T("app.webview.retry");
        RecoveryText.Text = AppLocalization.T("app.webview.failed");
        SplashLoadingText.Text = AppLocalization.T("app.splash.loading");
        SplashMinimizeButton.ToolTip = AppLocalization.T("app.splash.minimize");
        SplashCloseButton.ToolTip = AllowClose
            ? AppLocalization.T("app.splash.close")
            : AppLocalization.T("app.splash.minimizeToTray");
    }

    private object PresentationState() => new
    {
        _preferences.Accent,
        language = _controller.Language,
        systemAllowed = SystemParameters.ClientAreaAnimation,
        visible = WindowActive,
        session = _sessionState.ToIpcDto()
    };

    private void OnSystemPreferenceChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(SystemParameters.ClientAreaAnimation))
            Dispatcher.BeginInvoke(UpdatePresentation);
    }

    private void HandleWindowActivityChanged()
    {
        if (_closingDisposed)
        {
            return;
        }

        bool active = WindowActive;
        bool transitioned = active != _lastWindowActive;
        _lastWindowActive = active;

        if (!_uiRevealed)
        {
            if (transitioned && active) ArmSplashFallbackTimer(TimeSpan.FromSeconds(15));
            if (active && MotionAllowed) StartSplashLoadingAnimation();
            else StopSplashLoadingAnimation();
        }

        if (active)
        {
            _visibilitySeq++;
            _suspendCts?.Cancel();
            _suspendCts?.Dispose();
            _suspendCts = null;

            _ipcActive = true;
            if (!_subscribedFullState)
            {
                _controller.StateChanged += OnControllerStateChanged;
                _subscribedFullState = true;
            }
            _controller.SetUiStreamingActive(true);
            _lifecycleCallbacks?.OnActivated(this);

            if (_webViewSuspending)
            {
                _pendingStateSync = true;
                return;
            }

            ResumeWebViewIfNeeded();
            SyncActiveUiAfterResume(forceStateSync: transitioned || _wasInactive || _pendingStateSync);
        }
        else
        {
            _wasInactive = true;
            _controller.SetUiStreamingActive(false);

            if (transitioned && _uiRevealed && !_webViewSuspending && !_webViewSuspended && WebView.CoreWebView2 is not null)
            {
                PostIpcEvent("presentation", PresentationState());
            }

            _ipcActive = false;
            if (_subscribedFullState)
            {
                _controller.StateChanged -= OnControllerStateChanged;
                _subscribedFullState = false;
            }

            if (_uiRevealed && !_controller.IsSelfTestMode && WebView.CoreWebView2 is not null)
            {
                ScheduleSuspendWebViewAsync(++_visibilitySeq);
            }
        }
    }

    private void SyncActiveUiAfterResume(bool forceStateSync)
    {
        if (_closingDisposed || _webViewSuspending || !WindowActive)
        {
            return;
        }

        FlushDeferredMessages();
        PostIpcEvent("presentation", PresentationState());

        if ((forceStateSync || _wasInactive || _pendingStateSync) && _uiRevealed && WebView.CoreWebView2 is not null)
        {
            _wasInactive = false;
            _pendingStateSync = false;
            PostIpcEvent("state", _controller.GetSnapshot());
            if (_controller.IsTrayRefreshing)
            {
                _sentTrayRefreshBusy = true;
                PostIpcEvent("subscriptionRefresh", new { phase = "started", message = (string?)null });
            }
            else if (_sentTrayRefreshBusy)
            {
                _sentTrayRefreshBusy = false;
                PostIpcEvent("subscriptionRefresh", new { phase = "idle", message = (string?)null });
            }
        }
    }

    private static bool IsCoreSuspended(CoreWebView2 core)
    {
        try
        {
            return core.IsSuspended;
        }
        catch
        {
            return true;
        }
    }

    private bool TryPostWebMessageAsJson(string json)
    {
        if (_closingDisposed || _webViewSuspending || _webViewSuspended) return false;
        if (SkipWebViewInitForTests && WebMessageSinkForTests is { } sink) return sink(json);
        if (WebView.CoreWebView2 is not { } core || IsCoreSuspended(core)) return false;
        try
        {
            core.PostWebMessageAsJson(json);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static void TrySetMemoryUsageTargetLevel(CoreWebView2 core, CoreWebView2MemoryUsageTargetLevel level)
    {
        try
        {
            core.MemoryUsageTargetLevel = level;
        }
        catch
        {
            // Ignore transient WebView2 teardown/runtime compatibility errors.
        }
    }

    private void ResumeWebViewIfNeeded()
    {
        if (_closingDisposed)
        {
            return;
        }

        if (WebView.CoreWebView2 is { } core)
        {
            if (_webViewSuspended || IsCoreSuspended(core))
            {
                try
                {
                    core.Resume();
                }
                catch
                {
                    // Ignore transient resume error if WebView2 is still initializing or tearing down.
                }
            }

            TrySetMemoryUsageTargetLevel(core, CoreWebView2MemoryUsageTargetLevel.Normal);
        }

        _webViewSuspended = false;

        if (_uiRevealed && WebView.Visibility != Visibility.Visible)
        {
            WebView.Visibility = Visibility.Visible;
        }
    }

    private async void ScheduleSuspendWebViewAsync(long seq)
    {
        _suspendCts?.Cancel();
        _suspendCts?.Dispose();
        var cts = new CancellationTokenSource();
        _suspendCts = cts;

        try
        {
            await Task.Delay(250, cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_closingDisposed || seq != _visibilitySeq || WindowActive || !_uiRevealed || _controller.IsSelfTestMode || _webViewSuspending)
        {
            return;
        }

        var core = WebView.CoreWebView2;
        if (core is null)
        {
            return;
        }

        if (IsCoreSuspended(core))
        {
            TrySetMemoryUsageTargetLevel(core, CoreWebView2MemoryUsageTargetLevel.Low);
            _webViewSuspended = true;
            return;
        }

        // Standard WebView2 memory management: hint Low memory usage before suspending hidden renderer.
        TrySetMemoryUsageTargetLevel(core, CoreWebView2MemoryUsageTargetLevel.Low);

        // WebView2 requires the control to be non-visible before TrySuspendAsync can succeed.
        WebView.Visibility = Visibility.Hidden;
        _webViewSuspending = true;
        try
        {
            bool suspended = await core.TrySuspendAsync();
            _webViewSuspending = false;
            if (_closingDisposed)
            {
                return;
            }

            bool coreSuspended = suspended || IsCoreSuspended(core);
            if (seq != _visibilitySeq || WindowActive)
            {
                if (WindowActive)
                {
                    if (coreSuspended)
                    {
                        try { core.Resume(); } catch { }
                    }

                    TrySetMemoryUsageTargetLevel(core, CoreWebView2MemoryUsageTargetLevel.Normal);
                    _webViewSuspended = false;
                    if (_uiRevealed)
                    {
                        WebView.Visibility = Visibility.Visible;
                    }

                    SyncActiveUiAfterResume(forceStateSync: true);
                }
                else
                {
                    _webViewSuspended = coreSuspended;
                }
                return;
            }

            _webViewSuspended = coreSuspended;
        }
        catch
        {
            _webViewSuspending = false;
            bool coreSuspended = IsCoreSuspended(core);
            if (WindowActive && !_closingDisposed)
            {
                if (coreSuspended)
                {
                    try { core.Resume(); } catch { }
                }

                TrySetMemoryUsageTargetLevel(core, CoreWebView2MemoryUsageTargetLevel.Normal);
                _webViewSuspended = false;
                if (_uiRevealed)
                {
                    WebView.Visibility = Visibility.Visible;
                }

                SyncActiveUiAfterResume(forceStateSync: true);
            }
            else
            {
                _webViewSuspended = coreSuspended;
            }
        }
    }

    private void ClearDeferredMessages()
    {
        _deferredMessages.Clear();
        _deferredChars = 0;
    }

    private void FlushDeferredMessages()
    {
        if (_closingDisposed || _uiFailed || _webViewSuspending || _webViewSuspended) return;
        while (_deferredMessages.TryPeek(out var json))
        {
            if (!TryPostWebMessageAsJson(json)) return;
            _deferredMessages.Dequeue();
            _deferredChars -= json.Length;
        }
    }

    private void UpdatePresentation()
    {
        if (_closingDisposed) return;
        if (!_uiRevealed)
        {
            if (WindowActive && MotionAllowed) StartSplashLoadingAnimation();
            else StopSplashLoadingAnimation();
        }
        if (_ipcActive || !_uiRevealed)
        {
            PostIpcEvent("presentation", PresentationState());
        }
    }

    private void StartSplashLoadingAnimation()
    {
        if (_uiFailed || _splashProgressClock != null) return;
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
        _splashProgressClock = slideAnimation.CreateClock();
        SplashProgressThumb.ApplyAnimationClock(Canvas.LeftProperty, _splashProgressClock);
    }

    private void StopSplashLoadingAnimation()
    {
        // Detaching a repeating animation alone can leave WPF rendering
        // until its clock is collected, even after the last window closes.
        _splashProgressClock?.Controller?.Remove();
        _splashProgressClock = null;
        SplashProgressThumb.ApplyAnimationClock(Canvas.LeftProperty, null);
        SplashShield.BeginAnimation(System.Windows.Shapes.Shape.StrokeDashOffsetProperty, null);
        SplashGlint.BeginAnimation(System.Windows.Media.TranslateTransform.XProperty, null);
    }

    private void ArmSplashFallbackTimer(TimeSpan delay)
    {
        if (_uiRevealed || _closingDisposed || _uiFailed)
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
        if (!_uiRevealed && IsVisible && WindowState != WindowState.Minimized)
            ShowUiFailure(!_navigationCompletedTcs.Task.IsCompletedSuccessfully ? "navigationTimeout" :
                _firstGetStateTcs.Task.IsCompletedSuccessfully ? "readyTimeout" : "stateTimeout");
    }

    private void RevealWebViewAndHideSplash()
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.BeginInvoke(RevealWebViewAndHideSplash);
            return;
        }

        if (_uiRevealed || _closingDisposed || _uiFailed)
        {
            return;
        }

        _uiRevealed = true;
        _splashFallbackTimer?.Stop();
        _uiReadyTcs.TrySetResult(true);
        FlushDeferredMessages();

        WebView.Margin = new Thickness(0);
        WebView.Visibility = WindowActive || _controller.IsSelfTestMode ? Visibility.Visible : Visibility.Hidden;
        _lastWindowActive = WindowActive;
        _ipcActive = WindowActive || _controller.IsSelfTestMode;
        _controller.SetUiStreamingActive(_ipcActive);

        if (!WindowActive && !_controller.IsSelfTestMode)
        {
            _wasInactive = true;
            ScheduleSuspendWebViewAsync(++_visibilitySeq);
        }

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
            if (_uiFailed) return;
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

    internal (bool WindowActive, bool IpcActive, bool WasInactive, bool PendingStateSync, bool WebViewSuspended, bool WebViewSuspending, bool UiRevealed)
        GetLifecycleStateForTests() =>
        (WindowActive, _ipcActive, _wasInactive, _pendingStateSync, _webViewSuspended, _webViewSuspending, _uiRevealed);

    internal void SetWebViewSuspendingForTests(bool suspending) => _webViewSuspending = suspending;
    internal void TriggerActivityChangedForTests() => HandleWindowActivityChanged();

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

    private void OnTelemetryUpdated(object value)
    {
        if (!_ipcActive)
        {
            return;
        }

        PostIpcEvent("telemetry", value);
    }

    private void OnPingUpdated(PingProgress value)
    {
        if (!_ipcActive)
        {
            return;
        }

        PostIpcEvent(value.Phase is "finished" or "cancelled" or "failed" ? "pingRunFinished" : "pingRunProgress", value);
    }

    private void OnControllerTrayStateChanged(TrayState trayState)
    {
        if (!string.Equals(_appliedLanguage, trayState.Language, StringComparison.Ordinal))
        {
            Dispatcher.BeginInvoke(() =>
            {
                if (!_closingDisposed)
                {
                    ApplyLocalizedChrome();
                    UpdatePresentation();
                }
            });
        }

        if (!_ipcActive)
        {
            _pendingStateSync = true;
        }
    }

    private void OnControllerStateChanged(AppStateSnapshot snapshot)
    {
        if (!_ipcActive)
        {
            _pendingStateSync = true;
            return;
        }

        PostIpcEvent("state", snapshot);
    }

    private void OnControllerRadarUpdated(List<RadarItem> items)
    {
        if (!_ipcActive)
        {
            return;
        }

        PostIpcEvent("radar", items);
    }

    private void OnControllerToastEmitted(string kind, string message)
    {
        if (!_ipcActive)
        {
            return;
        }

        PostIpcEvent("toast", new { kind, message });
    }

    private void OnControllerSubscriptionRefreshUpdated(TrayRefreshUpdate update)
    {
        if (!_ipcActive)
        {
            return;
        }

        _sentTrayRefreshBusy = update.Kind == TrayRefreshOutcomeKind.Started;
        string phase = update.Kind switch
        {
            TrayRefreshOutcomeKind.Started => "started",
            TrayRefreshOutcomeKind.Succeeded => "succeeded",
            TrayRefreshOutcomeKind.SavedServers => "savedServers",
            _ => "failed"
        };
        PostIpcEvent("subscriptionRefresh", new
        {
            phase,
            message = string.IsNullOrWhiteSpace(update.Message)
                ? null
                : MihomoConfigGenerator.SanitizeUiError(update.Message)
        });
    }

    internal void ShowHelp() => PostIpcEvent("openHelp", true);
    internal void ShowProfiles() => PostIpcEvent("openProfiles", true);

    private void PostIpcEvent(string eventName, object? data, bool reliable = false)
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

        // Snapshots can be rebuilt. Navigation, import, and VPS transitions are
        // one-shot events and must stay ordered with the corresponding replies.
        PostJsonOnUiThread(json, reliable: reliable || eventName is "openHelp" or "openProfiles" or "deepLinkImport" or "vpsTesting");
    }

    private void PostJsonOnUiThread(string json, bool reliable)
    {
        if (_closingDisposed) return;

        void Deliver()
        {
            if (_closingDisposed || _uiFailed) return;
            if (_deferredMessages.Count != 0) FlushDeferredMessages();
            if (_deferredMessages.Count == 0 && TryPostWebMessageAsJson(json)) return;
            _pendingStateSync = true;
            if (!reliable) return;
            if (_deferredMessages.Count >= 128 || json.Length > 16 * 1024 * 1024 - _deferredChars)
            {
                ShowUiFailure("messageBacklog");
                return;
            }
            _deferredMessages.Enqueue(json);
            _deferredChars += json.Length;
            if (WindowActive && !_webViewSuspending && !_webViewSuspended)
                Dispatcher.BeginInvoke(DispatcherPriority.Background, FlushDeferredMessages);
        }

        if (Dispatcher.CheckAccess())
        {
            Deliver();
            return;
        }

        Dispatcher.BeginInvoke(Deliver);
    }

    private void TryLoadWindowIcon()
    {
        if (_cachedWindowIcon is { } cached)
        {
            Icon = cached;
            return;
        }

        try
        {
            var icon = BitmapFrame.Create(new Uri("pack://application:,,,/Assets/CarbonVPN.ico", UriKind.Absolute));
            icon.Freeze();
            _cachedWindowIcon = icon;
            Icon = icon;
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
                var icon = BitmapFrame.Create(new Uri(iconPath, UriKind.Absolute));
                icon.Freeze();
                _cachedWindowIcon = icon;
                Icon = icon;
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

        throw new FileNotFoundException(
            AppLocalization.F("app.wwwroot.missing", baseDirWwwRoot));
    }
}
