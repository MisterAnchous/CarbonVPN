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
    private readonly Func<Task<AppStateSnapshot>> _installUpdateHandler;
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
    private Task? _webViewInitTask;
    private UiPreferences _preferences;
    private WindowPlacementPreferences? _lastNormalPlacement;
    private string _appliedLanguage = string.Empty;
    private bool MotionAllowed => SystemParameters.ClientAreaAnimation;
    private bool WindowActive => IsVisible && WindowState != WindowState.Minimized;
    private bool _uiRevealed;
    private bool _closingDisposed;
    private volatile bool _ipcActive;
    private bool _lastWindowActive;
    private bool _wasInactive;
    private bool _pendingStateSync;
    private bool _subscribedFullState;
    private bool _webViewSuspended;
    private bool _webViewSuspending;
    private long _visibilitySeq;
    private int _inFlightCriticalOps;
    private int _browserProcessId;
    private CancellationTokenSource? _suspendCts;
    private readonly List<string> _deferredResponses = [];

    public bool AllowClose { get; set; }
    public bool SelfTestGetStateVerified { get; private set; }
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
        Func<Task<AppStateSnapshot>> installUpdateHandler,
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
        Func<Task<AppStateSnapshot>> installUpdateHandler,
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
        await Task.WhenAll(
            _navigationCompletedTcs.Task.WaitAsync(cts.Token),
            _firstGetStateTcs.Task.WaitAsync(cts.Token),
            _uiReadyTcs.Task.WaitAsync(cts.Token));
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

    public async Task SwitchUiTabAndWaitAsync(string tabIdOrText)
    {
        if (WebView.CoreWebView2 is null)
        {
            return;
        }

        var escaped = JsonSerializer.Serialize(tabIdOrText);
        await WebView.CoreWebView2.ExecuteScriptAsync(
            $"(() => {{ const target = {escaped}; const byNav = document.querySelector(`aside nav button[data-nav=\"${{target}}\"]`); if (byNav) {{ byNav.click(); return; }} const btns = Array.from(document.querySelectorAll('aside nav button')); const b = btns.find(x => x.textContent && x.textContent.includes(target)); if (b) b.click(); }})()");
        await Task.Delay(400);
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
        catch (Exception ex)
        {
            _splashFallbackTimer?.Stop();
            _navigationCompletedTcs.TrySetException(ex);
            if (!_controller.IsSelfTestMode)
            {
                System.Windows.MessageBox.Show(
                    AppLocalization.F("app.webview.initError", ex.Message),
                    "CarbonVPN",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
            }
        }
    }

    private void OnWindowStateChanged(object? sender, EventArgs e)
    {
        ApplyWindowCorners();
        HandleWindowActivityChanged();
        RootGrid.Margin = WindowState == WindowState.Maximized
            ? new Thickness(7)
            : new Thickness(0);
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
        _deferredResponses.Clear();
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

    private void ApplyLocalizedChrome()
    {
        _appliedLanguage = _controller.Language;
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

        FlushDeferredResponses();
        PostIpcEvent("presentation", PresentationState());

        if ((forceStateSync || _wasInactive || _pendingStateSync) && _uiRevealed && WebView.CoreWebView2 is not null)
        {
            _wasInactive = false;
            _pendingStateSync = false;
            PostIpcEvent("state", _controller.GetSnapshot());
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

    private bool TryPostWebMessageAsJson(CoreWebView2 core, string json)
    {
        if (_closingDisposed)
        {
            return false;
        }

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

    private void FlushDeferredResponses()
    {
        if (_deferredResponses.Count == 0 || _closingDisposed || WebView.CoreWebView2 is not { } core ||
            _webViewSuspending || _webViewSuspended || IsCoreSuspended(core))
        {
            return;
        }

        var pending = _deferredResponses.ToArray();
        _deferredResponses.Clear();
        for (int i = 0; i < pending.Length; i++)
        {
            if (!TryPostWebMessageAsJson(core, pending[i]))
            {
                if (!_closingDisposed)
                {
                    for (int j = i; j < pending.Length; j++)
                    {
                        _deferredResponses.Add(pending[j]);
                    }
                    _pendingStateSync = true;
                }
                break;
            }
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
        catch (SubscriptionPartialConfirmRequiredException partialEx)
        {
            if (!string.IsNullOrEmpty(id))
            {
                SendIpcResponse(
                    id,
                    ok: false,
                    data: null,
                    error: MihomoConfigGenerator.SanitizeUiError(partialEx.Message),
                    code: "PARTIAL_COMPATIBILITY_CONFIRM",
                    details: partialEx.Report);
            }
        }
        catch (SubscriptionHwidConsentRequiredException hwidEx)
        {
            if (!string.IsNullOrEmpty(id))
            {
                SendIpcResponse(
                    id,
                    ok: false,
                    data: null,
                    error: MihomoConfigGenerator.SanitizeUiError(hwidEx.Message),
                    code: "HWID_CONSENT_REQUIRED",
                    details: new
                    {
                        origin = hwidEx.Origin,
                        profileId = hwidEx.ProfileId,
                        deviceLimit = hwidEx.PartialMeta.DeviceLimit
                    });
            }
        }
        catch (Exception ex)
        {
            if (!string.IsNullOrEmpty(id))
            {
                SendIpcResponse(id, ok: false, data: null, error: MihomoConfigGenerator.SanitizeUiError(ex.Message));
            }
        }
    }

    internal Task<object?> DispatchIpcActionForTestsAsync(string action, JsonElement payload) =>
        DispatchIpcActionAsync(action, payload);

    internal async Task<(bool Ok, object? Data, string? Error)> InvokeIpcEnvelopeForTestsAsync(string rawJson)
    {
        try
        {
            using var doc = JsonDocument.Parse(rawJson);
            var root = doc.RootElement;
            var action = root.TryGetProperty("action", out var actionProp) ? actionProp.GetString() ?? string.Empty : string.Empty;
            var payload = root.TryGetProperty("payload", out var payloadProp) ? payloadProp.Clone() : default;
            var result = await DispatchIpcActionAsync(action, payload);
            return (true, result, null);
        }
        catch (Exception ex)
        {
            return (false, null, MihomoConfigGenerator.SanitizeUiError(ex.Message));
        }
    }

    internal (bool WindowActive, bool IpcActive, bool WasInactive, bool PendingStateSync, bool WebViewSuspended, bool WebViewSuspending, bool UiRevealed)
        GetLifecycleStateForTests() =>
        (WindowActive, _ipcActive, _wasInactive, _pendingStateSync, _webViewSuspended, _webViewSuspending, _uiRevealed);

    internal void SetWebViewSuspendingForTests(bool suspending) => _webViewSuspending = suspending;
    internal void TriggerActivityChangedForTests() => HandleWindowActivityChanged();

    private async Task<object?> DispatchIpcActionAsync(string action, JsonElement payload)
    {
        switch (action)
        {
            case "getUiPreferences":
                return PresentationState();

            case "getUiSessionState":
                return _sessionState.ToIpcDto();

            case "syncUiSessionState":
            {
                _sessionState.ApplySyncPayload(payload);
                _lifecycleCallbacks?.OnSessionStateSynced(this);
                return new { ok = true };
            }

            case "setAccent":
            {
                var accent = GetRequiredString(payload, "accent");
                var color = UiPreferences.ColorOf(accent) ?? throw new ArgumentException(AppLocalization.T("app.unknownAccent"));
                _preferences = _preferencesStore.Update(current => current with { Accent = accent });
                ApplyAccent(color);
                return PresentationState();
            }

            case "setLanguage":
            {
                var language = GetRequiredString(payload, "language");
                var snapshot = await _controller.SetLanguageAsync(language);
                ApplyLocalizedChrome();
                UpdatePresentation();
                return snapshot;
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
                _importSession.ClearPendingRestore();
                return true;
            case "saveCloudBackupConfig":
                return await _controller.SaveCloudBackupConfigAsync(ParseCloudBackupSaveRequest(payload));
            case "clearCloudBackupConfig":
                return await _controller.ClearCloudBackupConfigAsync();
            case "testCloudBackup":
                return await _controller.TestCloudBackupAsync(TryParseOptionalCloudBackupRequest(payload));
            case "uploadCloudBackup":
                return await _controller.UploadCloudBackupAsync();
            case "previewCloudBackup":
                return await PreviewCloudBackupAsync();
            case "beginCamera":
                _cameraPermitUntil = DateTimeOffset.UtcNow.AddSeconds(12);
                return true;
            case "dismissWelcome":
                _controller.DismissWelcome();
                return true;
            case "verifyFirstConnection":
                return await _controller.VerifyFirstConnectionAsync(GetRequiredString(payload, "id"));
            case "inspectSource":
            {
                string source = GetRequiredString(payload, "source");
                return _importSession.StageSource(source);
            }
            case "reviewImport":
            {
                var change = payload.Deserialize<SubscriptionChange>(JsonOptions)
                    ?? throw new InvalidDataException(AppLocalization.T("app.invalidSubscriptionPayload"));
                string token = GetRequiredString(payload, "importToken");
                string source = _importSession.ResolveImportToken(token);
                var review = await _controller.ReviewImportAsync(change with { Source = source });
                // A new QR or deep link may have replaced this source while the request was in flight.
                _importSession.ResolveImportToken(token);
                _review = (token, review);
                return review;
            }
            case "acceptImport":
            {
                if (_review is not { } pending || pending.Review.Token != GetRequiredString(payload, "token"))
                    throw new InvalidOperationException(AppLocalization.T("qr.tokenExpired"));
                _review = null;
                _importSession.ResolveImportToken(pending.SourceToken);
                return await _controller.AcceptImportAsync(pending.Review);
            }
            case "previewDiagnostics":
                return _diagnostics = SafeDiagnostics.Render(_controller.GetSnapshot());
            case "saveDiagnostics":
                return await SaveDiagnosticsAsync();
            case "scanQr": return await ScanQrAsync(payload);
            case "importConfigFile": return await ImportConfigFileAsync();
            case "forgetQr":
                _review = null;
                _cameraPermitUntil = default;
                _importSession.ForgetQr();
                return true;
            case "getPendingDeepLink":
                return ConsumePendingDeepLink();
            case "openSubscriptionUrl":
                return OpenSubscriptionExternalUrl(payload);
            case "getProtocolRegistration":
                return GetProtocolRegistrationStatus();
            case "registerProtocolHandlers":
                return RegisterProtocolHandlers(payload);
            case "manageSubscription":
            {
                var change = payload.Deserialize<SubscriptionChange>(JsonOptions)
                    ?? throw new InvalidDataException(AppLocalization.T("app.invalidSubscriptionPayload"));
                if (change.ImportToken != null) change = change with { Source = _importSession.ResolveImportToken(change.ImportToken) };
                var result = await _controller.ManageSubscriptionAsync(change);
                _importSession.ForgetQr();
                return result;
            }

            case "refreshSubscription":
            {
                var subscriptionUrl = GetOptionalString(payload, "subscriptionUrl");
                return await _controller.RefreshSubscriptionAsync(subscriptionUrl);
            }

            case "createChain":
                return await _controller.ChangeChainAsync(null, GetRequiredString(payload, "firstId"), GetRequiredString(payload, "exitId"));

            case "deleteChain":
                return await _controller.ChangeChainAsync(GetRequiredString(payload, "id"), "", "");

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

            case "previewPriority":
            case "applyPriority":
            {
                var ids = payload.GetProperty("ids").Deserialize<string[]>(JsonOptions) ?? [];
                if (action == "previewPriority") return await _controller.PreviewPriorityAsync(ids);
                return await _controller.ApplyPriorityAsync(ids);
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

            case "undoRoute":
                return await _controller.UndoRouteAsync();

            case "analyzeRoute":
                return await _controller.AnalyzeRouteAsync(
                    payload.TryGetProperty("query", out var q) ? q.Deserialize<RouteQuery>(JsonOptions) : null,
                    payload.TryGetProperty("tunnel", out var draft) ? draft.Deserialize<TunnelRule>(JsonOptions) : null,
                    payload.TryGetProperty("ids", out var order) ? order.Deserialize<string[]>(JsonOptions) : null,
                    payload.TryGetProperty("assignment", out var edit) ? edit.Deserialize<RouteAssignment>(JsonOptions) : null,
                    GetOptionalBool(payload, "undo") ?? false);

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
                    newTunnelName, processPath: GetOptionalString(payload, "processPath"));
            }

            case "setAutostart":
            {
                var enabled = GetRequiredBool(payload, "enabled");
                var startMinimized = GetOptionalBool(payload, "startMinimized") ?? true;
                return await _controller.SetAutostartAsync(enabled, startMinimized);
            }

            case "setGuard":
                return await _controller.SetGuardAsync(GetRequiredBool(payload, "enabled"));
            case "setConnectionMode":
            {
                var mode = GetRequiredString(payload, "mode");
                var startCore = GetOptionalBool(payload, "startCore") ?? false;
                var bypassForeignCheck = GetOptionalBool(payload, "bypassForeignCheck") ?? false;
                return await _controller.SetConnectionModeAsync(mode, startCore, bypassForeignCheck);
            }
            case "setSmartRule":
                return await _controller.SetSmartRuleAsync(GetRequiredString(payload, "rule"), GetRequiredBool(payload, "enabled"));
            case "setProviderRules":
                return await _controller.SetProviderRulesAsync(GetRequiredBool(payload, "enabled"));
            case "setDnsSettings":
            {
                var dnsPreset = GetOptionalString(payload, "dnsPreset");
                var regionalDnsPreset = GetOptionalString(payload, "regionalDnsPreset");
                List<string>? customServers = null;
                if (payload.ValueKind == JsonValueKind.Object &&
                    payload.TryGetProperty("customDnsServers", out var serversProp) &&
                    serversProp.ValueKind == JsonValueKind.Array)
                {
                    customServers = [];
                    foreach (var el in serversProp.EnumerateArray())
                    {
                        if (el.ValueKind == JsonValueKind.String && el.GetString() is { } item)
                        {
                            customServers.Add(item);
                        }
                    }
                }
                return await _controller.SetDnsSettingsAsync(dnsPreset, customServers, regionalDnsPreset);
            }
            case "setDnsFakeIp":
                return await _controller.SetDnsFakeIpAsync(GetRequiredBool(payload, "enabled"));
            case "setIpv6Enabled":
                return await _controller.SetIpv6EnabledAsync(GetRequiredBool(payload, "enabled"));
            case "setAllowLan":
                return await _controller.SetAllowLanAsync(GetRequiredBool(payload, "enabled"));
            case "setHideDeviceHwid":
                return await _controller.SetHideDeviceHwidAsync(GetRequiredBool(payload, "enabled"));
            case "setAntiDpiSettings":
            {
                int? smuxMaxConn = payload.ValueKind == JsonValueKind.Object &&
                                   payload.TryGetProperty("smuxMaxConnections", out var maxConnProp) &&
                                   maxConnProp.ValueKind == JsonValueKind.Number &&
                                   maxConnProp.TryGetInt32(out var parsedMaxConn)
                    ? parsedMaxConn
                    : null;
                return await _controller.SetAntiDpiSettingsAsync(
                    tlsFragmentEnabled: GetOptionalBool(payload, "tlsFragmentEnabled"),
                    tlsFragmentPreset: GetOptionalString(payload, "tlsFragmentPreset"),
                    tlsFragmentLength: GetOptionalString(payload, "tlsFragmentLength"),
                    tlsFragmentInterval: GetOptionalString(payload, "tlsFragmentInterval"),
                    echEnabled: GetOptionalBool(payload, "echEnabled"),
                    echQueryServerName: GetOptionalString(payload, "echQueryServerName"),
                    echConfig: GetOptionalString(payload, "echConfig"),
                    smuxEnabled: GetOptionalBool(payload, "smuxEnabled"),
                    smuxProtocol: GetOptionalString(payload, "smuxProtocol"),
                    smuxMaxConnections: smuxMaxConn,
                    smuxPadding: GetOptionalBool(payload, "smuxPadding"),
                    smuxOnlyTcp: GetOptionalBool(payload, "smuxOnlyTcp"));
            }
            case "diagnoseNodeCompatibility":
                return await _controller.DiagnoseNodeCompatibilityAsync(GetRequiredString(payload, "serverId"));
            case "autoTuneNodeCompatibility":
                return await _controller.AutoTuneNodeCompatibilityAsync(GetRequiredString(payload, "serverId"));
            case "clearNodeCompatibilityOverride":
                return await _controller.ClearNodeCompatibilityOverrideAsync(GetRequiredString(payload, "serverId"));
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
            {
                Interlocked.Increment(ref _inFlightCriticalOps);
                try
                {
                    return await _installUpdateHandler();
                }
                finally
                {
                    Interlocked.Decrement(ref _inFlightCriticalOps);
                }
            }

            case "openReleasePage":
            {
                var url = GetRequiredString(payload, "url");
                if (!AppUpdateService.TryNormalizeTrustedReleasePageUrl(url, out string safeUrl))
                {
                    throw new InvalidOperationException(AppLocalization.T("update.untrustedUrl"));
                }

                if (!_controller.IsPreviewMode && !_controller.IsSelfTestMode)
                {
                    Process.Start(new ProcessStartInfo(safeUrl) { UseShellExecute = true });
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

    private void SendIpcResponse(string id, bool ok, object? data, string? error, string? code = null, object? details = null)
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
            error,
            code,
            details
        }, JsonOptions);

        PostJsonOnUiThread(json, isResponse: true);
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

        PostJsonOnUiThread(json, isResponse: false);
    }

    private void PostJsonOnUiThread(string json, bool isResponse)
    {
        if (_closingDisposed)
        {
            return;
        }

        void Deliver()
        {
            if (_closingDisposed || WebView.CoreWebView2 is not { } core)
            {
                return;
            }

            if (_webViewSuspending || _webViewSuspended || IsCoreSuspended(core))
            {
                if (isResponse)
                {
                    _deferredResponses.Add(json);
                }
                else
                {
                    _pendingStateSync = true;
                }
                return;
            }

            if (!TryPostWebMessageAsJson(core, json) && !_closingDisposed)
            {
                if (isResponse)
                {
                    _deferredResponses.Add(json);
                }
                else
                {
                    _pendingStateSync = true;
                }
            }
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
            AppLocalization.F("app.wwwroot.missing", baseDirWwwRoot));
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
