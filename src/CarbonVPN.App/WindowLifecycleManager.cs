using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;

namespace CarbonVPN.App;

public enum UiLifecycleState
{
    DeepSleep,
    FastSleep,
    Active
}

/// <summary>
/// Manages MainWindow creation, fast sleep (WebView2 suspension), and 60-second deep sleep
/// (full window + WebView2 disposal down to zero owned WebView2 processes) while keeping
/// VpnController, tray, IPC, Guard PID binding, UI view state, and deep-link/QR import intact.
/// </summary>
internal sealed class WindowLifecycleManager : IDisposable
{
    internal static readonly TimeSpan DefaultDeepSleepDelay = TimeSpan.FromSeconds(60);

    private readonly VpnController _controller;
    private readonly Dispatcher _dispatcher;
    private readonly Func<bool, Task<AppStateSnapshot>> _startCoreHandler;
    private readonly Func<UpdatePackage, Task<AppStateSnapshot>> _installUpdateHandler;
    private readonly UiPreferencesStore _preferencesStore;
    private readonly UiSessionState _sessionState = new();
    private readonly AppImportSession _importSession = new();
    private readonly bool _enableDeepSleep;
    private readonly TimeSpan _deepSleepDelay;
    private readonly bool _allowCloseExitsWindow;
    private readonly Action? _onPreviewWindowClosed;
    private readonly DispatcherTimer _deepSleepTimer;

    private MainWindow? _currentWindow;
    private UiLifecycleState _state = UiLifecycleState.DeepSleep;
    private int _activeNativeModalCount;
    private bool _deepSleepDeferred;
    private bool _disposed;

    internal event Action<UiLifecycleState>? LifecycleStateChanged;

    internal UiLifecycleState State => _state;
    internal MainWindow? CurrentWindow => _currentWindow;
    internal UiSessionState SessionState => _sessionState;
    internal AppImportSession ImportSession => _importSession;
    internal bool IsDeepSleepDeferred => _deepSleepDeferred;
    internal int WindowCreateCount { get; private set; }
    internal int DeepSleepCount { get; private set; }
    internal int LastKnownBrowserProcessId { get; private set; }
    internal bool SkipWebViewInitForTests { get; set; }
    internal bool OffscreenForTests { get; set; }
    internal Action<MainWindow>? OnWindowCreatedForTests { get; set; }

    internal WindowLifecycleManager(
        VpnController controller,
        Dispatcher dispatcher,
        Func<bool, Task<AppStateSnapshot>> startCoreHandler,
        Func<UpdatePackage, Task<AppStateSnapshot>> installUpdateHandler,
        string? preferencesDataDir = null,
        bool enableDeepSleep = true,
        TimeSpan? deepSleepDelay = null,
        bool allowCloseExitsWindow = false,
        Action? onPreviewWindowClosed = null)
    {
        _controller = controller ?? throw new ArgumentNullException(nameof(controller));
        _dispatcher = dispatcher ?? throw new ArgumentNullException(nameof(dispatcher));
        _startCoreHandler = startCoreHandler ?? throw new ArgumentNullException(nameof(startCoreHandler));
        _installUpdateHandler = installUpdateHandler ?? throw new ArgumentNullException(nameof(installUpdateHandler));
        _preferencesStore = new UiPreferencesStore(
            string.IsNullOrWhiteSpace(preferencesDataDir) ? ConfigStore.ResolveDefaultDataDirectory() : preferencesDataDir);
        _enableDeepSleep = enableDeepSleep;
        _deepSleepDelay = deepSleepDelay is { } d && d > TimeSpan.Zero ? d : DefaultDeepSleepDelay;
        _allowCloseExitsWindow = allowCloseExitsWindow;
        _onPreviewWindowClosed = onPreviewWindowClosed;

        _deepSleepTimer = new DispatcherTimer(DispatcherPriority.Normal, _dispatcher)
        {
            Interval = _deepSleepDelay
        };
        _deepSleepTimer.Tick += OnDeepSleepTimerTick;

        // Cold start in tray begins directly in DeepSleep: no MainWindow, no WebView2 processes, streaming off.
        _controller.SetUiStreamingActive(false);
    }

    internal MainWindow? ShowWindow()
    {
        if (_disposed)
        {
            return null;
        }

        if (!_dispatcher.CheckAccess())
        {
            return _dispatcher.Invoke(ShowWindow);
        }

        CancelDeepSleepTimer();
        _deepSleepDeferred = false;

        if (_currentWindow is { } existing)
        {
            existing.ShowAndActivate();
            TransitionState(UiLifecycleState.Active);
            return existing;
        }

        Task<CoreWebView2Environment>? prewarmedEnvTask = null;
        if (!SkipWebViewInitForTests)
        {
            prewarmedEnvTask = App.PrewarmWebViewEnvironmentAsync(_controller.IsSelfTestMode || _controller.IsPreviewMode);
        }

        MainWindow window = new(
            _controller,
            _startCoreHandler,
            _installUpdateHandler,
            prewarmedEnvTask,
            _preferencesStore,
            _sessionState,
            _importSession,
            lifecycleCallbacks: new MainWindowLifecycleCallbacks(
                OnActivated: NotifyWindowActivated,
                OnHiddenToTray: NotifyWindowHiddenToTray,
                OnMinimized: NotifyWindowMinimized,
                OnPlacementChanged: CaptureAndPersistPlacement,
                OnNativeModalChanged: NotifyNativeModalChanged,
                OnSessionStateSynced: NotifySessionStateSynced,
                OnClosed: NotifyWindowClosed,
                OnRetry: ReopenInterface))
        {
            AllowClose = _allowCloseExitsWindow,
            SkipWebViewInitForTests = SkipWebViewInitForTests
        };

        if (OffscreenForTests)
        {
            window.PrepareForBackgroundTest();
        }
        else
        {
            ApplyRestoredPlacement(window);
        }

        _currentWindow = window;
        WindowCreateCount++;

        if (System.Windows.Application.Current is { } app && ReferenceEquals(app.Dispatcher, _dispatcher))
        {
            try { app.MainWindow = window; } catch { }
        }

        OnWindowCreatedForTests?.Invoke(window);

        if (OffscreenForTests)
        {
            window.Show();
            window.TriggerActivityChangedForTests();
        }
        else
        {
            window.ShowAndActivate();
        }

        TransitionState(UiLifecycleState.Active);
        return window;
    }

    internal void HideWindowToTray()
    {
        if (_disposed)
        {
            return;
        }

        if (!_dispatcher.CheckAccess())
        {
            _dispatcher.Invoke(HideWindowToTray);
            return;
        }

        _currentWindow?.HideToTray();
    }

    internal void HandleIncomingDeepLink(string rawUri)
    {
        if (_disposed || string.IsNullOrWhiteSpace(rawUri))
        {
            return;
        }

        if (!_dispatcher.CheckAccess())
        {
            _dispatcher.BeginInvoke(() => HandleIncomingDeepLink(rawUri));
            return;
        }

        // Stage BEFORE waking the window so links work reliably even from cold tray or deep sleep.
        _importSession.StageDeepLink(rawUri);
        MainWindow? window = ShowWindow();
        if (window is { UiReadyReceived: true })
        {
            var (preview, error) = _importSession.ConsumePendingImport();
            window.DeliverPendingImport(preview, error);
        }
    }

    internal void HandleIncomingQrPixels(byte[] pixels, int width, int height)
    {
        if (_disposed)
        {
            return;
        }

        if (!_dispatcher.CheckAccess())
        {
            _dispatcher.BeginInvoke(() => HandleIncomingQrPixels(pixels, width, height));
            return;
        }

        // Decode and stage at application level before waking the window.
        _importSession.StageQrPixels(pixels, width, height);
        MainWindow? window = ShowWindow();
        if (window is { UiReadyReceived: true })
        {
            var (preview, error) = _importSession.ConsumePendingImport();
            window.DeliverPendingImport(preview, error);
        }
    }

    internal async Task HandleQrImportFromClosedWindowAsync(string mode)
    {
        if (_disposed)
        {
            return;
        }

        if (!_dispatcher.CheckAccess())
        {
            await _dispatcher.InvokeAsync(() => HandleQrImportFromClosedWindowAsync(mode)).Task.Unwrap();
            return;
        }

        (byte[] Pixels, int Width, int Height)? data = null;
        try
        {
            switch (mode)
            {
                case "screen":
                    data = await QrRegion.PickAsync();
                    break;
                case "clipboard":
                {
                    var image = System.Windows.Clipboard.GetImage()
                        ?? throw new InvalidDataException(Core.Localization.AppLocalization.T("app.qr.clipboardEmpty"));
                    data = MainWindow.ReadPixels(image);
                    break;
                }
                default:
                    throw new InvalidOperationException(Core.Localization.AppLocalization.T("app.qr.selectSource"));
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or InvalidOperationException)
        {
            _importSession.StageError(MihomoConfigGenerator.SanitizeUiError(ex.Message));
            MainWindow? errWindow = ShowWindow();
            if (errWindow is { UiReadyReceived: true })
            {
                var (preview, error) = _importSession.ConsumePendingImport();
                errWindow.DeliverPendingImport(preview, error);
            }
            return;
        }

        if (data is null)
        {
            return;
        }

        var (pixels, width, height) = data.Value;
        await Task.Run(() => _importSession.StageQrPixels(pixels, width, height));

        MainWindow? window = ShowWindow();
        if (window is { UiReadyReceived: true })
        {
            var (preview, error) = _importSession.ConsumePendingImport();
            window.DeliverPendingImport(preview, error);
        }
    }

    internal bool TryForceDeepSleepNowForTests()
    {
        if (!_dispatcher.CheckAccess())
        {
            return _dispatcher.Invoke(TryForceDeepSleepNowForTests);
        }

        return TryEnterDeepSleep();
    }

    private void ReopenInterface(MainWindow window)
    {
        if (_disposed || !ReferenceEquals(_currentWindow, window)) return;
        ShutdownWindow();
        ShowWindow();
    }

    internal void ShutdownWindow()
    {
        if (!_dispatcher.CheckAccess())
        {
            try { _dispatcher.Invoke(ShutdownWindow); } catch { }
            return;
        }

        CancelDeepSleepTimer();
        _deepSleepDeferred = false;

        if (_currentWindow is { } window)
        {
            CaptureAndPersistPlacement(window);
            if (window.BrowserProcessId > 0)
            {
                LastKnownBrowserProcessId = window.BrowserProcessId;
            }
            _currentWindow = null;
            ClearApplicationMainWindowReference(window);
            window.AllowClose = true;
            window.Close();
        }

        _controller.SetUiStreamingActive(false);
        TransitionState(UiLifecycleState.DeepSleep);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _deepSleepTimer.Tick -= OnDeepSleepTimerTick;
        ShutdownWindow();
    }

    private void NotifyWindowActivated(MainWindow window)
    {
        if (_disposed || !ReferenceEquals(_currentWindow, window))
        {
            return;
        }

        CancelDeepSleepTimer();
        _deepSleepDeferred = false;
        TransitionState(UiLifecycleState.Active);
    }

    private void NotifyWindowHiddenToTray(MainWindow window)
    {
        if (_disposed || !ReferenceEquals(_currentWindow, window))
        {
            return;
        }

        CaptureAndPersistPlacement(window);
        TransitionState(UiLifecycleState.FastSleep);
        if (_enableDeepSleep)
        {
            ArmDeepSleepTimer();
        }
    }

    private void NotifyWindowMinimized(MainWindow window)
    {
        if (_disposed || !ReferenceEquals(_currentWindow, window))
        {
            return;
        }

        // Minimized to taskbar keeps the WPF window handle alive for the taskbar button,
        // while staying in FastSleep (WebView2 suspended, streaming stopped).
        CancelDeepSleepTimer();
        _deepSleepDeferred = false;
        TransitionState(UiLifecycleState.FastSleep);
    }

    private void NotifyNativeModalChanged(MainWindow window, int delta)
    {
        if (_disposed || !ReferenceEquals(_currentWindow, window))
        {
            return;
        }

        _activeNativeModalCount = Math.Max(0, _activeNativeModalCount + delta);
        ResumeDeferredDeepSleepIfReady(window);
    }

    private void NotifySessionStateSynced(MainWindow window)
    {
        if (_disposed || !ReferenceEquals(_currentWindow, window))
        {
            return;
        }

        ResumeDeferredDeepSleepIfReady(window);
    }

    private void NotifyWindowClosed(MainWindow window)
    {
        if (window.BrowserProcessId > 0)
        {
            LastKnownBrowserProcessId = window.BrowserProcessId;
        }

        if (!ReferenceEquals(_currentWindow, window))
        {
            return;
        }

        _currentWindow = null;
        _activeNativeModalCount = 0;
        CancelDeepSleepTimer();
        _deepSleepDeferred = false;
        ClearApplicationMainWindowReference(window);
        _controller.SetUiStreamingActive(false);

        if (_allowCloseExitsWindow && !_disposed)
        {
            _onPreviewWindowClosed?.Invoke();
            return;
        }

        TransitionState(UiLifecycleState.DeepSleep);
    }

    private void ResumeDeferredDeepSleepIfReady(MainWindow window)
    {
        if (!_enableDeepSleep || _disposed || !_deepSleepDeferred || window.IsVisible)
        {
            return;
        }

        if (CanEnterDeepSleepNow(window))
        {
            _deepSleepDeferred = false;
            ArmDeepSleepTimer();
        }
    }

    private void ArmDeepSleepTimer()
    {
        if (_disposed || !_enableDeepSleep)
        {
            return;
        }

        _deepSleepTimer.Stop();
        _deepSleepTimer.Interval = _deepSleepDelay;
        _deepSleepTimer.Start();
    }

    private void CancelDeepSleepTimer()
    {
        _deepSleepTimer.Stop();
    }

    private void OnDeepSleepTimerTick(object? sender, EventArgs e)
    {
        _deepSleepTimer.Stop();
        TryEnterDeepSleep();
    }

    private bool CanEnterDeepSleepNow(MainWindow window) =>
        !_disposed &&
        _enableDeepSleep &&
        !window.IsVisible &&
        _activeNativeModalCount == 0 &&
        !_sessionState.HasActiveModalBlocker &&
        !window.HasInFlightCriticalOperation;

    private bool TryEnterDeepSleep()
    {
        if (_disposed || !_enableDeepSleep || _currentWindow is not { } window)
        {
            return false;
        }

        if (window.IsVisible)
        {
            return false;
        }

        if (!CanEnterDeepSleepNow(window))
        {
            _deepSleepDeferred = true;
            return false;
        }

        CaptureAndPersistPlacement(window);
        if (window.BrowserProcessId > 0)
        {
            LastKnownBrowserProcessId = window.BrowserProcessId;
        }

        _currentWindow = null;
        _activeNativeModalCount = 0;
        _deepSleepDeferred = false;
        ClearApplicationMainWindowReference(window);

        window.AllowClose = true;
        window.Close();

        _controller.SetUiStreamingActive(false);
        DeepSleepCount++;
        TransitionState(UiLifecycleState.DeepSleep);
        return true;
    }

    private void ApplyRestoredPlacement(MainWindow window)
    {
        WindowPlacementPreferences? saved = _sessionState.WindowPlacement ?? _preferencesStore.Read().Window;
        if (saved is null || !saved.IsValid())
        {
            window.WindowStartupLocation = WindowStartupLocation.CenterScreen;
            return;
        }

        var clamped = NormalizePlacement(window, saved);
        window.WindowStartupLocation = WindowStartupLocation.Manual;
        window.Left = clamped.Left;
        window.Top = clamped.Top;
        window.Width = clamped.Width;
        window.Height = clamped.Height;
        window.WindowState = clamped.Maximized ? WindowState.Maximized : WindowState.Normal;
    }

    private static WindowPlacementPreferences NormalizePlacement(MainWindow window, WindowPlacementPreferences saved)
    {
        Rect virtualScreen = new(
            SystemParameters.VirtualScreenLeft,
            SystemParameters.VirtualScreenTop,
            SystemParameters.VirtualScreenWidth,
            SystemParameters.VirtualScreenHeight);
        Rect primaryWorkArea = SystemParameters.WorkArea;

        return UiSessionState.ClampPlacement(
            saved,
            virtualScreen,
            primaryWorkArea,
            window.MinWidth,
            window.MinHeight,
            window.DefaultWindowSize);
    }

    private void CaptureAndPersistPlacement(MainWindow window)
    {
        if (OffscreenForTests || _controller.IsSelfTestMode)
        {
            return;
        }

        WindowPlacementPreferences? placement = window.CaptureCurrentPlacement();
        if (placement is null || !placement.IsValid())
        {
            return;
        }

        placement = NormalizePlacement(window, placement);
        bool changed = !Equals(_sessionState.WindowPlacement, placement);
        _sessionState.WindowPlacement = placement;
        if (!changed)
        {
            return;
        }

        try
        {
            UiPreferences current = _preferencesStore.Read();
            if (!Equals(current.Window, placement))
            {
                _preferencesStore.Update(latest => latest with { Window = placement });
            }
        }
        catch
        {
            // Window placement persistence is best-effort and must never interrupt hiding or sleep.
        }
    }

    private void ClearApplicationMainWindowReference(MainWindow window)
    {
        if (System.Windows.Application.Current is { } app &&
            ReferenceEquals(app.Dispatcher, _dispatcher) &&
            ReferenceEquals(app.MainWindow, window))
        {
            try { app.MainWindow = null; } catch { }
        }
    }

    private void TransitionState(UiLifecycleState next)
    {
        if (_state == next)
        {
            return;
        }

        _state = next;
        LifecycleStateChanged?.Invoke(next);
    }

    internal static async Task<bool> WaitForWebViewProcessesExitAsync(int browserPid, TimeSpan timeout, CancellationToken ct = default)
    {
        if (browserPid <= 0)
        {
            return true;
        }

        Stopwatch sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using Process proc = Process.GetProcessById(browserPid);
                if (proc.HasExited || !string.Equals(proc.ProcessName, "msedgewebview2", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
            catch (ArgumentException)
            {
                return true;
            }
            catch (InvalidOperationException)
            {
                return true;
            }

            await Task.Delay(50, ct).ConfigureAwait(false);
        }

        return false;
    }
}

internal sealed record MainWindowLifecycleCallbacks(
    Action<MainWindow> OnActivated,
    Action<MainWindow> OnHiddenToTray,
    Action<MainWindow> OnMinimized,
    Action<MainWindow> OnPlacementChanged,
    Action<MainWindow, int> OnNativeModalChanged,
    Action<MainWindow> OnSessionStateSynced,
    Action<MainWindow> OnClosed,
    Action<MainWindow> OnRetry);
