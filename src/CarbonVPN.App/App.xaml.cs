using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;
using Forms = System.Windows.Forms;

namespace CarbonVPN.App;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = @"Local\CarbonVPN_SingleInstance";
    private const string ShowWindowEventName = @"Local\CarbonVPN_ShowWindow";

    private sealed record CliOptions(
        bool Minimized,
        bool SelfTest,
        bool Preview,
        bool StartOnLaunch,
        bool BypassForeignCheck,
        bool CheckUpdates,
        string? ScreenshotPath,
        string? ReportPath);

    private readonly CancellationTokenSource _shutdownCts = new();
    private Mutex? _singleInstanceMutex;
    private bool _ownsMutex;
    private EventWaitHandle? _showWindowEvent;
    private VpnController? _controller;
    private MainWindow? _mainWindow;
    private TrayController? _trayController;
    private bool _isExiting;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        DispatcherUnhandledException += OnDispatcherUnhandledException;

        var options = ParseArgs(e.Args);
        if (options.SelfTest && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CARBONVPN_DATA_DIR")))
        {
            // CLI self-tests must never migrate or refresh the real profile.
            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", Directory.CreateTempSubdirectory("CarbonVPN-UI-").FullName);
        }

        if (!options.SelfTest && !options.Preview)
        {
            if (!TryAcquireSingleInstance(waitForElevationHandoff: options.StartOnLaunch || options.CheckUpdates))
            {
                SignalExistingInstance();
                Shutdown(0);
                return;
            }

            StartShowWindowListener();
        }

        Task<CoreWebView2Environment>? prewarmedEnvTask = null;

        try
        {
            if (options.SelfTest)
            {
                await RunSelfTestAsync(options);
                return;
            }

            if (!options.Minimized || options.Preview)
            {
                prewarmedEnvTask = PrewarmWebViewEnvironmentAsync(isPreviewOrSelfTest: options.Preview);
            }

            _controller = new VpnController
            {
                IsPreviewMode = options.Preview
            };
            await _controller.InitializeAsync(_shutdownCts.Token);

            _mainWindow = new MainWindow(_controller, RequestStartCoreAsync, RequestInstallAppUpdateAsync, prewarmedEnvTask);
            if (options.Preview)
            {
                _mainWindow.AllowClose = true;
                _mainWindow.Closed += async (_, _) => await ExitApplicationAsync(stopCore: false, exitCode: 0);
            }
            else
            {
                _trayController = new TrayController(
                    _controller,
                    Dispatcher,
                    ShowMainWindow,
                    ExitApplicationAsync);
            }

            if (!options.Minimized || options.Preview)
            {
                _mainWindow.ShowAndActivate();
            }

            if (options.CheckUpdates && !options.Preview && !options.StartOnLaunch)
            {
                // Recheck the public release in the elevated process. Never accept a file or URL via CLI.
                await _controller.CheckForUpdatesAsync(_shutdownCts.Token);
            }
            if (options.StartOnLaunch && !options.Preview)
            {
                try
                {
                    await RequestStartCoreAsync(bypassForeignCheck: options.BypassForeignCheck);
                }
                catch (Exception ex)
                {
                    _trayController?.ShowBalloon("CarbonVPN", ex.Message, Forms.ToolTipIcon.Warning);
                }
            }
        }
        catch (Exception ex)
        {
            ObserveFaultedTask(prewarmedEnvTask);
            System.Windows.MessageBox.Show(
                $"Ошибка запуска CarbonVPN:\n{ex.Message}",
                "CarbonVPN",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            await ExitApplicationAsync(exitCode: 1);
        }
    }

    protected override void OnExit(ExitEventArgs e)
    {
        CleanupResources();
        base.OnExit(e);
    }

    private async Task RunSelfTestAsync(CliOptions options)
    {
        var artifactsDir = ResolveArtifactsDirectory();
        var screenshotPath = options.ScreenshotPath ?? Path.Combine(artifactsDir, "ui-preview.png");
        var reportPath = options.ReportPath ?? Path.Combine(artifactsDir, "self-test-report.json");

        var ok = false;
        string? error = null;
        int serverCount = 0;
        int countryCount = 0;
        int tunnelCount = 0;
        bool coreRunning = false;
        bool isSelfTestMode = false;
        bool ipcGetStateVerified = false;
        bool uiReadyReceived = false;
        string? windowFrame = null;
        long screenshotBytes = 0;
        Task<CoreWebView2Environment>? prewarmedEnvTask = null;

        try
        {
            prewarmedEnvTask = PrewarmWebViewEnvironmentAsync(isPreviewOrSelfTest: true);
            _controller = new VpnController
            {
                IsSelfTestMode = true
            };
            await _controller.InitializeAsync(_shutdownCts.Token);

            _mainWindow = new MainWindow(_controller, RequestStartCoreAsync, RequestInstallAppUpdateAsync, prewarmedEnvTask)
            {
                AllowClose = true,
                ShowActivated = false
            };
            _mainWindow.Show();

            await _mainWindow.WaitForSelfTestReadyAsync(TimeSpan.FromSeconds(30));

            var snapshot = _controller.GetSnapshot();
            serverCount = snapshot.Servers.Count;
            countryCount = snapshot.Countries.Count;
            tunnelCount = snapshot.Tunnels.Count;
            coreRunning = snapshot.CoreRunning;
            isSelfTestMode = snapshot.IsSelfTestMode;
            ipcGetStateVerified = _mainWindow.SelfTestGetStateVerified;
            uiReadyReceived = _mainWindow.UiReadyReceived;
            windowFrame = _mainWindow.GetFrameMode();

            if (!isSelfTestMode)
            {
                throw new InvalidOperationException("Controller is not in SelfTestMode.");
            }
            if (coreRunning)
            {
                throw new InvalidOperationException("SelfTestMode must never start live mihomo/TUN core.");
            }
            if (!ipcGetStateVerified)
            {
                throw new InvalidOperationException(
                    $"Self-test IPC verification failed (verified={ipcGetStateVerified}, servers={serverCount}, tunnels={tunnelCount}).");
            }

            screenshotBytes = await _mainWindow.CaptureScreenshotAsync(screenshotPath);
            if (screenshotBytes <= 0)
            {
                throw new InvalidOperationException("Captured UI preview screenshot is empty.");
            }

            if (string.IsNullOrWhiteSpace(options.ScreenshotPath))
            {
                await _mainWindow.CaptureScreenshotAsync(Path.Combine(artifactsDir, "ui-preview-dashboard.png"));
                await _mainWindow.SwitchUiTabAndWaitAsync("Мои туннели");
                await _mainWindow.CaptureScreenshotAsync(Path.Combine(artifactsDir, "ui-preview-tunnels.png"));
                await _mainWindow.SwitchUiTabAndWaitAsync("Диспетчер");
                await _mainWindow.CaptureScreenshotAsync(Path.Combine(artifactsDir, "ui-preview-dispatcher.png"));
                await _mainWindow.SwitchUiTabAndWaitAsync("Настройки");
                await _mainWindow.CaptureScreenshotAsync(Path.Combine(artifactsDir, "ui-preview-settings.png"));
                await _mainWindow.SwitchUiTabAndWaitAsync("Главная");
            }

            ok = true;
        }
        catch (Exception ex)
        {
            ObserveFaultedTask(prewarmedEnvTask);
            error = ex.ToString();
            Console.Error.WriteLine($"[CarbonVPN SelfTest Error] {ex}");
        }
        finally
        {
            try
            {
                var reportDir = Path.GetDirectoryName(reportPath);
                if (!string.IsNullOrWhiteSpace(reportDir))
                {
                    Directory.CreateDirectory(reportDir);
                }

                var reportJson = JsonSerializer.Serialize(new
                {
                    ok,
                    timestampUtc = DateTimeOffset.UtcNow,
                    isSelfTestMode,
                    coreRunning,
                    ipcGetStateVerified,
                    uiReadyReceived,
                    windowFrame,
                    serverCount,
                    countryCount,
                    tunnelCount,
                    screenshotPath,
                    screenshotBytes,
                    error
                }, new JsonSerializerOptions { WriteIndented = true });

                await File.WriteAllTextAsync(reportPath, reportJson, new UTF8Encoding(false));
            }
            catch (Exception reportEx)
            {
                Console.Error.WriteLine($"[CarbonVPN SelfTest Report Write Error] {reportEx}");
            }

            if (_mainWindow is not null)
            {
                _mainWindow.AllowClose = true;
                _mainWindow.Close();
            }

            CleanupResources();
            Shutdown(ok ? 0 : 1);
        }
    }

    private async Task<AppStateSnapshot> RequestStartCoreAsync(bool bypassForeignCheck)
    {
        if (_controller is null)
        {
            throw new InvalidOperationException("Controller is not initialized.");
        }

        if (_controller.IsPreviewMode || _controller.IsSelfTestMode || IsAdministrator())
        {
            return await _controller.StartCoreAsync(bypassForeignCheck, _shutdownCts.Token);
        }

        var args = new List<string> { "--start-on-launch" };
        if (bypassForeignCheck)
        {
            args.Add("--bypass-foreign-check");
        }
        if (_mainWindow is not null && !_mainWindow.IsVisible)
        {
            args.Add("--minimized");
        }

        return RelaunchElevated(args, "Запуск VPN отменён.");
    }

    private AppStateSnapshot RelaunchElevated(List<string> args, string cancelled)
    {
        var controller = _controller ?? throw new InvalidOperationException("Controller is not initialized.");
        var exePath = Environment.ProcessPath
            ?? Process.GetCurrentProcess().MainModule?.FileName
            ?? throw new InvalidOperationException("Не удалось определить путь к CarbonVPN.exe.");

        ReleaseSingleInstanceMutex();

        try
        {
            var psi = new ProcessStartInfo(exePath)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = string.Join(' ', args),
                WorkingDirectory = AppContext.BaseDirectory
            };

            var started = Process.Start(psi);
            if (started is null)
            {
                throw new InvalidOperationException("Не удалось запустить повышенный процесс CarbonVPN.");
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            TryAcquireSingleInstance(waitForElevationHandoff: false);
            throw new InvalidOperationException(cancelled, ex);
        }
        catch
        {
            TryAcquireSingleInstance(waitForElevationHandoff: false);
            throw;
        }

        var snapshot = controller.GetSnapshot();
        _ = Dispatcher.BeginInvoke(() => _ = ExitApplicationAsync(stopCore: false, exitCode: 0));
        return snapshot;
    }

    private async Task<AppStateSnapshot> RequestInstallAppUpdateAsync()
    {
        if (_controller is null)
        {
            throw new InvalidOperationException("Controller is not initialized.");
        }

        if (!_controller.IsPreviewMode && !_controller.IsSelfTestMode && !IsAdministrator())
        {
            var state = _controller.GetSnapshot();
            if (!state.CoreRunning && state.AppUpdate.UpdateAvailable)
            {
                return RelaunchElevated(["--check-updates"], "Обновление отменено.");
            }
        }

        PreparedAppUpdate? prepared = await _controller.PrepareAppUpdateAsync(_shutdownCts.Token);
        if (prepared is null)
        {
            return _controller.GetSnapshot();
        }

        try
        {
            AppUpdateService.LaunchPreparedUpdate(prepared);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return _controller.MarkUpdateFailed("Установка обновления отменена пользователем (UAC).");
        }
        catch (Exception ex)
        {
            return _controller.MarkUpdateFailed($"Не удалось запустить установщик обновления: {ex.Message}");
        }

        var snapshot = _controller.GetSnapshot();
        _ = Dispatcher.BeginInvoke(() => _ = ExitApplicationAsync(stopCore: true, exitCode: 0));
        return snapshot;
    }

    private void ShowMainWindow()
    {
        if (_mainWindow is null)
        {
            return;
        }

        _mainWindow.ShowAndActivate();
    }

    private Task ExitApplicationAsync() => ExitApplicationAsync(stopCore: true, exitCode: 0);

    private async Task ExitApplicationAsync(bool stopCore = true, int exitCode = 0)
    {
        if (_isExiting)
        {
            return;
        }

        _isExiting = true;

        try
        {
            if (stopCore && _controller is not null)
            {
                using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                await _controller.StopCoreAsync(stopCts.Token);
            }
        }
        catch
        {
            // Best-effort core stop on shutdown.
        }
        finally
        {
            if (_mainWindow is not null)
            {
                _mainWindow.AllowClose = true;
                _mainWindow.Close();
            }

            CleanupResources();
            Shutdown(exitCode);
        }
    }

    private bool TryAcquireSingleInstance(bool waitForElevationHandoff)
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var userSid = identity.User;
            if (userSid is not null)
            {
                var mutexSec = new MutexSecurity();
                mutexSec.AddAccessRule(new MutexAccessRule(
                    userSid,
                    MutexRights.FullControl,
                    AccessControlType.Allow));
                _singleInstanceMutex = MutexAcl.Create(
                    initiallyOwned: false,
                    name: SingleInstanceMutexName,
                    createdNew: out _,
                    mutexSecurity: mutexSec);
            }
            else
            {
                _singleInstanceMutex = new Mutex(initiallyOwned: false, SingleInstanceMutexName, out _);
            }

            _ownsMutex = _singleInstanceMutex.WaitOne(waitForElevationHandoff ? 8000 : 0, exitContext: false);
        }
        catch (AbandonedMutexException)
        {
            _ownsMutex = true;
        }
        catch (UnauthorizedAccessException)
        {
            _singleInstanceMutex?.Dispose();
            _singleInstanceMutex = null;
            _ownsMutex = false;
        }

        return _ownsMutex;
    }

    private void ReleaseSingleInstanceMutex()
    {
        if (_singleInstanceMutex is null)
        {
            return;
        }

        if (_ownsMutex)
        {
            try
            {
                _singleInstanceMutex.ReleaseMutex();
            }
            catch
            {
                // Ignore if already released.
            }
            _ownsMutex = false;
        }

        _singleInstanceMutex.Dispose();
        _singleInstanceMutex = null;
    }

    private static void SignalExistingInstance()
    {
        try
        {
            if (EventWaitHandle.TryOpenExisting(ShowWindowEventName, out var ev))
            {
                using (ev)
                {
                    ev.Set();
                }
            }
        }
        catch
        {
            // Ignore signaling errors if the other instance is closing.
        }
    }

    private void StartShowWindowListener()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var userSid = identity.User;
            if (userSid is not null)
            {
                var evSec = new EventWaitHandleSecurity();
                evSec.AddAccessRule(new EventWaitHandleAccessRule(
                    userSid,
                    EventWaitHandleRights.FullControl,
                    AccessControlType.Allow));
                _showWindowEvent = EventWaitHandleAcl.Create(
                    initialState: false,
                    mode: EventResetMode.AutoReset,
                    name: ShowWindowEventName,
                    createdNew: out _,
                    eventSecurity: evSec);
            }
            else
            {
                _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName);
            }
        }
        catch
        {
            try
            {
                _showWindowEvent = new EventWaitHandle(false, EventResetMode.AutoReset, ShowWindowEventName);
            }
            catch
            {
                return;
            }
        }

        Task.Run(() =>
        {
            try
            {
                var waitHandles = new WaitHandle[] { _showWindowEvent, _shutdownCts.Token.WaitHandle };
                while (!_shutdownCts.IsCancellationRequested)
                {
                    var idx = WaitHandle.WaitAny(waitHandles);
                    if (idx == 0)
                    {
                        Dispatcher.BeginInvoke(ShowMainWindow);
                    }
                    else
                    {
                        break;
                    }
                }
            }
            catch (ObjectDisposedException)
            {
                // Normal shutdown race when wait handles are disposed.
            }
        });
    }

    private void CleanupResources()
    {
        if (!_shutdownCts.IsCancellationRequested)
        {
            _shutdownCts.Cancel();
        }

        _trayController?.Dispose();
        _trayController = null;

        _controller?.Dispose();
        _controller = null;

        _showWindowEvent?.Dispose();
        _showWindowEvent = null;

        ReleaseSingleInstanceMutex();

        _shutdownCts.Dispose();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        if (e.Exception is OperationCanceledException)
        {
            e.Handled = true;
            return;
        }

        e.Handled = true;
        _trayController?.ShowBalloon("CarbonVPN", e.Exception.Message, Forms.ToolTipIcon.Error);
    }

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    internal static string GetWebViewUserDataFolder(bool isPreviewOrSelfTest)
    {
        var webViewSubdir = isPreviewOrSelfTest ? "WebView2-Preview" : "WebView2";
        return Path.Combine(ConfigStore.ResolveDefaultDataDirectory(), webViewSubdir);
    }

    private static Task<CoreWebView2Environment> PrewarmWebViewEnvironmentAsync(bool isPreviewOrSelfTest)
    {
        var userDataFolder = GetWebViewUserDataFolder(isPreviewOrSelfTest);
        Directory.CreateDirectory(userDataFolder);
        return CoreWebView2Environment.CreateAsync(browserExecutableFolder: null, userDataFolder: userDataFolder);
    }

    private static void ObserveFaultedTask(Task? task)
    {
        task?.ContinueWith(static t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
    }

    private static string ResolveArtifactsDirectory()
    {
        var current = new DirectoryInfo(AppContext.BaseDirectory);
        for (var i = 0; i < 10 && current is not null; i++)
        {
            if (File.Exists(Path.Combine(current.FullName, "CarbonVPN.sln")))
            {
                var dir = Path.Combine(current.FullName, "artifacts");
                Directory.CreateDirectory(dir);
                return dir;
            }
            current = current.Parent;
        }

        var local = Path.Combine(AppContext.BaseDirectory, "artifacts");
        Directory.CreateDirectory(local);
        return local;
    }

    private static CliOptions ParseArgs(string[] args)
    {
        bool minimized = false;
        bool selfTest = false;
        bool preview = false;
        bool startOnLaunch = false;
        bool bypassForeignCheck = false;
        bool checkUpdates = false;
        string? screenshotPath = null;
        string? reportPath = null;

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (string.Equals(arg, "--minimized", StringComparison.OrdinalIgnoreCase))
            {
                minimized = true;
            }
            else if (string.Equals(arg, "--self-test", StringComparison.OrdinalIgnoreCase))
            {
                selfTest = true;
            }
            else if (string.Equals(arg, "--preview", StringComparison.OrdinalIgnoreCase))
            {
                preview = true;
            }
            else if (string.Equals(arg, "--check-updates", StringComparison.OrdinalIgnoreCase))
            {
                checkUpdates = true;
            }
            else if (string.Equals(arg, "--start-on-launch", StringComparison.OrdinalIgnoreCase))
            {
                startOnLaunch = true;
            }
            else if (string.Equals(arg, "--bypass-foreign-check", StringComparison.OrdinalIgnoreCase))
            {
                bypassForeignCheck = true;
            }
            else if (arg.StartsWith("--screenshot=", StringComparison.OrdinalIgnoreCase))
            {
                screenshotPath = arg["--screenshot=".Length..].Trim('"');
            }
            else if (string.Equals(arg, "--screenshot", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                screenshotPath = args[++i].Trim('"');
            }
            else if (arg.StartsWith("--report=", StringComparison.OrdinalIgnoreCase))
            {
                reportPath = arg["--report=".Length..].Trim('"');
            }
            else if (string.Equals(arg, "--report", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                reportPath = args[++i].Trim('"');
            }
        }

        return new CliOptions(minimized, selfTest, preview, startOnLaunch, bypassForeignCheck, checkUpdates, screenshotPath, reportPath);
    }
}
