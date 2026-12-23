using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Windows;
using System.Windows.Threading;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Microsoft.Web.WebView2.Core;
using Forms = System.Windows.Forms;

namespace CarbonVPN.App;

public partial class App : System.Windows.Application
{
    private const string SingleInstanceMutexName = @"Local\CarbonVPN_SingleInstance";
    private const string ShowWindowEventName = @"Local\CarbonVPN_ShowWindow";

    internal sealed record CliOptions(
        bool Minimized,
        bool SelfTest,
        bool Preview,
        bool StartOnLaunch,
        bool BypassForeignCheck,
        bool CheckUpdates,
        bool ApplyUpdate,
        bool SetAutostartTask,
        int ParentPid,
        string? StagedUpdateFile,
        int? ProxyPort,
        string? ScreenshotPath,
        string? ReportPath,
        string? DeepLinkUri,
        int BenchCycles = 0,
        int HoldMs = 0,
        int DeepSleepMs = 0,
        string? SeedFile = null,
        bool StartIsolatedCore = false,
        int BenchOpenMs = 0,
        string? StagedSha256 = null);

    private readonly CancellationTokenSource _shutdownCts = new();
    private Mutex? _singleInstanceMutex;
    private bool _ownsMutex;
    private EventWaitHandle? _showWindowEvent;
    private EventWaitHandle? _startupFailure;
    private EventWaitHandle? _updateReady;
    private bool _reportUpdate;
    private int _startupResult;
    private VpnController? _controller;
    internal DiagnosticReports? Reports { get; private set; }
    private WindowLifecycleManager? _windowLifecycle;
    private TrayController? _trayController;
    private bool _isExiting;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        AppLocalization.SetDefaultLanguage(AppLanguages.DetectSystemLanguage());
        DispatcherUnhandledException += OnDispatcherUnhandledException;
        SessionEnding += OnSessionEnding;
        AppDomain.CurrentDomain.ProcessExit += OnProcessExit;
        AppDomain.CurrentDomain.UnhandledException += OnDomainUnhandledException;

        var options = ParseArgs(e.Args);
        if (options.ApplyUpdate)
        {
            int code = 1;
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(11));
                using var updater = new AppUpdateService();
                code = await updater.RunElevatedUpdateStagerAsync(
                    options.ParentPid,
                    options.StagedUpdateFile,
                    options.StagedSha256,
                    options.StartOnLaunch,
                    options.ProxyPort,
                    cts.Token);
            }
            catch
            {
                code = 1;
            }
            Shutdown(code);
            return;
        }

        if (options.SetAutostartTask)
        {
            int code;
            try
            {
                code = AutostartService.ApplyElevatedTaskFromTrustedSelf(options.Minimized);
            }
            catch
            {
                code = 1;
            }
            Shutdown(code);
            return;
        }

        if (options.Preview || (options.SelfTest && string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("CARBONVPN_DATA_DIR"))))
        {
            // An independent preview must never share storage or the browser profile with the running client.
            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", Directory.CreateTempSubdirectory("CarbonVPN-UI-").FullName);
        }

        if (!options.SelfTest && !options.Preview)
        {
            if (!TryAcquireSingleInstance(waitForElevationHandoff: options.StartOnLaunch || options.CheckUpdates))
            {
                bool ordinaryLaunch = e.Args.Length == 0;
                RunningCopy? other = null;
                bool forwarded = ordinaryLaunch
                    ? SingleInstanceChannel.TryActivate(out other)
                    : SingleInstanceChannel.TrySend(CreateSecondaryLaunchMessage(options));
                if (other != null)
                {
                    System.Windows.MessageBox.Show(
                        AppLocalization.F("app.startup.otherCopy", other.Version, other.Path, AppUpdateService.GetCurrentVersion()),
                        "CarbonVPN", MessageBoxButton.OK, MessageBoxImage.Information);
                }
                if (!forwarded)
                {
                    SignalExistingInstance();
                }
                Shutdown(0);
                return;
            }

            StartShowWindowListener();
            StartSingleInstancePipeListener();
            try
            {
                ProtocolRegistrationService.EnsureDefaultRegistrations(Environment.ProcessPath);
            }
            catch
            {
                // Protocol handler registration is best-effort and must never block app launch.
            }
        }

        try
        {
            if (options.SelfTest)
            {
                if (options.Minimized || options.BenchCycles > 0 || options.HoldMs > 0)
                {
                    await RunSelfTestPerfBenchAsync(options);
                }
                else
                {
                    await RunSelfTestAsync(options);
                }
                return;
            }

            bool afterUpdate = !options.Preview && e.Args.Contains("--after-update", StringComparer.OrdinalIgnoreCase);
            bool afterRollback = !afterUpdate && !options.Preview && options.ParentPid > 0 &&
                e.Args.Contains("--after-rollback", StringComparer.OrdinalIgnoreCase);
            _reportUpdate = afterUpdate;
            if (afterUpdate)
                await VerifyPackageAsync();

            bool showImmediately = ShouldShowMainWindowImmediately(options);

            _controller = new VpnController
            {
                IsPreviewMode = options.Preview
            };
            if (afterUpdate)
            {
                if (options.ParentPid == 0 && e.Args.Contains("--parent-pid", StringComparer.OrdinalIgnoreCase))
                    throw new InvalidDataException(AppLocalization.T("update.profilesChanged"));
                try { await _controller.InitializeAfterUpdateAsync(options.ParentPid, _shutdownCts.Token); }
                catch (InvalidDataException) { SignalStartupFailure("Profiles"); throw; }
            }
            else if (afterRollback)
                await _controller.InitializeAfterRollbackAsync(options.ParentPid, _shutdownCts.Token);
            else await _controller.InitializeAsync(_shutdownCts.Token);

            bool automaticStart = IsAutomaticStart(options);
            if (automaticStart && !afterUpdate && !afterRollback && _controller.HasScheduledUpdate &&
                await TryInstallAtBootAsync(_controller, options.Minimized, _shutdownCts.Token)) return;

            Reports = new DiagnosticReports(_controller, ConfigStore.ResolveDefaultDataDirectory(), options.Preview);
            await Task.Run(Reports.Initialize);
            _windowLifecycle = new WindowLifecycleManager(
                _controller,
                Dispatcher,
                RequestStartCoreAsync,
                RequestInstallAppUpdateAsync,
                enableDeepSleep: !options.Preview,
                allowCloseExitsWindow: options.Preview,
                onPreviewWindowClosed: options.Preview
                    ? () => _ = ExitApplicationAsync(stopCore: false, exitCode: 0)
                    : null);

            if (!options.Preview)
            {
                _trayController = new TrayController(
                    _controller,
                    Dispatcher,
                    ShowMainWindow,
                    RequestStartCoreForTrayAsync,
                    ExitApplicationAsync)
                {
                    ShowHelp = () => _ = ShowSectionAsync(_shutdownCts.Token, help: true),
                    ShowProfiles = () => _ = ShowSectionAsync(_shutdownCts.Token, help: false)
                };
                if (automaticStart && !afterUpdate)
                    _ = RemindAtLogonAsync(_controller, _shutdownCts.Token);
            }

            // Cold launch with --minimized never creates MainWindow or any WebView2 process.
            if (showImmediately)
            {
                if (!string.IsNullOrWhiteSpace(options.DeepLinkUri))
                {
                    _windowLifecycle.HandleIncomingDeepLink(options.DeepLinkUri);
                }
                else
                {
                    _windowLifecycle.ShowWindow();
                }
            }

            if (afterUpdate)
            {
                var window = _windowLifecycle.ShowWindow() ?? throw new InvalidOperationException();
                try { await window.WaitForUiReadyAsync(TimeSpan.FromSeconds(30), _shutdownCts.Token); }
                catch { SignalStartupFailure("Ui"); throw; }
                if (_controller.GetSnapshot().Subscriptions.Any(p => p.StorageStatus is not (null or "recovered")))
                    throw new InvalidDataException(AppLocalization.T("sub.storage.invalid"));
            }

            if (options.CheckUpdates && !options.Preview && !options.StartOnLaunch)
            {
                // Recheck the public release in the elevated process. Never accept a file or URL via CLI.
                await _controller.CheckForUpdatesAsync(_shutdownCts.Token);
            }
            bool waitingAfterUpdate = false;
            if (options.StartOnLaunch && !options.Preview)
            {
                try
                {
                    if (!options.BypassForeignCheck)
                    {
                        if (afterUpdate)
                        {
                            // Offline is a valid, cancellable state. The local package,
                            // UI, settings and core configuration have passed their checks.
                            var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                            Task start = _controller.StartAtLogonAsync(_shutdownCts.Token, () => waiting.TrySetResult());
                            await Task.WhenAny(start, waiting.Task);
                            if (start.IsCompleted) await start;
                            else
                            {
                                waitingAfterUpdate = true;
                                ObserveFaultedTask(start);
                            }
                        }
                        else await _controller.StartAtLogonAsync(_shutdownCts.Token);
                        if (!waitingAfterUpdate && _controller.GetTrayState().LastError != null) SignalStartupFailure("Blocked");
                    }
                    else if (showImmediately)
                    {
                        var state = await RequestStartCoreAsync(bypassForeignCheck: options.BypassForeignCheck);
                        if (!state.CoreRunning) SignalStartupFailure("Blocked");
                    }
                    else
                    {
                        var trayState = await RequestStartCoreForTrayAsync(bypassForeignCheck: options.BypassForeignCheck);
                        if (!trayState.CoreRunning) SignalStartupFailure("Blocked");
                    }
                }
                catch (OperationCanceledException) when (_shutdownCts.IsCancellationRequested) { return; }
                catch (Exception ex)
                {
                    if (afterUpdate) throw;
                    if (!_shutdownCts.IsCancellationRequested && ex is not (UnauthorizedAccessException or OperationCanceledException) &&
                        _controller.GetSnapshot().Subscriptions.Any(s => s.Enabled && !s.NeedsSource && s.StorageStatus is null or "recovered"))
                        ObserveFaultedTask(_controller.RetryOfflineStartupAsync(_shutdownCts.Token));
                    SignalStartupFailure(ex is UnauthorizedAccessException ? "Access" : "Core");
                    _trayController?.ShowBalloon("CarbonVPN", MihomoConfigGenerator.SanitizeUiError(ex.Message), Forms.ToolTipIcon.Warning);
                }
            }

            if (afterUpdate)
            {
                if (options.StartOnLaunch && !waitingAfterUpdate && !_controller.GetSnapshot().CoreRunning)
                    throw new InvalidOperationException("Startup failed after update.");
                // Even a tray launch must pass the normal WebView and startup checks.
                if (automaticStart && _controller.ReturnToTrayAfterUpdate)
                    _windowLifecycle.HideWindowToTray();
                _controller.ResumeMaintenance();
                ReportStartup(1);
                try
                {
                    // Previous updaters can only observe the legacy event.
                    _updateReady = new EventWaitHandle(true, EventResetMode.ManualReset,
                        $@"Local\CarbonVPN.Ready.{Environment.ProcessId}");
                }
                catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
                {
                    // A legacy event collision must not abort a verified startup.
                }
                // A scheduled handoff returns before the original tray exists.
                // Claim this boot only after the new copy is accepted.
                if (automaticStart) _ = RemindAtLogonAsync(_controller, _shutdownCts.Token);
            }
            if (!options.StartOnLaunch && !options.Preview && !options.CheckUpdates)
                ObserveFaultedTask(_controller.PingAtStandaloneLaunchAsync(_shutdownCts.Token));
        }
        catch (Exception ex)
        {
            if (options.StartOnLaunch && !options.Preview && !options.SelfTest) SignalStartupFailure("App");
            if (e.Args.Contains("--after-update", StringComparer.OrdinalIgnoreCase))
            {
                SignalStartupFailure("App");
                await ExitApplicationAsync(stopCore: false, exitCode: 1);
                return;
            }
            System.Windows.MessageBox.Show(
                AppLocalization.F("app.startup.error", MihomoConfigGenerator.SanitizeUiError(ex.Message)),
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

    private Task VerifyPackageAsync() =>
        Task.Run(() => PackageIntegrity.Verify(AppContext.BaseDirectory, _shutdownCts.Token), _shutdownCts.Token);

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
        MainWindow? selfTestWindow = null;

        try
        {
            await VerifyPackageAsync();
            prewarmedEnvTask = PrewarmWebViewEnvironmentAsync(isPreviewOrSelfTest: true);
            _controller = new VpnController
            {
                IsSelfTestMode = true,
                IsPreviewMode = options.Preview
            };
            await _controller.InitializeAsync(_shutdownCts.Token);

            selfTestWindow = new MainWindow(_controller, RequestStartCoreAsync, RequestInstallAppUpdateAsync, prewarmedEnvTask)
            {
                AllowClose = true
            };
            selfTestWindow.PrepareForBackgroundTest();
            selfTestWindow.Show();

            await selfTestWindow.WaitForSelfTestReadyAsync(TimeSpan.FromSeconds(30));

            var snapshot = _controller.GetSnapshot();
            serverCount = snapshot.Servers.Count;
            countryCount = snapshot.Countries.Count;
            tunnelCount = snapshot.Tunnels.Count;
            coreRunning = snapshot.CoreRunning;
            isSelfTestMode = snapshot.IsSelfTestMode;
            ipcGetStateVerified = selfTestWindow.SelfTestGetStateVerified;
            uiReadyReceived = selfTestWindow.UiReadyReceived;
            windowFrame = selfTestWindow.GetFrameMode();

            if (!isSelfTestMode)
            {
                throw new InvalidOperationException("Controller is not in SelfTestMode.");
            }
            if (coreRunning)
            {
                throw new InvalidOperationException("SelfTestMode must never start live mihomo/TUN core.");
            }
            if (!ipcGetStateVerified || !uiReadyReceived)
            {
                throw new InvalidOperationException(
                    $"Self-test IPC verification failed (verified={ipcGetStateVerified}, servers={serverCount}, tunnels={tunnelCount}).");
            }

            screenshotBytes = await selfTestWindow.CaptureScreenshotAsync(screenshotPath);
            if (screenshotBytes <= 0)
            {
                throw new InvalidOperationException("Captured UI preview screenshot is empty.");
            }

            if (string.IsNullOrWhiteSpace(options.ScreenshotPath))
            {
                Task<long> Capture(string view) =>
                    selfTestWindow.CaptureScreenshotAsync(Path.Combine(artifactsDir, $"ui-preview-{view}.png"));
                if (snapshot.SimpleMode)
                {
                    await selfTestWindow.NavigateForCaptureAsync(
                        snapshot.FirstRun ? "[data-testid=welcome-settings]" : "[data-testid=simple-settings]",
                        "[data-testid=simple-back]");
                    await Capture("settings");
                    await selfTestWindow.NavigateForCaptureAsync("[data-testid=simple-back]", "[data-testid=simple-home]");
                    await Capture("dashboard");
                }
                else
                {
                    await Capture("dashboard");
                    foreach (string tab in new[] { "tunnels", "radar", "game", "vps", "settings" })
                    {
                        string button = $"aside nav button[data-nav={tab}]";
                        await selfTestWindow.NavigateForCaptureAsync(button, button + "[aria-current=page]");
                        await Capture(tab == "radar" ? "dispatcher" : tab);
                    }
                }
            }

            ok = true;
        }
        catch (Exception ex)
        {
            ObserveFaultedTask(prewarmedEnvTask);
            error = $"{ex.GetType().Name}: {MihomoConfigGenerator.SanitizeUiError(ex.Message)}";
            Console.Error.WriteLine($"[CarbonVPN SelfTest Error] {error}");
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

            if (selfTestWindow is not null)
            {
                selfTestWindow.AllowClose = true;
                selfTestWindow.Close();
            }

            CleanupResources();
            Shutdown(ok ? 0 : 1);
        }
    }

    // Isolated self-test performance/deep-sleep harness: strictly runs in IsSelfTestMode with a temp
    // CARBONVPN_DATA_DIR, never touches SingleInstanceMutex, TUN, Guard, Program Files, or dist.
    private async Task RunSelfTestPerfBenchAsync(CliOptions options)
    {
        var artifactsDir = ResolveArtifactsDirectory();
        var reportPath = options.ReportPath ?? Path.Combine(artifactsDir, "self-test-perf-report.json");

        bool ok = false;
        string? error = null;
        int windowCreateCount = 0;
        int deepSleepCount = 0;
        bool coldTrayZeroWindows = false;
        bool webViewExitedAfterDeepSleep = false;
        int? corePidBefore = null;
        int? corePidAfter = null;
        bool? mainConfirmedAtOpen = null;
        string? uiFailureStage = null;
        int serverCount = 0;
        List<double> reopenLatenciesMs = [];
        List<double> deepSleepReopenLatenciesMs = [];
        int startHandles = 0;
        int endHandles = 0;
        long startPrivateBytes = 0;
        long endPrivateBytes = 0;

        try
        {
            string dataDir = ConfigStore.ResolveDefaultDataDirectory();
            string? seedFile = !string.IsNullOrWhiteSpace(options.SeedFile) && File.Exists(options.SeedFile)
                ? options.SeedFile
                : null;

            if (options.StartIsolatedCore)
            {
                var store = new ConfigStore(dataDir);
                var cfg = store.Load();
                cfg.ConnectionMode = ConnectionModes.Tun;
                cfg.MixedPort = VpnController.GetFreeLoopbackPort(requireUdp: true);
                cfg.ApiPort = VpnController.GetFreeLoopbackPort(requireUdp: true);
                cfg.ProbePort = VpnController.GetFreeLoopbackPort(requireUdp: true);
                cfg.AutoPingEnabled = false;
                cfg.AutoUpdateSubscriptionEnabled = false;
                store.Save(cfg);
            }

            _controller = new VpnController(dataDir, runtimeDir: null, seedSubscriptionFile: seedFile)
            {
                IsSelfTestMode = true
            };
            await _controller.InitializeAsync(_shutdownCts.Token);
            serverCount = _controller.GetTrayQuickSelectData().Countries.Sum(c => c.ServerCount);

            if (options.StartIsolatedCore)
            {
                var started = await _controller.StartCoreForTrayAsync(bypassForeignCheck: true, _shutdownCts.Token);
                if (!started.CoreRunning)
                {
                    throw new InvalidOperationException("Isolated no-TUN self-test core failed to start.");
                }
                corePidBefore = _controller.CoreProcessId;
            }

            TimeSpan deepSleepDelay = options.DeepSleepMs > 0
                ? TimeSpan.FromMilliseconds(options.DeepSleepMs)
                : TimeSpan.FromMilliseconds(1500);

            _windowLifecycle = new WindowLifecycleManager(
                _controller,
                Dispatcher,
                RequestStartCoreAsync,
                RequestInstallAppUpdateAsync,
                preferencesDataDir: dataDir,
                enableDeepSleep: true,
                deepSleepDelay: deepSleepDelay)
            {
                OffscreenForTests = true
            };

            coldTrayZeroWindows = _windowLifecycle.CurrentWindow is null &&
                                  _windowLifecycle.WindowCreateCount == 0 &&
                                  _windowLifecycle.State == UiLifecycleState.DeepSleep;

            if (options.BenchCycles > 0)
            {
                using (Process self = Process.GetCurrentProcess())
                {
                    startHandles = self.HandleCount;
                    startPrivateBytes = self.PrivateMemorySize64;
                }

                // Warm up one open -> deep-sleep cycle so WebView2 runtime binaries/cache are warm.
                MainWindow? warm = _windowLifecycle.ShowWindow();
                if (warm is null) throw new InvalidOperationException("Failed to create warmup window.");
                await warm.WaitForUiReadyAsync(TimeSpan.FromSeconds(30), _shutdownCts.Token);
                mainConfirmedAtOpen = _controller.GetTrayState().MainConfirmed;
                if (options.BenchOpenMs > 0) await Task.Delay(options.BenchOpenMs, _shutdownCts.Token);
                int warmBrowserPid = warm.BrowserProcessId;
                _windowLifecycle.HideWindowToTray();
                await WaitForLifecycleStateAsync(_windowLifecycle, UiLifecycleState.DeepSleep, deepSleepDelay + TimeSpan.FromSeconds(10));
                webViewExitedAfterDeepSleep = await WindowLifecycleManager.WaitForWebViewProcessesExitAsync(
                    warmBrowserPid, TimeSpan.FromSeconds(15), _shutdownCts.Token);

                using (Process selfWarm = Process.GetCurrentProcess())
                {
                    startHandles = selfWarm.HandleCount;
                    startPrivateBytes = selfWarm.PrivateMemorySize64;
                }

                for (int cycle = 0; cycle < options.BenchCycles; cycle++)
                {
                    bool wakingFromDeepSleep = _windowLifecycle.State == UiLifecycleState.DeepSleep;
                    Stopwatch sw = Stopwatch.StartNew();
                    MainWindow? win = _windowLifecycle.ShowWindow();
                    if (win is null) throw new InvalidOperationException($"Failed to open window on cycle {cycle + 1}.");
                    await win.WaitForUiReadyAsync(TimeSpan.FromSeconds(30), _shutdownCts.Token);
                    sw.Stop();
                    double elapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 2);
                    reopenLatenciesMs.Add(elapsedMs);
                    if (wakingFromDeepSleep)
                    {
                        deepSleepReopenLatenciesMs.Add(elapsedMs);
                    }

                    _windowLifecycle.HideWindowToTray();
                    // Exercise both fast-sleep and full deep-sleep cycles across the 100-cycle run.
                    bool triggerDeepSleep = ((cycle + 1) % 5 == 0) || (cycle == options.BenchCycles - 1);
                    if (triggerDeepSleep)
                    {
                        int browserPid = win.BrowserProcessId;
                        await WaitForLifecycleStateAsync(_windowLifecycle, UiLifecycleState.DeepSleep, deepSleepDelay + TimeSpan.FromSeconds(10));
                        bool exited = await WindowLifecycleManager.WaitForWebViewProcessesExitAsync(
                            browserPid, TimeSpan.FromSeconds(15), _shutdownCts.Token);
                        if (!exited)
                        {
                            throw new TimeoutException($"Owned WebView2 browser process {browserPid} did not exit after deep sleep on cycle {cycle + 1}.");
                        }
                        webViewExitedAfterDeepSleep = true;
                    }
                    else
                    {
                        await Task.Delay(50, _shutdownCts.Token);
                    }
                }

                using (Process selfEnd = Process.GetCurrentProcess())
                {
                    endHandles = selfEnd.HandleCount;
                    endPrivateBytes = selfEnd.PrivateMemorySize64;
                }
            }

            if (options.HoldMs > 0)
            {
                await Task.Delay(options.HoldMs, _shutdownCts.Token);
            }

            windowCreateCount = _windowLifecycle.WindowCreateCount;
            deepSleepCount = _windowLifecycle.DeepSleepCount;
            corePidAfter = _controller.CoreProcessId;

            if (options.StartIsolatedCore && (corePidBefore is null || corePidBefore != corePidAfter))
            {
                throw new InvalidOperationException($"Isolated core PID changed during UI sleep benchmark ({corePidBefore} -> {corePidAfter}).");
            }

            ok = true;
        }
        catch (Exception ex)
        {
            error = $"{ex.GetType().Name}: {MihomoConfigGenerator.SanitizeUiError(ex.Message)}";
            uiFailureStage = _windowLifecycle?.CurrentWindow?.UiFailureStage;
            Console.Error.WriteLine($"[CarbonVPN SelfTest PerfBench Error] {error}");
        }
        finally
        {
            try
            {
                if (_controller is not null && options.StartIsolatedCore)
                {
                    using var stopCts = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                    await _controller.StopCoreForTrayAsync(stopCts.Token);
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[CarbonVPN SelfTest PerfBench] Isolated core stop failed ({ex.GetType().Name})");
            }

            try
            {
                var reportDir = Path.GetDirectoryName(reportPath);
                if (!string.IsNullOrWhiteSpace(reportDir))
                {
                    Directory.CreateDirectory(reportDir);
                }

                double[] sorted = [.. reopenLatenciesMs.OrderBy(x => x)];
                double? p50 = ComputePercentile(sorted, 50);
                double? p95 = ComputePercentile(sorted, 95);
                double? max = sorted.Length > 0 ? sorted[^1] : null;
                double[] deepSorted = [.. deepSleepReopenLatenciesMs.OrderBy(x => x)];
                double? deepP50 = ComputePercentile(deepSorted, 50);
                double? deepP95 = ComputePercentile(deepSorted, 95);
                double? deepMax = deepSorted.Length > 0 ? deepSorted[^1] : null;

                var reportJson = JsonSerializer.Serialize(new
                {
                    ok,
                    timestampUtc = DateTimeOffset.UtcNow,
                    coldTrayZeroWindows,
                    webViewExitedAfterDeepSleep,
                    mainConfirmedAtOpen,
                    windowCreateCount,
                    deepSleepCount,
                    serverCount,
                    corePidBefore,
                    corePidAfter,
                    cycles = options.BenchCycles,
                    completedCycles = reopenLatenciesMs.Count,
                    uiFailureStage,
                    reopenP50Ms = p50,
                    reopenP95Ms = p95,
                    reopenMaxMs = max,
                    deepSleepReopenCount = deepSorted.Length,
                    deepSleepReopenP50Ms = deepP50,
                    deepSleepReopenP95Ms = deepP95,
                    deepSleepReopenMaxMs = deepMax,
                    reopenLatenciesMs,
                    startHandles,
                    endHandles,
                    handleDelta = endHandles - startHandles,
                    startPrivateMiB = Math.Round(startPrivateBytes / 1048576.0, 2),
                    endPrivateMiB = Math.Round(endPrivateBytes / 1048576.0, 2),
                    snapshotBuildCount = _controller?.SnapshotBuildCount ?? 0,
                    radarWakeCount = _controller?.RadarBackgroundLoopWakeCount ?? 0,
                    error
                }, new JsonSerializerOptions { WriteIndented = true });

                await File.WriteAllTextAsync(reportPath, reportJson, new UTF8Encoding(false));
            }
            catch (Exception reportEx)
            {
                Console.Error.WriteLine($"[CarbonVPN SelfTest PerfBench Report Error] {reportEx.GetType().Name}");
            }

            CleanupResources();
            Shutdown(ok ? 0 : 1);
        }
    }

    private static async Task WaitForLifecycleStateAsync(WindowLifecycleManager lifecycle, UiLifecycleState expected, TimeSpan timeout)
    {
        if (lifecycle.State == expected)
        {
            return;
        }

        TaskCompletionSource<bool> tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        void Handler(UiLifecycleState state)
        {
            if (state == expected)
            {
                tcs.TrySetResult(true);
            }
        }

        lifecycle.LifecycleStateChanged += Handler;
        try
        {
            if (lifecycle.State == expected)
            {
                return;
            }

            await tcs.Task.WaitAsync(timeout);
        }
        finally
        {
            lifecycle.LifecycleStateChanged -= Handler;
        }
    }

    private static double? ComputePercentile(double[] sorted, double percentile)
    {
        if (sorted.Length == 0) return null;
        if (sorted.Length == 1) return sorted[0];
        double rank = (percentile / 100.0) * (sorted.Length - 1);
        int low = (int)Math.Floor(rank);
        int high = (int)Math.Ceiling(rank);
        if (low == high) return sorted[low];
        return Math.Round(sorted[low] + (rank - low) * (sorted[high] - sorted[low]), 2);
    }

    private async Task<AppStateSnapshot> RequestStartCoreAsync(bool bypassForeignCheck)
    {
        if (_controller is null)
        {
            throw new InvalidOperationException("Controller is not initialized.");
        }

        // Core TUN elevation is handled by the CarbonVPN Windows Service (or portable core helper),
        // keeping WPF + WebView2 strictly unprivileged without UAC relaunches.
        return await _controller.StartCoreAsync(bypassForeignCheck, _shutdownCts.Token);
    }

    private async Task<TrayState> RequestStartCoreForTrayAsync(bool bypassForeignCheck)
    {
        if (_controller is null)
        {
            throw new InvalidOperationException("Controller is not initialized.");
        }

        return await _controller.StartCoreForTrayAsync(bypassForeignCheck, _shutdownCts.Token);
    }

    private async Task<bool> TryInstallAtBootAsync(VpnController controller, bool minimized, CancellationToken ct)
    {
        try
        {
            long boot = await Task.Run(WindowsStart.QuietBoot, ct).WaitAsync(TimeSpan.FromSeconds(3), ct);
            if (boot == 0 || controller.GetSnapshot().ForeignVpn.HasConflict)
            {
                controller.RetryAppInstall(AppLocalization.T("update.postponed"));
                return false;
            }
            return (await InstallAppUpdateAsync(boot, returnToTray: minimized)).AppUpdate.Status == "installing";
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch (Exception)
        {
            // An uncertain start, unavailable cache or denied prompt must not
            // suppress the original request to connect with this version.
            if (controller.HasScheduledUpdate) controller.RetryAppInstall(AppLocalization.T("update.postponed"));
            return false;
        }
    }

    private Task<AppStateSnapshot> RequestInstallAppUpdateAsync(UpdatePackage selected) => InstallAppUpdateAsync(null, selected);

    private async Task<AppStateSnapshot> InstallAppUpdateAsync(long? startup, UpdatePackage? selected = null,
        bool returnToTray = false)
    {
        if (_controller is null)
        {
            throw new InvalidOperationException("Controller is not initialized.");
        }

        if (_controller.GetSnapshot().Subscriptions.Any(p => p.StorageStatus is not (null or "recovered")))
            return _controller.RetryAppInstall(AppLocalization.T("sub.storage.invalid"));
        // Preserve a known-good rollback source, including the original UI,
        // service and core. Never schedule a replacement over a torn copy.
        await VerifyPackageAsync();
        PreparedAppUpdate? prepared = await _controller.PrepareAppUpdateAsync(_shutdownCts.Token, startup, selected);
        if (prepared is null)
        {
            return _controller.GetSnapshot();
        }

        bool handedOff = false;
        try
        {
            await _controller.CaptureUpdateProfilesAsync(prepared, _shutdownCts.Token, returnToTray);
            using Process updaterProc = AppUpdateService.StartPreparedUpdate(prepared);
            if (prepared.RequiresElevation)
            {
                // Keep VPN/TUN alive while the elevated trusted stager re-verifies the selected signed release
                // and copies the verified asset into an Admins/SYSTEM-only staging directory.
                await updaterProc.WaitForExitAsync(_shutdownCts.Token);
                try
                {
                    if (!string.IsNullOrWhiteSpace(prepared.WorkingDirectory) && Directory.Exists(prepared.WorkingDirectory))
                    {
                        Directory.Delete(prepared.WorkingDirectory, recursive: true);
                    }
                }
                catch
                {
                    // Best-effort cleanup of unprivileged download cache.
                }

                if (updaterProc.ExitCode != 0)
                {
                    return _controller.RetryAppInstall(
                        AppLocalization.F("update.elevatedStageFailed", updaterProc.ExitCode));
                }
            }
            handedOff = true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            try
            {
                if (prepared.RequiresElevation && Directory.Exists(prepared.WorkingDirectory))
                {
                    Directory.Delete(prepared.WorkingDirectory, recursive: true);
                }
            }
            catch
            {
                // Best-effort cleanup on UAC cancel.
            }
            return _controller.RetryAppInstall(AppLocalization.T("app.update.uacCancelled"));
        }
        catch (Exception ex)
        {
            return _controller.RetryAppInstall(AppLocalization.F("app.update.launchFailed", MihomoConfigGenerator.SanitizeUiError(ex.Message)));
        }
        finally
        {
            if (!handedOff) _controller.DiscardUpdateProfiles(prepared);
        }

        var snapshot = _controller.GetSnapshot();
        _ = Dispatcher.BeginInvoke(() => _ = ExitApplicationAsync(stopCore: true, exitCode: 0));
        return snapshot;
    }

    private async Task RemindAtLogonAsync(VpnController controller, CancellationToken ct)
    {
        try
        {
            var text = await Task.Run(() => controller.GetExpiryReminder(WindowsStart.LastBoot()), ct);
            if (!ct.IsCancellationRequested && text != null)
                _trayController?.ShowExpiryReminder(text, () => _ = ShowSectionAsync(ct, help: false));
        }
        catch (Exception ex) when (ex is System.Diagnostics.Eventing.Reader.EventLogException or
            IOException or UnauthorizedAccessException or System.Security.SecurityException or
            TimeoutException or OperationCanceledException or ObjectDisposedException)
        {
            // No reliable boot marker, no duplicate notification. The date remains visible in Profiles.
        }
    }

    private async Task ShowSectionAsync(CancellationToken ct, bool help)
    {
        try
        {
            if (ct.IsCancellationRequested || _windowLifecycle?.ShowWindow() is not { } window) return;
            await window.WaitForUiReadyAsync(TimeSpan.FromSeconds(30), ct);
            if (help) window.ShowHelp(); else window.ShowProfiles();
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or InvalidOperationException) { }
    }

    private void ShowMainWindow()
    {
        _windowLifecycle?.ShowWindow();
    }

    private Task ExitApplicationAsync() => ExitApplicationAsync(stopCore: true, exitCode: 0);

    private async Task ExitApplicationAsync(bool stopCore = true, int exitCode = 0)
    {
        if (_isExiting)
        {
            return;
        }

        _isExiting = true;
        try { _shutdownCts.Cancel(); } catch { }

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
            _windowLifecycle?.ShutdownWindow();
            if (Reports is { } reports)
            {
                try { await reports.CloseAsync().WaitAsync(TimeSpan.FromSeconds(3)); }
                catch (Exception) { /* Shutdown must complete even on a failed disk. */ }
                Reports = null;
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

    // Let the updater roll back promptly even if a failed launch leaves the tray
    // running. Only fixed failure categories cross the integrity boundary.
    private void ReportStartup(byte result)
    {
        if (!_reportUpdate || Interlocked.CompareExchange(ref _startupResult, result, 0) != 0) return;
        ObserveFaultedTask(ServeStartupResultAsync(result, _shutdownCts.Token));
    }

    internal static async Task ServeStartupResultAsync(byte result, CancellationToken shutdown)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(shutdown);
        limit.CancelAfter(TimeSpan.FromSeconds(100));
        try
        {
            while (!limit.IsCancellationRequested)
            {
                using var server = new NamedPipeServerStream($"CarbonVPN.Ready.{Environment.ProcessId}",
                    PipeDirection.Out, 2, PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.CurrentUserOnly);
                await server.WaitForConnectionAsync(limit.Token).ConfigureAwait(false);
                try { await server.WriteAsync(new byte[] { result }, limit.Token).ConfigureAwait(false); }
                catch (IOException) { }
                await Task.Delay(100, limit.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (limit.IsCancellationRequested) { }
    }

    private void SignalStartupFailure(string category)
    {
        ReportStartup(category switch { "Ui" => 2, "Profiles" => 3, "Blocked" => 4, "Access" => 5, "Core" => 6, _ => 7 });
        try
        {
            _startupFailure ??= new EventWaitHandle(true, EventResetMode.ManualReset,
                $@"Local\CarbonVPN.StartFailed.{Environment.ProcessId}.{category}");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or WaitHandleCannotBeOpenedException)
        {
            // The updater still has its normal readiness timeout.
        }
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

    private void StartSingleInstancePipeListener()
    {
        _ = SingleInstanceChannel.StartServerAsync(message =>
        {
            Dispatcher.BeginInvoke(() =>
            {
                if (string.Equals(message.Action, "deepLink", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(message.Uri))
                {
                    _windowLifecycle?.HandleIncomingDeepLink(message.Uri);
                }
                else
                {
                    ShowMainWindow();
                }
            });
        }, _shutdownCts.Token);
    }

    private void CleanupResources()
    {
        SessionEnding -= OnSessionEnding;
        AppDomain.CurrentDomain.ProcessExit -= OnProcessExit;
        AppDomain.CurrentDomain.UnhandledException -= OnDomainUnhandledException;

        if (!_shutdownCts.IsCancellationRequested)
        {
            _shutdownCts.Cancel();
        }

        _windowLifecycle?.Dispose();
        _windowLifecycle = null;

        _trayController?.Dispose();
        _trayController = null;

        _controller?.RestoreSystemProxySyncBestEffort();
        _controller?.Dispose();
        _controller = null;

        _showWindowEvent?.Dispose();
        _showWindowEvent = null;
        _updateReady?.Dispose();
        _startupFailure?.Dispose();
        _startupFailure = null;

        ReleaseSingleInstanceMutex();

        _shutdownCts.Dispose();
    }

    private void OnSessionEnding(object sender, SessionEndingCancelEventArgs e)
    {
        _controller?.RestoreSystemProxySyncBestEffort();
    }

    private void OnProcessExit(object? sender, EventArgs e)
    {
        _controller?.RestoreSystemProxySyncBestEffort();
    }

    private void OnDomainUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        Reports?.Record(ReportKind.Crash, error: e.ExceptionObject as Exception);
        _controller?.RestoreSystemProxySyncBestEffort();
    }

    private void OnDispatcherUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        if (e.Exception is OperationCanceledException)
        {
            e.Handled = true;
            return;
        }

        e.Handled = true;
        Reports?.Record(ReportKind.DispatcherFault, ReportArea.Window, e.Exception);
        _trayController?.ShowBalloon("CarbonVPN", MihomoConfigGenerator.SanitizeUiError(e.Exception.Message), Forms.ToolTipIcon.Error);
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

    internal static Task<CoreWebView2Environment> PrewarmWebViewEnvironmentAsync(bool isPreviewOrSelfTest)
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

    internal static bool IsAutomaticStart(CliOptions options) =>
        options.StartOnLaunch && !options.BypassForeignCheck && !options.Preview && !options.SelfTest &&
        !options.CheckUpdates && !options.ApplyUpdate && !options.SetAutostartTask && options.DeepLinkUri == null;

    internal static bool ShouldShowMainWindowImmediately(CliOptions options) =>
        !options.Minimized || options.Preview || !string.IsNullOrWhiteSpace(options.DeepLinkUri);

    internal static SingleInstanceMessage CreateSecondaryLaunchMessage(CliOptions options) =>
        !string.IsNullOrWhiteSpace(options.DeepLinkUri)
            ? new SingleInstanceMessage("deepLink", options.DeepLinkUri)
            : new SingleInstanceMessage("activate");

    internal static CliOptions ParseArgs(string[] args)
    {
        bool minimized = false;
        bool selfTest = false;
        bool preview = false;
        bool startOnLaunch = false;
        bool bypassForeignCheck = false;
        bool checkUpdates = false;
        bool applyUpdate = false;
        bool setAutostartTask = false;
        int parentPid = 0;
        string? stagedUpdateFile = null;
        string? stagedSha256 = null;
        int? proxyPort = null;
        string? screenshotPath = null;
        string? reportPath = null;
        string? deepLinkUri = null;
        int benchCycles = 0;
        int benchOpenMs = 0;
        int holdMs = 0;
        int deepSleepMs = 0;
        string? seedFile = null;
        bool startIsolatedCore = false;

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
            else if (string.Equals(arg, "--apply-update", StringComparison.OrdinalIgnoreCase))
            {
                applyUpdate = true;
            }
            else if (string.Equals(arg, "--set-autostart-task", StringComparison.OrdinalIgnoreCase))
            {
                setAutostartTask = true;
            }
            else if (string.Equals(arg, "--parent-pid", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                if (int.TryParse(args[++i], out int parsedPid) && parsedPid > 0)
                {
                    parentPid = parsedPid;
                }
            }
            else if (string.Equals(arg, "--staged-file", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                stagedUpdateFile = args[++i].Trim('"');
            }
            else if (string.Equals(arg, "--staged-sha256", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                stagedSha256 = args[++i];
            }
            else if (string.Equals(arg, "--proxy-port", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                if (int.TryParse(args[++i], out int parsedProxy) && parsedProxy is > 0 and <= 65535)
                {
                    proxyPort = parsedProxy;
                }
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
            else if (arg.StartsWith("--import-uri=", StringComparison.OrdinalIgnoreCase))
            {
                deepLinkUri = arg["--import-uri=".Length..].Trim().Trim('"');
            }
            else if (string.Equals(arg, "--import-uri", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                deepLinkUri = args[++i].Trim().Trim('"');
            }
            else if (arg.StartsWith("--uri=", StringComparison.OrdinalIgnoreCase))
            {
                deepLinkUri = arg["--uri=".Length..].Trim().Trim('"');
            }
            else if (string.Equals(arg, "--uri", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                deepLinkUri = args[++i].Trim().Trim('"');
            }
            else if (string.Equals(arg, "--bench-cycles", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                if (int.TryParse(args[++i], out int parsedCycles) && parsedCycles is > 0 and <= 500)
                {
                    benchCycles = parsedCycles;
                }
            }
            else if (string.Equals(arg, "--bench-open-ms", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                if (int.TryParse(args[++i], out int open) && open is > 0 and <= 600_000) benchOpenMs = open;
            }
            else if (string.Equals(arg, "--hold-ms", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                if (int.TryParse(args[++i], out int parsedHold) && parsedHold is > 0 and <= 600_000)
                {
                    holdMs = parsedHold;
                }
            }
            else if (string.Equals(arg, "--deep-sleep-ms", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                if (int.TryParse(args[++i], out int parsedDeepSleep) && parsedDeepSleep is > 0 and <= 600_000)
                {
                    deepSleepMs = parsedDeepSleep;
                }
            }
            else if (string.Equals(arg, "--seed-file", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                seedFile = args[++i].Trim('"');
            }
            else if (string.Equals(arg, "--start-isolated-core", StringComparison.OrdinalIgnoreCase))
            {
                startIsolatedCore = true;
            }
            else if (deepLinkUri is null && DeepLinkParser.IsDeepLink(arg.Trim().Trim('"')))
            {
                deepLinkUri = arg.Trim().Trim('"');
            }
        }

        return new CliOptions(
            minimized,
            selfTest,
            preview,
            startOnLaunch,
            bypassForeignCheck,
            checkUpdates,
            applyUpdate,
            setAutostartTask,
            parentPid,
            stagedUpdateFile,
            proxyPort,
            screenshotPath,
            reportPath,
            deepLinkUri,
            benchCycles,
            holdMs,
            deepSleepMs,
            seedFile,
            startIsolatedCore,
            benchOpenMs,
            stagedSha256);
    }
}
