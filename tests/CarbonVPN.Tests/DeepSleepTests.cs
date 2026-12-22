using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using CarbonVPN.App;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using ZXing;
using ZXing.Common;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class DeepSleepTests
{
    private const string SampleSeedYaml = """
        proxies:
          - name: "🇩🇪 Germany Frankfurt"
            type: vless
            server: 198.51.100.10
            port: 443
            uuid: 11111111-1111-1111-1111-111111111111
            tls: true
            network: tcp
          - name: "🇳🇱 Netherlands Amsterdam"
            type: vless
            server: 198.51.100.11
            port: 443
            uuid: 22222222-2222-2222-2222-222222222222
            tls: true
            network: tcp
        proxy-groups:
          - name: PROXY
            type: select
            proxies:
              - "🇩🇪 Germany Frankfurt"
              - "🇳🇱 Netherlands Amsterdam"
        rules:
          - MATCH,PROXY
        """;

    [Fact]
    public async Task WindowLifecycleManager_ColdTrayStart_CreatesZeroWindowsAndStartsInDeepSleep()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("cold-tray");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        try
        {
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
                {
                    IsPreviewMode = true
                };
                await controller.InitializeAsync();

                using WindowLifecycleManager lifecycle = new(
                    controller,
                    dispatcher,
                    bypass => controller.StartCoreAsync(bypass),
                    _ => Task.FromResult(controller.GetSnapshot()),
                    preferencesDataDir: tempDir,
                    enableDeepSleep: true,
                    deepSleepDelay: TimeSpan.FromMilliseconds(120))
                {
                    SkipWebViewInitForTests = true,
                    OffscreenForTests = true
                };

                // Cold start in tray: zero MainWindow instances, zero WebView2 processes, UI streaming off.
                Assert.Equal(UiLifecycleState.DeepSleep, lifecycle.State);
                Assert.Null(lifecycle.CurrentWindow);
                Assert.Equal(0, lifecycle.WindowCreateCount);
                Assert.Equal(0, lifecycle.LastKnownBrowserProcessId);
                Assert.False(controller.IsUiStreamingActive);

                // First explicit open creates the window on demand.
                MainWindow? win = lifecycle.ShowWindow();
                Assert.NotNull(win);
                Assert.Equal(1, lifecycle.WindowCreateCount);
                Assert.Equal(UiLifecycleState.Active, lifecycle.State);
                Assert.True(controller.IsUiStreamingActive);

                // Hide while the loading bar is still moving. A detached infinite
                // clock must not continue scheduling frames with no window left.
                await Task.Delay(150);
                lifecycle.HideWindowToTray();
                await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(5));
                await Task.Delay(1000); // Last one-shot splash effect finishes at 770 ms.
                int renders = 0;
                void Posted(object? sender, DispatcherHookEventArgs e)
                {
                    if (e.Operation.Priority == DispatcherPriority.Render) Interlocked.Increment(ref renders);
                }
                dispatcher.Hooks.OperationPosted += Posted;
                try { await Task.Delay(500); }
                finally { dispatcher.Hooks.OperationPosted -= Posted; }
                Assert.True(renders <= 5, $"Background rendering after deep sleep: {renders} frames in 500 ms.");
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task WindowLifecycleManager_FastSleepToDeepSleep_PreservesCoreSessionTabDraftAndPlacement()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.En);
        string mihomoExe = TestPaths.ResolveMihomoExe();
        Assert.True(File.Exists(mihomoExe), $"Expected mihomo.exe at '{mihomoExe}'.");

        string tempDir = CreateTempDir("deep-sleep-preserve");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        ConfigStore store = new(tempDir, detectSystemLanguage: () => AppLanguages.En);
        AppConfig cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.AutoPingEnabled = false;
        cfg.AutoUpdateSubscriptionEnabled = false;
        store.Save(cfg);

        try
        {
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
                {
                    IsSelfTestMode = true
                };
                await controller.InitializeAsync();
                AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
                Assert.True(started.CoreRunning);
                int corePidBefore = Assert.IsType<int>(controller.CoreProcessId);

                List<UiLifecycleState> transitions = [];

                using WindowLifecycleManager lifecycle = new(
                    controller,
                    dispatcher,
                    bypass => controller.StartCoreAsync(bypass),
                    _ => Task.FromResult(controller.GetSnapshot()),
                    preferencesDataDir: tempDir,
                    enableDeepSleep: true,
                    deepSleepDelay: TimeSpan.FromMilliseconds(120))
                {
                    SkipWebViewInitForTests = true,
                    OffscreenForTests = true
                };
                lifecycle.LifecycleStateChanged += s => transitions.Add(s);

                try
                {
                    // Open window #1 and populate UI session state (tab, sub-tab, category, unfinished tunnel draft).
                    MainWindow? win1 = lifecycle.ShowWindow();
                    Assert.NotNull(win1);
                    Assert.Equal(UiLifecycleState.Active, lifecycle.State);

                    var syncRes = await win1!.HandleIpcMessageAsync("""
                        {
                          "id": "s1",
                          "action": "syncUiSessionState",
                          "payload": {
                            "activeTab": "tunnels",
                            "monitorTab": "dns",
                            "settingsCategory": 3,
                            "dashboardSearch": "berlin",
                            "dashboardLimit": 120,
                            "dashboardScrollTop": 240,
                            "tunnelDraft": {
                              "mode": "create",
                              "initialRule": null,
                              "name": "Work Draft",
                              "icon": "globe",
                              "enabled": true,
                              "alwaysOn": true,
                              "killSwitch": false,
                              "routeMode": "CountryAuto",
                              "targetKey": "DE",
                              "processes": ["code.exe"],
                              "domains": ["work.example.org"],
                              "targetTab": "domains",
                              "manualExe": "",
                              "domainInput": "extra.example.org",
                              "serverSearch": "",
                              "appSearch": ""
                            },
                            "hasActiveModalBlocker": false
                          }
                        }
                        """);
                    Assert.True(syncRes.Ok);

                    // Save explicit placement in session state to verify restore across deep sleep.
                    lifecycle.SessionState.WindowPlacement = new WindowPlacementPreferences(140, 90, 1180, 740, Maximized: false);

                    // Hide to tray -> immediately enters FastSleep while keeping MainWindow alive.
                    lifecycle.HideWindowToTray();
                    Assert.Equal(UiLifecycleState.FastSleep, lifecycle.State);
                    Assert.NotNull(lifecycle.CurrentWindow);
                    Assert.False(controller.IsUiStreamingActive);

                    // Wait for deep sleep timer -> MainWindow disposed, state transitions to DeepSleep.
                    await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(5));
                    Assert.Null(lifecycle.CurrentWindow);
                    Assert.Equal(1, lifecycle.DeepSleepCount);
                    Assert.False(controller.IsUiStreamingActive);

                    // Active core session MUST remain completely untouched (same PID, no reconnect).
                    Assert.True(controller.GetSnapshot().CoreRunning);
                    Assert.Equal(corePidBefore, controller.CoreProcessId);

                    // Wake from DeepSleep -> new MainWindow created, session & draft preserved.
                    MainWindow? win2 = lifecycle.ShowWindow();
                    Assert.NotNull(win2);
                    Assert.NotSame(win1, win2);
                    Assert.Equal(2, lifecycle.WindowCreateCount);
                    Assert.Equal(UiLifecycleState.Active, lifecycle.State);

                    var sessionRes = await win2!.HandleIpcMessageAsync("""{"id":"s2","action":"getUiSessionState","payload":{}}""");
                    Assert.True(sessionRes.Ok);
                    string json = JsonSerializer.Serialize(sessionRes.Data);
                    Assert.Contains("\"activeTab\":\"tunnels\"", json, StringComparison.Ordinal);
                    Assert.Contains("\"monitorTab\":\"dns\"", json, StringComparison.Ordinal);
                    Assert.Contains("\"settingsCategory\":3", json, StringComparison.Ordinal);
                    Assert.Contains("\"name\":\"Work Draft\"", json, StringComparison.Ordinal);
                    Assert.Contains("\"domainInput\":\"extra.example.org\"", json, StringComparison.Ordinal);

                    // Core session still identical after waking up.
                    Assert.True(controller.GetSnapshot().CoreRunning);
                    Assert.Equal(corePidBefore, controller.CoreProcessId);
                    Assert.Equal([UiLifecycleState.Active, UiLifecycleState.FastSleep, UiLifecycleState.DeepSleep, UiLifecycleState.Active], transitions);
                }
                finally
                {
                    lifecycle.ShutdownWindow();
                    await controller.StopCoreAsync();
                }
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task WindowLifecycleManager_ActiveModalBlocker_DefersDeepSleepUntilCleared()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("deep-sleep-defer");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        try
        {
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
                {
                    IsPreviewMode = true
                };
                await controller.InitializeAsync();

                using WindowLifecycleManager lifecycle = new(
                    controller,
                    dispatcher,
                    bypass => controller.StartCoreAsync(bypass),
                    _ => Task.FromResult(controller.GetSnapshot()),
                    preferencesDataDir: tempDir,
                    enableDeepSleep: true,
                    deepSleepDelay: TimeSpan.FromMilliseconds(100))
                {
                    SkipWebViewInitForTests = true,
                    OffscreenForTests = true
                };

                MainWindow? win = lifecycle.ShowWindow();
                Assert.NotNull(win);

                // Secret/transient dialog open (e.g. SourceDialog / WebDAV credentials form).
                var blockRes = await win!.HandleIpcMessageAsync("""
                    {"id":"b1","action":"syncUiSessionState","payload":{"hasActiveModalBlocker":true}}
                    """);
                Assert.True(blockRes.Ok);

                lifecycle.HideWindowToTray();
                Assert.Equal(UiLifecycleState.FastSleep, lifecycle.State);

                // Wait well past deepSleepDelay -> must defer deep sleep instead of dropping the modal.
                await Task.Delay(320);
                Assert.Equal(UiLifecycleState.FastSleep, lifecycle.State);
                Assert.True(lifecycle.IsDeepSleepDeferred);
                Assert.NotNull(lifecycle.CurrentWindow);
                Assert.Equal(0, lifecycle.DeepSleepCount);

                // Clearing the blocker while still hidden allows deferred deep sleep to complete.
                var unblockRes = await win.HandleIpcMessageAsync("""
                    {"id":"b2","action":"syncUiSessionState","payload":{"hasActiveModalBlocker":false}}
                    """);
                Assert.True(unblockRes.Ok);

                await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(5));
                Assert.Null(lifecycle.CurrentWindow);
                Assert.Equal(1, lifecycle.DeepSleepCount);
                Assert.False(lifecycle.IsDeepSleepDeferred);
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task WindowLifecycleManager_DeepLinkAndQrImport_WorkWhileWindowIsClosedInDeepSleep()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.En);
        string tempDir = CreateTempDir("deep-sleep-import");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        try
        {
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
                {
                    IsPreviewMode = true
                };
                await controller.InitializeAsync();

                using WindowLifecycleManager lifecycle = new(
                    controller,
                    dispatcher,
                    bypass => controller.StartCoreAsync(bypass),
                    _ => Task.FromResult(controller.GetSnapshot()),
                    preferencesDataDir: tempDir,
                    enableDeepSleep: true,
                    deepSleepDelay: TimeSpan.FromMilliseconds(80))
                {
                    SkipWebViewInitForTests = true,
                    OffscreenForTests = true
                };

                // 1. Deep link arrives during cold tray (CurrentWindow == null).
                Assert.Null(lifecycle.CurrentWindow);
                lifecycle.HandleIncomingDeepLink("carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub1&name=SubOne");

                Assert.NotNull(lifecycle.CurrentWindow);
                Assert.Equal(1, lifecycle.WindowCreateCount);

                var pending1 = await lifecycle.CurrentWindow!.HandleIpcMessageAsync("""{"id":"d1","action":"getPendingDeepLink","payload":{}}""");
                Assert.True(pending1.Ok);
                string pending1Json = JsonSerializer.Serialize(pending1.Data);
                Assert.Contains("example.com", pending1Json, StringComparison.Ordinal);
                Assert.Contains("SubOne", pending1Json, StringComparison.Ordinal);

                // Return to DeepSleep (window destroyed).
                lifecycle.HideWindowToTray();
                await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(5));
                Assert.Null(lifecycle.CurrentWindow);

                // 2. QR image decoded & staged while window is closed in DeepSleep -> wakes window with ImportPreview.
                (byte[] bgraPixels, int width, int height) = RenderQrBgra32("carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fqr-sub&name=QrSub");
                lifecycle.HandleIncomingQrPixels(bgraPixels, width, height);

                Assert.NotNull(lifecycle.CurrentWindow);
                Assert.Equal(2, lifecycle.WindowCreateCount);

                var pending2 = await lifecycle.CurrentWindow!.HandleIpcMessageAsync("""{"id":"q1","action":"getPendingDeepLink","payload":{}}""");
                Assert.True(pending2.Ok);
                using JsonDocument doc = JsonDocument.Parse(JsonSerializer.Serialize(pending2.Data));
                JsonElement previewEl = doc.RootElement.GetProperty("preview");
                Assert.Equal(JsonValueKind.Object, previewEl.ValueKind);
                string token = previewEl.GetProperty("Token").GetString()!;
                Assert.Equal("QrSub", previewEl.GetProperty("SuggestedTitle").GetString());
                Assert.Equal("https://example.com/qr-sub", lifecycle.ImportSession.ResolveImportToken(token));
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public void UiSessionState_ClampPlacement_AndUiPreferencesStore_HandleOffscreenAndInvalidValuesSafely()
    {
        System.Windows.Size defaultSize = new(1220, 780);
        Rect virtualScreen = new(0, 0, 1920, 1080);
        Rect workArea = new(0, 0, 1920, 1040);

        // Valid on-screen placement stays unchanged.
        var normal = new WindowPlacementPreferences(120, 80, 1220, 780, Maximized: false);
        Assert.Equal(normal, UiSessionState.ClampPlacement(normal, virtualScreen, workArea, 980, 640, defaultSize));

        // Unplugged secondary monitor (completely off-screen) recenters into primary work area.
        var offscreen = new WindowPlacementPreferences(3200, 120, 1220, 780, Maximized: true);
        var clampedOffscreen = UiSessionState.ClampPlacement(offscreen, virtualScreen, workArea, 980, 640, defaultSize);
        Assert.True(clampedOffscreen.Maximized);
        Assert.InRange(clampedOffscreen.Left, 0, 1920 - 1220);
        Assert.InRange(clampedOffscreen.Top, 0, 1040 - 780);

        // Windows can briefly report the maximized frame as a normal rectangle during restore.
        var oversized = new WindowPlacementPreferences(10, 10, 4000, 3000, Maximized: false);
        var clampedOversized = UiSessionState.ClampPlacement(oversized, virtualScreen, workArea, 980, 640, defaultSize);
        Assert.Equal(new WindowPlacementPreferences(350, 130, 1220, 780), clampedOversized);
        var desktop = new Rect(0, 0, 1920, 1032);
        foreach (var bad in new[] { new WindowPlacementPreferences(-109, 6, 1934, 1094),
                                   new WindowPlacementPreferences(-18, 25, 1920, 1032) })
        {
            var restored = UiSessionState.ClampPlacement(bad, virtualScreen, desktop, 980, 640, defaultSize);
            Assert.Equal(new WindowPlacementPreferences(350, 126, 1220, 780), restored);
            Assert.True(UiSessionState.ClampPlacement(bad with { Maximized = true },
                virtualScreen, desktop, 980, 640, defaultSize).Maximized);
        }
        var tall = new WindowPlacementPreferences(60, 0, 1250, 1032);
        Assert.Equal(tall, UiSessionState.ClampPlacement(tall, virtualScreen, desktop, 980, 640, defaultSize));
        var small = new Rect(0, 0, 900, 600);
        Assert.Equal(new WindowPlacementPreferences(0, 0, 900, 600),
            UiSessionState.ClampPlacement(oversized, small, small, 980, 640, defaultSize));

        // UiPreferencesStore persists window placement alongside accent and drops corrupt placement safely.
        string tempDir = CreateTempDir("prefs-window");
        try
        {
            var store = new UiPreferencesStore(tempDir);
            store.Save(new UiPreferences("glacier", normal));
            UiPreferences roundTripped = store.Read();
            Assert.Equal("glacier", roundTripped.Accent);
            Assert.Equal(normal, roundTripped.Window);

            File.WriteAllText(
                Path.Combine(tempDir, "ui-preferences.json"),
                """{"accent":"amethyst","window":{"left":0,"top":0,"width":50,"height":50,"maximized":false}}""");
            UiPreferences sanitized = store.Read();
            Assert.Equal("amethyst", sanitized.Accent);
            Assert.Null(sanitized.Window);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FirstLinkInNativeWindowRequiresTwoConfirmationsAndSurvivesSleep(bool cold)
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string directory = CreateTempDir("window-first-link");
        string? previous = Environment.GetEnvironmentVariable("CARBONVPN_DATA_DIR");
        Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", directory);
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(55));
            var ct = timeout.Token;
            using LoopbackExit.TaggedFakeSocks5Proxy first = new("A") { Fail = true }, second = new("B");
            first.Start();
            second.Start();
            byte[] yaml = Encoding.UTF8.GetBytes($$"""
                proxies:
                  - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{first.Port}}, udp: true}
                  - {name: "Germany B", type: socks5, server: 127.0.0.2, port: {{second.Port}}, udp: true}
                """);
            int requests = 0;
            using var panel = new LocalHttpServer((_, _) =>
            {
                Interlocked.Increment(ref requests);
                return (200, "OK", [], yaml);
            });
            var store = new ConfigStore(directory);
            var cfg = store.Load();
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            store.Save(cfg);
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using var app = new VpnController(directory, TestPaths.ResolveRuntimeDir())
                {
                    IsSelfTestMode = true, UplinkForTests = () => true, ForeignVpnForTests = new()
                };
                app.RecoveryProbeForTests = async (target, token) =>
                {
                    using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
                    return await api.CheckRouteAsync(target,
                        ["http://127.0.0.1:1/first", "http://127.0.0.1:1/second"], token);
                };
                await app.InitializeAsync(ct);
                using var lifecycle = new WindowLifecycleManager(app, dispatcher,
                    bypass => app.StartCoreAsync(bypass, ct), _ => Task.FromResult(app.GetSnapshot()),
                    preferencesDataDir: directory, enableDeepSleep: true, deepSleepDelay: TimeSpan.FromMilliseconds(300))
                    { OffscreenForTests = true };
                try
                {
                    var clock = Stopwatch.StartNew();
                    if (!cold) await lifecycle.ShowWindow()!.WaitForUiReadyAsync(TimeSpan.FromSeconds(30), ct);
                    string link = "carbonvpn://install-config?url=" + Uri.EscapeDataString(panel.Origin + "/private-test-marker");
                    lifecycle.HandleIncomingDeepLink(link);
                    var window = Assert.IsType<MainWindow>(lifecycle.CurrentWindow);
                    await window.WaitForSelfTestReadyAsync(TimeSpan.FromSeconds(30));
                    async Task WaitFor(string selector)
                    {
                        var script = $"!!document.querySelector({JsonSerializer.Serialize(selector)})?.getClientRects().length";
                        while (await window.WebView.CoreWebView2.ExecuteScriptAsync(script).WaitAsync(ct) != "true")
                            await Task.Delay(25, ct);
                    }
                    await WaitFor("[data-testid=import-preview]");
                    Assert.Equal("false", await window.WebView.CoreWebView2
                        .ExecuteScriptAsync("document.body.innerText.includes('private-test-marker')").WaitAsync(ct));
                    Assert.Equal(0, Volatile.Read(ref requests));
                    const string approve = "dialog button.primary[type=submit]";
                    await window.NavigateForCaptureAsync(approve, "[data-testid=import-result]");
                    Assert.Equal(1, Volatile.Read(ref requests));
                    Assert.Empty(app.GetSnapshot().Subscriptions);
                    Assert.False(app.GetSnapshot().CoreRunning);
                    await window.NavigateForCaptureAsync(approve, "[data-testid=simple-home]");
                    await WaitFor(".simple-emblem[data-connected=true]");
                    Assert.True(clock.Elapsed < TimeSpan.FromSeconds(60));
                    Assert.Equal(1, Volatile.Read(ref requests));
                    var connected = app.GetSnapshot();
                    Assert.True(connected.MainConfirmed && app.GetTrayState().MainConfirmed);
                    Assert.True(Assert.Single(connected.Subscriptions).AutoUpdate);
                    Assert.True(first.Accepted > 0 && second.Accepted > 0);
                    using var work = await LoopbackExit.OpenHttpConnectTunnelAsync(connected.MixedPort, "work.invalid", 443);
                    Assert.Equal("B:PING", await LoopbackExit.TaggedEchoAsync(work));
                    lifecycle.HideWindowToTray();
                    await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(6));
                    Assert.True(app.GetTrayState().MainConfirmed);
                    Assert.Equal("B:PING", await LoopbackExit.TaggedEchoAsync(work));
                }
                finally { await app.StopCoreAsync(); }
            });
        }
        finally
        {
            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", previous);
            CleanupDir(directory);
        }
    }

    [Fact]
    public async Task WindowLifecycleManager_RealWebView2_DeepSleepExitsOwnedWebViewProcessesAndReopensQuickly()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("real-wv2-deepsleep");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        string? prevDataDir = Environment.GetEnvironmentVariable("CARBONVPN_DATA_DIR");
        Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", tempDir);
        try
        {
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
                {
                    IsSelfTestMode = true
                };
                await controller.InitializeAsync();

                using WindowLifecycleManager lifecycle = new(
                    controller,
                    dispatcher,
                    bypass => controller.StartCoreAsync(bypass),
                    _ => Task.FromResult(controller.GetSnapshot()),
                    preferencesDataDir: tempDir,
                    enableDeepSleep: true,
                    deepSleepDelay: TimeSpan.FromMilliseconds(400))
                {
                    OffscreenForTests = true
                };

                // Cold tray: 0 windows, 0 WebView2 processes for this userDataFolder.
                Assert.Equal(UiLifecycleState.DeepSleep, lifecycle.State);
                Assert.Equal(0, lifecycle.WindowCreateCount);

                // First open boots real WebView2 + React uiReady.
                MainWindow? win1 = lifecycle.ShowWindow();
                Assert.NotNull(win1);
                await win1!.WaitForUiReadyAsync(TimeSpan.FromSeconds(30));
                // The native browser must not cover the WPF frame used for dragging the edges.
                var border = System.Windows.Shell.WindowChrome.GetWindowChrome(win1).ResizeBorderThickness;
                var browser = Assert.IsAssignableFrom<FrameworkElement>(win1.FindName("WebView"));
                win1.UpdateLayout();
                var origin = browser.TranslatePoint(new System.Windows.Point(0, 0), win1);
                Assert.True(origin.X >= border.Left && origin.Y >= border.Top);
                Assert.True(origin.X + browser.ActualWidth <= win1.ActualWidth - border.Right + 1);
                Assert.True(origin.Y + browser.ActualHeight <= win1.ActualHeight - border.Bottom + 1);
                int browserPid1 = win1.BrowserProcessId;
                Assert.True(browserPid1 > 0, "Expected real WebView2 BrowserProcessId > 0.");

                // Hide -> FastSleep -> DeepSleep -> owned WebView2 browser process must exit completely (0 processes).
                lifecycle.HideWindowToTray();
                Assert.Equal(UiLifecycleState.FastSleep, lifecycle.State);

                await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(10));
                Assert.Null(lifecycle.CurrentWindow);

                bool exited1 = await WindowLifecycleManager.WaitForWebViewProcessesExitAsync(browserPid1, TimeSpan.FromSeconds(15));
                Assert.True(exited1, $"Owned WebView2 browser process (PID {browserPid1}) did not exit after deep sleep.");

                // Reopen from DeepSleep and verify clean recreation & fast uiReady.
                Stopwatch reopenSw = Stopwatch.StartNew();
                MainWindow? win2 = lifecycle.ShowWindow();
                Assert.NotNull(win2);
                await win2!.WaitForUiReadyAsync(TimeSpan.FromSeconds(30));
                reopenSw.Stop();
                Assert.True(reopenSw.Elapsed < TimeSpan.FromSeconds(30), $"DeepSleep reopen took too long: {reopenSw.Elapsed}");

                int browserPid2 = win2.BrowserProcessId;
                Assert.True(browserPid2 > 0);
                Assert.NotEqual(browserPid1, browserPid2);
                Assert.True(win2.SelfTestGetStateVerified);
                Assert.True(win2.UiReadyReceived);

                // Cleanly enter deep sleep again and confirm 0 owned WebView2 processes remain.
                lifecycle.HideWindowToTray();
                await WaitUntilAsync(() => lifecycle.State == UiLifecycleState.DeepSleep, TimeSpan.FromSeconds(10));
                bool exited2 = await WindowLifecycleManager.WaitForWebViewProcessesExitAsync(browserPid2, TimeSpan.FromSeconds(15));
                Assert.True(exited2, $"Second WebView2 browser process (PID {browserPid2}) did not exit after deep sleep.");
            });
        }
        finally
        {
            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", prevDataDir);
            CleanupDir(tempDir);
        }
    }

    private static (byte[] BgraPixels, int Width, int Height) RenderQrBgra32(string text)
    {
        var writer = new BarcodeWriterPixelData
        {
            Format = BarcodeFormat.QR_CODE,
            Options = new EncodingOptions
            {
                Width = 256,
                Height = 256,
                Margin = 4
            }
        };
        var pixelData = writer.Write(text);
        return (pixelData.Pixels, pixelData.Width, pixelData.Height);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        Stopwatch sw = Stopwatch.StartNew();
        while (!condition())
        {
            if (sw.Elapsed >= timeout)
            {
                throw new TimeoutException($"Condition was not satisfied within {timeout.TotalMilliseconds:F0} ms.");
            }
            await Task.Delay(25);
        }
    }

    private static Task RunOnStaDispatcherAsync(Func<Dispatcher, Task> body)
    {
        TaskCompletionSource<object?> tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Thread thread = new(() =>
        {
            Dispatcher dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));

            async void RunAsync()
            {
                try
                {
                    await body(dispatcher);
                    tcs.TrySetResult(null);
                }
                catch (Exception ex)
                {
                    tcs.TrySetException(ex);
                }
                finally
                {
                    dispatcher.BeginInvokeShutdown(DispatcherPriority.Background);
                }
            }

            dispatcher.BeginInvoke((Action)RunAsync);
            Dispatcher.Run();
        })
        {
            IsBackground = true,
            Name = "DeepSleepStaTest"
        };
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        return tcs.Task;
    }

    private static string CreateTempDir(string prefix)
    {
        string path = Path.Combine(Path.GetTempPath(), $"CarbonVPN_DeepSleep_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupDir(string path)
    {
        if (!Directory.Exists(path)) return;
        for (int i = 0; i < 8; i++)
        {
            try
            {
                Directory.Delete(path, recursive: true);
                return;
            }
            catch
            {
                Thread.Sleep(200);
            }
        }
    }
}
