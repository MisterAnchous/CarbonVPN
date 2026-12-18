using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net;
using System.Text;
using System.Text.Json;
using System.Windows.Threading;
using CarbonVPN.App;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace CarbonVPN.Tests;

[Collection("LocalizationAndEnv")]
public sealed class BackgroundPerfTests
{
    private const string TwoCountryCatalogYaml = """
        proxies:
          - {name: "Germany & Fast", type: vless, server: 203.0.113.10, port: 443, uuid: 11111111-1111-1111-1111-111111111111, network: tcp, tls: true}
          - {name: "Netherlands #1", type: vless, server: 203.0.113.11, port: 443, uuid: 22222222-2222-2222-2222-222222222222, network: tcp, tls: true}
          - {name: "Japan Tokyo", type: vless, server: 203.0.113.12, port: 443, uuid: 33333333-3333-3333-3333-333333333333, network: tcp, tls: true}
        """;

    [Fact]
    public async Task TrayUpdates_AndQuickSelect_NeverBuildAppStateSnapshotOrWakeWebView2()
    {
        await RunOnStaDispatcherAsync(async dispatcher =>
        {
            string tempDir = CreateTempDir();
            string seedPath = Path.Combine(tempDir, "seed.yaml");
            File.WriteAllText(seedPath, TwoCountryCatalogYaml);
            string runtimeDir = TestPaths.ResolveRuntimeDir();

            try
            {
                using var controller = new VpnController(tempDir, runtimeDir, seedPath)
                {
                    IsSelfTestMode = true
                };
                await controller.InitializeAsync();

                // Configure favorites without touching WebView2.
                var quickBefore = controller.GetTrayQuickSelectData();
                Assert.True(quickBefore.HasNodes);
                Assert.True(quickBefore.Countries.Count >= 3);

                // Seed a favorite server directly via config so SnapshotBuildCount stays strictly 0.
                string favKey = controller.GetTrayState().ActiveMainNode ?? "Germany & Fast";
                await controller.SetFavoriteServersAsync(["Germany & Fast", "Japan Tokyo"]);
                long baselineSnapshots = controller.SnapshotBuildCount;

                int showWindowCalls = 0;
                int startCoreCalls = 0;
                using var lifecycle = new WindowLifecycleManager(
                    controller,
                    dispatcher,
                    _ => controller.StartCoreAsync(bypassForeignCheck: true),
                    () => Task.FromResult(controller.GetSnapshot()),
                    preferencesDataDir: tempDir,
                    enableDeepSleep: true)
                {
                    SkipWebViewInitForTests = true,
                    OffscreenForTests = true
                };

                using var fakeIcon = new FakeTrayIconSurface();
                using var tray = new TrayController(
                    controller,
                    dispatcher,
                    () =>
                    {
                        showWindowCalls++;
                        lifecycle.ShowWindow();
                    },
                    async bypass =>
                    {
                        Interlocked.Increment(ref startCoreCalls);
                        return await controller.StartCoreForTrayAsync(bypassForeignCheck: true);
                    },
                    () => Task.CompletedTask,
                    iconSurface: fakeIcon);

                // Opening tray menu & switching favorite server / country / auto mode must produce 0 full snapshots
                // and must NEVER create MainWindow or wake WebView2.
                TrayMenuState menuState = tray.BuildMenuState();
                Assert.NotNull(menuState.QuickSelect);
                Assert.Equal(2, menuState.QuickSelect!.FavoriteServers.Count);
                Assert.Equal(3, menuState.QuickSelect.Countries.Count);

                // 1) Pick favorite server #1 ("Japan Tokyo") -> starts isolated core + pins server without UI!
                await tray.DispatchMenuCommandAsync(TrayMenu.FavoriteServerBase + 1);
                TrayState afterFav = controller.GetTrayState();
                Assert.True(afterFav.CoreRunning);
                Assert.Equal("PinnedServer", afterFav.MainSelectionMode);
                Assert.Equal("JP", afterFav.MainCountryCode);
                Assert.NotNull(afterFav.MainPinnedServer);
                Assert.Equal(1, startCoreCalls);

                // 2) Pick country "NL" from Countries (Auto) submenu while core is already running (no restart/no UI).
                TrayMenuState menuAfterFav = tray.BuildMenuState();
                int nlIndex = menuAfterFav.QuickSelect!.Countries
                    .Select((c, idx) => (c, idx))
                    .First(x => x.c.CountryCode == "NL").idx;
                await tray.DispatchMenuCommandAsync(TrayMenu.CountryBase + (uint)nlIndex);
                TrayState afterNl = controller.GetTrayState();
                Assert.True(afterNl.CoreRunning);
                Assert.Equal("CountryAuto", afterNl.MainSelectionMode);
                Assert.Equal("NL", afterNl.MainCountryCode);
                Assert.Null(afterNl.MainPinnedServer);
                Assert.Equal(1, startCoreCalls);

                // 3) Pin Germany favorite, then switch back via SelectAutoMode -> returns to CountryAuto.
                await tray.DispatchMenuCommandAsync(TrayMenu.FavoriteServerBase + 0);
                Assert.Equal("PinnedServer", controller.GetTrayState().MainSelectionMode);
                await tray.DispatchMenuCommandAsync(TrayMenu.SelectAutoMode);
                TrayState afterAuto = controller.GetTrayState();
                Assert.Equal("CountryAuto", afterAuto.MainSelectionMode);
                Assert.Null(afterAuto.MainPinnedServer);

                // 4) Disconnect via tray.
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.False(controller.GetTrayState().CoreRunning);

                // Strict Stage 06 assertions: 0 windows created, 0 ShowWindow calls, 0 AppStateSnapshot builds!
                Assert.Equal(0, showWindowCalls);
                Assert.Equal(0, lifecycle.WindowCreateCount);
                Assert.Null(lifecycle.CurrentWindow);
                Assert.Equal(baselineSnapshots, controller.SnapshotBuildCount);
                Assert.NotEmpty(fakeIcon.Tooltips);
            }
            finally
            {
                TryDeleteDirectory(tempDir);
            }
        });
    }

    [Theory]
    [InlineData("ru", "Авторежим", "Избранные серверы", "Страна (Авто)", "Нет избранных серверов", "Нет доступных стран")]
    [InlineData("en", "Auto", "Favorite servers", "Country (Auto)", "No favorite servers", "No available countries")]
    [InlineData("zh-CN", "自动模式", "收藏服务器", "国家（自动）", "暂无收藏服务器", "暂无可用国家")]
    public void TrayMenu_QuickSelect_LocalizesAllThreeLanguagesAndEscapesAmpersands(
        string language,
        string expectedAutoPrefix,
        string expectedFavTitle,
        string expectedCountriesTitle,
        string expectedEmptyFav,
        string expectedEmptyCountries)
    {
        using var scope = AppLocalization.PushScope(language);

        var populatedQuick = new TrayQuickSelectData(
            MainSelectionMode: "PinnedServer",
            MainCountryCode: "DE",
            MainPinnedServer: "cvpn-de-1",
            ActiveCountryCode: "DE",
            ActiveCountryNameRu: "Германия",
            HasNodes: true,
            FavoriteServers:
            [
                new TrayFavoriteServerItem("cvpn-de-1", "Fast & Clean #1", "DE", "Alpha & Beta", 42, IsSelected: true),
                new TrayFavoriteServerItem("cvpn-jp-1", "Tokyo Node", "JP", null, null, IsSelected: false)
            ],
            Countries:
            [
                new TrayCountryItem("DE", "Германия", 4, 38, IsSelected: false),
                new TrayCountryItem("NL", "Нидерланды", 2, 51, IsSelected: false)
            ]);

        var entries = TrayMenu.BuildEntries(new TrayMenuState(
            CoreRunning: true,
            MainVpnEnabled: true,
            Busy: false,
            QuickSelect: populatedQuick));

        var autoItem = Assert.Single(entries, e => e.Command == TrayMenu.SelectAutoMode);
        Assert.Contains(expectedAutoPrefix, autoItem.Label);
        Assert.False(autoItem.Checked);
        Assert.True(autoItem.RadioCheck);

        var favMenu = Assert.Single(entries, e => e.Label == expectedFavTitle && e.SubMenu is not null);
        Assert.Equal(2, favMenu.SubMenu!.Count);
        Assert.Equal(TrayMenu.FavoriteServerBase, favMenu.SubMenu[0].Command);
        Assert.True(favMenu.SubMenu[0].Checked);
        Assert.True(favMenu.SubMenu[0].RadioCheck);
        Assert.Contains("42", favMenu.SubMenu[0].Label);
        Assert.Equal("Fast && Clean #1", TrayMenu.EscapeMenuLabel("Fast & Clean #1\r\n"));

        var countryMenu = Assert.Single(entries, e => e.Label == expectedCountriesTitle && e.SubMenu is not null);
        Assert.Equal(2, countryMenu.SubMenu!.Count);
        Assert.Equal(TrayMenu.CountryBase, countryMenu.SubMenu[0].Command);
        Assert.Contains("38", countryMenu.SubMenu[0].Label);

        var emptyQuick = new TrayQuickSelectData(
            MainSelectionMode: "CountryAuto",
            MainCountryCode: "DE",
            MainPinnedServer: null,
            ActiveCountryCode: "DE",
            ActiveCountryNameRu: "Германия",
            HasNodes: false,
            FavoriteServers: [],
            Countries: []);

        var emptyEntries = TrayMenu.BuildEntries(new TrayMenuState(
            CoreRunning: false,
            MainVpnEnabled: false,
            Busy: false,
            QuickSelect: emptyQuick));

        var emptyFavMenu = Assert.Single(emptyEntries, e => e.Label == expectedFavTitle && e.SubMenu is not null);
        Assert.Single(emptyFavMenu.SubMenu!, c => c.Disabled && c.Label == expectedEmptyFav);

        var emptyCountryMenu = Assert.Single(emptyEntries, e => e.Label == expectedCountriesTitle && e.SubMenu is not null);
        Assert.Single(emptyCountryMenu.SubMenu!, c => c.Disabled && c.Label == expectedEmptyCountries);
    }

    [Fact]
    public async Task RadarService_HiddenMode_SkipsConnectionsPollingAndPreservesTrafficAcrossIdleAndWake()
    {
        string tempDir = CreateTempDir();
        int port = CoreSessionService.GetFreeLoopbackPort();
        int connectionsHits = 0;
        int trafficHits = 0;
        int proxiesHits = 0;
        long currentCursor = 0;
        string sessionId = Guid.NewGuid().ToString("D");
        string providerId = Guid.NewGuid().ToString("N");

        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();

        using var serverCts = new CancellationTokenSource();
        Task serverTask = Task.Run(async () =>
        {
            while (!serverCts.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try
                {
                    ctx = await listener.GetContextAsync().WaitAsync(serverCts.Token);
                }
                catch
                {
                    break;
                }

                string path = ctx.Request.Url?.AbsolutePath ?? string.Empty;
                string payload;
                if (path == "/connections")
                {
                    Interlocked.Increment(ref connectionsHits);
                    payload = """{"uploadTotal":1000,"downloadTotal":4000,"connections":[]}""";
                }
                else if (path == "/carbon/traffic")
                {
                    int hit = Interlocked.Increment(ref trafficHits);
                    long nextCursor = Interlocked.Increment(ref currentCursor);
                    long dl = hit * 1024;
                    long ul = hit * 512;
                    int today = TrafficHistory.Day(DateTime.Today);
                    payload = $$"""{"session":"{{sessionId}}","cursor":{{nextCursor}},"rows":[{"day":{{today}},"provider":"{{providerId}}","app":"chrome.exe","download":{{dl}},"upload":{{ul}}}]}""";
                }
                else if (path == "/proxies")
                {
                    Interlocked.Increment(ref proxiesHits);
                    payload = """{"proxies":{"MAIN-VPN":{"type":"Selector","now":"COUNTRY_DE"},"COUNTRY_DE":{"type":"URLTest","now":"node-1"}}}""";
                }
                else
                {
                    payload = "{}";
                }

                byte[] bytes = Encoding.UTF8.GetBytes(payload);
                ctx.Response.ContentType = "application/json";
                ctx.Response.ContentLength64 = bytes.Length;
                await ctx.Response.OutputStream.WriteAsync(bytes);
                ctx.Response.Close();
            }
        });

        try
        {
            using var api = new MihomoApiClient(port, "test-secret");
            using var insights = new TrafficInsightsService(
                tempDir,
                isPreviewMode: () => false,
                isCoreRunning: () => true,
                getApiClient: () => api);

            var cfg = new AppConfig();
            using var radar = new RadarService(new RadarServiceHost
            {
                IsPreviewMode = () => false,
                IsPreviewSimulatedRunning = () => false,
                IsCoreRunning = () => true,
                GetLiveApiClient = () => api,
                GetConfig = () => cfg,
                GetNodes = () => [],
                HumanizeTargetName = t => t ?? "AUTO",
                UpdateTunnelConnectionCounts = _ => { },
                CollectTrafficTickAsync = ct => insights.CollectTrafficAsync(ct),
                IsMainConfirmed = () => true,
                TryAcquireOpLockZeroAsync = _ => Task.FromResult(true),
                ReleaseOpLock = () => { },
                RefreshActiveNodeTickAsync = async ct =>
                {
                    var targets = await api.GetSelectorTargetsAsync(ct);
                    return targets.Count > 0;
                },
                EmitState = () => { },
                BuildTelemetryPayload = (s, u, d, tu, td) => new { s, u, d, tu, td }
            })
            {
                HiddenBackgroundInterval = TimeSpan.FromMilliseconds(350),
                ActiveUiPollInterval = TimeSpan.FromMilliseconds(120),
                ActiveNodeUiInterval = TimeSpan.FromMilliseconds(250)
            };

            radar.SetUiStreamingActive(false);
            radar.StartPolling();

            // Wait through ~2 hidden coalesced ticks (750 ms):
            // 0 /connections calls must occur, while /carbon/traffic & /proxies coalesce cleanly.
            await Task.Delay(850);
            int hiddenConnections = Volatile.Read(ref connectionsHits);
            int hiddenTraffic = Volatile.Read(ref trafficHits);
            long hiddenWakes = radar.BackgroundLoopWakeCount;

            Assert.Equal(0, hiddenConnections);
            Assert.True(hiddenTraffic >= 1, $"Expected coalesced hidden /carbon/traffic tick, got {hiddenTraffic}");
            Assert.InRange(hiddenWakes, 1, 5);

            // Restore UI streaming -> wakes immediately and fetches /connections + preserves cumulative stats!
            radar.SetUiStreamingActive(true);
            await WaitUntilAsync(() => Volatile.Read(ref connectionsHits) >= 1, TimeSpan.FromSeconds(3));
            Assert.True(Volatile.Read(ref connectionsHits) >= 1);

            // Final flush and verify traffic report persisted cumulative counters without loss.
            await insights.CollectTrafficAsync(CancellationToken.None, final: true);
            TrafficReport report = await insights.GetTrafficAsync(year: false);
            var row = Assert.Single(report.Rows, r => r.App == "chrome.exe");
            Assert.True(row.Download > 0 && row.Upload > 0);

            radar.StopPolling();
        }
        finally
        {
            serverCts.Cancel();
            listener.Stop();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public async Task UnifiedBackgroundScheduler_ZeroWakeupsWhenDisabled_AndCoalescesWhenEnabled()
    {
        // 1. Pure scheduler planning tests
        DateTimeOffset now = DateTimeOffset.UtcNow;
        Assert.Null(BackgroundChecks.SmartRuleDelay(now, enabled: false, updatedAt: null, failed: false,
            TimeSpan.FromDays(1), TimeSpan.FromMinutes(15), first: true));

        var idlePlan = BackgroundChecks.PlanCoalescedWake(null, null, TimeSpan.FromMinutes(5));
        Assert.Null(idlePlan.Delay);
        Assert.False(idlePlan.RunSubscriptions);
        Assert.False(idlePlan.RunSmartRules);

        var coalesced = BackgroundChecks.PlanCoalescedWake(
            TimeSpan.FromMinutes(10),
            TimeSpan.FromMinutes(13),
            TimeSpan.FromMinutes(5));
        Assert.Equal(TimeSpan.FromMinutes(13), coalesced.Delay);
        Assert.True(coalesced.RunSubscriptions);
        Assert.True(coalesced.RunSmartRules);

        var separate = BackgroundChecks.PlanCoalescedWake(
            TimeSpan.FromMinutes(10),
            TimeSpan.FromMinutes(40),
            TimeSpan.FromMinutes(5));
        Assert.Equal(TimeSpan.FromMinutes(10), separate.Delay);
        Assert.True(separate.RunSubscriptions);
        Assert.False(separate.RunSmartRules);

        // 2. Live VpnController: zero background loop when both SmartRules & subscription auto-update are disabled.
        string tempDir = CreateTempDir();
        string seedPath = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedPath, TwoCountryCatalogYaml);
        try
        {
            var store = new ConfigStore(tempDir);
            var cfg = store.Load();
            cfg.AutoUpdateSubscriptionEnabled = false;
            cfg.RuDirectEnabled = false;
            cfg.AdBlockEnabled = false;
            store.Save(cfg);

            using var controller = new VpnController(tempDir, TestPaths.ResolveRuntimeDir(), seedPath)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            await Task.Delay(150);

            Assert.False(controller.IsBackgroundMaintenanceRunningForTests);
            Assert.Equal(0, controller.BackgroundMaintenanceWakeCountForTests);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }
    }

    [Fact]
    public async Task MihomoProcessSupervisor_RemoteMonitor_DetectsExitRapidlyWithoutFrequentPipePolling()
    {
        // Guard security intervals must never be relaxed by Stage 06.
        Assert.Equal(6500, GuardProtocol.LeaseMs);

        int apiPort = CoreSessionService.GetFreeLoopbackPort();
        string pipeName = "CarbonVPN.Test.RemoteMonitor." + Guid.NewGuid().ToString("N");
        int statusRequests = 0;

        using var targetProc = Process.Start(new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = "/c ping -n 30 127.0.0.1 >nul",
            UseShellExecute = false,
            CreateNoWindow = true
        })!;

        using var http = new HttpListener();
        http.Prefixes.Add($"http://127.0.0.1:{apiPort}/");
        http.Start();

        using var cts = new CancellationTokenSource();
        Task httpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try { ctx = await http.GetContextAsync().WaitAsync(cts.Token); }
                catch { break; }

                string path = ctx.Request.Url?.AbsolutePath ?? string.Empty;
                if (path == "/version")
                {
                    byte[] body = JsonSerializer.SerializeToUtf8Bytes(new { version = MihomoProcessSupervisor.RequiredVersion });
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = body.Length;
                    await ctx.Response.OutputStream.WriteAsync(body);
                    ctx.Response.Close();
                }
                else
                {
                    ctx.Response.StatusCode = 404;
                    ctx.Response.Close();
                }
            }
        });

        // Create the first pipe before the client can start its connection timeout.
        async Task ServePipeAsync()
        {
            while (!cts.IsCancellationRequested)
            {
                using var server = new NamedPipeServerStream(
                    pipeName,
                    PipeDirection.InOut,
                    1,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous);
                try
                {
                    await server.WaitForConnectionAsync(cts.Token);
                }
                catch
                {
                    break;
                }

                CoreIpcRequest req = await CoreProtocol.ReadMessageAsync<CoreIpcRequest>(server, CoreProtocol.MaxRequestBytes, cts.Token);
                CoreIpcResponse resp;
                if (req.Command == CoreCommand.StartCore)
                {
                    resp = new CoreIpcResponse(
                        Ok: true,
                        CoreRunning: true,
                        CorePid: targetProc.Id,
                        OwnedByCaller: true,
                        ConfigPath: Path.Combine(Path.GetTempPath(), "stub-config.yaml"));
                }
                else if (req.Command == CoreCommand.Status)
                {
                    Interlocked.Increment(ref statusRequests);
                    bool alive = !targetProc.HasExited;
                    resp = new CoreIpcResponse(
                        Ok: true,
                        CoreRunning: alive,
                        CorePid: alive ? targetProc.Id : 0,
                        OwnedByCaller: alive,
                        LastExitCode: alive ? null : 42);
                }
                else
                {
                    resp = new CoreIpcResponse(Ok: true, CoreRunning: false, CorePid: 0, OwnedByCaller: false);
                }

                await CoreProtocol.WriteMessageAsync(server, resp, CoreProtocol.MaxResponseBytes, cts.Token);
            }
        }

        Task pipeTask = ServePipeAsync();
        try
        {
            using var supervisor = new MihomoProcessSupervisor
            {
                RemoteFallbackPollInterval = TimeSpan.FromSeconds(15),
                RemoteErrorRetryInterval = TimeSpan.FromMilliseconds(200)
            };

            var exitTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            supervisor.UnexpectedExit += (code, _) => exitTcs.TrySetResult(code);

            await supervisor.StartViaServiceAsync(
                "mixed-port: 7890",
                apiPort,
                "secret-token-123456",
                pipeName,
                verifyServer: _ => true);

            // Over 2.2s of healthy operation, there must be ZERO 1.5s status pipe polls!
            await Task.Delay(2200);
            Assert.Equal(0, supervisor.RemoteStatusPollCountForTests);
            Assert.Equal(0, Volatile.Read(ref statusRequests));

            // Kill the monitored process -> kernel handle wait must detect exit rapidly (< 1.5s)
            // with just a single verification IPC check.
            var sw = Stopwatch.StartNew();
            targetProc.Kill(entireProcessTree: true);
            int reportedCode = await exitTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
            sw.Stop();

            Assert.Equal(42, reportedCode);
            Assert.True(sw.Elapsed < TimeSpan.FromMilliseconds(1500), $"Expected rapid exit detection, took {sw.Elapsed.TotalMilliseconds:F0} ms");
            Assert.Equal(1, supervisor.RemoteStatusPollCountForTests);
        }
        finally
        {
            cts.Cancel();
            try { if (!targetProc.HasExited) targetProc.Kill(entireProcessTree: true); } catch { }
            http.Stop();
            try { await Task.WhenAll(httpTask, pipeTask).WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
    }

    [Fact]
    public async Task MihomoProcessSupervisor_PassiveQuietLogWatch_DetectsCrashWhenProcessHandleDenied()
    {
        int apiPort = CoreSessionService.GetFreeLoopbackPort();
        string pipeName = "CarbonVPN.Test.PassiveLogWatch." + Guid.NewGuid().ToString("N");
        int statusRequests = 0;
        int logWatchHits = 0;
        bool simulatedCoreAlive = true;
        var closeLogStream = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // PID 4 (Windows System process) always fails OpenProcess(SYNCHRONIZE) for a non-SYSTEM caller,
        // forcing Strategy B (passive quiet loopback /logs?level=silent watch).
        const int inaccessiblePid = 4;

        using var http = new HttpListener();
        http.Prefixes.Add($"http://127.0.0.1:{apiPort}/");
        http.Start();

        using var cts = new CancellationTokenSource();
        Task httpTask = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                HttpListenerContext ctx;
                try { ctx = await http.GetContextAsync().WaitAsync(cts.Token); }
                catch { break; }

                string path = ctx.Request.Url?.AbsolutePath ?? string.Empty;
                if (path == "/version")
                {
                    byte[] body = JsonSerializer.SerializeToUtf8Bytes(new { version = MihomoProcessSupervisor.RequiredVersion });
                    ctx.Response.ContentType = "application/json";
                    ctx.Response.ContentLength64 = body.Length;
                    await ctx.Response.OutputStream.WriteAsync(body);
                    ctx.Response.Close();
                }
                else if (path == "/logs")
                {
                    Interlocked.Increment(ref logWatchHits);
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            ctx.Response.StatusCode = 200;
                            ctx.Response.SendChunked = true;
                            await ctx.Response.OutputStream.WriteAsync("\n"u8.ToArray(), cts.Token);
                            await ctx.Response.OutputStream.FlushAsync(cts.Token);
                            await Task.WhenAny(closeLogStream.Task, Task.Delay(Timeout.Infinite, cts.Token));
                        }
                        catch { }
                        finally
                        {
                            try { ctx.Response.Close(); } catch { }
                        }
                    });
                }
                else
                {
                    ctx.Response.StatusCode = 404;
                    ctx.Response.Close();
                }
            }
        });

        // Create the first pipe before the client can start its connection timeout.
        async Task ServePipeAsync()
        {
            while (!cts.IsCancellationRequested)
            {
                using var server = new NamedPipeServerStream(
                    pipeName, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
                try { await server.WaitForConnectionAsync(cts.Token); }
                catch { break; }

                CoreIpcRequest req = await CoreProtocol.ReadMessageAsync<CoreIpcRequest>(server, CoreProtocol.MaxRequestBytes, cts.Token);
                CoreIpcResponse resp = req.Command switch
                {
                    CoreCommand.StartCore => new CoreIpcResponse(
                        Ok: true, CoreRunning: true, CorePid: inaccessiblePid, OwnedByCaller: true,
                        ConfigPath: Path.Combine(Path.GetTempPath(), "stub-config.yaml")),
                    CoreCommand.Status => BuildStatus(),
                    _ => new CoreIpcResponse(Ok: true, CoreRunning: false, CorePid: 0, OwnedByCaller: false)
                };
                await CoreProtocol.WriteMessageAsync(server, resp, CoreProtocol.MaxResponseBytes, cts.Token);

                CoreIpcResponse BuildStatus()
                {
                    Interlocked.Increment(ref statusRequests);
                    bool alive = Volatile.Read(ref simulatedCoreAlive);
                    return new CoreIpcResponse(
                        Ok: true, CoreRunning: alive, CorePid: alive ? inaccessiblePid : 0, OwnedByCaller: alive,
                        LastExitCode: alive ? null : 99);
                }
            }
        }

        Task pipeTask = ServePipeAsync();
        try
        {
            using var supervisor = new MihomoProcessSupervisor
            {
                RemoteFallbackPollInterval = TimeSpan.FromSeconds(15),
                RemoteErrorRetryInterval = TimeSpan.FromMilliseconds(200),
                ForceSkipProcessHandleWatchForTests = true
            };

            var exitTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            supervisor.UnexpectedExit += (code, _) => exitTcs.TrySetResult(code);

            await supervisor.StartViaServiceAsync(
                "mixed-port: 7890", apiPort, "secret-token-123456", pipeName, verifyServer: _ => true);

            await WaitUntilAsync(() => Volatile.Read(ref logWatchHits) >= 1, TimeSpan.FromSeconds(3));
            Assert.True(Volatile.Read(ref logWatchHits) >= 1);

            // Over 2.0s while silent /logs stream stays open, 0 pipe status polls must occur.
            await Task.Delay(2000);
            Assert.Equal(0, Volatile.Read(ref statusRequests));

            // Simulate sudden core exit (socket closes + service reports exited).
            Volatile.Write(ref simulatedCoreAlive, false);
            var sw = Stopwatch.StartNew();
            closeLogStream.TrySetResult();
            int exitCode = await exitTcs.Task.WaitAsync(TimeSpan.FromSeconds(3));
            sw.Stop();

            Assert.Equal(99, exitCode);
            Assert.True(sw.Elapsed < TimeSpan.FromMilliseconds(1500), $"Expected rapid passive exit detection, took {sw.Elapsed.TotalMilliseconds:F0} ms");
            Assert.Equal(1, Volatile.Read(ref statusRequests));
        }
        finally
        {
            cts.Cancel();
            closeLogStream.TrySetResult();
            http.Stop();
            try { await Task.WhenAll(httpTask, pipeTask).WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
    }

    [Fact]
    public void RunningAppsScanner_IconCache_IsBoundedLruAndIgnoresMissingPaths()
    {
        RunningAppsScanner.ClearIconCacheForTests();
        try
        {
            for (int i = 0; i < RunningAppsScanner.MaxIconCacheEntries + 80; i++)
            {
                RunningAppsScanner.PutIconCacheEntryForTests($@"C:\FakeApps\app_{i}.exe", $"b64-{i}");
            }

            Assert.Equal(RunningAppsScanner.MaxIconCacheEntries, RunningAppsScanner.IconCacheCount);

            // Missing non-existent paths must return null without evicting valid cached icons or growing cache.
            string? missing = RunningAppsScanner.TryGetIconBase64($@"C:\DoesNotExist\{Guid.NewGuid():N}.exe");
            Assert.Null(missing);
            Assert.Equal(RunningAppsScanner.MaxIconCacheEntries, RunningAppsScanner.IconCacheCount);
        }
        finally
        {
            RunningAppsScanner.ClearIconCacheForTests();
        }
    }

    [Fact]
    public async Task SubscriptionCatalog_DropsRawBodyAfterStageAndLoad_AndSelectorTargetsStayCompact()
    {
        string tempDir = CreateTempDir();
        try
        {
            var catalog = new SubscriptionCatalog(tempDir);
            string largeBody = TwoCountryCatalogYaml + "\n# " + new string('x', 64 * 1024);
            var nodes = SubscriptionService.ParseSubscriptionYaml(largeBody).Nodes;
            var profile = new SubscriptionProfile { Alias = "BigProfile" };
            var initialPayload = new SourcePayload("https://example.invalid/sub", largeBody);
            Assert.NotNull(initialPayload.PendingBody);

            CatalogEntry created = SubscriptionCatalog.Create(profile, initialPayload, nodes, new SubscriptionMeta());
            CatalogEntry staged = catalog.Stage(created);

            // Raw body must be released immediately after staging to disk, while BodyHash stays intact.
            Assert.NotNull(staged.Source);
            Assert.Null(staged.Source!.PendingBody);
            Assert.Equal(64, staged.Source.BodyHash.Length);

            // Reload from disk must also discard raw body while keeping identical SourcePayload equality.
            CatalogEntry loaded = catalog.Load(staged.Profile);
            Assert.NotNull(loaded.Source);
            Assert.Null(loaded.Source!.PendingBody);
            Assert.Equal(staged.Source, loaded.Source);

            // Fresh fetch with identical raw body compares equal to staged/loaded compact payload (no unnecessary reload).
            var sameFreshPayload = new SourcePayload("https://example.invalid/sub", largeBody);
            Assert.Equal(loaded.Source, sameFreshPayload);

            var changedFreshPayload = new SourcePayload("https://example.invalid/sub", largeBody + "\n# changed");
            Assert.NotEqual(loaded.Source, changedFreshPayload);
        }
        finally
        {
            TryDeleteDirectory(tempDir);
        }

        // Verify MihomoApiClient.GetSelectorTargetsAsync retains ONLY active selectors ("now"), not 500 leaf proxies.
        int port = CoreSessionService.GetFreeLoopbackPort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();

        var proxiesObj = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["MAIN-VPN"] = new { type = "Selector", now = "COUNTRY_DE", all = Enumerable.Range(0, 500).Select(i => $"node-{i}").ToArray() },
            ["COUNTRY_DE"] = new { type = "URLTest", now = "node-42", all = Enumerable.Range(0, 500).Select(i => $"node-{i}").ToArray() },
            ["TUNNEL_work"] = new { type = "Selector", now = "MAIN-VPN", all = new[] { "MAIN-VPN", "DIRECT" } }
        };
        for (int i = 0; i < 500; i++)
        {
            proxiesObj[$"node-{i}"] = new { type = "Vless", history = Array.Empty<object>() };
        }
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(new { proxies = proxiesObj });

        using var cts = new CancellationTokenSource();
        Task serverTask = Task.Run(async () =>
        {
            try
            {
                var ctx = await listener.GetContextAsync().WaitAsync(cts.Token);
                ctx.Response.ContentType = "application/json";
                ctx.Response.ContentLength64 = jsonBytes.Length;
                await ctx.Response.OutputStream.WriteAsync(jsonBytes);
                ctx.Response.Close();
            }
            catch { }
        });

        try
        {
            using var api = new MihomoApiClient(port, "secret");
            Dictionary<string, string> compact = await api.GetSelectorTargetsAsync();
            Assert.Equal(3, compact.Count);
            Assert.Equal("COUNTRY_DE", compact["MAIN-VPN"]);
            Assert.Equal("node-42", compact["COUNTRY_DE"]);
            Assert.Equal("node-42", RoutingEngine.ResolveLiveSelector("TUNNEL_work", compact));
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
        }
    }

    private sealed class FakeTrayIconSurface : ITrayIconSurface
    {
        public List<string> Tooltips { get; } = [];
        public List<(string Title, string Message, Forms.ToolTipIcon Icon)> Balloons { get; } = [];

        public void Update(Drawing.Icon icon, string tooltip) => Tooltips.Add(tooltip);
        public void ShowBalloon(string title, string message, Forms.ToolTipIcon icon) => Balloons.Add((title, message, icon));
        public void Dispose() { }
    }

    private static async Task WaitUntilAsync(Func<bool> predicate, TimeSpan timeout)
    {
        var sw = Stopwatch.StartNew();
        while (sw.Elapsed < timeout)
        {
            if (predicate())
            {
                return;
            }
            await Task.Delay(25);
        }
    }

    private static string CreateTempDir()
    {
        string path = Path.Combine(Path.GetTempPath(), "CarbonVPN-Background-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch { }
    }

    private static Task RunOnStaDispatcherAsync(Func<Dispatcher, Task> body)
    {
        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(Dispatcher.CurrentDispatcher));
            Dispatcher dispatcher = Dispatcher.CurrentDispatcher;

            async void RunAsync()
            {
                try
                {
                    await body(dispatcher);
                    tcs.TrySetResult();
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
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        return tcs.Task;
    }
}
