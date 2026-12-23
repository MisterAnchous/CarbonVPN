using System.Collections.Concurrent;
using System.Diagnostics;
using System.Drawing;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Threading;
using CarbonVPN.App;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using Forms = System.Windows.Forms;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class StabilityAndAppTests
{
    [Theory]
    [InlineData("invalid frame!")]
    [InlineData("AAEC")]
    public void InvalidCameraFrameHasOnlyLocalizedImageError(string frame)
    {
        var failure = Assert.Throws<InvalidDataException>(() => MainWindow.ReadCameraFrame(frame));
        Assert.Equal(AppLocalization.T("app.qr.readImageFailed"), failure.Message);
        Assert.DoesNotContain(frame, failure.Message);
    }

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
    public async Task VpnController_ConcurrentGetSnapshot_DuringHeavyStateMutations_NeverThrows()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("concurrent-snap");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();

            using CancellationTokenSource stopCts = new();
            ConcurrentQueue<Exception> readerErrors = new();

            Task[] readers = Enumerable.Range(0, 6).Select(_ => Task.Run(() =>
            {
                while (!stopCts.IsCancellationRequested)
                {
                    try
                    {
                        AppStateSnapshot snap = controller.GetSnapshot();
                        _ = snap.Tunnels.Count;
                        _ = snap.Servers.Count;
                        _ = snap.Countries.Count;
                        _ = snap.FavoriteServers.Count;
                        _ = snap.CustomDnsServers.Count;
                        _ = snap.NetworkAdapters.Count;
                    }
                    catch (Exception ex)
                    {
                        readerErrors.Enqueue(ex);
                        break;
                    }
                }
            })).ToArray();

            for (int i = 0; i < 20; i++)
            {
                string id = $"t_{i}";
                await controller.SaveTunnelAsync(new TunnelRule
                {
                    Id = id,
                    Name = $"Tunnel {i}",
                    Enabled = true,
                    RouteMode = TunnelRouteMode.CountryAuto,
                    TargetKey = "DE",
                    Domains = [$"site{i}.example.com"]
                });
                await controller.SetFavoriteServersAsync([$"🇩🇪 Germany Frankfurt"]);
                await controller.SetLanguageAsync(i % 3 == 0 ? AppLanguages.En : i % 3 == 1 ? AppLanguages.ZhCn : AppLanguages.Ru);
                await controller.SetDnsSettingsAsync("cloudflare", null, "ru");
                if (i % 2 == 0)
                {
                    await controller.DeleteTunnelAsync(id);
                }
            }

            stopCts.Cancel();
            await Task.WhenAll(readers);

            Assert.Empty(readerErrors);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task VpnController_UnexpectedCoreExit_IsSerializedAndEmitsErrorWithoutLeavingCoreRunning()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.En);
        string mihomoExe = TestPaths.ResolveMihomoExe();
        Assert.True(File.Exists(mihomoExe), $"Expected mihomo.exe at '{mihomoExe}'.");

        string tempDir = CreateTempDir("unexpected-exit");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        ConfigStore store = new(tempDir, detectSystemLanguage: () => AppLanguages.En);
        AppConfig cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.AutoPingEnabled = false;
        store.Save(cfg);

        TaskCompletionSource<AppStateSnapshot> crashStateTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<(string Level, string Msg)> crashToastTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);

        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            int corePid = Assert.IsType<int>(controller.CoreProcessId);

            controller.ToastEmitted += (level, msg) =>
            {
                if (string.Equals(level, "error", StringComparison.Ordinal))
                {
                    crashToastTcs.TrySetResult((level, msg));
                }
            };
            controller.StateChanged += snap =>
            {
                if (!snap.CoreRunning && !string.IsNullOrWhiteSpace(snap.LastError))
                {
                    crashStateTcs.TrySetResult(snap);
                }
            };

            // Kill the isolated self-test mihomo process to force an unexpected exit.
            using (Process proc = Process.GetProcessById(corePid))
            {
                proc.Kill(entireProcessTree: true);
                proc.WaitForExit(3000);
            }

            AppStateSnapshot crashedState = await crashStateTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
            (string toastLevel, string toastMsg) = await crashToastTcs.Task.WaitAsync(TimeSpan.FromSeconds(10));
            await controller.WaitForPendingUnexpectedExitForTestsAsync().WaitAsync(TimeSpan.FromSeconds(5));

            Assert.False(crashedState.CoreRunning);
            Assert.Equal("error", toastLevel);
            Assert.False(string.IsNullOrWhiteSpace(toastMsg));
            Assert.Equal(toastMsg, crashedState.LastError);

            // Runtime config with ephemeral secret must be removed after crash.
            Assert.False(File.Exists(Path.Combine(tempDir, "work", "config.yaml")));
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task VpnController_StaleUnexpectedExit_DoesNotClobberRestartedSession()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string mihomoExe = TestPaths.ResolveMihomoExe();
        Assert.True(File.Exists(mihomoExe), $"Expected mihomo.exe at '{mihomoExe}'.");

        string tempDir = CreateTempDir("stale-exit");
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        ConfigStore store = new(tempDir, detectSystemLanguage: () => AppLanguages.Ru);
        AppConfig cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.AutoPingEnabled = false;
        store.Save(cfg);

        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);

            // Simulate a late/spurious exit event while the live session is actively running.
            controller.SimulateUnexpectedExitForTests(exitCode: 42);
            await controller.WaitForPendingUnexpectedExitForTestsAsync().WaitAsync(TimeSpan.FromSeconds(5));

            AppStateSnapshot snap = controller.GetSnapshot();
            Assert.True(snap.CoreRunning);
            Assert.Null(snap.LastError);

            await controller.StopCoreAsync();
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task VpnController_AndCoordinators_DisposeCleanlyUnderActiveBackgroundWork()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("dispose-clean");
        try
        {
            string seedFile = Path.Combine(tempDir, "seed.yaml");
            File.WriteAllText(seedFile, "proxies:\n  - {name: Germany, type: socks5, server: 127.0.0.2, port: 34567}");
            var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var controller = new VpnController(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
            {
                IsSelfTestMode = true,
                ProbeAdaptersAsync = (_, _) => Task.FromResult(new List<AdapterCandidate>()),
                RecoveryProbeForTests = async (_, ct) =>
                {
                    entered.TrySetResult();
                    try { await Task.Delay(Timeout.Infinite, ct); }
                    finally { if (ct.IsCancellationRequested) cancelled.TrySetResult(); }
                    return false;
                }
            };
            await controller.InitializeAsync();
            var state = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(state.CoreRunning);
            using var process = Process.GetProcessById(controller.CoreProcessId!.Value);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(cancelled.Task.IsCompleted);
            Assert.All(await Task.WhenAll(Enumerable.Range(0, 50).Select(_ => Task.Run(controller.GetSnapshot))),
                snapshot => Assert.True(snapshot.CoreRunning));
            controller.Dispose();
            controller.Dispose();
            await cancelled.Task.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(process.WaitForExit(3000));
            Assert.False(File.Exists(Path.Combine(tempDir, "work", "config.yaml")));
        }
        finally { CleanupDir(tempDir); }
    }

    [Fact]
    public async Task PingOrchestrator_CancelsInFlightPingAndDisposesManualSlotsCleanly()
    {
        using var localOnly = new System.Net.Sockets.TcpListener(System.Net.Sockets.Socket.OSSupportsIPv6 ?
            System.Net.IPAddress.IPv6Loopback : System.Net.IPAddress.Loopback, 0);
        localOnly.Start();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var release = new ManualResetEventSlim();
        using LocalHttpServer server = new((_, _) =>
        {
            entered.TrySetResult();
            release.Wait(TimeSpan.FromSeconds(4));
            return (200, "OK", [], """{"delay":24}"""u8.ToArray());
        });
        using MihomoApiClient api = new(server.Port, "synthetic");
        bool connected = false;
        string tempDir = CreateTempDir("ping-dispose");
        try
        {
            bool disposed = false;
            AppConfig cfg = new();
            List<ServerNode> nodes =
            [
                new() { Name = "Node-1", Server = "127.0.0.1", Port = 1 },
                new() { Name = "Node-2", Server = ((System.Net.IPEndPoint)localOnly.LocalEndpoint).Address.ToString(),
                    Port = ((System.Net.IPEndPoint)localOnly.LocalEndpoint).Port }
            ];
            using SemaphoreSlim opLock = new(1, 1);

            PingOrchestrator orchestrator = new(new PingOrchestratorHost
            {
                IsDisposed = () => disposed,
                ThrowIfDisposed = () => ObjectDisposedException.ThrowIf(disposed, typeof(PingOrchestrator)),
                IsPreviewMode = () => false,
                IsSelfTestMode = () => false,
                IsCoreRunning = () => connected,
                GetLiveApiClient = () => connected ? api : null,
                GetMihomoExePath = () => Path.Combine(tempDir, "missing-mihomo.exe"),
                GetProbeWorkDir = () => Path.Combine(tempDir, "probe"),
                GetConfig = () => cfg,
                GetNodes = () => nodes,
                GetCountries = () => [],
                GetActiveMainNode = () => null,
                GetRecoveryRoutes = () => [],
                NetworkEpoch = () => 0,
                AllowPlannedChecks = () => false,
                IsPreferredHotspotInterfaceUp = () => true,
                UpdateAdapters = _ => { },
                TryAcquireOpLockZeroAsync = ct => opLock.WaitAsync(0, ct),
                ReleaseOpLock = () => opLock.Release(),
                OnPingsCommitted = _ => { },
                GetSnapshot = () => new AppStateSnapshot()
            });

            using CancellationTokenSource cts = new();
            // A missing probe core must never contact a bare endpoint directly
            // or report a TCP handshake as a verified path through its chain.
            Assert.Null(await orchestrator.PingServerAsync("Node-2", cts.Token));
            Assert.False(localOnly.Pending());
            connected = true;
            Assert.Null(await orchestrator.PingServerAsync("DIRECT", cts.Token));
            Assert.False(entered.Task.IsCompleted);
            Task<int?> inFlight = orchestrator.PingServerAsync("Node-1", cts.Token);
            await entered.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.False(inFlight.IsCompleted);

            disposed = true;
            orchestrator.Dispose();
            orchestrator.Dispose(); // Must be idempotent.
            release.Set();

            int? result = await inFlight.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Null(result);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task GeminiCalibrationCoordinator_CancelsActiveCalibrationOnCoreStopAndDispose()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.En);
        AppConfig cfg = new() { GeminiCalibrationEnabled = true };
        List<ServerNode> nodes = Enumerable.Range(1, 16)
            .Select(i => new ServerNode
            {
                Name = $"DE Node {i}",
                CountryCode = "DE",
                Server = $"198.51.100.{i}",
                Port = 443
            })
            .ToList();

        using SemaphoreSlim opLock = new(1, 1);
        using MihomoApiClient dummyApi = new(CoreSessionService.GetFreeLoopbackPort(), "test-secret-0123456789abcdef0123");
        TaskCompletionSource<bool> firstProbeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        bool coreRunning = true;
        bool disposed = false;

        GeminiCalibrationCoordinator coordinator = new(new GeminiCalibrationCoordinatorHost
        {
            IsDisposed = () => disposed,
            IsPreviewMode = () => false,
            IsSelfTestMode = () => true,
            GetConfig = () => cfg,
            SaveConfig = () => { },
            GetNodes = () => nodes,
            NodeLabel = id => id ?? string.Empty,
            IsCoreRunning = () => coreRunning,
            GetLiveApiClient = () => coreRunning ? dummyApi : null,
            GetActiveProbePorts = () => [39100, 39101],
            GetActivePrimaryProbePort = () => 39100,
            AcquireOpLockAsync = ct => opLock.WaitAsync(ct),
            ReleaseOpLock = () => opLock.Release(),
            GenerateConfigForCurrentRuntime = () => throw new NotImplementedException(),
            UpdatePreviewStatus = () => { },
            RegenerateAndHotReloadAsync = (_, _) => throw new NotImplementedException(),
            SwitchSmartGoogleAiSelectorAsync = (_, _) => Task.CompletedTask,
            FailClosedAsync = () => throw new InvalidOperationException("Unexpected rollback failure"),
            UpdateGeneratedAndRefreshActiveAsync = (_, _) => Task.CompletedTask,
            CloseSmartGoogleAiConnectionsAsync = (_, _) => Task.CompletedTask,
            EmitState = () => new AppStateSnapshot(),
            EmitToast = (_, _) => { }
        })
        {
            DelayMeasurer = async (name, ct) =>
            {
                firstProbeStarted.TrySetResult(true);
                await Task.Delay(TimeSpan.FromSeconds(10), ct);
                return 42;
            }
        };

        Task<AppStateSnapshot> calibrationTask = coordinator.RunCalibrationNowAsync();
        await firstProbeStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        coreRunning = false;
        coordinator.OnCoreStoppedOrCrashed();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => calibrationTask.WaitAsync(TimeSpan.FromSeconds(5)));

        disposed = true;
        coordinator.Dispose();
        coordinator.Dispose();
    }

    [Fact]
    public async Task ServerNode_PingMs_HandlesConcurrentWritesAndReadsWithoutCorruption()
    {
        ServerNode node = new() { Name = "AtomicNode" };
        Task[] writers = Enumerable.Range(1, 14).Select(worker => Task.Run(() =>
        {
            for (int i = 0; i < 500; i++)
            {
                node.PingMs = (i % 7 == 0) ? null : (worker * 100 + (i % 50));
            }
        })).ToArray();

        Task reader = Task.Run(() =>
        {
            for (int i = 0; i < 2000; i++)
            {
                int? val = node.PingMs;
                Assert.True(val is null || (val >= 100 && val < 1500), $"Unexpected corrupted PingMs value: {val}");
            }
        });

        await Task.WhenAll([.. writers, reader]);
    }

    [Fact]
    public void App_ParseArgs_AndStartupRouting_HandleAllFlagsAndDeepLinksSafely()
    {
        App.App.CliOptions normal = App.App.ParseArgs(["--minimized", "--start-on-launch", "--bypass-foreign-check"]);
        Assert.True(normal.Minimized);
        Assert.True(normal.StartOnLaunch);
        Assert.True(normal.BypassForeignCheck);
        Assert.False(App.App.ShouldShowMainWindowImmediately(normal));
        Assert.Equal(new SingleInstanceMessage("activate"), App.App.CreateSecondaryLaunchMessage(normal));

        App.App.CliOptions deepLink = App.App.ParseArgs(["--minimized", "carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub"]);
        Assert.True(deepLink.Minimized);
        Assert.Equal("carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub", deepLink.DeepLinkUri);
        Assert.True(App.App.ShouldShowMainWindowImmediately(deepLink));
        Assert.Equal(
            new SingleInstanceMessage("deepLink", "carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub"),
            App.App.CreateSecondaryLaunchMessage(deepLink));

        App.App.CliOptions preview = App.App.ParseArgs(["--minimized", "--preview"]);
        Assert.True(App.App.ShouldShowMainWindowImmediately(preview));

        App.App.CliOptions update = App.App.ParseArgs([
            "--apply-update",
            "--parent-pid", "4242",
            "--staged-sha256", new string('b', 64),
            "--staged-file", "\"C:\\Temp\\CarbonVPN-Setup.exe\"",
            "--proxy-port", "10808",
            "--start-on-launch"
        ]);
        Assert.True(update.ApplyUpdate);
        Assert.Equal(4242, update.ParentPid);
        Assert.Equal(new string('b', 64), update.StagedSha256);
        Assert.Equal(@"C:\Temp\CarbonVPN-Setup.exe", update.StagedUpdateFile);
        Assert.Equal(10808, update.ProxyPort);
        Assert.True(update.StartOnLaunch);

        App.App.CliOptions invalidBounds = App.App.ParseArgs(["--parent-pid", "-5", "--proxy-port", "70000"]);
        Assert.Equal(0, invalidBounds.ParentPid);
        Assert.Null(invalidBounds.ProxyPort);
    }

    [Theory]
    [InlineData(@"C:\Apps\CarbonVPN.exe", @"C:\APPS\CarbonVPN.exe", false)]
    [InlineData(@"C:\Apps\CarbonVPN.exe", @"D:\Portable\CarbonVPN.exe", true)]
    [InlineData(@"C:\Apps\CarbonVPN.exe", @"D:\Portable\other.exe", false)]
    [InlineData(@"C:\Apps\CarbonVPN.exe", null, false)]
    [InlineData(@"C:\Apps\CarbonVPN.exe", @"\\host\share\CarbonVPN.exe", false)]
    public void SecondaryLaunchExplainsOnlyVerifiedDifferentLocalCopies(string current, string? running, bool expected)
    {
        var copy = SingleInstanceChannel.DescribeRunningCopy(current, running, _ => "2.1.3");
        Assert.Equal(expected, copy != null);
        if (expected)
        {
            Assert.Equal("2.1.3", copy!.Version);
            Assert.Equal(running, copy.Path);
        }
        Assert.Null(SingleInstanceChannel.DescribeRunningCopy(current, running, _ => null));
    }

    [Fact]
    public async Task RequestStopAsyncHonorsCallerCancellationWhenOpLockIsHeld()
    {
        string folder = CreateTempDir("stop-ct");
        try
        {
            using var controller = new VpnController(folder, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            var opLock = (SemaphoreSlim)typeof(VpnController)
                .GetField("_opLock", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)!
                .GetValue(controller)!;

            await opLock.WaitAsync();
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(120));
                await Assert.ThrowsAnyAsync<OperationCanceledException>(
                    () => controller.StopCoreAsync(cts.Token).WaitAsync(TimeSpan.FromSeconds(2)));
            }
            finally
            {
                opLock.Release();
            }
        }
        finally { CleanupDir(folder); }
    }

    [Fact]
    public void WindowsStartAllowsSearchHostAndSkipsUnavailableIpv6Family()
    {
        var processes = new[]
        {
            new CarbonVPN.App.WindowsStart.Owner(10, 1, "CarbonVPN"),
            new CarbonVPN.App.WindowsStart.Owner(20, 1, "SearchHost")
        };
        var windows = new[] { new CarbonVPN.App.WindowsStart.Window(20, "Windows.UI.Core.CoreWindow") };
        Assert.True(CarbonVPN.App.WindowsStart.IsQuiet(10, 1, processes, windows, []));
        Assert.True(CarbonVPN.App.WindowsStart.IsOptionalTcpFamilyUnavailable(23, 50));
        Assert.True(CarbonVPN.App.WindowsStart.IsOptionalTcpFamilyUnavailable(23, 232));
        Assert.False(CarbonVPN.App.WindowsStart.IsOptionalTcpFamilyUnavailable(2, 50));
    }

    [Fact]
    public async Task ActivationUsesTheExistingPipeWithoutForwardingTheLauncherPath()
    {
        string pipe = "CarbonVPN.Test.Activation." + Guid.NewGuid().ToString("N");
        TaskCompletionSource<SingleInstanceMessage> received = new(TaskCreationOptions.RunContinuationsAsynchronously);
        using var cts = new CancellationTokenSource();
        var server = SingleInstanceChannel.StartServerAsync(msg => received.TrySetResult(msg), cts.Token, pipe);
        try
        {
            Assert.True(SingleInstanceChannel.TryActivate(out var copy, pipe));
            Assert.Null(copy);
            Assert.Equal(new SingleInstanceMessage("activate"), await received.Task.WaitAsync(TimeSpan.FromSeconds(4)));
        }
        finally
        {
            cts.Cancel();
            await server.WaitAsync(TimeSpan.FromSeconds(4));
        }
    }

    [Fact]
    public async Task SingleInstanceChannel_RoundTripsActivateAndDeepLink_AndRejectsUntrustedOrOversizedMessages()
    {
        string pipeName = "CarbonVPN.Test.SingleInstance." + Guid.NewGuid().ToString("N");
        ConcurrentQueue<SingleInstanceMessage> received = new();
        TaskCompletionSource<bool> twoReceived = new(TaskCreationOptions.RunContinuationsAsynchronously);

        using CancellationTokenSource cts = new();
        Task serverTask = SingleInstanceChannel.StartServerAsync(msg =>
        {
            received.Enqueue(msg);
            if (received.Count >= 2)
            {
                twoReceived.TrySetResult(true);
            }
        }, cts.Token, pipeNameOverride: pipeName);

        try
        {
            // Give server pipe a moment to bind.
            await Task.Delay(60);

            Assert.True(SingleInstanceChannel.TrySend(
                new SingleInstanceMessage("activate"),
                TimeSpan.FromSeconds(2),
                pipeName));

            Assert.True(SingleInstanceChannel.TrySend(
                new SingleInstanceMessage("deepLink", "carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub"),
                TimeSpan.FromSeconds(2),
                pipeName));

            await twoReceived.Task.WaitAsync(TimeSpan.FromSeconds(5));

            SingleInstanceMessage[] msgs = received.ToArray();
            Assert.Contains(msgs, m => m.Action == "activate");
            Assert.Contains(msgs, m => m.Action == "deepLink" && m.Uri == "carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub");

            // Untrusted server owner verifier must fail closed before writing payload.
            Assert.False(SingleInstanceChannel.TrySend(
                new SingleInstanceMessage("activate"),
                TimeSpan.FromSeconds(1),
                pipeName,
                verifyServerOwner: _ => false));

            // Oversized payload > 64 KiB must be rejected client-side.
            Assert.False(SingleInstanceChannel.TrySend(
                new SingleInstanceMessage("deepLink", new string('a', SingleInstanceChannel.MaxMessageBytes + 128)),
                TimeSpan.FromSeconds(1),
                pipeName));
        }
        finally
        {
            cts.Cancel();
            try { await serverTask.WaitAsync(TimeSpan.FromSeconds(3)); } catch { }
        }
    }

    [Theory]
    [InlineData(AppLanguages.Ru)]
    [InlineData(AppLanguages.En)]
    [InlineData(AppLanguages.ZhCn)]
    public void TrayMenu_AndVisualState_BuildLocalizedEntriesAndStatusesForAllStates(string language)
    {
        using IDisposable scope = AppLocalization.PushScope(language);

        IReadOnlyList<TrayMenuEntry> stoppedEntries = TrayMenu.BuildEntries(new TrayMenuState(CoreRunning: false, MainVpnEnabled: false));
        Assert.Contains(stoppedEntries, e => e.Command == TrayMenu.OpenWindow && e.IsDefault && !string.IsNullOrWhiteSpace(e.Label));
        Assert.Contains(stoppedEntries, e => e.Command == TrayMenu.ConnectVpn && !e.Disabled);
        Assert.DoesNotContain(stoppedEntries, e => e.Command == TrayMenu.DisconnectVpn);
        Assert.Contains(stoppedEntries, e => e.Command == TrayMenu.RefreshSubscription);
        Assert.Contains(stoppedEntries, e => e.Command == TrayMenu.Exit);

        IReadOnlyList<TrayMenuEntry> tunnelsOnlyEntries = TrayMenu.BuildEntries(new TrayMenuState(CoreRunning: true, MainVpnEnabled: false, Busy: true));
        Assert.Contains(tunnelsOnlyEntries, e => e.Command == TrayMenu.ConnectVpn && e.Disabled);
        Assert.Contains(tunnelsOnlyEntries, e => e.Command == TrayMenu.DisconnectVpn && e.Disabled);

        IReadOnlyList<TrayMenuEntry> connectedEntries = TrayMenu.BuildEntries(new TrayMenuState(CoreRunning: true, MainVpnEnabled: true));
        Assert.DoesNotContain(connectedEntries, e => e.Command == TrayMenu.ConnectVpn);
        Assert.Contains(connectedEntries, e => e.Command == TrayMenu.DisconnectVpn && !e.Disabled);

        var stopped = new TrayState(
            CoreRunning: false, MainVpnEnabled: false, MainBlocked: false, MainConfirmed: false,
            MainDirect: false, GuardEnabled: false, GuardState: "disabled",
            ConnectionMode: ConnectionModes.Tun, Language: language, MainSelectionMode: "auto",
            MainCountryCode: "DE", MainPinnedServer: null, ActiveMainNode: null,
            ActiveCountryCode: "DE", ActiveCountryNameRu: "DE", LastError: null);
        var (stoppedIcon, stoppedText) = TrayController.ComputeVisualState(stopped);
        Assert.Equal(TrayController.TrayIconState.Stopped, stoppedIcon);
        Assert.Equal(AppLocalization.T("app.tray.status.stopped", language), stoppedText);

        var (activeIcon, activeText) = TrayController.ComputeVisualState(stopped with
        {
            CoreRunning = true,
            MainVpnEnabled = true,
            MainConfirmed = true,
            MainCountryCode = "DE",
            ConnectionMode = ConnectionModes.SystemProxy,
            SystemProxyActive = true
        });
        Assert.Equal(TrayController.TrayIconState.MainActive, activeIcon);
        Assert.Contains(AppLocalization.CountryName("DE", "DE", language), activeText);
        Assert.Contains(AppLocalization.T("app.tray.proxySuffix", language), activeText);

        var working = stopped with { CoreRunning = true, MainVpnEnabled = true, MainConfirmed = true };
        foreach (var (state, icon, key) in new[]
        {
            (working with { ConnectionMode = ConnectionModes.SystemProxy }, TrayController.TrayIconState.Stopped, "proxy.inactive"),
            (working with { RecoveryIssue = "empty" }, TrayController.TrayIconState.Stopped, "recovery.checkRoute"),
            (working with { RecoveryIssue = "failed" }, TrayController.TrayIconState.Stopped, "recovery.unconfirmed"),
            (working with { RecoveryIssue = "retrying" }, TrayController.TrayIconState.Stopped, "recovery.retrying"),
            (working with { RecoveryIssue = "tunnel" }, TrayController.TrayIconState.CoreOnly, "recovery.tunnel"),
            (working with { MainDirect = true }, TrayController.TrayIconState.Stopped, "app.tray.status.direct")
        })
        {
            var visual = TrayController.ComputeVisualState(state);
            Assert.Equal(icon, visual.IconState);
            Assert.Equal(AppLocalization.T(key, language), visual.StatusText);
            Assert.NotEqual(key, visual.StatusText);
        }

        var (tunnelsIcon, tunnelsText) = TrayController.ComputeVisualState(stopped with
        {
            CoreRunning = true,
            MainVpnEnabled = false,
            MainConfirmed = true
        });
        Assert.Equal(TrayController.TrayIconState.CoreOnly, tunnelsIcon);
        Assert.Equal(AppLocalization.F("app.tray.status.tunnelsOnly", string.Empty), tunnelsText);

        var (guardLockedIcon, guardLockedText) = TrayController.ComputeVisualState(stopped with
        {
            CoreRunning = true,
            MainVpnEnabled = true,
            MainConfirmed = true,
            GuardEnabled = true,
            GuardState = "locked"
        });
        Assert.Equal(TrayController.TrayIconState.Stopped, guardLockedIcon);
        Assert.Equal(AppLocalization.T("app.tray.status.guardLocked", language), guardLockedText);
    }

    [Fact]
    public async Task TrayController_DispatchesCommands_HonorsGuardConfirmation_AndDisposesCleanly()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.En);
        string tempDir = CreateTempDir("tray-ctrl");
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

                int showWindowCalls = 0;
                int startCoreCalls = 0;
                int exitCalls = 0;
                bool confirmResult = false;
                int confirmPrompts = 0;
                string message = "";
                bool changeGuard = false;
                FakeTrayIconSurface iconSurface = new();

                using TrayController tray = new(
                    controller,
                    dispatcher,
                    showWindowAction: () => showWindowCalls++,
                    startCoreAction: async bypass =>
                    {
                        startCoreCalls++;
                        return await controller.StartCoreAsync(bypass);
                    },
                    exitApplicationAction: () =>
                    {
                        exitCalls++;
                        return Task.CompletedTask;
                    },
                    iconSurface: iconSurface,
                    guardConfirmOverride: (prompt, _) =>
                    {
                        confirmPrompts++;
                        message = prompt;
                        if (changeGuard) controller.SetGuardEnabledForTests(false);
                        return Task.FromResult(confirmResult);
                    });

                // Initial stopped snapshot updated icon surface.
                Assert.True(iconSurface.UpdateCount >= 1);
                Assert.False(tray.BuildMenuState().CoreRunning);

                // OpenWindow command invokes show action.
                await tray.DispatchMenuCommandAsync(TrayMenu.OpenWindow);
                Assert.Equal(1, showWindowCalls);

                // ConnectVpn starts core and updates menu state.
                await tray.DispatchMenuCommandAsync(TrayMenu.ConnectVpn);
                Assert.Equal(1, startCoreCalls);
                Assert.True(tray.BuildMenuState().CoreRunning);

                // Without Guard, warn about direct traffic before the rules stop.
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.True(tray.BuildMenuState().CoreRunning);
                Assert.Equal(1, confirmPrompts);
                confirmResult = true;
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.False(tray.BuildMenuState().CoreRunning);
                Assert.Equal(2, confirmPrompts);
                confirmPrompts = 0;
                // Exit without Guard exits directly without prompt.
                await tray.DispatchMenuCommandAsync(TrayMenu.Exit);
                Assert.Equal(0, confirmPrompts);
                Assert.Equal(1, exitCalls);

                // With Guard enabled: Disconnect and Exit must prompt; decline cancels, accept proceeds.
                await tray.DispatchMenuCommandAsync(TrayMenu.ConnectVpn);
                Assert.True(tray.BuildMenuState().CoreRunning);
                controller.SetGuardEnabledForTests(true);

                confirmResult = false;
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.Equal(1, confirmPrompts);
                Assert.True(tray.BuildMenuState().CoreRunning);

                confirmResult = true;
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.Equal(2, confirmPrompts);
                Assert.False(tray.BuildMenuState().CoreRunning);

                confirmResult = false;
                await tray.DispatchMenuCommandAsync(TrayMenu.Exit);
                Assert.Equal(3, confirmPrompts);
                Assert.Equal(1, exitCalls);

                confirmResult = true;
                await tray.DispatchMenuCommandAsync(TrayMenu.Exit);
                Assert.Equal(4, confirmPrompts);
                Assert.Equal(2, exitCalls);

                // A modeless confirmation can remain open while the main
                // window changes Guard. Do not apply a different consequence.
                await tray.DispatchMenuCommandAsync(TrayMenu.ConnectVpn);
                Assert.True(tray.BuildMenuState().CoreRunning);
                changeGuard = true;
                await tray.DispatchMenuCommandAsync(TrayMenu.Exit);
                Assert.Equal(5, confirmPrompts);
                Assert.Equal(2, exitCalls);
                controller.SetGuardEnabledForTests(true);
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.True(tray.BuildMenuState().CoreRunning);
                Assert.Equal(6, confirmPrompts);
                changeGuard = false;
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.False(tray.BuildMenuState().CoreRunning);
                Assert.Contains("IP", message);
                Assert.Contains(AppLocalization.T("recovery.nextManual"), message);

                var auto = controller.GetTrayState() with { AutostartEnabled = true, MainVpnEnabled = false };
                Assert.Equal(AppLocalization.T("recovery.nextTunnels"), TrayController.NextStart(auto));
                Assert.Equal(AppLocalization.T("recovery.nextLocked"), TrayController.NextStart(auto with { GuardEnabled = true }));
                Assert.Equal(AppLocalization.T("recovery.nextAuto"), TrayController.NextStart(auto with { MainVpnEnabled = true }));

                tray.Dispose();
                Assert.True(iconSurface.Disposed);

                // Commands after Dispose must be no-ops.
                await tray.DispatchMenuCommandAsync(TrayMenu.OpenWindow);
                Assert.Equal(1, showWindowCalls);
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task TrayController_RefreshSubscription_ReportsOutcomesBusyGuardAndZeroSnapshots()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.En);
        string tempDir = CreateTempDir("tray-refresh");
        const string bodyV1 = """
            proxies:
              - name: "DE Alpha"
                type: vless
                server: 127.0.0.2
                port: 31242
                uuid: 11111111-1111-1111-1111-111111111111
              - name: "FI Keep"
                type: vless
                server: 127.0.0.3
                port: 31243
                uuid: 22222222-2222-2222-2222-222222222222
            """;
        const string bodyV2 = """
            proxies:
              - name: "DE Alpha"
                type: vless
                server: 127.0.0.9
                port: 31242
                uuid: 11111111-1111-1111-1111-111111111111
              - name: "FI Keep"
                type: vless
                server: 127.0.0.3
                port: 31243
                uuid: 22222222-2222-2222-2222-222222222222
            """;

        int temporaryFailures = 0;
        int statusCode = 200;
        string responseBody = bodyV1;
        int requestCount = 0;
        ManualResetEventSlim? enteredServer = null;
        ManualResetEventSlim? releaseServer = null;

        using var server = new LocalHttpServer((_, _) =>
        {
            Interlocked.Increment(ref requestCount);
            if (Interlocked.Exchange(ref temporaryFailures, 0) > 0) return (503, "Busy", [], []);
            enteredServer?.Set();
            releaseServer?.Wait(TimeSpan.FromSeconds(10));
            return statusCode == 200
                ? (200, "OK", [], Encoding.UTF8.GetBytes(responseBody))
                : (statusCode, "Error", [], Encoding.UTF8.GetBytes("temporary failure"));
        });

        try
        {
            await RunOnStaDispatcherAsync(async dispatcher =>
            {
                using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await controller.InitializeAsync();
                await controller.ManageSubscriptionAsync(new("add", Source: server.Origin, Title: "Panel"));
                await controller.SetSimpleModeAsync(new(false));

                List<TrayRefreshUpdate> updates = [];
                controller.SubscriptionRefreshUpdated += updates.Add;

                FakeTrayIconSurface iconSurface = new();
                using TrayController tray = new(
                    controller,
                    dispatcher,
                    showWindowAction: () => { },
                    startCoreForTrayAction: _ => Task.FromResult(controller.GetTrayState()),
                    exitApplicationAction: () => Task.CompletedTask,
                    iconSurface: iconSurface);

                long baselineSnapshots = controller.SnapshotBuildCount;

                // 1. Successful refresh (unchanged catalog) still shows Info balloon and notifies UI, with 0 snapshots.
                await tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                Assert.Equal(baselineSnapshots, controller.SnapshotBuildCount);
                Assert.Equal([TrayRefreshOutcomeKind.Started, TrayRefreshOutcomeKind.Succeeded], updates.Select(u => u.Kind));
                var firstBalloon = Assert.Single(iconSurface.Balloons);
                Assert.Equal(Forms.ToolTipIcon.Info, firstBalloon.Icon);
                Assert.Equal(AppLocalization.T("app.tray.refreshDone"), firstBalloon.Message);

                // 2. Successful refresh with updated endpoint commits new catalog and shows Info balloon.
                updates.Clear();
                iconSurface.Balloons.Clear();
                responseBody = bodyV2;
                await tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                Assert.Equal(baselineSnapshots, controller.SnapshotBuildCount);
                Assert.Equal([TrayRefreshOutcomeKind.Started, TrayRefreshOutcomeKind.Succeeded], updates.Select(u => u.Kind));
                Assert.Single(iconSurface.Balloons);
                Assert.Equal(Forms.ToolTipIcon.Info, iconSurface.Balloons[0].Icon);

                updates.Clear();
                iconSurface.Balloons.Clear();
                int beforeRetry = requestCount;
                temporaryFailures = 1;
                await tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                Assert.Equal(beforeRetry + 2, requestCount);
                Assert.Equal([TrayRefreshOutcomeKind.Started, TrayRefreshOutcomeKind.Succeeded], updates.Select(u => u.Kind));
                Assert.Equal(baselineSnapshots, controller.SnapshotBuildCount);

                // 3. Temporary HTTP 500 error reports SavedServers on BOTH first and repeated clicks.
                statusCode = 500;
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    updates.Clear();
                    iconSurface.Balloons.Clear();
                    await tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                    Assert.Equal([TrayRefreshOutcomeKind.Started, TrayRefreshOutcomeKind.SavedServers], updates.Select(u => u.Kind));
                    Assert.True(updates[1].OpenProfiles);
                    var balloon = Assert.Single(iconSurface.Balloons);
                    Assert.Equal(Forms.ToolTipIcon.Warning, balloon.Icon);
                    Assert.Equal(AppLocalization.T("app.tray.refreshSavedServers"), balloon.Message);
                }

                // 4. Hard failure (HTTP 404 panel refusal) reports Failed with OpenProfiles=true and Warning balloon.
                statusCode = 404;
                updates.Clear();
                iconSurface.Balloons.Clear();
                await tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                Assert.Equal([TrayRefreshOutcomeKind.Started, TrayRefreshOutcomeKind.Failed], updates.Select(u => u.Kind));
                Assert.True(updates[1].OpenProfiles);
                var hardBalloon = Assert.Single(iconSurface.Balloons);
                Assert.Equal(Forms.ToolTipIcon.Warning, hardBalloon.Icon);
                Assert.Contains("Panel", hardBalloon.Message);

                // 5. Busy guard disables only RefreshSubscription in tray menu and ignores overlapping clicks.
                statusCode = 200;
                updates.Clear();
                iconSurface.Balloons.Clear();
                using var entered = new ManualResetEventSlim(false);
                using var release = new ManualResetEventSlim(false);
                enteredServer = entered;
                releaseServer = release;
                try
                {
                    int beforeInFlight = Volatile.Read(ref requestCount);
                    Task inFlight = tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                    Assert.True(entered.Wait(TimeSpan.FromSeconds(5)));

                    TrayMenuState busyMenu = tray.BuildMenuState();
                    Assert.True(busyMenu.RefreshingSubscriptions);
                    IReadOnlyList<TrayMenuEntry> entries = TrayMenu.BuildEntries(busyMenu);
                    Assert.Contains(entries, e => e.Command == TrayMenu.RefreshSubscription && e.Disabled);
                    Assert.Contains(entries, e => e.Command == TrayMenu.ConnectVpn && !e.Disabled);

                    // Second click while in-flight must be ignored.
                    await tray.DispatchMenuCommandAsync(TrayMenu.RefreshSubscription);
                    release.Set();
                    await inFlight;

                    Assert.Equal(beforeInFlight + 1, Volatile.Read(ref requestCount));
                    Assert.False(tray.BuildMenuState().RefreshingSubscriptions);
                    Assert.Equal([TrayRefreshOutcomeKind.Started, TrayRefreshOutcomeKind.Succeeded], updates.Select(u => u.Kind));
                }
                finally
                {
                    enteredServer = null;
                    releaseServer = null;
                    release.Set();
                }
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task CatalogReload_ClosesStaleConnectionsOnModifiedNodeOnly()
    {
        var before = SubscriptionPipeline.Default.Parse("""
            proxies:
              - name: "DE Alpha"
                type: vless
                server: 127.0.0.2
                port: 31242
                uuid: 11111111-1111-1111-1111-111111111111
              - name: "FI Keep"
                type: vless
                server: 127.0.0.3
                port: 31243
                uuid: 22222222-2222-2222-2222-222222222222
            """).Nodes;
        var after = SubscriptionPipeline.Default.Parse("""
            proxies:
              - name: "DE Alpha"
                type: vless
                server: 127.0.0.9
                port: 31242
                uuid: 11111111-1111-1111-1111-111111111111
              - name: "FI Keep"
                type: vless
                server: 127.0.0.3
                port: 31243
                uuid: 22222222-2222-2222-2222-222222222222
            """).Nodes;

        HashSet<string> modified = CatalogIdentity.ChangedNodeNames(before, after);
        Assert.Equal(["DE Alpha"], modified.ToArray());

        List<string> closedIds = [];
        string connectionsJson = """
            {
              "connections": [
                { "id": "conn-modified", "chains": ["DE Alpha", "MAIN-VPN"], "metadata": { "host": "2ip.ru", "destinationIP": "195.201.201.32" } },
                { "id": "conn-unchanged", "chains": ["FI Keep", "TUNNEL-1"], "metadata": { "host": "example.com", "destinationIP": "93.184.216.34" } },
                { "id": "conn-direct", "chains": ["DIRECT"], "metadata": { "host": "local.test", "destinationIP": "192.168.1.5" } },
                { "id": "conn-loopback", "chains": ["DE Alpha", "MAIN-VPN"], "metadata": { "host": "localhost", "destinationIP": "127.0.0.1" } }
              ]
            }
            """;

        using var apiServer = new LocalHttpServer((path, _) =>
        {
            if (string.Equals(path, "/connections", StringComparison.Ordinal))
                return (200, "OK", [], Encoding.UTF8.GetBytes(connectionsJson));
            if (path.StartsWith("/connections/", StringComparison.Ordinal))
            {
                closedIds.Add(path["/connections/".Length..]);
                return (204, "No Content", [], []);
            }
            return (404, "Not Found", [], []);
        });

        using var api = new MihomoApiClient(apiServer.Port, "secret");
        var routing = new RoutingEngine();
        await routing.CloseMainConnectionsBestEffortAsync(
            api,
            isRunning: true,
            new AppConfig(),
            new Dictionary<string, string>(StringComparer.Ordinal) { ["MAIN-VPN"] = "DE Alpha", ["TUNNEL-1"] = "FI Keep" },
            CancellationToken.None,
            modified);

        Assert.Equal(["conn-modified"], closedIds);
    }

    [Fact]
    public void TrayClicksBelongToTheirOwnNotificationEvenAfterFailuresAndDismissals()
    {
        var actions = new TrayBalloonActions();
        List<string> opened = [];
        actions.Send(() => true, () => opened.Add("profiles"));
        actions.Send(() => false, () => opened.Add("unsent"));
        actions.Send(() => true, () => opened.Add("dismissed"));
        actions.Send(() => true, () => opened.Add("help"));
        actions.Complete(true);
        Assert.Equal(["profiles"], opened);
        actions.Complete(false);
        actions.Complete(true);
        actions.Send(() => true, () => opened.Add("stale"));
        actions.Clear();
        actions.Complete(true);
        Assert.Equal(["profiles", "help"], opened);

        // Sending more than 16 unacknowledged balloons must evict the oldest entry instead of going permanently silent.
        int published = 0;
        for (int i = 0; i < 20; i++)
        {
            int idx = i;
            actions.Send(() => { published++; return true; }, () => opened.Add($"n{idx}"));
        }
        Assert.Equal(20, published);
        opened.Clear();
        actions.Complete(true);
        Assert.Equal(["n4"], opened);
    }

    [Fact]
    public async Task SuspendedWindowDeliversCommandsOnceInOrderAndCancelsReviewOnClose()
    {
        string folder = CreateTempDir("window-events");
        try
        {
            await RunOnStaDispatcherAsync(async _ =>
            {
                using var app = new VpnController(folder, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await app.InitializeAsync();
                var delivered = new List<string>();
                string? importToken = null;
                bool blocked = false;
                var window = new MainWindow(app, _ => throw new InvalidOperationException(),
                    _ => throw new InvalidOperationException(), preferencesDataDir: folder)
                {
                    SkipWebViewInitForTests = true,
                    WebMessageSinkForTests = json =>
                    {
                        if (blocked) return false;
                        using var doc = JsonDocument.Parse(json);
                        var message = doc.RootElement;
                        string name = message.GetProperty("event").GetString()!;
                        if (name == "deepLinkImport") importToken = message.GetProperty("data").GetProperty("token").GetString();
                        if (name == "toast") delivered.Add("toast:" + message.GetProperty("data").GetProperty("kind").GetString());
                        if (name is "openHelp" or "openProfiles" or "deepLinkImport") delivered.Add(name);
                        return true;
                    }
                };
                window.PrepareForBackgroundTest();
                window.ShowAndActivate();
                try
                {
                    Assert.True((await window.HandleIpcMessageAsync("""{"action":"getState"}""")).Ok);
                    Assert.True((await window.HandleIpcMessageAsync("""{"action":"uiReady"}""")).Ok);
                    using var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
                    listener.Start();
                    var endpoint = (System.Net.IPEndPoint)listener.LocalEndpoint;
                    var url = Uri.EscapeDataString($"http://127.0.0.1:{endpoint.Port}/synthetic");
                    window.SetWebViewSuspendingForTests(true);
                    window.ShowHelp();
                    window.HandleIncomingDeepLink("carbonvpn://install-config?url=not-a-valid-url");
                    window.HandleIncomingDeepLink("carbonvpn://install-config?url=" + url);
                    window.ShowProfiles();
                    Assert.Empty(delivered);
                    window.SetWebViewSuspendingForTests(false);
                    blocked = true;
                    window.TriggerActivityChangedForTests();
                    Assert.Empty(delivered);
                    blocked = false;
                    window.TriggerActivityChangedForTests();
                    window.TriggerActivityChangedForTests();
                    Assert.Equal(["openHelp", "toast:error", "deepLinkImport", "openProfiles"], delivered);
                    Assert.False(string.IsNullOrEmpty(importToken));
                    var review = window.HandleIpcMessageAsync(JsonSerializer.Serialize(new
                    {
                        action = "reviewImport", payload = new { action = "add", importToken }
                    }));
                    using var pending = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(4));
                    Assert.False(review.IsCompleted);
                    window.AllowClose = true;
                    window.Close();
                    Assert.False((await review.WaitAsync(TimeSpan.FromSeconds(3))).Ok);
                    window.ShowHelp();
                    Assert.Equal(4, delivered.Count);
                    Assert.Empty(app.GetSnapshot().Subscriptions);
                }
                finally
                {
                    if (window.IsVisible) { window.AllowClose = true; window.Close(); }
                }
            });
        }
        finally { CleanupDir(folder); }
    }

    [Fact]
    public async Task MainWindow_LifecycleHideRestoreSuspendRecovery_AndIpcDispatch_WorkEndToEnd()
    {
        using IDisposable langScope = AppLocalization.BeginIsolatedDefaultScope(AppLanguages.Ru);
        string tempDir = CreateTempDir("main-window");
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

                MainWindow window = new(
                    controller,
                    startCoreHandler: bypass => controller.StartCoreAsync(bypass),
                    installUpdateHandler: _ => Task.FromResult(controller.GetSnapshot()),
                    prewarmedEnvironmentTask: null,
                    preferencesDataDir: tempDir)
                {
                    SkipWebViewInitForTests = true
                };

                try
                {
                    // Before Show(), window is inactive and UI streaming is paused.
                    window.PrepareForBackgroundTest();
                    Assert.False(window.ShowInTaskbar);
                    Assert.False(window.ShowActivated);
                    Assert.False(window.IsVisible);
                    Assert.False(controller.IsUiStreamingActive);

                    // ShowAndActivate activates streaming and IPC.
                    window.ShowAndActivate();
                    Assert.False(window.IsActive);
                    Assert.Throws<InvalidOperationException>(window.PrepareForBackgroundTest);
                    var activeState = window.GetLifecycleStateForTests();
                    Assert.True(activeState.WindowActive);
                    Assert.True(activeState.IpcActive);
                    Assert.True(controller.IsUiStreamingActive);

                    // HideToTray pauses streaming and marks inactive.
                    window.HideToTray();
                    var hiddenState = window.GetLifecycleStateForTests();
                    Assert.False(hiddenState.WindowActive);
                    Assert.False(hiddenState.IpcActive);
                    Assert.True(hiddenState.WasInactive);
                    Assert.False(controller.IsUiStreamingActive);

                    // Restoring window while WebView2 TrySuspendAsync is in-flight must preserve PendingStateSync.
                    window.SetWebViewSuspendingForTests(true);
                    window.ShowAndActivate();
                    var restoringDuringSuspend = window.GetLifecycleStateForTests();
                    Assert.True(restoringDuringSuspend.WindowActive);
                    Assert.True(restoringDuringSuspend.IpcActive);
                    Assert.True(restoringDuringSuspend.PendingStateSync);
                    Assert.True(restoringDuringSuspend.WasInactive);

                    window.SetWebViewSuspendingForTests(false);
                    window.TriggerActivityChangedForTests();

                    // Close() when AllowClose=false hides to tray instead of closing the window.
                    window.AllowClose = false;
                    window.Close();
                    Assert.False(window.IsVisible);
                    Assert.False(controller.IsUiStreamingActive);

                    // Restore from minimized state via ShowAndActivate().
                    window.Show();
                    window.WindowState = WindowState.Minimized;
                    window.TriggerActivityChangedForTests();
                    Assert.False(window.GetLifecycleStateForTests().WindowActive);

                    window.ShowAndActivate();
                    Assert.Equal(WindowState.Normal, window.WindowState);
                    Assert.True(window.GetLifecycleStateForTests().WindowActive);

                    // Deep-link queuing and IPC consumption.
                    window.HandleIncomingDeepLink("carbonvpn://install-config?url=https%3A%2F%2Fexample.com%2Fsub");
                    var deepLinkRes = await window.HandleIpcMessageAsync("""{"id":"1","action":"getPendingDeepLink","payload":{}}""");
                    Assert.True(deepLinkRes.Ok);
                    Assert.NotNull(deepLinkRes.Data);

                    // IPC getState, getUiPreferences, setAccent, setLanguage, saveTunnel.
                    var getStateRes = await window.HandleIpcMessageAsync("""{"id":"2","action":"getState","payload":{}}""");
                    Assert.True(getStateRes.Ok);
                    Assert.IsType<AppStateSnapshot>(getStateRes.Data);
                    Assert.True(window.SelfTestGetStateVerified);

                    var setAccentRes = await window.HandleIpcMessageAsync("""{"id":"3","action":"setAccent","payload":{"accent":"amethyst"}}""");
                    Assert.True(setAccentRes.Ok);
                    Assert.Equal("amethyst", new UiPreferencesStore(tempDir).Read().Accent);

                    var setLangRes = await window.HandleIpcMessageAsync("""{"id":"4","action":"setLanguage","payload":{"language":"en"}}""");
                    Assert.True(setLangRes.Ok);
                    AppStateSnapshot langSnap = Assert.IsType<AppStateSnapshot>(setLangRes.Data);
                    Assert.Equal(AppLanguages.En, langSnap.Language);

                    // Invalid accent / unknown IPC action must fail with sanitized error (no raw secrets/YAML).
                    var badAccent = await window.HandleIpcMessageAsync("""{"id":"5","action":"setAccent","payload":{"accent":"not-a-color"}}""");
                    Assert.False(badAccent.Ok);
                    Assert.False(string.IsNullOrWhiteSpace(badAccent.Error));

                    var badTunnel = await window.HandleIpcMessageAsync("""{"id":"6","action":"saveTunnel","payload":{"id":"bad,id","name":"X","processes":["app.exe"]}}""");
                    Assert.False(badTunnel.Ok);
                    Assert.False(string.IsNullOrWhiteSpace(badTunnel.Error));

                    var unknown = await window.HandleIpcMessageAsync("""{"id":"7","action":"unknown"}""");
                    Assert.False(unknown.Ok);
                    Assert.Equal("7", unknown.Id);
                    Assert.Equal("response", unknown.Type);

                    var malformed = await window.HandleIpcMessageAsync("{");
                    Assert.False(malformed.Ok);
                    Assert.Empty(malformed.Id);
                }
                finally
                {
                    window.AllowClose = true;
                    window.Close();
                }
            });
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    private sealed class FakeTrayIconSurface : ITrayIconSurface
    {
        public int UpdateCount { get; private set; }
        public string? LastTooltip { get; private set; }
        public List<(string Title, string Message, Forms.ToolTipIcon Icon)> Balloons { get; } = [];
        public bool Disposed { get; private set; }

        public void Update(Icon icon, string tooltip)
        {
            UpdateCount++;
            LastTooltip = tooltip;
        }

        public void ShowBalloon(string title, string message, Forms.ToolTipIcon icon) =>
            Balloons.Add((title, message, icon));

        public void Dispose() => Disposed = true;
    }

    internal static Task RunOnStaDispatcherAsync(Func<Dispatcher, Task> action)
    {
        TaskCompletionSource<bool> tcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Thread thread = new(() =>
        {
            Dispatcher dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));

            async void RunAsync()
            {
                try
                {
                    await action(dispatcher);
                    tcs.TrySetResult(true);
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

            dispatcher.BeginInvoke(RunAsync);
            Dispatcher.Run();
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        return tcs.Task;
    }

    private static string CreateTempDir(string prefix)
    {
        string path = Path.Combine(Path.GetTempPath(), $"CarbonVPN_App_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupDir(string path)
    {
        if (!Directory.Exists(path)) return;
        for (int i = 0; i < 6; i++)
        {
            try
            {
                Directory.Delete(path, recursive: true);
                return;
            }
            catch
            {
                Thread.Sleep(150);
            }
        }
    }
}
