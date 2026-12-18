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
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, SampleSeedYaml, Encoding.UTF8);

        try
        {
            VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedFile)
            {
                IsPreviewMode = true
            };
            await controller.InitializeAsync();
            await controller.StartCoreAsync(bypassForeignCheck: true);

            // Trigger concurrent snapshot reads, preview calibration, and repeated Dispose calls.
            Task snapLoop = Task.Run(() =>
            {
                for (int i = 0; i < 50; i++)
                {
                    _ = controller.GetSnapshot();
                }
            });

            await snapLoop;
            controller.Dispose();
            controller.Dispose(); // Idempotent second dispose must never throw.
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public async Task PingOrchestrator_CancelsInFlightPingAndDisposesManualSlotsCleanly()
    {
        string tempDir = CreateTempDir("ping-dispose");
        try
        {
            bool disposed = false;
            AppConfig cfg = new();
            List<ServerNode> nodes =
            [
                new() { Name = "Node-1", Server = "198.51.100.1", Port = 443 },
                new() { Name = "Node-2", Server = "198.51.100.2", Port = 443 }
            ];
            using SemaphoreSlim opLock = new(1, 1);

            PingOrchestrator orchestrator = new(new PingOrchestratorHost
            {
                IsDisposed = () => disposed,
                ThrowIfDisposed = () => ObjectDisposedException.ThrowIf(disposed, typeof(PingOrchestrator)),
                IsPreviewMode = () => false,
                IsSelfTestMode = () => false,
                IsCoreRunning = () => false,
                GetLiveApiClient = () => null,
                GetMihomoExePath = () => Path.Combine(tempDir, "missing-mihomo.exe"),
                GetProbeWorkDir = () => Path.Combine(tempDir, "probe"),
                GetConfig = () => cfg,
                GetNodes = () => nodes,
                GetCountries = () => [],
                GetActiveMainNode = () => null,
                IsPreferredHotspotInterfaceUp = () => true,
                UpdateAdapters = _ => { },
                TryAcquireOpLockZeroAsync = ct => opLock.WaitAsync(0, ct),
                ReleaseOpLock = () => opLock.Release(),
                OnPingsCommitted = _ => { },
                GetSnapshot = () => new AppStateSnapshot()
            });

            using CancellationTokenSource cts = new();
            Task<int?> inFlight = orchestrator.PingServerAsync("Node-1", cts.Token);
            await Task.Delay(50);

            disposed = true;
            orchestrator.Dispose();
            orchestrator.Dispose(); // Must be idempotent.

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
            "--staged-file", "\"C:\\Temp\\CarbonVPN-Setup.exe\"",
            "--proxy-port", "10808",
            "--start-on-launch"
        ]);
        Assert.True(update.ApplyUpdate);
        Assert.Equal(4242, update.ParentPid);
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
            ConnectionMode = ConnectionModes.SystemProxy
        });
        Assert.Equal(TrayController.TrayIconState.MainActive, activeIcon);
        Assert.Contains(AppLocalization.CountryName("DE", "DE", language), activeText);
        Assert.Contains(AppLocalization.T("app.tray.proxySuffix", language), activeText);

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
                    guardConfirmOverride: (_, _) =>
                    {
                        confirmPrompts++;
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

                // DisconnectVpn stops core.
                await tray.DispatchMenuCommandAsync(TrayMenu.DisconnectVpn);
                Assert.False(tray.BuildMenuState().CoreRunning);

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
                    installUpdateHandler: () => Task.FromResult(controller.GetSnapshot()),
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
