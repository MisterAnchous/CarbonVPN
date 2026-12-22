using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

// Fully isolated tests for System Proxy mode:
// Uses in-memory ISystemProxyBackend and temp data directories — NEVER touches real HKCU Internet Settings or live TUN.
[Collection("ClashLoopback")]
public sealed class SystemProxyTests
{
    private const string SampleDeVlessUri =
        "vless://33333333-3333-3333-3333-333333333333@203.0.113.30:443?encryption=none&security=tls&sni=de.example.com&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20Frankfurt";

    private sealed class FakeSystemProxyBackend : ISystemProxyBackend
    {
        private readonly object _lock = new();
        public SystemProxyState Current { get; private set; }
        public int WriteCount { get; private set; }
        public int NotifyCount { get; private set; }
        public bool ThrowOnNextWrite { get; set; }
        public bool IgnoreNextWrite { get; set; }
        public bool FailNotifications { get; set; }
        public List<SystemProxyState> History { get; } = [];

        public FakeSystemProxyBackend(SystemProxyState? initial = null)
        {
            Current = initial ?? new SystemProxyState(false, null, null, null);
        }

        public SystemProxyState ReadCurrent()
        {
            lock (_lock)
            {
                return Current;
            }
        }

        public void Write(SystemProxyState state)
        {
            lock (_lock)
            {
                if (ThrowOnNextWrite)
                {
                    ThrowOnNextWrite = false;
                    throw new IOException("Simulated registry write failure");
                }

                if (IgnoreNextWrite)
                {
                    IgnoreNextWrite = false;
                    return;
                }
                Current = state;
                WriteCount++;
                History.Add(state);
            }
        }

        public void NotifySettingsChanged()
        {
            lock (_lock)
            {
                NotifyCount++;
                if (FailNotifications) throw new IOException("Simulated notification failure");
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CoreExitBeforeOrDuringEnableCannotLeaveADeadProxy(bool exitDuringWrite)
    {
        string dir = CreateTempDir("exitrace");
        try
        {
            var initial = new SystemProxyState(false, null, null, "http://pac.invalid/");
            var backend = new FakeSystemProxyBackend(initial);
            var proxy = new SystemProxyManager(dir, backend);
            Assert.Throws<InvalidOperationException>(() => proxy.EnableWhileRunning(7890,
                () => exitDuringWrite && backend.WriteCount == 0));
            Assert.Equal(exitDuringWrite ? 2 : 0, backend.WriteCount);
            Assert.Equal(initial, backend.Current);
            Assert.False(proxy.IsApplied);
            Assert.Empty(Directory.GetFiles(dir));
        }
        finally { CleanupDir(dir); }
    }

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_sysproxy_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static int AllocateFreeLoopbackPort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    [Fact]
    public async Task Generate_SystemProxyMode_DisablesTunUsesLoopbackMixedPortAndPassesMihomoValidation()
    {
        string workDir = CreateTempDir("gen");
        try
        {
            var parsed = SubscriptionService.ParseSubscriptionYaml(SampleDeVlessUri);
            int mixedPort = AllocateFreeLoopbackPort();
            int apiPort = AllocateFreeLoopbackPort();
            AppConfig cfg = new()
            {
                ConnectionMode = ConnectionModes.SystemProxy,
                MainVpnEnabled = true,
                MainSelectionMode = "CountryAuto",
                MainCountryCode = "DE",
                MixedPort = mixedPort,
                ApiPort = apiPort,
                ApiSecret = "0123456789abcdef0123456789abcdef",
                GuardEnabled = true // Even if flag were set, enableTun: false must not emit Guard-only resolvers
            };

            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(
                cfg,
                parsed.Nodes,
                enableTun: false,
                overrideMixedPort: mixedPort,
                overrideApiPort: apiPort,
                overrideProbePorts: []);

            YamlStream yaml = new();
            using StringReader reader = new(generated.Yaml);
            yaml.Load(reader);
            YamlMappingNode root = (YamlMappingNode)yaml.Documents[0].RootNode;

            Assert.Equal(mixedPort.ToString(), root[new YamlScalarNode("mixed-port")].ToString());
            Assert.Equal("127.0.0.1", root[new YamlScalarNode("bind-address")].ToString());
            Assert.Equal("false", root[new YamlScalarNode("allow-lan")].ToString());

            YamlMappingNode tun = (YamlMappingNode)root[new YamlScalarNode("tun")];
            Assert.Equal("false", tun[new YamlScalarNode("enable")].ToString());
            Assert.Equal("false", tun[new YamlScalarNode("auto-route")].ToString());
            Assert.Equal("false", tun[new YamlScalarNode("strict-route")].ToString());

            YamlMappingNode dns = (YamlMappingNode)root[new YamlScalarNode("dns")];
            YamlSequenceNode proxyServerNs = (YamlSequenceNode)dns[new YamlScalarNode("proxy-server-nameserver")];
            Assert.Contains(proxyServerNs.Children, c => c.ToString() == "system");

            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, workDir);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public void SystemProxyManager_EnableAndRestore_PreservesNoProxyStateAndSetsProperBypassList()
    {
        string dir = CreateTempDir("clean");
        try
        {
            SystemProxyState original = new(false, null, null, null);
            FakeSystemProxyBackend backend = new(original);
            SystemProxyManager manager = new(dir, backend);

            manager.Enable(28757);

            Assert.True(manager.IsApplied);
            Assert.Equal(28757, manager.AppliedPort);
            Assert.True(File.Exists(manager.BackupFilePath));
            Assert.True(backend.Current.ProxyEnable);
            Assert.Equal("127.0.0.1:28757", backend.Current.ProxyServer);
            Assert.Equal(SystemProxyManager.DefaultBypassList, backend.Current.ProxyOverride);
            Assert.Null(backend.Current.AutoConfigUrl);
            Assert.Equal(1, backend.NotifyCount);

            // Verify LAN & loopback bypass coverage
            string bypass = backend.Current.ProxyOverride!;
            Assert.Contains("localhost", bypass, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("127.*", bypass, StringComparison.Ordinal);
            Assert.Contains("10.*", bypass, StringComparison.Ordinal);
            Assert.Contains("172.16.*", bypass, StringComparison.Ordinal);
            Assert.Contains("192.168.*", bypass, StringComparison.Ordinal);
            Assert.Contains("169.254.*", bypass, StringComparison.Ordinal);
            Assert.Contains("[::1]", bypass, StringComparison.Ordinal);
            Assert.Contains("<local>", bypass, StringComparison.Ordinal);

            bool restored = manager.RestoreIfApplied();

            Assert.True(restored);
            Assert.False(manager.IsApplied);
            Assert.Null(manager.AppliedPort);
            Assert.False(File.Exists(manager.BackupFilePath));
            Assert.Equal(original, backend.Current);
            Assert.Equal(2, backend.NotifyCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void SystemProxyManager_PreservesCorporateProxyAndPacUrl_AcrossPortChangeAndCrashRecovery()
    {
        string dir = CreateTempDir("corp");
        try
        {
            SystemProxyState corporate = new(
                ProxyEnable: true,
                ProxyServer: "proxy.corp.local:8080",
                ProxyOverride: "*.corp.local;intranet;<local>",
                AutoConfigUrl: "http://pac.corp.local/proxy.pac");
            FakeSystemProxyBackend backend = new(corporate);

            SystemProxyManager session1 = new(dir, backend);
            session1.Enable(28757);
            Assert.Null(backend.Current.AutoConfigUrl);
            Assert.Equal("127.0.0.1:28757", backend.Current.ProxyServer);

            // Re-enabling on another port must NOT overwrite original corporate state in backup!
            session1.Enable(29111);
            Assert.Equal("127.0.0.1:29111", backend.Current.ProxyServer);

            // Simulate hard crash (session1 never restores); fresh session2 starts up later
            SystemProxyManager session2 = new(dir, backend);
            bool recovered = session2.RecoverStaleOnStartup();

            Assert.True(recovered);
            Assert.False(File.Exists(session2.BackupFilePath));
            Assert.Equal(corporate, backend.Current);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void SystemProxyManager_RespectsManualUserProxyChangeAfterCrash()
    {
        string dir = CreateTempDir("manual_override");
        try
        {
            FakeSystemProxyBackend backend = new(new SystemProxyState(false, null, null, null));
            SystemProxyManager crashed = new(dir, backend);
            crashed.Enable(28757);

            // User manually configured a different corporate proxy while CarbonVPN was dead
            SystemProxyState userManual = new(true, "manual-proxy.local:3128", "<local>", null);
            backend.Write(userManual);

            SystemProxyManager restarted = new(dir, backend);
            bool recovered = restarted.RecoverStaleOnStartup();

            Assert.False(recovered);
            Assert.Equal(userManual, backend.Current);
            Assert.False(File.Exists(restarted.BackupFilePath));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void SystemProxyManager_WhenUserToggledOffStaleProxyAfterCrash_CleansServerWithoutReEnabling()
    {
        string dir = CreateTempDir("toggled_off");
        try
        {
            SystemProxyState originalCorp = new(true, "corp.local:8080", "*.corp.local", null);
            FakeSystemProxyBackend backend = new(originalCorp);
            SystemProxyManager crashed = new(dir, backend);
            crashed.Enable(28757);

            // Windows Settings toggled ProxyEnable=0 while leaving ProxyServer="127.0.0.1:28757"
            backend.Write(backend.Current with { ProxyEnable = false });

            SystemProxyManager restarted = new(dir, backend);
            bool recovered = restarted.RecoverStaleOnStartup();

            Assert.True(recovered);
            Assert.False(backend.Current.ProxyEnable);
            Assert.Equal("corp.local:8080", backend.Current.ProxyServer);
            Assert.False(File.Exists(restarted.BackupFilePath));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CorruptProxyBackupCannotTurnTheDeadListenerIntoTheUserProxy(bool loseBoth)
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-proxy-");
        try
        {
            var original = new SystemProxyState(false, "old.example:123", null, null);
            var backend = new FakeSystemProxyBackend(original);
            var manager = new SystemProxyManager(root.FullName, backend);
            manager.Enable(7890);
            Assert.True(manager.IsActive);
            File.WriteAllText(manager.BackupFilePath, "{truncated");
            var recovered = new SystemProxyManager(root.FullName, backend);
            if (loseBoth)
            {
                File.WriteAllText(manager.BackupFilePath + ".bak", "{}");
                Assert.Throws<InvalidDataException>(() => recovered.RecoverStaleOnStartup());
                Assert.Throws<InvalidDataException>(() => recovered.Enable(7891));
                Assert.Equal("{truncated", File.ReadAllText(manager.BackupFilePath));
                Assert.Single(backend.History);
                backend.Write(original);
                Assert.False(manager.IsActive);
                return;
            }
            Assert.True(recovered.RecoverStaleOnStartup());
            Assert.Equal(original, backend.Current);
            Assert.False(manager.IsActive);
            recovered.Enable(7891);
            Assert.True(recovered.RestoreIfApplied());
            Assert.Equal(original, backend.Current);
            Assert.Empty(root.EnumerateFiles());
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void SystemProxyManager_WriteFailure_RollsBackAndPropagates()
    {
        string dir = CreateTempDir("write_fail");
        try
        {
            SystemProxyState original = new(false, null, null, null);
            FakeSystemProxyBackend backend = new(original) { ThrowOnNextWrite = true };
            SystemProxyManager manager = new(dir, backend);

            Assert.Throws<IOException>(() => manager.Enable(28757));
            Assert.False(manager.IsApplied);
            Assert.Equal(original, backend.Current);
            Assert.False(File.Exists(manager.BackupFilePath));
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public void PreviewExitPreservesExistingProxyRecoveryAndWorkFiles()
    {
        var root = Directory.CreateTempSubdirectory("preview-restore-");
        try
        {
            var live = new SystemProxyManager(root.FullName, new FakeSystemProxyBackend());
            live.Enable(28757);
            var backup = File.ReadAllBytes(live.BackupFilePath);
            string[] workFiles = ["work/config.yaml", "probe_work/config.yaml", "work/config.yaml.tmp.sample"];
            foreach (var file in workFiles)
            {
                var path = Path.Combine(root.FullName, file);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, "preserve");
            }

            using (var preview = new CoreSessionService(root.FullName) { IsPreviewMode = true })
            {
                preview.ConfigureStartupBackends();
                preview.StartPreview(new());
                preview.StopPreview();
                preview.RestoreSystemProxyBestEffort();
            }

            Assert.True(File.Exists(live.BackupFilePath));
            Assert.Equal(backup, File.ReadAllBytes(live.BackupFilePath));
            foreach (var file in workFiles) Assert.Equal("preserve", File.ReadAllText(Path.Combine(root.FullName, file)));
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void ProxyEnableRequiresReadbackAndRestoresOriginalWhenIgnored()
    {
        var root = Directory.CreateTempSubdirectory("proxy-enable-");
        try
        {
            var backend = new FakeSystemProxyBackend { IgnoreNextWrite = true };
            var proxy = new SystemProxyManager(root.FullName, backend);
            Assert.Throws<InvalidOperationException>(() => proxy.Enable(28757));
            Assert.False(proxy.IsApplied);
            Assert.False(backend.Current.ProxyEnable);
            Assert.False(File.Exists(proxy.BackupFilePath));
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ProxyRestoreKeepsBackupUntilWriteAndNotificationAreConfirmed(bool ignoredWrite)
    {
        var root = Directory.CreateTempSubdirectory("proxy-restore-");
        try
        {
            var original = new SystemProxyState(true, "example.invalid:8000", "<local>", null);
            var backend = new FakeSystemProxyBackend(original);
            var proxy = new SystemProxyManager(root.FullName, backend);
            proxy.Enable(28757);
            backend.IgnoreNextWrite = ignoredWrite;
            backend.FailNotifications = !ignoredWrite;
            Assert.False(proxy.RestoreBestEffort());
            Assert.True(proxy.IsApplied);
            Assert.Equal(28757, proxy.AppliedPort);
            Assert.True(File.Exists(proxy.BackupFilePath));
            backend.FailNotifications = false;
            Assert.True(proxy.RestoreIfApplied());
            Assert.Equal(original, backend.Current);
            Assert.False(proxy.IsApplied);
            Assert.False(File.Exists(proxy.BackupFilePath));
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task FailedProxyRestoreKeepsCoreAndBackupUntilRetry()
    {
        var root = Directory.CreateTempSubdirectory("proxy-stop-");
        try
        {
            var backend = new FakeSystemProxyBackend();
            using var controller = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true,
                SystemProxyBackendOverride = backend,
                ProbeAdaptersAsync = (_, _) => Task.FromResult(new List<AdapterCandidate>())
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri, Title: "TestSub"));
            var before = await controller.SetConnectionModeAsync(ConnectionModes.SystemProxy, startCore: true, bypassForeignCheck: true);
            Assert.True(before.SystemProxyActive);
            controller.SimulateUnexpectedExitForTests(42);
            await controller.WaitForPendingUnexpectedExitForTestsAsync();
            Assert.True(backend.Current.ProxyEnable);
            Assert.True(controller.GetSnapshot().SystemProxyActive);
            backend.ThrowOnNextWrite = true;
            await Assert.ThrowsAsync<InvalidOperationException>(() => controller.StopCoreAsync());
            var failed = controller.GetSnapshot();
            Assert.True(failed.CoreRunning);
            Assert.True(failed.SystemProxyActive);
            Assert.Equal(before.SystemProxyPort, failed.SystemProxyPort);
            Assert.NotNull(failed.LastError);
            Assert.True(File.Exists(Path.Combine(root.FullName, SystemProxyManager.BackupFileName)));

            var stopped = await controller.StopCoreAsync();
            Assert.False(stopped.CoreRunning);
            Assert.False(stopped.SystemProxyActive);
            Assert.Null(stopped.LastError);
            Assert.False(backend.Current.ProxyEnable);
        }
        finally { root.Delete(true); }
    }

    private static VpnController CreateModeController(DirectoryInfo root, FakeSystemProxyBackend backend,
        Func<string?, CancellationToken, Task<List<AdapterCandidate>>>? adapters = null)
    {
        new ConfigStore(root.FullName).Save(new AppConfig
        {
            AutoPingEnabled = false, MixedPort = AllocateFreeLoopbackPort(),
            ApiPort = AllocateFreeLoopbackPort(), ProbePort = AllocateFreeLoopbackPort()
        });
        return new VpnController(root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, SystemProxyBackendOverride = backend, ForeignVpnForTests = new(),
            RecoveryProbeForTests = (_, _) => Task.FromResult(true),
            ProbeAdaptersAsync = adapters ?? ((_, _) => Task.FromResult(new List<AdapterCandidate>()))
        };
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task StartupWaitsForTheFirstProfileAndHonorsStopWhileQueued(bool changeMode, bool stop)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("queued-start-");
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var panel = new LocalHttpServer((_, _) =>
        {
            entered.TrySetResult();
            release.Wait(ct);
            return (200, "OK", [], System.Text.Encoding.UTF8.GetBytes(SampleDeVlessUri));
        });
        try
        {
            var backend = new FakeSystemProxyBackend();
            using var app = CreateModeController(root, backend);
            await app.InitializeAsync(ct);
            var adding = app.ManageSubscriptionAsync(new("add", Source: panel.Origin, AutoUpdate: false), ct);
            await entered.Task.WaitAsync(ct);
            var stages = new System.Collections.Concurrent.ConcurrentQueue<ConnectionStage>();
            app.ConnectionProgress += (stage, _, _) => stages.Enqueue(stage);
            var starting = changeMode
                ? app.SetConnectionModeAsync(ConnectionModes.SystemProxy, startCore: true, ct: ct)
                : app.StartCoreAsync(ct: ct);
            bool startedBeforeCommit = stages.Contains(ConnectionStage.Start);
            if (stop) await app.StopCoreAsync(ct).WaitAsync(ct);
            release.Set();
            await Task.WhenAll(adding, starting).WaitAsync(ct);
            Assert.False(startedBeforeCommit);
            Assert.Single(app.GetSnapshot().Servers);
            Assert.Equal(!stop, app.GetSnapshot().CoreRunning);
            Assert.Equal(changeMode && !stop, backend.Current.ProxyEnable);
            if (stop)
            {
                Assert.DoesNotContain(ConnectionStage.Start, stages);
                Assert.Null(app.CoreProcessId);
                Assert.Equal(0, backend.WriteCount);
            }
            else
            {
                Assert.Contains(ConnectionStage.Ready, stages);
                await app.StopCoreAsync(ct);
            }
        }
        finally { release.Set(); root.Delete(true); }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task StopInterruptsModeStartupWithoutReopeningThePreviousSession(bool running, bool rollback)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("stop-mode-");
        var entered = new TaskCompletionSource<CancellationToken>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int startToHold = 0;
        try
        {
            var backend = new FakeSystemProxyBackend();
            using var app = CreateModeController(root, backend, async (_, token) =>
            {
                if (startToHold > 0 && --startToHold == 0)
                {
                    entered.SetResult(token);
                    await release.Task.WaitAsync(token);
                }
                return [];
            });
            await app.InitializeAsync(ct);
            await app.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri), ct);
            if (running) await app.StartCoreAsync(ct: ct);
            var stages = new System.Collections.Concurrent.ConcurrentQueue<ConnectionStage>();
            app.ConnectionProgress += (stage, _, _) => stages.Enqueue(stage);
            backend.ThrowOnNextWrite = rollback;
            startToHold = rollback ? 2 : 1;
            var switching = app.SetConnectionModeAsync(ConnectionModes.SystemProxy, startCore: true, ct: ct);
            var startupToken = await entered.Task.WaitAsync(ct);
            var stopping = app.StopCoreAsync(ct);
            bool interrupted = startupToken.IsCancellationRequested;
            release.SetResult();
            var error = await Record.ExceptionAsync(() => switching.WaitAsync(ct));
            await stopping.WaitAsync(ct);
            Assert.True(interrupted);
            if (rollback) Assert.IsType<IOException>(error);
            else Assert.Null(error);
            Assert.Equal(rollback ? 1 : 0, stages.Count(stage => stage == ConnectionStage.CoreStart));
            Assert.Equal(rollback ? 1 : 0, stages.Count(stage => stage == ConnectionStage.StartFailed));
            Assert.DoesNotContain(ConnectionStage.Ready, stages);
            Assert.DoesNotContain(backend.History, state => state.ProxyEnable);
            AssertStoppedInOriginalMode(app, root, backend);
        }
        finally { release.TrySetResult(); root.Delete(true); }
    }

    [Theory]
    [InlineData(ConnectionStage.Stop)]
    [InlineData(ConnectionStage.Route)]
    public async Task StopDuringModeChangePreventsALateReadyAndRestoresTheProxy(ConnectionStage interruptAt)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("mode-stage-");
        try
        {
            var backend = new FakeSystemProxyBackend();
            using var app = CreateModeController(root, backend);
            await app.InitializeAsync(ct);
            await app.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri), ct);
            Assert.True((await app.StartCoreAsync(ct: ct)).CoreRunning);

            Task? stopping = null;
            bool announcedAfterStop = false;
            app.StateChanged += state =>
            {
                if (stopping != null && state.CoreRunning && !state.Starting) announcedAfterStop = true;
            };
            var stages = new System.Collections.Concurrent.ConcurrentQueue<ConnectionStage>();
            app.ConnectionProgress += (stage, _, _) =>
            {
                stages.Enqueue(stage);
                if (stage == interruptAt) stopping ??= app.StopCoreAsync(ct);
            };
            var result = await app.SetConnectionModeAsync(ConnectionModes.SystemProxy, ct: ct).WaitAsync(ct);
            await Assert.IsAssignableFrom<Task>(stopping).WaitAsync(ct);
            Assert.False(result.CoreRunning || result.Starting || result.SystemProxyActive);
            Assert.False(announcedAfterStop);
            Assert.DoesNotContain(ConnectionStage.Ready, stages);
            Assert.DoesNotContain(ConnectionStage.StartFailed, stages);
            Assert.Equal(interruptAt == ConnectionStage.Route, stages.Contains(ConnectionStage.CoreStart));
            Assert.Equal(interruptAt == ConnectionStage.Route, backend.History.Any(s => s.ProxyEnable));
            AssertStoppedInOriginalMode(app, root, backend);
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TrayStartupReportsTheOutcomeOfStopIncludingFailedProxyRestore(bool failRestore)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("tray-stop-");
        try
        {
            var backend = new FakeSystemProxyBackend();
            using var app = CreateModeController(root, backend);
            await app.InitializeAsync(ct);
            await app.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri), ct);
            await app.SetConnectionModeAsync(ConnectionModes.SystemProxy, ct: ct);
            Task? stopping = null;
            app.ConnectionProgress += (stage, _, _) =>
            {
                if (stage != ConnectionStage.Route) return;
                backend.ThrowOnNextWrite = failRestore;
                stopping = app.StopCoreForTrayAsync(ct);
            };
            var result = await app.StartCoreForTrayAsync(ct: ct).WaitAsync(ct);
            var stop = Assert.IsAssignableFrom<Task>(stopping);
            if (failRestore) await Assert.ThrowsAsync<InvalidOperationException>(() => stop.WaitAsync(ct));
            else await stop.WaitAsync(ct);
            Assert.Equal(failRestore, result.CoreRunning);
            Assert.Equal(failRestore, result.SystemProxyActive);
            Assert.Equal(failRestore, !string.IsNullOrEmpty(result.LastError));
            Assert.False(result.Starting);
            Assert.Equal(failRestore, backend.Current.ProxyEnable);
            if (failRestore)
            {
                Assert.True(File.Exists(Path.Combine(root.FullName, SystemProxyManager.BackupFileName)));
                Assert.False((await app.StopCoreForTrayAsync(ct)).CoreRunning);
                Assert.False(backend.Current.ProxyEnable);
            }
        }
        finally { root.Delete(true); }
    }

    private static void AssertStoppedInOriginalMode(VpnController app, DirectoryInfo root, FakeSystemProxyBackend backend)
    {
        var state = app.GetSnapshot();
        Assert.False(state.CoreRunning || state.Starting || state.SystemProxyActive || backend.Current.ProxyEnable);
        Assert.Null(app.CoreProcessId);
        Assert.Null(app.GetTrayState().LastError);
        Assert.Equal(ConnectionModes.Tun, state.ConnectionMode);
        Assert.Equal(ConnectionModes.Tun, new ConfigStore(root.FullName).Load().ConnectionMode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FailedModeChangeKeepsOriginalProfileAndCanRetry(bool running)
    {
        var root = Directory.CreateTempSubdirectory("proxy-restart-");
        try
        {
            var backend = new FakeSystemProxyBackend();
            using var controller = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true,
                SystemProxyBackendOverride = backend,
                ProbeAdaptersAsync = (_, _) => Task.FromResult(new List<AdapterCandidate>())
            };
            controller.RecoveryProbeForTests = (_, _) => Task.FromResult(true);
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri));
            if (running) await controller.StartCoreAsync(bypassForeignCheck: true);
            var store = new ConfigStore(root.FullName);
            var previous = File.ReadAllBytes(store.ConfigPath);
            backend.ThrowOnNextWrite = true;

            await Assert.ThrowsAnyAsync<Exception>(() => controller.SetConnectionModeAsync(
                ConnectionModes.SystemProxy, startCore: !running, bypassForeignCheck: true));
            var failed = controller.GetSnapshot();
            Assert.Equal(ConnectionModes.Tun, failed.ConnectionMode);
            Assert.Equal(previous, File.ReadAllBytes(store.ConfigPath));
            Assert.Equal(running, failed.CoreRunning);
            Assert.Equal(running ? ConnectionModes.Tun : null, failed.ActiveConnectionMode);
            Assert.NotNull(failed.LastError);
            Assert.False(backend.Current.ProxyEnable);

            if (!running)
            {
                var selected = await controller.SelectMainCountryAsync("DE");
                Assert.Null(selected.LastError);
            }
            else Assert.Null((await controller.ToggleMainVpnForTrayAsync(true)).LastError);

            var changed = await controller.SetConnectionModeAsync(ConnectionModes.SystemProxy,
                startCore: true, bypassForeignCheck: true);
            Assert.True(changed.SystemProxyActive);
            Assert.True(controller.GetTrayState().SystemProxyActive);
            var active = backend.Current;
            var missing = new TaskCompletionSource<TrayState>(TaskCreationOptions.RunContinuationsAsynchronously);
            controller.TrayStateChanged += s =>
            {
                if (s.CoreRunning && !s.SystemProxyActive) missing.TrySetResult(s);
            };
            backend.Write(active with { ProxyEnable = false });
            var stale = controller.GetSnapshot();
            Assert.False(stale.SystemProxyActive);
            Assert.False(stale.MainConfirmed);
            var tray = await missing.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.False(tray.MainConfirmed);
            backend.Write(active);
            Assert.True(controller.GetTrayState().SystemProxyActive);
            Assert.Equal(ConnectionModes.SystemProxy, store.Load().ConnectionMode);
            await controller.StopCoreAsync();
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void FailedProxyEnableAndRollbackReportBothFailuresAndAllowRecovery()
    {
        var root = Directory.CreateTempSubdirectory("proxy-rollback-");
        try
        {
            var backend = new FakeSystemProxyBackend { FailNotifications = true };
            var proxy = new SystemProxyManager(root.FullName, backend);
            var failure = Assert.Throws<InvalidOperationException>(() => proxy.Enable(28757));
            Assert.Equal(2, Assert.IsType<AggregateException>(failure.InnerException).InnerExceptions.Count);
            Assert.True(File.Exists(proxy.BackupFilePath));
            backend.FailNotifications = false;
            Assert.True(new SystemProxyManager(root.FullName, backend).RecoverStaleOnStartup());
            Assert.False(File.Exists(proxy.BackupFilePath));
            Assert.False(backend.Current.ProxyEnable);
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void ConfigStore_NormalizesAndPersistsConnectionMode()
    {
        string dir = CreateTempDir("cfgstore");
        try
        {
            ConfigStore store = new(dir);
            AppConfig loaded = store.Load();
            Assert.Equal(ConnectionModes.Tun, loaded.ConnectionMode);

            loaded.ConnectionMode = "systemproxy";
            store.Save(loaded);

            AppConfig reloaded = store.Load();
            Assert.Equal(ConnectionModes.SystemProxy, reloaded.ConnectionMode);

            reloaded.ConnectionMode = "invalid-mode";
            store.Save(reloaded);
            Assert.Equal(ConnectionModes.Tun, store.Load().ConnectionMode);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task VpnController_SystemProxyMode_StartsRealMihomoWithoutAdmin_OpensMixedPort_AndRestoresProxyOnStop()
    {
        string dataDir = CreateTempDir("real_start_stop");
        try
        {
            SystemProxyState original = new(false, null, "<local>", null);
            FakeSystemProxyBackend backend = new(original);

            using VpnController controller = new(dataDir, TestPaths.ResolveRuntimeDir())
            {
                SystemProxyBackendOverride = backend
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new SubscriptionChange("add", Source: SampleDeVlessUri, Title: "TestSub"));

            AppStateSnapshot afterMode = await controller.SetConnectionModeAsync(ConnectionModes.SystemProxy);
            Assert.Equal(ConnectionModes.SystemProxy, afterMode.ConnectionMode);
            Assert.False(afterMode.SystemProxyActive);

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            Assert.Equal(ConnectionModes.SystemProxy, started.ConnectionMode);
            Assert.Equal(ConnectionModes.SystemProxy, started.ActiveConnectionMode);
            Assert.True(started.SystemProxyActive);
            Assert.NotNull(started.SystemProxyPort);
            Assert.InRange(started.SystemProxyPort!.Value, 1, 65535);

            // Verify fake Windows proxy backend was updated and notified
            Assert.True(backend.Current.ProxyEnable);
            Assert.Equal($"127.0.0.1:{started.SystemProxyPort}", backend.Current.ProxyServer);
            Assert.Equal(SystemProxyManager.DefaultBypassList, backend.Current.ProxyOverride);
            Assert.True(backend.NotifyCount >= 1);

            // Verify real mihomo.exe mixed-port is actually listening on loopback without admin rights
            using (TcpClient tcp = new())
            {
                await tcp.ConnectAsync(IPAddress.Loopback, started.SystemProxyPort.Value);
                Assert.True(tcp.Connected);
            }

            // Guard must be rejected cleanly while in System Proxy mode
            InvalidOperationException guardEx = await Assert.ThrowsAsync<InvalidOperationException>(
                () => controller.SetGuardAsync(true));
            Assert.Contains("TUN", guardEx.Message, StringComparison.OrdinalIgnoreCase);

            // Stop core and confirm proxy settings are completely restored
            AppStateSnapshot stopped = await controller.StopCoreAsync();
            Assert.False(stopped.CoreRunning);
            Assert.False(stopped.SystemProxyActive);
            Assert.Null(stopped.SystemProxyPort);
            Assert.Null(stopped.ActiveConnectionMode);
            Assert.Equal(original, backend.Current);
            Assert.False(File.Exists(Path.Combine(dataDir, SystemProxyManager.BackupFileName)));
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task VpnController_SystemProxyMode_RestoresProxyImmediatelyWhenMihomoCrashes(bool failNotification)
    {
        string dataDir = CreateTempDir("real_crash");
        try
        {
            SystemProxyState original = new(true, "corp.internal:8080", "*.internal;<local>", null);
            FakeSystemProxyBackend backend = new(original);

            using VpnController controller = new(dataDir, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true,
                SystemProxyBackendOverride = backend
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new SubscriptionChange("add", Source: SampleDeVlessUri, Title: "CrashTest"));
            await controller.SetConnectionModeAsync(ConnectionModes.SystemProxy);

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.SystemProxyActive);
            Assert.Equal($"127.0.0.1:{started.SystemProxyPort}", backend.Current.ProxyServer);

            int corePid = controller.CoreProcessId ?? throw new InvalidOperationException("Expected running test mihomo PID.");
            TaskCompletionSource<AppStateSnapshot> exitTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
            controller.StateChanged += snap =>
            {
                if (!snap.CoreRunning)
                {
                    exitTcs.TrySetResult(snap);
                }
            };

            backend.FailNotifications = failNotification;
            // Kill ONLY this test's isolated mihomo.exe process
            using (Process testCore = Process.GetProcessById(corePid))
            {
                testCore.Kill(entireProcessTree: true);
                await testCore.WaitForExitAsync();
            }

            AppStateSnapshot afterCrash = await exitTcs.Task.WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(afterCrash.CoreRunning);
            if (failNotification)
            {
                // Windows accepted the original settings, but notification is
                // still pending. A recovery record is not a running proxy.
                Assert.False(afterCrash.SystemProxyActive);
                Assert.Equal(original, backend.Current);
                Assert.NotNull(afterCrash.LastError);
                Assert.Equal(started.SystemProxyPort, afterCrash.SystemProxyPort);
                Assert.True(File.Exists(Path.Combine(dataDir, SystemProxyManager.BackupFileName)));
                backend.FailNotifications = false;
                afterCrash = await controller.StopCoreAsync();
            }
            Assert.False(afterCrash.SystemProxyActive);
            Assert.Equal(original, backend.Current);
            Assert.False(File.Exists(Path.Combine(dataDir, SystemProxyManager.BackupFileName)));
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public async Task VpnController_InitializeAsync_RecoversStaleSystemProxyAfterAppCrash()
    {
        string dataDir = CreateTempDir("app_crash_recovery");
        try
        {
            SystemProxyState original = new(false, null, null, "http://company.local/autoproxy.pac");
            FakeSystemProxyBackend backend = new(original);

            // Simulate previous CarbonVPN process enabling proxy and then dying via taskkill /F
            SystemProxyManager deadSession = new(dataDir, backend);
            deadSession.Enable(28757);
            Assert.Equal("127.0.0.1:28757", backend.Current.ProxyServer);
            Assert.True(File.Exists(deadSession.BackupFilePath));

            using VpnController freshController = new(dataDir, TestPaths.ResolveRuntimeDir())
            {
                SystemProxyBackendOverride = backend
            };
            await freshController.InitializeAsync();

            Assert.Equal(original, backend.Current);
            Assert.False(File.Exists(deadSession.BackupFilePath));
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public void IsElevationFallbackTrigger_DetectsUacCancelAndElevationErrorsOnly()
    {
        Assert.True(CoreSessionService.IsElevationFallbackTrigger(new CoreElevationRequiredException("UAC cancelled")));
        Assert.True(CoreSessionService.IsElevationFallbackTrigger(new InvalidOperationException("wrap", new Win32Exception(1223))));
        Assert.True(CoreSessionService.IsElevationFallbackTrigger(new Win32Exception(740)));
        Assert.True(CoreSessionService.IsElevationFallbackTrigger(new Win32Exception(5)));
        Assert.False(CoreSessionService.IsElevationFallbackTrigger(new InvalidOperationException("Subscription empty")));
        Assert.False(CoreSessionService.IsElevationFallbackTrigger(new TimeoutException("Timed out")));
    }

    [Fact]
    public void AutostartService_ValidateBasicLocalExecutablePath_AllowsPortableLocalExeAndRejectsUnc()
    {
        string dir = CreateTempDir("autostart_basic");
        try
        {
            string exe = Path.Combine(dir, "CarbonVPN.exe");
            File.WriteAllBytes(exe, [0x4D, 0x5A]);

            Assert.True(AutostartService.ValidateBasicLocalExecutablePath(exe, out string err));
            Assert.Equal(string.Empty, err);

            Assert.False(AutostartService.ValidateBasicLocalExecutablePath(@"\\server\share\CarbonVPN.exe", out _));
            Assert.False(AutostartService.ValidateBasicLocalExecutablePath(@"relative\CarbonVPN.exe", out _));
            Assert.False(AutostartService.ValidateBasicLocalExecutablePath(Path.Combine(dir, "missing.exe"), out _));
        }
        finally
        {
            CleanupDir(dir);
        }
    }
}
