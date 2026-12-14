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
            }
        }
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

    private static int AllocateFreeLoopbackPort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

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

    [Fact]
    public async Task VpnController_SystemProxyMode_RestoresProxyImmediatelyWhenMihomoCrashes()
    {
        string dataDir = CreateTempDir("real_crash");
        try
        {
            SystemProxyState original = new(true, "corp.internal:8080", "*.internal;<local>", null);
            FakeSystemProxyBackend backend = new(original);

            using VpnController controller = new(dataDir, TestPaths.ResolveRuntimeDir())
            {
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

            // Kill ONLY this test's isolated mihomo.exe process
            using (Process testCore = Process.GetProcessById(corePid))
            {
                testCore.Kill(entireProcessTree: true);
                await testCore.WaitForExitAsync();
            }

            AppStateSnapshot afterCrash = await exitTcs.Task.WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(afterCrash.CoreRunning);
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
        Assert.True(VpnController.IsElevationFallbackTrigger(new CoreElevationRequiredException("UAC cancelled")));
        Assert.True(VpnController.IsElevationFallbackTrigger(new InvalidOperationException("wrap", new Win32Exception(1223))));
        Assert.True(VpnController.IsElevationFallbackTrigger(new Win32Exception(740)));
        Assert.True(VpnController.IsElevationFallbackTrigger(new Win32Exception(5)));
        Assert.False(VpnController.IsElevationFallbackTrigger(new InvalidOperationException("Subscription empty")));
        Assert.False(VpnController.IsElevationFallbackTrigger(new TimeoutException("Timed out")));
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
