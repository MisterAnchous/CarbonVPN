using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Xml.Linq;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class WindowsCompatibilitySimulationTests
{
    private const string SampleNlVlessUri =
        "vless://11111111-1111-1111-1111-111111111111@203.0.113.10:443?encryption=none&security=tls&sni=nl.example.com&type=tcp#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands%20Amsterdam";

    private const string SampleUsVlessUri =
        "vless://22222222-2222-2222-2222-222222222222@203.0.113.20:443?encryption=none&security=tls&sni=us.example.com&type=tcp#%F0%9F%87%BA%F0%9F%87%B8%20USA%20New%20York";

    private const string SampleDeVlessUri =
        "vless://33333333-3333-3333-3333-333333333333@203.0.113.30:443?encryption=none&security=tls&sni=de.example.com&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20Frankfurt";

    private static string CreateTempDir(string suffix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_pc_sim_{Guid.NewGuid():N}", suffix);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            string? root = Path.GetDirectoryName(dir);
            if (!string.IsNullOrWhiteSpace(root) && Directory.Exists(root))
            {
                Directory.Delete(root, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    [Fact]
    public async Task PcSimulation_OccupiedApiAndMixedPorts_StartsCoreUsingFallbackPorts()
    {
        string dataDir = CreateTempDir("occupied-ports");
        // Occupy two explicit ports as if Hyper-V/WSL2/another local proxy already bound them.
        using TcpListener blockerApi = new(IPAddress.Loopback, 0);
        using TcpListener blockerMixed = new(IPAddress.Loopback, 0);
        blockerApi.Start();
        blockerMixed.Start();
        int occupiedApiPort = ((IPEndPoint)blockerApi.LocalEndpoint).Port;
        int occupiedMixedPort = ((IPEndPoint)blockerMixed.LocalEndpoint).Port;

        try
        {
            var store = new ConfigStore(dataDir);
            var cfg = store.Load();
            cfg.ApiPort = occupiedApiPort;
            cfg.MixedPort = occupiedMixedPort;
            store.Save(cfg);

            using var controller = new VpnController(dataDir, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri));

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            int api = Assert.IsType<int>(controller.ActiveApiPort);
            Assert.DoesNotContain(api, new[] { occupiedApiPort, occupiedMixedPort });
            Assert.DoesNotContain(started.MixedPort, new[] { occupiedApiPort, occupiedMixedPort, api });
            using var client = new MihomoApiClient(api, controller.ActiveApiSecret!);
            Assert.NotEmpty(await client.GetRulesAsync(CancellationToken.None));
            using var connection = new TcpClient();
            await connection.ConnectAsync(IPAddress.Loopback, started.MixedPort).WaitAsync(TimeSpan.FromSeconds(3));
            Assert.True(connection.Connected);
            Assert.False(blockerMixed.Pending() || blockerApi.Pending());
            await controller.StopCoreAsync();
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public async Task PcSimulation_FreshPc_SubscriptionWithoutGermanyOrMoscow_AutoSelectsAvailableCountry()
    {
        string dataDir = CreateTempDir("fresh-pc-no-de");
        try
        {
            using var controller = new VpnController(dataDir, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();

            AppStateSnapshot snap = await controller.ManageSubscriptionAsync(new("add", Source: SampleNlVlessUri));
            Assert.Equal("NL", snap.MainCountryCode);
            Assert.NotEqual("REJECT", snap.ActiveMainNode);
            Assert.False(snap.MainBlocked);
            Assert.DoesNotContain(AppLocalization.FL(snap.Language, "mihomo.warn.countryNoServers", snap.MainCountryCode), snap.ConfigWarnings);
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public async Task PcSimulation_ExistingPc_WhenConfiguredCountryDisappears_StillBlocksWithKillSwitch()
    {
        string dataDir = CreateTempDir("existing-pc-killswitch");
        try
        {
            using var controller = new VpnController(dataDir, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri));

            // Now replace the subscription with NL-only: existing DE selection must NOT silently switch countries.
            string profileId = controller.GetSnapshot().Subscriptions[0].Id;
            AppStateSnapshot snap = await controller.ManageSubscriptionAsync(new("replace", Id: profileId, Source: SampleNlVlessUri));
            Assert.Equal("DE", snap.MainCountryCode);
            Assert.True(snap.MainBlocked);
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public async Task PcSimulation_CyrillicSpacesAndAmpersandPath_CoreSqliteAndHotReloadWork()
    {
        string dataDir = CreateTempDir(@"Пользователь Дмитрий (Work) & Co\CarbonVPN Data");
        try
        {
            // Verify SQLite TrafficHistory in Cyrillic/spaces/& path
            var history = new TrafficHistory(dataDir);
            string providerId = Guid.NewGuid().ToString("N");
            int today = TrafficHistory.Day(DateTime.Now);
            history.Record(new CoreTraffic(Guid.NewGuid().ToString("N"),
                [new TrafficRow(today, providerId, "chrome.exe", 1024, 4096)]), DateTime.Now);
            var rows = history.Read(DateTime.Now, year: false);
            Assert.Single(rows);
            Assert.Equal(4096, rows[0].Download);

            // Verify UiPreferencesStore in Cyrillic/spaces/& path
            var uiPrefs = new UiPreferencesStore(dataDir);
            uiPrefs.Save(new UiPreferences("honey"));
            Assert.Equal("honey", uiPrefs.Read().Accent);

            // Verify real mihomo.exe start + hot-reload in Cyrillic/spaces/& path
            using var controller = new VpnController(dataDir, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri));

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);

            // Trigger hot-reload while running in Cyrillic/spaces/& path
            AppStateSnapshot reloaded = await controller.ManageSubscriptionAsync(new("add", Source: SampleUsVlessUri));
            Assert.True(reloaded.CoreRunning);
            Assert.Equal(2, reloaded.Servers.Count);

            await controller.StopCoreAsync();
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public void PcSimulation_CorruptedConfigJson_ThrowsWithoutDestroyingFile()
    {
        string dataDir = CreateTempDir("corrupt-config");
        try
        {
            string cfgPath = Path.Combine(dataDir, "config.json");
            const string broken = "{ \"mainVpnEnabled\": true, \"tunnels\": [";
            File.WriteAllText(cfgPath, broken, Encoding.UTF8);

            var store = new ConfigStore(dataDir);
            Assert.Throws<InvalidDataException>(() => store.Load());
            Assert.Equal(broken, File.ReadAllText(cfgPath, Encoding.UTF8));
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public void PcSimulation_SpecialCharsInInstallPath_AutostartXmlAndUpdaterScriptsStayValid()
    {
        string weirdExe = @"C:\Users\Дмитрий O'Connor & Co\CarbonVPN (Portable)\CarbonVPN.exe";
        string xml = AutostartService.BuildTaskXml(weirdExe, startMinimized: true);
        XDocument doc = XDocument.Parse(xml);
        string? command = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value;
        Assert.Equal(weirdExe, command);

        string weirdDir = @"C:\Users\Дмитрий O'Connor & Co\CarbonVPN (Portable)";
        string ps1Installer = AppUpdateService.BuildInstallerHelperScript(
            Path.Combine(weirdDir, "CarbonVPN-Setup-2.0.0-win-x64.exe"),
            weirdDir,
            parentPid: 999999,
            relaunchWithStartOnLaunch: true,
            workDir: Path.Combine(weirdDir, "work"));
        Assert.Contains("O''Connor", ps1Installer, StringComparison.Ordinal);

        string ps1Portable = AppUpdateService.BuildPortableHelperScript(
            Path.Combine(weirdDir, "src"),
            weirdDir,
            parentPid: 999999,
            relaunchWithStartOnLaunch: false,
            workDir: Path.Combine(weirdDir, "work"));
        Assert.Contains("O''Connor", ps1Portable, StringComparison.Ordinal);
    }

    [Fact]
    public async Task PcSimulation_UnpluggedHotspotAdapter_FallsBackToAutoDetectAndPassesMihomoValidation()
    {
        string dataDir = CreateTempDir("unplugged-hotspot");
        try
        {
            var cfg = new AppConfig
            {
                MainVpnEnabled = true,
                MainSelectionMode = "CountryAuto",
                MainCountryCode = "DE",
                HotspotLteMode = true,
                PreferredHotspotInterface = "USB RNDIS iPhone (Disconnected)"
            };
            var parsed = SubscriptionService.ParseSubscriptionYaml(SampleDeVlessUri);
            var generated = MihomoConfigGenerator.Generate(
                cfg,
                parsed.Nodes,
                enableTun: false,
                preferredInterfaceIsUp: false);

            Assert.Contains(AppLocalization.FL(cfg.Language, "mihomo.warn.adapterDisconnected", "USB RNDIS iPhone (Disconnected)"), generated.Warnings);
            Assert.Contains("auto-detect-interface: true", generated.Yaml, StringComparison.Ordinal);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(
                TestPaths.ResolveMihomoExe(),
                generated.Yaml,
                dataDir);
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }

    [Fact]
    public async Task PcSimulation_NoGeoAssetsRequired_CoreStartsCleanlyWithoutDownloadingGeoFiles()
    {
        string dataDir = CreateTempDir("no-geo-required");
        string isolatedRuntimeDir = Path.Combine(Path.GetDirectoryName(dataDir)!, "runtime-only-mihomo");
        Directory.CreateDirectory(isolatedRuntimeDir);
        try
        {
            File.Copy(TestPaths.ResolveMihomoExe(), Path.Combine(isolatedRuntimeDir, "mihomo.exe"), overwrite: true);

            string workDir = Path.Combine(dataDir, "work");
            Directory.CreateDirectory(workDir);
            string staleZeroByteGeo = Path.Combine(workDir, "geoip.dat");
            File.WriteAllBytes(staleZeroByteGeo, []);

            using var controller = new VpnController(dataDir, isolatedRuntimeDir)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri));

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            await controller.StopCoreAsync();

            Assert.Equal(0, new FileInfo(staleZeroByteGeo).Length);
            Assert.False(File.Exists(Path.Combine(workDir, "geosite.dat")));
            Assert.False(File.Exists(Path.Combine(workDir, "Country.mmdb")));
            Assert.False(File.Exists(Path.Combine(workDir, "ASN.mmdb")));
        }
        finally
        {
            CleanupDir(dataDir);
        }
    }
}
