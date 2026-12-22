using System.Net;
using System.Net.Sockets;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class MihomoConfigGeneratorTests
{
    private const string SampleMoscowHy2Node = "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2";
    private static string RuntimeDir => TestPaths.ResolveRuntimeDir();
    private static string MihomoExe => TestPaths.ResolveMihomoExe();

    private static List<ServerNode> CreateSampleNodes()
    {
        const string yaml = """
            proxies:
              - name: "🇩🇪 🎮 ⚡️ ⭐️ Германия"
                type: vless
                server: 198.51.100.10
                port: 443
                uuid: "00000000-0000-0000-0000-000000000010"
                tls: true
                flow: xtls-rprx-vision
                reality-opts:
                  public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
                  short-id: 0123456789abcdef
              - name: "🇩🇪 🎮 ⚡️ ⭐️ LTE Авто - Германия"
                type: vless
                server: 198.51.100.11
                port: 443
                uuid: "00000000-0000-0000-0000-000000000011"
              - name: "🇳🇱 ⚡️ ⭐️ Нидерланды"
                type: trojan
                server: 198.51.100.20
                port: 443
                password: trojan-test-password
              - name: "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2"
                type: hysteria2
                server: 198.51.100.30
                port: 30443
                password: moscow-hy2-password
              - name: "🇷🇺 ⚡️ Россия, Москва #2"
                type: vless
                server: 198.51.100.31
                port: 443
                uuid: "00000000-0000-0000-0000-000000000031"
              - name: "🇷🇺 0.1X - LTE №48 - Москва"
                type: vless
                server: 198.51.100.34
                port: 443
                uuid: "00000000-0000-0000-0000-000000000034"
            """;

        return SubscriptionService.ParseSubscriptionYaml(yaml).Nodes;
    }

    [Theory]
    [InlineData("CountryAuto")]
    [InlineData("PinnedServer")]
    public void MissingMainCountryBlocksTraffic(string mode)
    {
        var config = new AppConfig
        {
            MainVpnEnabled = true, MainCountryCode = "CA", MainSelectionMode = mode,
            MainPinnedServer = "missing", Tunnels = []
        };
        var generated = MihomoConfigGenerator.Generate(config, CreateSampleNodes(), enableTun: false);
        Assert.Equal("REJECT", generated.ActiveMainNode);
        Assert.Contains("MATCH,MAIN-VPN", generated.Yaml);
    }

    private static string CreateWorkDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "CarbonVPN_MihomoTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static List<TunnelRule> CreateSampleTunnels() =>
    [
        new TunnelRule
        {
            Id = "pinned_ru",
            Name = "Pinned Moscow App",
            Enabled = true,
            AlwaysOn = true,
            KillSwitch = true,
            RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = SampleMoscowHy2Node,
            Processes = ["app.exe"],
            Domains = ["app.example.com"],
            IpCidrs = ["198.51.100.0/24"]
        },
        new TunnelRule
        {
            Id = "moscow_web",
            Name = "Moscow Auto Site",
            Enabled = true,
            AlwaysOn = true,
            KillSwitch = true,
            RouteMode = TunnelRouteMode.MoscowAuto,
            Domains = ["portal.example.org"]
        },
        new TunnelRule
        {
            Id = "direct_app",
            Name = "Direct Local App",
            Enabled = true,
            AlwaysOn = true,
            KillSwitch = false,
            RouteMode = TunnelRouteMode.Direct,
            Processes = ["directapp.exe"]
        }
    ];

    [Fact]
    public void Generate_MissingPinnedNodeWithKillSwitch_RejectsOnlyThePinnedRoute()
    {
        const string yaml = """
            proxies:
              - name: "🇩🇪 Германия Тест"
                type: vless
                server: 192.0.2.1
                port: 443
                uuid: 00000000-0000-0000-0000-000000000001
            """;
        var config = new AppConfig { Tunnels = CreateSampleTunnels() };
        var generated = MihomoConfigGenerator.Generate(config, SubscriptionService.ParseSubscriptionYaml(yaml).Nodes);

        Assert.Equal("REJECT", generated.InitialTunnelStatuses["pinned_ru"].EffectiveTarget);
        Assert.True(generated.InitialTunnelStatuses["pinned_ru"].IsBlockedKillSwitch);
        Assert.Equal("DIRECT", generated.InitialTunnelStatuses["direct_app"].EffectiveTarget);
    }

    [Fact]
    public void MainSelectorTargets_RestoreDependentSelectorAndPreserveIndependentSessions()
    {
        var config = new AppConfig { Tunnels = CreateSampleTunnels() };
        config.Tunnels.Add(new TunnelRule
        {
            Id = "work", Enabled = true, AlwaysOn = false,
            RouteMode = TunnelRouteMode.CountryAuto, TargetKey = "NL", KillSwitch = true
        });
        var nodes = CreateSampleNodes();
        config.MainVpnEnabled = false;
        var off = MihomoConfigGenerator.Generate(config, nodes).MainSelectorTargets(config.Tunnels);
        config.MainVpnEnabled = true;
        var on = MihomoConfigGenerator.Generate(config, nodes).MainSelectorTargets(config.Tunnels);

        Assert.Equal(3, on.Count);
        Assert.Equal("REJECT", on[MihomoConfigGenerator.ChromeUdpGroup]);
        Assert.Equal("MAIN-VPN", off[MihomoConfigGenerator.ChromeUdpGroup]);
        Assert.Equal("DIRECT", off["MAIN-VPN"]);
        Assert.Equal("DIRECT", off["TUNNEL_work"]);
        Assert.Equal("COUNTRY_DE", on["MAIN-VPN"]);
        Assert.Equal("COUNTRY_NL", on["TUNNEL_work"]);
        Assert.True(RoutingEngine.UsesPreviousSelection(["DIRECT", "TUNNEL_work"], on));
        Assert.True(RoutingEngine.UsesPreviousSelection(["node", "COUNTRY_DE", "MAIN-VPN"], off));
        Assert.False(RoutingEngine.UsesPreviousSelection(["node", "COUNTRY_NL", "TUNNEL_work"], on));
        Assert.False(RoutingEngine.UsesPreviousSelection(["DIRECT", "TUNNEL_direct_app"], on));
        Assert.False(RoutingEngine.UsesPreviousSelection(["node", "MOSCOW-AUTO", "TUNNEL_moscow_web"], on));
        Assert.False(RoutingEngine.UsesPreviousSelection([SampleMoscowHy2Node, "TUNNEL_pinned_ru"], off));
    }

    [Theory]
    [InlineData(true, true, "REJECT")]
    [InlineData(true, false, "MAIN-VPN")]
    [InlineData(false, true, "MAIN-VPN")]
    public async Task ChromeCompatibility_OnlyDefaultBrowserUdp443(bool main, bool compat, string expected)
    {
        var config = new AppConfig
        {
            MainVpnEnabled = main, ChromeCompatibilityEnabled = compat,
            Tunnels = [new TunnelRule { Id = "custom", RouteMode = TunnelRouteMode.Block, Domains = ["test.invalid"] }]
        };
        var generated = MihomoConfigGenerator.Generate(config, CreateSampleNodes(), enableTun: false);
        var yaml = generated.Yaml;
        const string rule = "AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chrome.exe)),CHROME-UDP-443";
        Assert.Contains(rule, yaml);
        Assert.Contains("DOMAIN-SUFFIX,test.invalid,TUNNEL_custom", yaml);
        Assert.True(yaml.IndexOf("DOMAIN-SUFFIX,test.invalid,TUNNEL_custom", StringComparison.Ordinal) < yaml.IndexOf(rule, StringComparison.Ordinal));
        Assert.True(yaml.IndexOf("192.168.0.0/16,DIRECT", StringComparison.Ordinal) < yaml.IndexOf(rule, StringComparison.Ordinal));
        Assert.True(yaml.IndexOf(rule, StringComparison.Ordinal) < yaml.IndexOf("MATCH,MAIN-VPN", StringComparison.Ordinal));
        Assert.Equal(expected, generated.AllSelectorTargets(config.Tunnels)[MihomoConfigGenerator.ChromeUdpGroup]);
        Assert.DoesNotContain("PROCESS-NAME,chrome.exe,REJECT", yaml);
        Assert.DoesNotContain("DST-PORT,443,REJECT", yaml);
        string workDir = CreateWorkDir();
        try { await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, yaml, workDir); }
        finally { Directory.Delete(workDir, recursive: true); }
    }

    [Fact]
    public async Task Generate_MainOnGermany_PassesRealMihomoValidationAndUsesRedirHost()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MainVpnEnabled = true;
            cfg.MainCountryCode = "DE";
            cfg.MixedPort = 29110;
            cfg.ApiPort = 29111;

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.Contains("enhanced-mode: redir-host", res.Yaml);
            Assert.DoesNotContain("fake-ip", res.Yaml);
            Assert.Contains("https://1.1.1.1/dns-query#MAIN-VPN", res.Yaml);
            Assert.Equal("COUNTRY_DE", res.ActiveMainNode);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task Generate_MainOffWithAlwaysOnTunnels_PassesMihomoValidation()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MainVpnEnabled = false;
            cfg.MixedPort = 29112;
            cfg.ApiPort = 29113;
            cfg.Tunnels = CreateSampleTunnels();

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.Equal("DIRECT", res.ActiveMainNode);
            Assert.Equal(SampleMoscowHy2Node, res.InitialTunnelStatuses["pinned_ru"].EffectiveTarget);
            Assert.Equal("MOSCOW-AUTO", res.InitialTunnelStatuses["moscow_web"].EffectiveTarget);
            Assert.Equal("DIRECT", res.InitialTunnelStatuses["direct_app"].EffectiveTarget);

            // Direct tunnel must NOT emit REJECT rules
            Assert.DoesNotContain("PROCESS-NAME,directapp.exe,REJECT", res.Yaml);
            // Kill-Switch is enforced by the TUNNEL_* selector itself — unreachable duplicate REJECT rules must not be emitted.
            Assert.Contains("PROCESS-NAME,app.exe,TUNNEL_pinned_ru", res.Yaml);
            Assert.DoesNotContain("PROCESS-NAME,app.exe,REJECT", res.Yaml);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task Generate_HotspotLteMode_BindsInterfaceAndSelectsLteGroup()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.HotspotLteMode = true;
            cfg.PreferredHotspotInterface = "Wi-Fi";
            cfg.MixedPort = 29114;
            cfg.ApiPort = 29115;

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.Contains("interface-name: Wi-Fi", res.Yaml);
            Assert.Contains("auto-detect-interface: false", res.Yaml);
            Assert.Equal("COUNTRY_LTE_DE", res.ActiveMainNode);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task Generate_MissingPinnedServerWithKillSwitch_EmitsRejectAndWarning()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MixedPort = 29116;
            cfg.ApiPort = 29117;
            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "pinned_missing",
                Name = "Pinned Missing",
                Enabled = true,
                AlwaysOn = true,
                KillSwitch = true,
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = "NonExistent Server",
                Processes = ["missing.exe"]
            });

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.True(res.InitialTunnelStatuses["pinned_missing"].IsBlockedKillSwitch);
            Assert.Equal("REJECT", res.InitialTunnelStatuses["pinned_missing"].EffectiveTarget);
            Assert.NotEmpty(res.Warnings);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task Generate_NormalizesProcessesAndDomainsAndValidatesWithMihomo()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MixedPort = 29118;
            cfg.ApiPort = 29119;
            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "custom1",
                Name = "Custom Normalize",
                RouteMode = TunnelRouteMode.CountryAuto,
                TargetKey = "NL",
                KillSwitch = true,
                Processes = [@"C:\Apps\MyApp\custom.exe"],
                Domains = ["https://www.Example.com/login?x=1", "*.sub.domain.org:8443"],
                IpCidrs = ["203.0.113.5"]
            });

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.Contains("PROCESS-NAME,custom.exe,TUNNEL_custom1", res.Yaml);
            Assert.Contains("DOMAIN-SUFFIX,www.example.com,TUNNEL_custom1", res.Yaml);
            Assert.Contains("DOMAIN-SUFFIX,sub.domain.org,TUNNEL_custom1", res.Yaml);
            Assert.Contains("IP-CIDR,203.0.113.5/32,TUNNEL_custom1,no-resolve", res.Yaml);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task VpnController_SelfTestMode_StartsSwitchesSelectorAndStopsWithoutTun()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_CtrlTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string seedYaml = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedYaml, """
            proxies:
              - name: "🇩🇪 🎮 ⚡️ ⭐️ Германия"
                type: vless
                server: 198.51.100.10
                port: 443
                uuid: "00000000-0000-0000-0000-000000000010"
              - name: "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2"
                type: hysteria2
                server: 198.51.100.30
                port: 30443
                password: moscow-hy2-password
            """);

        // Pre-write isolated config with dynamic ports in 29100-29900
        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.MixedPort = 29157;
        cfg.ApiPort = 29156;
        store.Save(cfg);

        using VpnController controller = new(tempDir, RuntimeDir, seedYaml)
        {
            IsSelfTestMode = true
        };

        try
        {
            await controller.InitializeAsync();
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            Assert.True(started.IsSelfTestMode);
            using var isolatedApi = new MihomoApiClient(Assert.IsType<int>(controller.ActiveApiPort), Assert.IsType<string>(controller.ActiveApiSecret));
            static string? ChromeTarget(Dictionary<string, MihomoProxyInfo> groups) =>
                groups[MihomoConfigGenerator.ChromeUdpGroup].Now;
            Assert.Equal("REJECT", ChromeTarget(await isolatedApi.GetProxiesAsync()));

            AppStateSnapshot offSnap = await controller.ToggleMainVpnAsync(false);
            Assert.True(offSnap.CoreRunning);
            Assert.False(offSnap.MainVpnEnabled);
            Assert.Equal("MAIN-VPN", ChromeTarget(await isolatedApi.GetProxiesAsync()));
            Assert.Equal(AppLocalization.T("routing.target.direct", offSnap.Language), offSnap.ActiveMainNode);

            AppStateSnapshot deSnap = await controller.SelectMainCountryAsync("DE");
            Assert.True(deSnap.MainVpnEnabled);
            Assert.Equal("DE", deSnap.MainCountryCode);
            Assert.Equal("REJECT", ChromeTarget(await isolatedApi.GetProxiesAsync()));
            Assert.False((await controller.SetChromeCompatibilityAsync(false)).ChromeCompatibilityEnabled);
            Assert.False(store.Load().ChromeCompatibilityEnabled);

            AppStateSnapshot stopped = await controller.StopCoreAsync();
            Assert.False(stopped.CoreRunning);
        }
        finally
        {
            await controller.StopCoreAsync();
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task Generate_IncludesSnifferStoreSelectedFalseGeoAutoUpdateFalseMtuAndLoopbackPriority()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MixedPort = 29120;
            cfg.ApiPort = 29121;
            cfg.Tunnels = CreateSampleTunnels();

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.Contains("sniffer:", res.Yaml);
            Assert.Contains("store-selected: false", res.Yaml);
            Assert.Contains("geo-auto-update: false", res.Yaml);
            Assert.Contains("mtu: 1400", res.Yaml);
            // Universal default must not hardcode regional Russian DNS or Yandex DNS.
            Assert.DoesNotContain("+.ru:", res.Yaml);
            Assert.DoesNotContain("77.88.8.8", res.Yaml);

            cfg.RegionalDnsPreset = DnsPresetsCatalog.RussiaRegionalId;
            GeneratedMihomoConfig ruRes = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            Assert.Contains("+.ru:", ruRes.Yaml);
            Assert.Contains("+.xn--p1ai:", ruRes.Yaml);
            Assert.Contains("+.su:", ruRes.Yaml);
            Assert.Contains("77.88.8.8", ruRes.Yaml);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, ruRes.Yaml, workDir);

            int loopbackIdx = res.Yaml.IndexOf("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", StringComparison.Ordinal);
            int tunnelIdx = res.Yaml.IndexOf("PROCESS-NAME,app.exe,TUNNEL_pinned_ru", StringComparison.Ordinal);
            Assert.True(loopbackIdx >= 0 && tunnelIdx > loopbackIdx,
                "Loopback DIRECT rule must appear before tunnel process rules.");

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task Generate_NonAlwaysOnTunnel_SwitchesToDirectWhenMainOffAndKeepsBothOptions()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MixedPort = 29122;
            cfg.ApiPort = 29123;
            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "youtube",
                Name = "YouTube",
                Enabled = true,
                AlwaysOn = false,
                KillSwitch = true,
                RouteMode = TunnelRouteMode.CountryAuto,
                TargetKey = "NL",
                Domains = ["youtube.com"]
            });

            List<ServerNode> nodes = CreateSampleNodes();

            cfg.MainVpnEnabled = false;
            GeneratedMihomoConfig offCfg = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            Assert.Equal("DIRECT", offCfg.InitialTunnelStatuses["youtube"].EffectiveTarget);
            Assert.False(offCfg.InitialTunnelStatuses["youtube"].IsBlockedKillSwitch);
            Assert.Contains("DOMAIN-SUFFIX,youtube.com,TUNNEL_youtube", offCfg.Yaml);
            Assert.DoesNotContain("DOMAIN-SUFFIX,youtube.com,REJECT", offCfg.Yaml);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, offCfg.Yaml, workDir);

            cfg.MainVpnEnabled = true;
            GeneratedMihomoConfig onCfg = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            Assert.Equal("COUNTRY_NL", onCfg.InitialTunnelStatuses["youtube"].EffectiveTarget);
            Assert.Contains("DOMAIN-SUFFIX,youtube.com,TUNNEL_youtube", onCfg.Yaml);
            Assert.DoesNotContain("DOMAIN-SUFFIX,youtube.com,REJECT", onCfg.Yaml);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, onCfg.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task Generate_HotspotLteWithDeadInterface_OmitsInterfaceNameAndUsesLtePinnedFallback()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.HotspotLteMode = true;
            cfg.PreferredHotspotInterface = "Ethernet";
            cfg.MainSelectionMode = "PinnedServer";
            cfg.MainCountryCode = "DE";
            cfg.MainPinnedServer = "🇩🇪 🎮 ⚡️ ⭐️ Германия";
            cfg.MixedPort = 29124;
            cfg.ApiPort = 29125;

            List<ServerNode> nodes = CreateSampleNodes();
            GeneratedMihomoConfig res = MihomoConfigGenerator.Generate(
                cfg,
                nodes,
                enableTun: false,
                preferredInterfaceIsUp: false);

            Assert.DoesNotContain("interface-name:", res.Yaml);
            Assert.Contains("auto-detect-interface: true", res.Yaml);
            Assert.Equal("COUNTRY_LTE_DE", res.ActiveMainNode);
            Assert.Contains(AppLocalization.FL(cfg.Language, "mihomo.warn.adapterDisconnected", "Ethernet"), res.Warnings);
            Assert.Contains(res.Warnings, w => w.Contains("LTE", StringComparison.OrdinalIgnoreCase));

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, res.Yaml, workDir);
        }
        finally
        {
            Directory.Delete(workDir, recursive: true);
        }
    }

    [Fact]
    public async Task VpnController_SelfTestMode_TunnelAlwaysOnDisableAndModeSwitch_ClosesActiveSocketsWithoutTouchingOtherTunnels()
    {
        Assert.True(File.Exists(MihomoExe), $"Expected mihomo.exe at '{MihomoExe}'.");

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_SocketResetTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using FakeSocks5Proxy socksDe = new();
        using FakeSocks5Proxy socksNl = new();
        using FakeSocks5Proxy socksRu = new();
        socksDe.Start();
        socksNl.Start();
        socksRu.Start();

        string seedYaml = $"""
            proxies:
              - name: "🇩🇪 Германия Тест"
                type: socks5
                server: 127.0.0.2
                port: {socksDe.Port}
              - name: "🇳🇱 Нидерланды Тест"
                type: socks5
                server: 127.0.0.2
                port: {socksNl.Port}
              - name: "🇷🇺 Москва Тест"
                type: socks5
                server: 127.0.0.2
                port: {socksRu.Port}
            """;
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, seedYaml);

        int mixedPort = GetFreePort();
        int apiPort = GetFreePort();
        int probePort = GetFreePort();
        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.MainVpnEnabled = false;
        cfg.MixedPort = mixedPort;
        cfg.ApiPort = apiPort;
        cfg.ProbePort = probePort;
        cfg.AutoPingEnabled = false;
        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "tg",
            Name = "Telegram Test",
            Enabled = true,
            AlwaysOn = true,
            KillSwitch = false,
            RouteMode = TunnelRouteMode.CountryAuto,
            TargetKey = "DE",
            Domains = ["tg-reset.invalid"]
        });
        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "keep",
            Name = "Keep Alive Test",
            Enabled = true,
            AlwaysOn = true,
            KillSwitch = false,
            RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "🇷🇺 Москва Тест",
            Domains = ["keep-alive.invalid"]
        });
        store.Save(cfg);

        using VpnController controller = new(tempDir, RuntimeDir, seedFile)
        {
            IsSelfTestMode = true
        };

        try
        {
            await controller.InitializeAsync();
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            mixedPort = started.MixedPort;

            // 1. Open persistent connections through TUNNEL_tg (AlwaysOn=true -> DE) and TUNNEL_keep (RU).
            using TcpClient tgClient1 = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443);
            using TcpClient keepClient = await OpenHttpConnectTunnelAsync(mixedPort, "keep-alive.invalid", 443);

            // Verify both streams pass echo traffic before mutation.
            Assert.True(await EchoPingAsync(tgClient1));
            Assert.True(await EchoPingAsync(keepClient));

            // A card move preserves /rules. Priority, undo and DNS use the real profile order.
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            async Task<string[]> Order() => [.. (await api.GetRulesAsync()).Where(r => r.Proxy.StartsWith("TUNNEL_")).Select(r => r.Proxy)];
            await controller.ReorderTunnelsAsync(["keep", "tg"]);
            Assert.Equal(["TUNNEL_tg", "TUNNEL_keep"], await Order());
            await controller.ApplyPriorityAsync(["keep", "tg"]);
            Assert.Equal(["TUNNEL_keep", "TUNNEL_tg"], await Order());
            await controller.UndoRouteAsync();
            Assert.Equal(["TUNNEL_tg", "TUNNEL_keep"], await Order());
            Assert.True(await EchoPingAsync(tgClient1));
            Assert.True(await EchoPingAsync(keepClient));

            // Two tabs from one process. Preview must not close either connection.
            var site = new RouteAssignment("chrome.exe", "tg-reset.invalid", "keep");
            var impact = await controller.AnalyzeRouteAsync(assignment: site);
            Assert.Equal("tg-reset.invalid", Assert.Single(impact.Affected).Host);
            Assert.True(await EchoPingAsync(tgClient1));
            using (var tab = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443))
            {
                Assert.True(await EchoPingAsync(tab));
                await controller.ReassignRadarItemAsync(site.ProcessName, site.Host, site.TargetTunnelId);
                await AssertClientClosedAsync(tab);
                Assert.True(await EchoPingAsync(keepClient));
                using var changedTab = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443);
                Assert.True(await EchoPingAsync(changedTab));
                await controller.UndoRouteAsync();
                await AssertClientClosedAsync(changedTab);
                Assert.True(await EchoPingAsync(keepClient));
            }
            using TcpClient restoredTab = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443);

            // 1b. Toggling IsFavorite (via dedicated API and via SaveTunnelAsync) MUST NOT hot-reload or drop any active sockets.
            AppStateSnapshot pinned = await controller.SetTunnelFavoriteAsync("tg", true);
            Assert.True(pinned.Tunnels.Single(t => t.Id == "tg").IsFavorite);
            Assert.True(await EchoPingAsync(restoredTab));
            Assert.True(await EchoPingAsync(keepClient));

            TunnelRule tgFavoriteOnly = controller.GetSnapshot().Tunnels.Single(t => t.Id == "tg");
            tgFavoriteOnly.IsFavorite = false;
            AppStateSnapshot unpinnedViaSave = await controller.SaveTunnelAsync(tgFavoriteOnly);
            Assert.False(unpinnedViaSave.Tunnels.Single(t => t.Id == "tg").IsFavorite);
            Assert.True(await EchoPingAsync(restoredTab));
            Assert.True(await EchoPingAsync(keepClient));

            // 2. Turn AlwaysOn OFF on tg (with MainVpnEnabled=false): existing tg socket MUST drop immediately.
            TunnelRule tgRule = controller.GetSnapshot().Tunnels.Single(t => t.Id == "tg");
            tgRule.AlwaysOn = false;
            AppStateSnapshot afterAlwaysOnOff = await controller.SaveTunnelAsync(tgRule);
            Assert.Equal(AppLocalization.T("routing.target.direct", afterAlwaysOnOff.Language), afterAlwaysOnOff.TunnelStatuses["tg"].EffectiveTarget);

            await AssertClientClosedAsync(restoredTab);
            Assert.True(await EchoPingAsync(keepClient));

            // 3. Switch tg to PinnedServer NL (AlwaysOn=true) and verify RouteMode change drops socket too.
            tgRule.AlwaysOn = true;
            tgRule.RouteMode = TunnelRouteMode.PinnedServer;
            tgRule.TargetKey = "🇳🇱 Нидерланды Тест";
            await controller.SaveTunnelAsync(tgRule);

            using TcpClient tgClient2 = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443);
            Assert.True(await EchoPingAsync(tgClient2));

            tgRule.RouteMode = TunnelRouteMode.Direct;
            tgRule.TargetKey = string.Empty;
            await controller.SaveTunnelAsync(tgRule);
            await AssertClientClosedAsync(tgClient2);
            Assert.True(await EchoPingAsync(keepClient));

            // 4. Disable tunnel (Enabled=false) drops socket too.
            tgRule.Enabled = true;
            tgRule.RouteMode = TunnelRouteMode.PinnedServer;
            tgRule.TargetKey = "🇩🇪 Германия Тест";
            await controller.SaveTunnelAsync(tgRule);

            using TcpClient tgClient3 = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443);
            Assert.True(await EchoPingAsync(tgClient3));

            tgRule.Enabled = false;
            await controller.SaveTunnelAsync(tgRule);
            await AssertClientClosedAsync(tgClient3);
            Assert.True(await EchoPingAsync(keepClient));

            // A new block must have drained the original stream before the edit returns.
            tgRule.Enabled = true;
            await controller.SaveTunnelAsync(tgRule);
            using (var blocked = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443))
            {
                Assert.True(await EchoPingAsync(blocked));
                tgRule.RouteMode = TunnelRouteMode.Block;
                await controller.SaveTunnelAsync(tgRule);
                Assert.DoesNotContain((await api.GetConnectionsAsync()).Connections, c => c.Metadata.Host == "tg-reset.invalid");
                Assert.True(await EchoPingAsync(keepClient));
                await AssertClientClosedAsync(blocked);
                await controller.UndoRouteAsync();
            }

            // 5. Re-enable and DeleteTunnelAsync drops socket too.
            using TcpClient tgClient4 = await OpenHttpConnectTunnelAsync(mixedPort, "tg-reset.invalid", 443);
            Assert.True(await EchoPingAsync(tgClient4));

            await controller.DeleteTunnelAsync("tg");
            await AssertClientClosedAsync(tgClient4);
            Assert.True(await EchoPingAsync(keepClient));
        }
        finally
        {
            await controller.StopCoreAsync();
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch
                {
                    // Best effort cleanup.
                }
            }
        }
    }

    [Fact]
    public async Task FaceitRouting_UsesMoscowWithDisabledManualTunnel_AndLeavesMainConnectionsAlone()
    {
        using FakeSocks5Proxy germany = new();
        using FakeSocks5Proxy moscow = new();
        germany.Start();
        moscow.Start();
        string dir = Directory.CreateTempSubdirectory("CarbonVPN_FaceitRoutes_").FullName;
        using VpnController controller = new(dir, RuntimeDir, seedSubscriptionFile: null) { IsSelfTestMode = true };
        try
        {
            File.WriteAllText(Path.Combine(dir, "subscription_cache.yaml"), $"""
                proxies:
                  - name: "🇩🇪 Германия Тест"
                    type: socks5
                    server: 127.0.0.2
                    port: {germany.Port}
                  - name: "🇷🇺 Москва Тест"
                    type: socks5
                    server: 127.0.0.2
                    port: {moscow.Port}
                """);
            ConfigStore store = new(dir);
            AppConfig cfg = store.Load();
            cfg.MainVpnEnabled = true;
            cfg.MainCountryCode = "DE";
            cfg.MixedPort = GetFreePort();
            cfg.ApiPort = GetFreePort();
            cfg.ProbePort = GetFreePort();
            cfg.Tunnels = [new TunnelRule
            {
                Id = "manual", Name = "Faceit", Enabled = false,
                Domains = ["faceit.com"], RouteMode = TunnelRouteMode.MoscowAuto
            }];
            store.Save(cfg);
            await controller.InitializeAsync();
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            cfg.MixedPort = started.MixedPort;
            using MihomoApiClient api = new(Assert.IsType<int>(controller.ActiveApiPort), Assert.IsType<string>(controller.ActiveApiSecret));

            async Task<TcpClient> ConnectAsync(string host, string group)
            {
                TcpClient client = await OpenHttpConnectTunnelAsync(cfg.MixedPort, host, 443);
                Assert.True(await EchoPingAsync(client));
                var snapshot = await api.GetConnectionsAsync();
                Assert.Contains(snapshot.Connections, c => c.Metadata.Host == host && c.Chains.Contains(group));
                return client;
            }

            using TcpClient other = await ConnectAsync("notfaceit.com", "COUNTRY_DE");
            var saved = new[] { store.ConfigPath, store.ConfigPath + ".bak", store.ConfigPath + ".sha256" }
                .ToDictionary(path => path, File.ReadAllBytes);
            using (File.OpenRead(store.ConfigPath))
            {
                var failure = await Record.ExceptionAsync(() => controller.SetFaceitRoutingSettingsAsync(true));
                // Windows can reject a rename against a read-only share with either of these two errors.
                Assert.True(failure is UnauthorizedAccessException { HResult: unchecked((int)0x80070005) }
                    or IOException { HResult: unchecked((int)0x80070020) },
                    failure?.GetType().Name ?? "File replacement unexpectedly succeeded.");
            }
            foreach (var (path, bytes) in saved) Assert.Equal(bytes, File.ReadAllBytes(path));
            Assert.False(store.Load().FaceitMoscowWhitelistEnabled);
            Assert.False(controller.GetSnapshot().FaceitMoscowWhitelistEnabled);
            Assert.True(await EchoPingAsync(other));
            // A reverted UI can still hide a live Moscow selector. Check the real exit.
            using TcpClient before = await ConnectAsync("www.faceit.com", "COUNTRY_DE");
            await controller.SetFaceitRoutingSettingsAsync(true);
            await AssertClientClosedAsync(before);
            using TcpClient root = await ConnectAsync("faceit.com", "MOSCOW-AUTO");
            using TcpClient site = await ConnectAsync("www.faceit.com", "MOSCOW-AUTO");
            using TcpClient backend = await ConnectAsync("api.faceit.com", "MOSCOW-AUTO");
            await controller.SetFaceitRoutingSettingsAsync(true, null, "🇩🇪 Германия Тест");
            Assert.True(await EchoPingAsync(site));
            using TcpClient probe = await ConnectAsync("fr.ping.faceit.com", "FACEIT-FAR-UDP");
            using TcpClient localProbe = await ConnectAsync("moscow.eu.ping.faceit.com", "MOSCOW-AUTO");
            await controller.SetFaceitRoutingSettingsAsync(false);
            await AssertClientClosedAsync(site);
            using TcpClient after = await ConnectAsync("www.faceit.com", "COUNTRY_DE");
            Assert.True(await EchoPingAsync(other));
        }
        finally
        {
            await controller.StopCoreAsync();
            Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Generate_FaceitRoutingDisabled_EmitsNoFaceitGroupsRulesOrDnsPolicies()
    {
        List<ServerNode> nodes = CreateSampleNodes();
        AppConfig config = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiSecret = "test-secret",
            FaceitMoscowWhitelistEnabled = false,
            FaceitMoscowServer = SampleMoscowHy2Node,
            FaceitFarServer = "🇳🇱 ⚡️ ⭐️ Нидерланды"
        };

        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(config, nodes, enableTun: true);
        Assert.DoesNotContain(MihomoConfigGenerator.FaceitFarUdpGroupName, generated.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain(MihomoConfigGenerator.FaceitMoscowGroupName, generated.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("faceitservice.exe", generated.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("faceit.com", generated.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("visp.gg", generated.Yaml, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Generate_FaceitRoutingAutoMode_RoutesMoscowAndFarUdpAndValidatesWithMihomo()
    {
        const string extraFarYaml = """
            proxies:
              - name: "🇦🇺 Австралия | Hysteria2"
                type: hysteria2
                server: 198.51.100.80
                port: 30443
                password: au-hy2-password
              - name: "🇺🇸 США | TUIC"
                type: tuic
                server: 198.51.100.81
                port: 30443
                uuid: "00000000-0000-0000-0000-000000000081"
                password: us-tuic-password
              - name: "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2"
                type: hysteria2
                server: 198.51.100.30
                port: 30443
                password: moscow-hy2-password
              - name: "🇩🇪 Германия | VLESS"
                type: vless
                server: 198.51.100.10
                port: 443
                uuid: "00000000-0000-0000-0000-000000000010"
            """;
        List<ServerNode> fullNodes = SubscriptionService.ParseSubscriptionYaml(extraFarYaml).Nodes;

        // Primary AU/NZ/AR/CL/BR/PE wins over fallback US/CA/SG/JP.
        Assert.Equal(["🇦🇺 Австралия | Hysteria2"], MihomoConfigGenerator.SelectFaceitFarUdpNodeNames(fullNodes));

        // Fallback US/CA/SG/JP used when no primary countries exist.
        List<ServerNode> fallbackNodes = [.. fullNodes.Where(n => n.CountryCode != "AU")];
        Assert.Equal(["🇺🇸 США | TUIC"], MihomoConfigGenerator.SelectFaceitFarUdpNodeNames(fallbackNodes));

        // Empty list when no far native UDP nodes exist.
        List<ServerNode> noFarNodes = [.. fullNodes.Where(n => n.CountryCode is "RU" or "DE")];
        Assert.Empty(MihomoConfigGenerator.SelectFaceitFarUdpNodeNames(noFarNodes));

        AppConfig config = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiSecret = "test-secret",
            FaceitMoscowWhitelistEnabled = true,
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "faceit_user",
                    Name = "FACEIT User Tunnel",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.MainVpn,
                    Processes = ["faceitservice.exe"],
                    Domains = ["faceit.com", "api.faceit.com", "visp.gg"]
                }
            ]
        };

        string workDir = CreateWorkDir();
        try
        {
            // 1. Auto mode with primary far UDP + clean Moscow nodes (TUN & no-TUN).
            GeneratedMihomoConfig genAuto = MihomoConfigGenerator.Generate(config, fullNodes, enableTun: true);
            Assert.Contains($"name: {MihomoConfigGenerator.FaceitFarUdpGroupName}", genAuto.Yaml, StringComparison.Ordinal);
            Assert.Contains("type: url-test", genAuto.Yaml, StringComparison.Ordinal);
            int loopbackIdx = genAuto.Yaml.IndexOf("IP-CIDR,255.255.255.255/32,DIRECT,no-resolve", StringComparison.Ordinal);
            int faceitMoscowCidrIdx = genAuto.Yaml.IndexOf("AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015),(IP-CIDR,92.38.138.0/24,no-resolve)),DIRECT", StringComparison.Ordinal);
            int faceitFarUdpIdx = genAuto.Yaml.IndexOf($"AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015)),{MihomoConfigGenerator.FaceitFarUdpGroupName}", StringComparison.Ordinal);
            int faceitMoscowDomainIdx = genAuto.Yaml.IndexOf("DOMAIN-SUFFIX,moscow.eu.ping.faceit.com,MOSCOW-AUTO", StringComparison.Ordinal);
            int faceitPingDomainIdx = genAuto.Yaml.IndexOf($"DOMAIN-SUFFIX,ping.faceit.com,{MihomoConfigGenerator.FaceitFarUdpGroupName}", StringComparison.Ordinal);
            int faceitVispIdx = genAuto.Yaml.IndexOf("DOMAIN-SUFFIX,visp.gg,DIRECT", StringComparison.Ordinal);
            int faceitSiteIdx = genAuto.Yaml.IndexOf("DOMAIN-SUFFIX,faceit.com,MOSCOW-AUTO", StringComparison.Ordinal);
            int userTunnelProcIdx = genAuto.Yaml.IndexOf("PROCESS-NAME,faceitservice.exe,TUNNEL_faceit_user", StringComparison.Ordinal);
            int userTunnelDomainIdx = genAuto.Yaml.IndexOf("DOMAIN-SUFFIX,faceit.com,TUNNEL_faceit_user", StringComparison.Ordinal);

            Assert.True(loopbackIdx > 0);
            Assert.True(faceitMoscowCidrIdx > loopbackIdx);
            Assert.True(faceitFarUdpIdx > faceitMoscowCidrIdx);
            Assert.True(faceitMoscowDomainIdx > faceitFarUdpIdx);
            Assert.True(faceitPingDomainIdx > faceitMoscowDomainIdx);
            Assert.True(faceitVispIdx > faceitPingDomainIdx);
            Assert.True(userTunnelProcIdx > faceitVispIdx);
            Assert.True(userTunnelDomainIdx > faceitVispIdx);
            Assert.True(faceitSiteIdx > faceitPingDomainIdx && faceitSiteIdx < userTunnelProcIdx);

            YamlStream yaml = new();
            yaml.Load(new StringReader(genAuto.Yaml));
            var policy = (YamlMappingNode)yaml.Documents[0].RootNode["dns"]["nameserver-policy"];
            Assert.False(policy.Children.ContainsKey("+.api.faceit.com"));
            Assert.Equal("https://1.1.1.1/dns-query#MOSCOW-AUTO", policy["+.faceit.com"][0].ToString());
            Assert.Equal("77.88.8.8#MOSCOW-AUTO", policy["+.faceit.com"][1].ToString());
            Assert.Equal(policy["+.faceit.com"], policy["+.moscow.eu.ping.faceit.com"]);
            Assert.Equal("https://1.1.1.1/dns-query#FACEIT-FAR-UDP", policy["+.ping.faceit.com"][0].ToString());
            Assert.Equal("system", policy["+.visp.gg"][0].ToString());

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, genAuto.Yaml, workDir);
            GeneratedMihomoConfig genAutoNoTun = MihomoConfigGenerator.Generate(config, fullNodes, enableTun: false);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, genAutoNoTun.Yaml, workDir);

            // 2. Auto mode with NO far UDP nodes and NO Moscow nodes -> REJECT for far, REJECT for Moscow, DNS queries refused for both.
            List<ServerNode> deOnly = [.. fullNodes.Where(n => n.CountryCode == "DE")];
            GeneratedMihomoConfig genNoFarNoRu = MihomoConfigGenerator.Generate(config, deOnly, enableTun: true);
            Assert.DoesNotContain($"name: {MihomoConfigGenerator.FaceitFarUdpGroupName}", genNoFarNoRu.Yaml, StringComparison.Ordinal);
            Assert.Contains("AND,((PROCESS-NAME,faceitservice.exe),(NETWORK,UDP),(DST-PORT,27015)),REJECT", genNoFarNoRu.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,moscow.eu.ping.faceit.com,REJECT", genNoFarNoRu.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,faceit.com,REJECT", genNoFarNoRu.Yaml, StringComparison.Ordinal);
            yaml.Load(new StringReader(genNoFarNoRu.Yaml));
            var blocked = (YamlMappingNode)yaml.Documents[0].RootNode["dns"]["nameserver-policy"];
            Assert.Equal("rcode://refused", blocked["+.faceit.com"][0].ToString());
            Assert.Contains("DOMAIN-SUFFIX,ping.faceit.com,REJECT", genNoFarNoRu.Yaml, StringComparison.Ordinal);
            Assert.Equal("rcode://refused", blocked["+.ping.faceit.com"][0].ToString());
            Assert.Equal("rcode://refused", blocked["+.moscow.eu.ping.faceit.com"][0].ToString());
            Assert.DoesNotContain("#REJECT", genNoFarNoRu.Yaml, StringComparison.Ordinal);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, genNoFarNoRu.Yaml, workDir);
        }
        finally
        {
            if (Directory.Exists(workDir))
            {
                Directory.Delete(workDir, recursive: true);
            }
        }
    }

    [Fact]
    public void MissingMoscow_BlocksOnlyAffectedRoutesAndKeepsPerRuleExplanation()
    {
        var nodes = CreateSampleNodes();
        var config = new AppConfig
        {
            MainCountryCode = "DE", FaceitMoscowWhitelistEnabled = true,
            Tunnels = [new TunnelRule { Id = "game", Name = "Game", RouteMode = TunnelRouteMode.MoscowAuto,
                Processes = ["game.exe"] }]
        };
        var without = MihomoConfigGenerator.Generate(config, nodes.Where(n => n.CountryCode == "DE").ToList(), false);
        Assert.False(without.HasMoscowServers);
        Assert.Equal("REJECT", without.FaceitWeb);
        Assert.NotEqual("REJECT", without.ActiveMainNode);
        var status = without.InitialTunnelStatuses["game"];
        Assert.True(status.IsBlockedKillSwitch);
        Assert.Equal("REJECT", status.EffectiveTarget);
        Assert.Equal(AppLocalization.T("mihomo.warn.tunnelNoMoscow"), status.Warning);
        Assert.DoesNotContain(status.Warning, without.Warnings);
        var restored = MihomoConfigGenerator.Generate(config, nodes, false);
        Assert.True(restored.HasMoscowServers);
        Assert.Equal("MOSCOW-AUTO", restored.FaceitWeb);
        Assert.False(restored.InitialTunnelStatuses["game"].IsBlockedKillSwitch);
    }

    [Fact]
    public async Task Generate_FaceitRoutingCustomServersAndMissingFallback_ValidatesWithMihomo()
    {
        List<ServerNode> nodes = CreateSampleNodes();
        string workDir = CreateWorkDir();
        try
        {
            // 1. Custom Moscow server WITH comma/emoji in name + custom Far server.
            AppConfig customConfig = new()
            {
                MainVpnEnabled = true,
                MainCountryCode = "DE",
                ApiSecret = "test-secret",
                FaceitMoscowWhitelistEnabled = true,
                FaceitMoscowServer = SampleMoscowHy2Node,
                FaceitFarServer = "🇳🇱 ⚡️ ⭐️ Нидерланды"
            };

            GeneratedMihomoConfig genCustom = MihomoConfigGenerator.Generate(customConfig, nodes, enableTun: true);
            Assert.Contains($"name: {MihomoConfigGenerator.FaceitMoscowGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains($"name: {MihomoConfigGenerator.FaceitFarUdpGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains($"DOMAIN-SUFFIX,moscow.eu.ping.faceit.com,{MihomoConfigGenerator.FaceitMoscowGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,faceit.com,FACEIT-MOSCOW", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains($"DOMAIN-SUFFIX,ping.faceit.com,{MihomoConfigGenerator.FaceitFarUdpGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains($"https://1.1.1.1/dns-query#{MihomoConfigGenerator.FaceitMoscowGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains($"77.88.8.8#{MihomoConfigGenerator.FaceitMoscowGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            Assert.Contains($"https://1.1.1.1/dns-query#{MihomoConfigGenerator.FaceitFarUdpGroupName}", genCustom.Yaml, StringComparison.Ordinal);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, genCustom.Yaml, workDir);

            // 2. Explicit DIRECT for Moscow.
            AppConfig directMoscowConfig = new()
            {
                MainVpnEnabled = true,
                MainCountryCode = "DE",
                ApiSecret = "test-secret",
                FaceitMoscowWhitelistEnabled = true,
                FaceitMoscowServer = "DIRECT",
                FaceitFarServer = "🇳🇱 ⚡️ ⭐️ Нидерланды"
            };
            GeneratedMihomoConfig genDirect = MihomoConfigGenerator.Generate(directMoscowConfig, nodes, enableTun: false);
            Assert.DoesNotContain($"name: {MihomoConfigGenerator.FaceitMoscowGroupName}", genDirect.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,moscow.eu.ping.faceit.com,DIRECT", genDirect.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,faceit.com,DIRECT", genDirect.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("#MOSCOW-AUTO", genDirect.Yaml, StringComparison.Ordinal);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, genDirect.Yaml, workDir);

            // 3. Disappeared servers after subscription update -> safe fallback to auto + warnings + valid YAML.
            AppConfig missingConfig = new()
            {
                MainVpnEnabled = true,
                MainCountryCode = "DE",
                ApiSecret = "test-secret",
                FaceitMoscowWhitelistEnabled = true,
                FaceitMoscowServer = "Removed Moscow Node",
                FaceitFarServer = "Removed Far Node"
            };
            GeneratedMihomoConfig genMissing = MihomoConfigGenerator.Generate(missingConfig, nodes, enableTun: true);
            Assert.Contains(genMissing.Warnings, w => w.Contains("Removed Moscow Node", StringComparison.Ordinal));
            Assert.Contains(genMissing.Warnings, w => w.Contains("Removed Far Node", StringComparison.Ordinal));
            Assert.Contains("DOMAIN-SUFFIX,moscow.eu.ping.faceit.com,MOSCOW-AUTO", genMissing.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,faceit.com,MOSCOW-AUTO", genMissing.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,ping.faceit.com,REJECT", genMissing.Yaml, StringComparison.Ordinal);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, genMissing.Yaml, workDir);
        }
        finally
        {
            if (Directory.Exists(workDir))
            {
                Directory.Delete(workDir, recursive: true);
            }
        }
    }

    private static int GetFreePort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    private static async Task<TcpClient> OpenHttpConnectTunnelAsync(int proxyPort, string host, int port)
    {
        TcpClient client = new();
        await client.ConnectAsync(IPAddress.Loopback, proxyPort);
        NetworkStream stream = client.GetStream();
        byte[] req = Encoding.ASCII.GetBytes($"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        await stream.WriteAsync(req);

        byte[] buf = new byte[512];
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
        int total = 0;
        string resp = string.Empty;
        while (total < buf.Length)
        {
            int read = await stream.ReadAsync(buf.AsMemory(total, buf.Length - total), cts.Token);
            if (read <= 0)
            {
                break;
            }

            total += read;
            resp = Encoding.ASCII.GetString(buf, 0, total);
            if (resp.Contains("\r\n\r\n", StringComparison.Ordinal))
            {
                break;
            }
        }
        Assert.Contains("200", resp);
        return client;
    }

    private static async Task<bool> EchoPingAsync(TcpClient client)
    {
        try
        {
            NetworkStream stream = client.GetStream();
            byte[] payload = "PING"u8.ToArray();
            await stream.WriteAsync(payload);
            await stream.FlushAsync();
            byte[] buf = new byte[4];
            using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
            int total = 0;
            while (total < 4)
            {
                int n = await stream.ReadAsync(buf.AsMemory(total, 4 - total), cts.Token);
                if (n == 0)
                {
                    return false;
                }
                total += n;
            }
            return Encoding.ASCII.GetString(buf) == "PING";
        }
        catch
        {
            return false;
        }
    }

    private static async Task AssertClientClosedAsync(TcpClient client)
    {
        NetworkStream stream = client.GetStream();
        byte[] buf = new byte[64];
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(3));
        try
        {
            // Trigger or observe EOF/reset after Mihomo closes the connection.
            int n = await stream.ReadAsync(buf, cts.Token);
            Assert.Equal(0, n);
        }
        catch (IOException)
        {
            // Connection reset by Mihomo is also expected.
        }
    }

    [Fact]
    public async Task SameExecutableInTwoDirectoriesUsesIndependentLoopbackRoutes()
    {
        var root = Directory.CreateTempSubdirectory("CarbonPaths-");
        try
        {
            using FakeSocks5Proxy left = new();
            using FakeSocks5Proxy right = new();
            left.Start();
            right.Start();
            string StageProbe(string folder)
            {
                string dir = root.CreateSubdirectory(folder).FullName;
                foreach (string file in Directory.GetFiles(AppContext.BaseDirectory, "CarbonVPN.RouteProbe.*"))
                    File.Copy(file, Path.Combine(dir, Path.GetFileName(file)));
                return Path.Combine(dir, "CarbonVPN.RouteProbe.exe");
            }
            string a = StageProbe("first app"), b = StageProbe("second app");
            var seed = Path.Combine(root.FullName, "seed.yaml");
            File.WriteAllText(seed, $$"""
                proxies:
                  - { name: Berlin, type: socks5, server: 127.0.0.2, port: {{left.Port}} }
                  - { name: London, type: socks5, server: 127.0.0.2, port: {{right.Port}} }
                """);
            using var controller = new VpnController(root.FullName, RuntimeDir, seed) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            foreach (var (id, path, node) in new[] { ("left", a, "Berlin"), ("right", b, "London") })
                await controller.SaveTunnelAsync(new TunnelRule
                {
                    Id = id, Name = node, ProcessPaths = [path], AlwaysOn = true,
                    RouteMode = TunnelRouteMode.PinnedServer, TargetKey = node, KillSwitch = true
                });
            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "fallback", Domains = ["path-check.invalid"], RouteMode = TunnelRouteMode.Block
            });
            var started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.IsSelfTestMode && started.CoreRunning);
            try
            {
                System.Diagnostics.Process Start(string path) => System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path)
                {
                    UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true,
                    RedirectStandardOutput = true, ArgumentList = { started.MixedPort.ToString() }
                })!;
                using var first = Start(a);
                using var second = Start(b);
                try
                {
                    Assert.Equal("ready", await first.StandardOutput.ReadLineAsync());
                    Assert.Equal("ready", await second.StandardOutput.ReadLineAsync());
                    var radar = await controller.GetRadarAsync();
                    Assert.Contains(radar, r => r.ProcessPath == a && r.MatchedTunnelId == "left");
                    Assert.Contains(radar, r => r.ProcessPath == b && r.MatchedTunnelId == "right");
                }
                finally
                {
                    first.StandardInput.Close();
                    second.StandardInput.Close();
                    await Task.WhenAll(first.WaitForExitAsync(), second.WaitForExitAsync());
                }
            }
            finally { await controller.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    private sealed class FakeSocks5Proxy : IDisposable
    {
        private readonly TcpListener _listener = new(IPAddress.Parse("127.0.0.2"), 0);
        private readonly CancellationTokenSource _cts = new();

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public void Start()
        {
            _listener.Start();
            _ = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    _ = Task.Run(() => HandleClientAsync(client));
                }
                catch
                {
                    break;
                }
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    NetworkStream s = client.GetStream();
                    byte[] header = new byte[2];
                    await s.ReadExactlyAsync(header, _cts.Token);
                    if (header[0] != 5) return;
                    int methodCount = header[1];
                    if (methodCount > 0)
                    {
                        byte[] methods = new byte[methodCount];
                        await s.ReadExactlyAsync(methods, _cts.Token);
                    }
                    await s.WriteAsync(new byte[] { 5, 0 }, _cts.Token);

                    byte[] reqHead = new byte[4];
                    await s.ReadExactlyAsync(reqHead, _cts.Token);
                    if (reqHead[0] != 5 || reqHead[1] != 1) return;
                    int addrLen = reqHead[3] switch
                    {
                        1 => 4,
                        4 => 16,
                        3 => await ReadDomainLenAsync(s, _cts.Token),
                        _ => -1
                    };
                    if (addrLen < 0) return;
                    byte[] addrAndPort = new byte[addrLen + 2];
                    await s.ReadExactlyAsync(addrAndPort, _cts.Token);
                    await s.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, _cts.Token);

                    byte[] buf = new byte[512];
                    while (!_cts.IsCancellationRequested)
                    {
                        int read = await s.ReadAsync(buf, _cts.Token);
                        if (read <= 0) break;
                        await s.WriteAsync(buf.AsMemory(0, read), _cts.Token);
                    }
                }
                catch
                {
                    // Normal client/server disconnect.
                }
            }
        }

        private static async Task<int> ReadDomainLenAsync(NetworkStream s, CancellationToken ct)
        {
            byte[] lenBuf = new byte[1];
            await s.ReadExactlyAsync(lenBuf, ct);
            return lenBuf[0];
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            _cts.Dispose();
        }
    }
}
