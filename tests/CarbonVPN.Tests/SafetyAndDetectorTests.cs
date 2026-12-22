using System.Net.NetworkInformation;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class SafetyAndDetectorTests
{
    [Fact]
    public void ConfigStore_CleanStart_HasEmptyTunnelsEmptySubscriptionAndRandomHexSecret()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_CfgClean_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            AppConfig cfg = store.Load();

            Assert.Equal(28757, cfg.MixedPort);
            Assert.Equal(28756, cfg.ApiPort);
            Assert.Equal("DE", cfg.MainCountryCode);
            Assert.Equal("CountryAuto", cfg.MainSelectionMode);
            Assert.True(cfg.MainVpnEnabled);
            Assert.Equal(64, cfg.ApiSecret.Length);
            Assert.Matches("^[0-9a-f]{64}$", cfg.ApiSecret);

            Assert.Empty(cfg.Tunnels);
            Assert.Equal(string.Empty, cfg.SubscriptionUrl);
            Assert.False(File.Exists(store.SubscriptionDataPath));

            string persistedConfigJson = File.ReadAllText(store.ConfigPath, Encoding.UTF8);
            Assert.DoesNotContain("subscriptionUrl", persistedConfigJson, StringComparison.OrdinalIgnoreCase);
            // ApiSecret must remain strictly ephemeral in RAM and never be persisted to config.json.
            Assert.DoesNotContain("apiSecret", persistedConfigJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(cfg.ApiSecret, persistedConfigJson, StringComparison.OrdinalIgnoreCase);

            // Second Load generates a brand-new ephemeral RAM secret.
            AppConfig secondLoad = store.Load();
            Assert.Equal(64, secondLoad.ApiSecret.Length);
            Assert.NotEqual(cfg.ApiSecret, secondLoad.ApiSecret);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ConfigStore_DpapiEncryptsAndDecryptsSubscriptionUrl_NeverWritesPlaintextToConfigJson()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_DpapiTest_" + Guid.NewGuid().ToString("N"));
        const string secretUrl = "https://sub.example.com/v1/secret-token-9876543210";
        try
        {
            ConfigStore store = new(tempDir);
            AppConfig cfg = store.Load();
            cfg.SubscriptionUrl = secretUrl;
            store.Save(cfg);

            Assert.True(File.Exists(store.SubscriptionDataPath));

            string configJson = File.ReadAllText(store.ConfigPath, Encoding.UTF8);
            Assert.DoesNotContain("secret-token-9876543210", configJson, StringComparison.Ordinal);
            Assert.DoesNotContain("sub.example.com", configJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("subscriptionUrl", configJson, StringComparison.OrdinalIgnoreCase);

            byte[] encryptedBytes = File.ReadAllBytes(store.SubscriptionDataPath);
            Assert.NotEmpty(encryptedBytes);
            string rawUtf8 = Encoding.UTF8.GetString(encryptedBytes);
            string rawAscii = Encoding.ASCII.GetString(encryptedBytes);
            Assert.DoesNotContain("secret-token-9876543210", rawUtf8, StringComparison.Ordinal);
            Assert.DoesNotContain("sub.example.com", rawUtf8, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("secret-token-9876543210", rawAscii, StringComparison.Ordinal);

            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.Equal(secretUrl, reloaded.SubscriptionUrl);

            // Clearing URL removes subscription.dat completely.
            reloaded.SubscriptionUrl = string.Empty;
            store.Save(reloaded);
            Assert.False(File.Exists(store.SubscriptionDataPath));

            AppConfig reloadedEmpty = new ConfigStore(tempDir).Load();
            Assert.Equal(string.Empty, reloadedEmpty.SubscriptionUrl);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ConfigStore_MigratesLegacyPlaintextConfigJson_ToDpapiAndPreservesUserTunnels()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_MigrateTest_" + Guid.NewGuid().ToString("N"));
        const string legacyUrl = "https://legacy.example.org/profile/legacySecretToken42";
        try
        {
            Directory.CreateDirectory(tempDir);
            string legacyJson = """
                {
                  "subscriptionUrl": "https://legacy.example.org/profile/legacySecretToken42",
                  "mainVpnEnabled": false,
                  "mainSelectionMode": "PinnedServer",
                  "mainCountryCode": "NL",
                  "mainPinnedServer": "🇳🇱 Нидерланды Тест",
                  "hotspotLteMode": true,
                  "preferredHotspotInterface": "Wi-Fi",
                  "mixedPort": 28757,
                  "apiPort": 28756,
                  "apiSecret": "0123456789abcdef0123456789abcdef",
                  "tunnels": [
                    {
                      "id": "work_app",
                      "name": "Work App",
                      "icon": "briefcase",
                      "enabled": true,
                      "alwaysOn": true,
                      "killSwitch": true,
                      "routeMode": "CountryAuto",
                      "targetKey": "DE",
                      "processes": ["workapp.exe"],
                      "domains": ["intranet.example.com"],
                      "ipCidrs": ["198.51.100.0/24"],
                      "isFavorite": true,
                      "isHidden": false
                    },
                    {
                      "id": "direct_media",
                      "name": "Direct Media",
                      "icon": "tv",
                      "enabled": false,
                      "alwaysOn": false,
                      "killSwitch": false,
                      "routeMode": "Direct",
                      "targetKey": "",
                      "processes": ["player.exe"],
                      "domains": [],
                      "ipCidrs": [],
                      "isFavorite": false,
                      "isHidden": true
                    }
                  ]
                }
                """;
            ConfigStore store = new(tempDir);
            File.WriteAllText(store.ConfigPath, legacyJson, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            Assert.False(File.Exists(store.SubscriptionDataPath));

            AppConfig migrated = store.Load();

            // 1. URL decrypted/preserved in memory and moved to DPAPI subscription.dat
            Assert.Equal(legacyUrl, migrated.SubscriptionUrl);
            Assert.True(File.Exists(store.SubscriptionDataPath));

            byte[] encryptedBytes = File.ReadAllBytes(store.SubscriptionDataPath);
            Assert.DoesNotContain("legacySecretToken42", Encoding.UTF8.GetString(encryptedBytes), StringComparison.Ordinal);

            // 2. Plaintext subscriptionUrl and legacy static apiSecret stripped from config.json on disk
            string updatedConfigJson = File.ReadAllText(store.ConfigPath, Encoding.UTF8);
            Assert.DoesNotContain("legacySecretToken42", updatedConfigJson, StringComparison.Ordinal);
            Assert.DoesNotContain("legacy.example.org", updatedConfigJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("subscriptionUrl", updatedConfigJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("apiSecret", updatedConfigJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("0123456789abcdef0123456789abcdef", updatedConfigJson, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(64, migrated.ApiSecret.Length);
            Assert.NotEqual("0123456789abcdef0123456789abcdef", migrated.ApiSecret);

            // 3. All user tunnels and settings preserved untouched
            Assert.False(migrated.MainVpnEnabled);
            Assert.Equal("PinnedServer", migrated.MainSelectionMode);
            Assert.Equal("NL", migrated.MainCountryCode);
            Assert.Equal("🇳🇱 Нидерланды Тест", migrated.MainPinnedServer);
            Assert.True(migrated.HotspotLteMode);
            Assert.Equal("Wi-Fi", migrated.PreferredHotspotInterface);
            Assert.Equal(2, migrated.Tunnels.Count);

            TunnelRule work = Assert.Single(migrated.Tunnels, t => t.Id == "work_app");
            Assert.Equal("Work App", work.Name);
            Assert.True(work.AlwaysOn);
            Assert.True(work.KillSwitch);
            Assert.True(work.IsFavorite);
            Assert.Equal(["workapp.exe"], work.Processes);
            Assert.Equal(["intranet.example.com"], work.Domains);
            Assert.Equal(["198.51.100.0/24"], work.IpCidrs);

            TunnelRule media = Assert.Single(migrated.Tunnels, t => t.Id == "direct_media");
            Assert.False(media.IsHidden);
            Assert.False(media.Enabled);
            Assert.Equal(TunnelRouteMode.Direct, media.RouteMode);

            // 4. Subsequent clean Load() recovers identical state from config.json + subscription.dat
            AppConfig secondLoad = new ConfigStore(tempDir).Load();
            Assert.Equal(legacyUrl, secondLoad.SubscriptionUrl);
            Assert.Equal(2, secondLoad.Tunnels.Count);
            Assert.Equal("NL", secondLoad.MainCountryCode);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ConfigStore_MaskUrl_MasksTokenWithoutLeakingSecrets()
    {
        string masked = ConfigStore.MaskUrl("https://sub.example.com/YZFj1234567890abcdefskQ");
        Assert.Equal("https://sub.example.com/••••", masked);
        Assert.DoesNotContain("1234567890abcdef", masked);

        string maskedWithQuery = ConfigStore.MaskUrl("https://example.com/sub/secretToken999?token=abc");
        Assert.Equal("https://example.com/••••", maskedWithQuery);
        Assert.Equal("https://example.com/••••", ConfigStore.MaskUrl("https://user:pw@example.com/abcdef01"));
        Assert.Equal("••••", ConfigStore.MaskUrl("abc12345"));
        Assert.DoesNotContain("secretToken", maskedWithQuery);
        Assert.DoesNotContain("abc", maskedWithQuery);
    }

    [Theory]
    [InlineData("CARBONVPN_DATA_DIR", @"profiles\mine")]
    [InlineData("CARBONVPN_DATA_DIR", @"C:relative")]
    [InlineData("CARBONVPN_DATA_DIR", @"\rooted")]
    [InlineData("LOCALAPPDATA", @"..\profiles")]
    public void ConfigStore_AmbiguousDataDirectoryNeverFollowsTheStartupWorkingDirectory(string variable, string path)
    {
        Assert.Throws<InvalidDataException>(() =>
            ConfigStore.ResolveDefaultDataDirectory(name => name == variable ? path : null));
    }

    [Fact]
    public void ConfigStore_ResolveDefaultDataDirectory_RespectsEnvOverrides()
    {
        string customLocal = Path.Combine(Path.GetTempPath(), "CarbonVPN_EnvLocal_" + Guid.NewGuid().ToString("N"));
        string customData = Path.Combine(Path.GetTempPath(), "CarbonVPN_EnvData_" + Guid.NewGuid().ToString("N"));

        Dictionary<string, string?> env = new(StringComparer.OrdinalIgnoreCase)
        {
            ["CARBONVPN_DATA_DIR"] = null,
            ["LOCALAPPDATA"] = customLocal
        };
        Assert.Equal(
            Path.Combine(customLocal, "CarbonVPN"),
            ConfigStore.ResolveDefaultDataDirectory(name => env.TryGetValue(name, out string? v) ? v : null));

        env["CARBONVPN_DATA_DIR"] = customData;
        Assert.Equal(
            customData,
            ConfigStore.ResolveDefaultDataDirectory(name => env.TryGetValue(name, out string? v) ? v : null));

        // Verify default zero-arg overload resolves a rooted path without mutating process environment.
        Assert.True(Path.IsPathRooted(ConfigStore.ResolveDefaultDataDirectory()));
    }

    [Fact]
    public async Task VpnController_CleanStartHasNoTunnels_AllowsCustomCrudAndRespectsProtectedFlag()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_TunnelCrudTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();

            Assert.Empty(controller.GetSnapshot().Tunnels);

            AppStateSnapshot added = await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "my_custom",
                Name = "My Custom Rule",
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["notepad.exe"]
            });
            Assert.Contains(added.Tunnels, t => t.Id == "my_custom" && !t.IsBuiltInPreset);

            AppStateSnapshot deleted = await controller.DeleteTunnelAsync("my_custom");
            Assert.DoesNotContain(deleted.Tunnels, t => t.Id == "my_custom");

            // If an existing user config still carries a legacy preset rule, it can be deleted freely.
            ConfigStore store = new(tempDir);
            AppConfig cfg = store.Load();
            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "legacy_rule",
                Name = "Legacy Rule",
                IsBuiltInPreset = true,
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["tool.exe"]
            });
            store.Save(cfg);

            using VpnController controller2 = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller2.InitializeAsync();
            AppStateSnapshot afterLegacyDelete = await controller2.DeleteTunnelAsync("legacy_rule");
            Assert.DoesNotContain(afterLegacyDelete.Tunnels, t => t.Id == "legacy_rule");
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    private sealed class Adapter(string name, string description, NetworkInterfaceType type, bool up = true) : NetworkInterface
    {
        public override string Name => name;
        public override string Description => description;
        public override NetworkInterfaceType NetworkInterfaceType => type;
        public override OperationalStatus OperationalStatus => up ? OperationalStatus.Up : OperationalStatus.Down;
        public override IPInterfaceProperties GetIPProperties() => throw new NetworkInformationException();
    }

    private static NetworkInterface[] SyntheticAdapters() =>
    [
        new Adapter("Home", "Wireless", NetworkInterfaceType.Wireless80211),
        new Adapter("Ethernet", "Ethernet", NetworkInterfaceType.Ethernet, false),
        new Adapter("CarbonVPN-TUN", "Wintun", NetworkInterfaceType.Ethernet),
        new Adapter("Meta Tunnel", "foreign", NetworkInterfaceType.Ethernet),
        new Adapter("Foreign", "wInTuN", NetworkInterfaceType.Ethernet),
        new Adapter("sing-tun", "foreign", NetworkInterfaceType.Tunnel, false),
        new Adapter("Local", "Local", NetworkInterfaceType.Loopback)
    ];

    [Fact]
    public void ForeignVpnDetector_DistinguishesOwnInactiveAndCompetingAdapters()
    {
        var warning = ForeignVpnDetector.Detect(SyntheticAdapters, []);
        Assert.True(warning.HasConflict);
        Assert.Equal(["Meta Tunnel (Up)", "Foreign (Up)"], warning.ActiveAdapters);
        Assert.Empty(warning.ActiveProcesses);
        Assert.False(string.IsNullOrWhiteSpace(warning.Summary));
        var clean = ForeignVpnDetector.Detect(() => SyntheticAdapters()[..3], []);
        Assert.False(clean.HasConflict);
        Assert.Empty(clean.ActiveAdapters);
        var process = ForeignVpnDetector.Detect(() => [], ["verge-mihomo"]);
        Assert.True(process.HasConflict);
        Assert.Equal("verge-mihomo", Assert.Single(process.ActiveProcesses));
    }

    [Fact]
    public void ActiveAdapterBlocksEvenForcedTunStartButAllowsIsolatedValidation()
    {
        ForeignVpnWarning warning = new() { HasConflict = true, ActiveAdapters = ["Meta Tunnel"] };
        Assert.True(warning.BlocksStart(bypassForeignCheck: true, enableTun: true));
        Assert.False(warning.BlocksStart(bypassForeignCheck: true, enableTun: false));
        warning.ActiveAdapters.Clear();
        warning.ActiveProcesses.Add("verge-mihomo.exe");
        Assert.True(warning.BlocksStart(bypassForeignCheck: false, enableTun: true));
        Assert.False(warning.BlocksStart(bypassForeignCheck: true, enableTun: true));
    }

    [Fact]
    public void OrphanMatchingRequiresTheExactWorkDirectoryAndProfile()
    {
        const string dir = @"C:\ProgramData\CarbonVPN\work";
        const string args = """mihomo.exe -d "C:\ProgramData\CarbonVPN\work" -f "C:\ProgramData\CarbonVPN\work\config.yaml" """;
        Assert.True(CoreSessionService.HasCoreWorkArguments(args.TrimEnd(), dir));
        Assert.False(CoreSessionService.HasCoreWorkArguments(args.Replace("work", "work-other"), dir));
        Assert.False(CoreSessionService.HasCoreWorkArguments(args.Replace("config.yaml", "other.yaml"), dir));
        Assert.True(ForeignVpnDetector.IsBlockingForeignProcess("mihomo", @"C:\Clash\mihomo.exe", args, @"C:\CarbonVPN\runtime"));
    }

    [Fact]
    public void HotspotNetworkAdvisor_ExcludesVirtualTunAdapters()
    {
        var adapters = HotspotNetworkAdvisor.GetAdapters(SyntheticAdapters);
        Assert.Collection(adapters,
            wifi =>
            {
                Assert.Equal("Home", wifi.Name);
                Assert.Equal("Wi-Fi", wifi.Type);
                Assert.True(wifi.IsUp);
                Assert.False(wifi.HasInternetAccess);
            },
            wired =>
            {
                Assert.Equal("Ethernet", wired.Name);
                Assert.False(wired.IsUp);
            });
    }

    [Fact]
    public void ForeignVpnDetector_IsBlockingForeignProcess_IgnoresIdleServicesAndLocalProxies()
    {
        string ownRuntime = @"C:\CarbonVPN\runtime";

        Assert.False(ForeignVpnDetector.IsBlockingForeignProcess("FlClashHelperService", null, null, ownRuntime));
        Assert.False(ForeignVpnDetector.IsBlockingForeignProcess("clash-verge-service", null, null, ownRuntime));
        Assert.False(ForeignVpnDetector.IsBlockingForeignProcess("clash-verge", null, null, ownRuntime));
        Assert.False(ForeignVpnDetector.IsBlockingForeignProcess("Throne", null, null, ownRuntime));

        Assert.False(ForeignVpnDetector.IsBlockingForeignProcess(
            "sing-box",
            @"C:\Tools\LocalProxy\sing-box.exe",
            @"C:\Tools\LocalProxy\sing-box.exe run -c config.json",
            ownRuntime));

        Assert.False(ForeignVpnDetector.IsBlockingForeignProcess(
            "mihomo",
            @"C:\CarbonVPN\runtime\mihomo.exe",
            @"-d C:\ProgramData\CarbonVPN\work",
            ownRuntime));

        Assert.True(ForeignVpnDetector.IsBlockingForeignProcess("verge-mihomo", null, null, ownRuntime));
        Assert.True(ForeignVpnDetector.IsBlockingForeignProcess("ThroneCore", null, null, ownRuntime));
        Assert.True(ForeignVpnDetector.IsBlockingForeignProcess("mihomo", @"C:\Tools\Clash\mihomo.exe", "-f profile.yaml", ownRuntime));
        Assert.True(ForeignVpnDetector.IsBlockingForeignProcess("sing-box", @"C:\Program Files\Throne\sing-box.exe", "run", ownRuntime));
    }

    [Fact]
    public async Task VpnController_ReassignRadarItemAsync_RemovesProcessAndDomainFromPreviousTunnel()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_ReassignTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();

            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "src_tunnel",
                Name = "Source Tunnel",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["game.exe"],
                Domains = ["example.com", "news.example.org"]
            });

            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "dst_tunnel",
                Name = "Destination Tunnel",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.MoscowAuto
            });

            AppStateSnapshot snap1 = await controller.ReassignRadarItemAsync("game.exe", "example.com", "dst_tunnel");
            TunnelRule src1 = snap1.Tunnels.Single(t => t.Id == "src_tunnel");
            TunnelRule dst1 = snap1.Tunnels.Single(t => t.Id == "dst_tunnel");

            Assert.DoesNotContain("game.exe", src1.Processes, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("example.com", src1.Domains, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("game.exe", dst1.Processes, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("example.com", dst1.Domains, StringComparer.OrdinalIgnoreCase);

            // Browser process should not be captured into dst_tunnel, but domain must move from src_tunnel
            AppStateSnapshot snap2 = await controller.ReassignRadarItemAsync("chrome.exe", "news.example.org", "dst_tunnel");
            TunnelRule src2 = snap2.Tunnels.Single(t => t.Id == "src_tunnel");
            TunnelRule dst2 = snap2.Tunnels.Single(t => t.Id == "dst_tunnel");

            Assert.DoesNotContain("news.example.org", src2.Domains, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("news.example.org", dst2.Domains, StringComparer.OrdinalIgnoreCase);
            Assert.DoesNotContain("chrome.exe", dst2.Processes, StringComparer.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ShouldCloseConnectionForTunnelChange_HandlesAlwaysOnDisableModeChangeAndPreservesOthers()
    {
        var ruleAlwaysOn = new TunnelRule
        {
            Id = "telegram",
            Enabled = true,
            AlwaysOn = true,
            RouteMode = TunnelRouteMode.CountryAuto,
            TargetKey = "DE",
            Processes = ["Telegram.exe"],
            Domains = ["telegram.org"]
        };
        var ruleAlwaysOff = ruleAlwaysOn.Clone();
        ruleAlwaysOff.AlwaysOn = false;

        var statusVpn = new TunnelRuntimeStatus { TunnelId = "telegram", EffectiveTarget = "COUNTRY_DE" };
        var statusDirect = new TunnelRuntimeStatus { TunnelId = "telegram", EffectiveTarget = "DIRECT" };

        var activeVpnConn = new MihomoConnectionItem
        {
            Id = "c1",
            Chains = ["DE Node", "COUNTRY_DE", "TUNNEL_telegram"],
            Metadata = new MihomoConnectionMetadata { Process = "Telegram.exe", Host = "telegram.org", DestinationIP = "149.154.167.91" }
        };
        var freshDirectConn = new MihomoConnectionItem
        {
            Id = "c2",
            Chains = ["DIRECT", "TUNNEL_telegram"],
            Metadata = new MihomoConnectionMetadata { Process = "Telegram.exe", Host = "telegram.org", DestinationIP = "149.154.167.91" }
        };
        var otherTunnelConn = new MihomoConnectionItem
        {
            Id = "c3",
            Chains = ["🇷🇺 Москва Тест", "TUNNEL_other"],
            Metadata = new MihomoConnectionMetadata { Process = "otherapp.exe", DestinationIP = "198.51.100.33" }
        };

        // AlwaysOn true -> false (Main VPN off): old VPN socket MUST close, new DIRECT socket stays, unrelated tunnel stays.
        Assert.True(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, ruleAlwaysOff, statusDirect, subscriptionHost: null));
        Assert.False(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            freshDirectConn, ruleAlwaysOn, statusVpn, ruleAlwaysOff, statusDirect, subscriptionHost: null));
        Assert.False(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            otherTunnelConn, ruleAlwaysOn, statusVpn, ruleAlwaysOff, statusDirect, subscriptionHost: null));

        // AlwaysOn false -> true (Main VPN off): old DIRECT socket MUST close, new VPN socket stays.
        Assert.True(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            freshDirectConn, ruleAlwaysOff, statusDirect, ruleAlwaysOn, statusVpn, subscriptionHost: null));
        Assert.False(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOff, statusDirect, ruleAlwaysOn, statusVpn, subscriptionHost: null));

        // Tunnel disabled or deleted: active TUNNEL_telegram socket MUST close, unrelated tunnel stays.
        var ruleDisabled = ruleAlwaysOn.Clone();
        ruleDisabled.Enabled = false;
        Assert.True(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, ruleDisabled, null, subscriptionHost: null));
        Assert.True(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, null, null, subscriptionHost: null));
        Assert.False(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            otherTunnelConn, ruleAlwaysOn, statusVpn, null, null, subscriptionHost: null));

        // Tunnel re-enabled: existing Telegram.exe connection on MAIN-VPN MUST close to pick up TUNNEL_telegram.
        var preExistingMainConn = new MihomoConnectionItem
        {
            Id = "c4",
            Chains = ["DIRECT", "MAIN-VPN"],
            Metadata = new MihomoConnectionMetadata { Process = "Telegram.exe", DestinationIP = "149.154.167.91" }
        };
        Assert.True(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            preExistingMainConn, ruleDisabled, null, ruleAlwaysOn, statusVpn, subscriptionHost: null));

        // RouteMode switch CountryAuto DE -> CountryAuto NL: old DE socket MUST close.
        var ruleNl = ruleAlwaysOn.Clone();
        ruleNl.TargetKey = "NL";
        var statusNl = new TunnelRuntimeStatus { TunnelId = "telegram", EffectiveTarget = "COUNTRY_NL" };
        Assert.True(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, ruleNl, statusNl, subscriptionHost: null));

        // Cosmetic rename only: MUST NOT close existing connections.
        var renamed = ruleAlwaysOn.Clone();
        renamed.Name = "Telegram Desktop";
        Assert.False(RoutingEngine.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, renamed, statusVpn, subscriptionHost: null));
    }

    [Fact]
    public async Task SetTunnelFavorite_PersistsAcrossRestartWithoutChangingRulePriority()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_FavTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();

            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "rule_first",
                Name = "First Rule",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = "🇷🇺 Москва Тест",
                Processes = ["first.exe"]
            });
            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "rule_second",
                Name = "Second Rule",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["second.exe"]
            });

            List<string> baselineIds = [.. controller.GetSnapshot().Tunnels.Select(t => t.Id)];
            Assert.Equal(2, baselineIds.Count);
            string targetId = baselineIds[^1];

            List<ServerNode> sampleNodes =
            [
                new ServerNode
                {
                    Name = "🇷🇺 Москва Тест", CountryCode = "RU", CountryNameRu = "Россия", Protocol = "hysteria2", IsGaming = true,
                    RawProxy = new(StringComparer.Ordinal) { ["name"] = "🇷🇺 Москва Тест", ["type"] = "hysteria2", ["server"] = "198.51.100.30", ["port"] = 443, ["password"] = "test-pass" }
                },
                new ServerNode
                {
                    Name = "🇩🇪 Тест", CountryCode = "DE", CountryNameRu = "Германия", Protocol = "vless",
                    RawProxy = new(StringComparer.Ordinal) { ["name"] = "🇩🇪 Тест", ["type"] = "vless", ["server"] = "198.51.100.10", ["port"] = 443, ["uuid"] = "00000000-0000-0000-0000-000000000010" }
                }
            ];
            ConfigStore checkStore = new(tempDir);
            const string fixedSecretForDiff = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
            string yamlBefore = MihomoConfigGenerator.Generate(checkStore.Load(), sampleNodes, overrideApiSecret: fixedSecretForDiff).Yaml;

            AppStateSnapshot afterPin = await controller.SetTunnelFavoriteAsync(targetId, true);
            Assert.Equal(baselineIds, [.. afterPin.Tunnels.Select(t => t.Id)]);
            Assert.True(afterPin.Tunnels.Single(t => t.Id == targetId).IsFavorite);

            // Simulate full app restart by loading directly from disk.
            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.Equal(baselineIds, [.. reloaded.Tunnels.Select(t => t.Id)]);
            Assert.True(reloaded.Tunnels.Single(t => t.Id == targetId).IsFavorite);
            Assert.Equal(yamlBefore, MihomoConfigGenerator.Generate(reloaded, sampleNodes, overrideApiSecret: fixedSecretForDiff).Yaml);

            AppStateSnapshot afterUnpin = await controller.SetTunnelFavoriteAsync(targetId, false);
            Assert.False(afterUnpin.Tunnels.Single(t => t.Id == targetId).IsFavorite);

            AppConfig reloadedAfterUnpin = new ConfigStore(tempDir).Load();
            Assert.False(reloadedAfterUnpin.Tunnels.Single(t => t.Id == targetId).IsFavorite);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task LegacyHiddenTunnelIsRestoredDisabledAcrossRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_HideTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();

            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "sample_rule",
                Name = "Sample Rule",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["sample.exe"]
            });

            TunnelRule target = controller.GetSnapshot().Tunnels.First(t => t.Id == "sample_rule");
            Assert.False(target.IsHidden);

            var store = new ConfigStore(tempDir);
            var cfg = store.Load();
            cfg.Tunnels.Single(t => t.Id == target.Id).IsHidden = true;
            store.Save(cfg);
            for (int i = 0; i < 2; i++)
            {
                TunnelRule restored = new ConfigStore(tempDir).Load().Tunnels.Single(t => t.Id == target.Id);
                Assert.False(restored.IsHidden);
                Assert.False(restored.Enabled);
                Assert.Equal(["sample.exe"], restored.Processes);
            }
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task SetFavoriteServers_DeduplicatesPersistsOrderAndSurvivesRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_FavServersTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();

            Assert.Empty(controller.GetSnapshot().FavoriteServers);

            AppStateSnapshot snap1 = await controller.SetFavoriteServersAsync(
                ["  🇩🇪 Сервер B  ", "", "   ", "🇳🇱 Сервер A", "🇩🇪 Сервер B", "🇺🇸 Сервер C"]);
            Assert.Equal(["🇩🇪 Сервер B", "🇳🇱 Сервер A", "🇺🇸 Сервер C"], snap1.FavoriteServers);

            AppStateSnapshot snap2 = await controller.SetFavoriteServersAsync(["🇺🇸 Сервер C", "🇩🇪 Сервер B"]);
            Assert.Equal(["🇺🇸 Сервер C", "🇩🇪 Сервер B"], snap2.FavoriteServers);

            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.Equal(["🇺🇸 Сервер C", "🇩🇪 Сервер B"], reloaded.FavoriteServers);

            using VpnController controller2 = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller2.InitializeAsync();
            Assert.Equal(["🇺🇸 Сервер C", "🇩🇪 Сервер B"], controller2.GetSnapshot().FavoriteServers);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ReorderTunnels_PersistsOnlyCardOrderAndPreservesLegacyPriority()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_ReorderTunnelsTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();

            foreach (string id in new[] { "t1", "t2", "t3", "t4" })
            {
                await controller.SaveTunnelAsync(new TunnelRule
                {
                    Id = id,
                    Name = $"Rule {id}",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Direct,
                    Processes = [$"{id}.exe"]
                });
            }

            var disabled = controller.GetSnapshot().Tunnels.Single(t => t.Id == "t2");
            disabled.Enabled = false;
            await controller.SaveTunnelAsync(disabled);

            AppStateSnapshot reordered = await controller.ReorderTunnelsAsync(["t4", "t1", "unknown_id", "t4", "t3"]);
            Assert.Equal(["t4", "t1", "t3", "t2"], [.. reordered.Tunnels.Select(t => t.Id)]);
            Assert.False(reordered.Tunnels.Single(t => t.Id == "t2").Enabled);

            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.Equal(["t1", "t2", "t3", "t4"], [.. reloaded.Tunnels.Select(t => t.Id)]);
            Assert.False(reloaded.Tunnels.Single(t => t.Id == "t2").Enabled);

            using VpnController controller2 = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller2.InitializeAsync();
            Assert.Equal(["t4", "t1", "t3", "t2"], [.. controller2.GetSnapshot().Tunnels.Select(t => t.Id)]);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task VpnController_SessionTimer_TracksLifecycleAndSurvivesSnapshotReloads()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_TimerTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null)
            {
                IsPreviewMode = true
            };
            await controller.InitializeAsync();

            // Stopped core -> no connected timestamp.
            AppStateSnapshot initial = controller.GetSnapshot();
            Assert.False(initial.CoreRunning);
            Assert.Null(initial.ConnectedSinceUtc);

            // Start core with MainVpnEnabled = true -> sets ConnectedSinceUtc.
            DateTimeOffset beforeStart = DateTimeOffset.UtcNow.AddSeconds(-1);
            AppStateSnapshot started = await controller.StartCoreAsync();
            DateTimeOffset afterStart = DateTimeOffset.UtcNow.AddSeconds(1);
            Assert.True(started.CoreRunning);
            Assert.True(started.MainVpnEnabled);
            Assert.NotNull(started.ConnectedSinceUtc);
            Assert.InRange(started.ConnectedSinceUtc!.Value, beforeStart, afterStart);

            // Subsequent GetSnapshot calls (e.g. closing & reopening UI window) preserve the exact timestamp.
            DateTimeOffset firstTimestamp = started.ConnectedSinceUtc.Value;
            AppStateSnapshot reopened = controller.GetSnapshot();
            Assert.Equal(firstTimestamp, reopened.ConnectedSinceUtc);

            // Switching server while VPN is active preserves the session timer.
            AppStateSnapshot switched = await controller.SelectMainCountryAsync("NL", "NL Node #1");
            Assert.Equal(firstTimestamp, switched.ConnectedSinceUtc);

            // Disabling Main VPN (tunnels-only mode) clears the VPN session timer.
            AppStateSnapshot tunnelsOnly = await controller.ToggleMainVpnAsync(false);
            Assert.True(tunnelsOnly.CoreRunning);
            Assert.False(tunnelsOnly.MainVpnEnabled);
            Assert.Null(tunnelsOnly.ConnectedSinceUtc);

            // Selecting a server from tunnels-only mode re-enables Main VPN and starts a new timer.
            await Task.Delay(20);
            AppStateSnapshot reconnectedViaServer = await controller.SelectMainCountryAsync("DE", "DE Node #1");
            Assert.True(reconnectedViaServer.MainVpnEnabled);
            Assert.NotNull(reconnectedViaServer.ConnectedSinceUtc);
            Assert.True(reconnectedViaServer.ConnectedSinceUtc!.Value >= firstTimestamp);

            // Stopping core clears ConnectedSinceUtc.
            AppStateSnapshot stopped = await controller.StopCoreAsync();
            Assert.False(stopped.CoreRunning);
            Assert.Null(stopped.ConnectedSinceUtc);

            // Starting core when MainVpnEnabled = false keeps timer null until Main VPN is turned on.
            await controller.ToggleMainVpnAsync(false);
            AppStateSnapshot startedTunnelsOnly = await controller.StartCoreAsync();
            Assert.True(startedTunnelsOnly.CoreRunning);
            Assert.False(startedTunnelsOnly.MainVpnEnabled);
            Assert.Null(startedTunnelsOnly.ConnectedSinceUtc);

            AppStateSnapshot enabledMainAgain = await controller.ToggleMainVpnAsync(true);
            Assert.NotNull(enabledMainAgain.ConnectedSinceUtc);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task AutoPingSetting_DefaultsTrueAndPersistsAcrossRestart()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_AutoPingCfg_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            AppConfig initialCfg = store.Load();
            Assert.True(initialCfg.AutoPingEnabled);

            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller.InitializeAsync();
            Assert.True(controller.GetSnapshot().AutoPingEnabled);
            Assert.Equal(TimeSpan.FromMinutes(20), VpnController.DefaultAutoPingInterval);

            AppStateSnapshot disabledSnap = await controller.SetAutoPingEnabledAsync(false);
            Assert.False(disabledSnap.AutoPingEnabled);

            AppConfig reloadedDisabled = new ConfigStore(tempDir).Load();
            Assert.False(reloadedDisabled.AutoPingEnabled);

            using VpnController controller2 = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null);
            await controller2.InitializeAsync();
            Assert.False(controller2.GetSnapshot().AutoPingEnabled);

            AppStateSnapshot reenabledSnap = await controller2.SetAutoPingEnabledAsync(true);
            Assert.True(reenabledSnap.AutoPingEnabled);
            Assert.True(new ConfigStore(tempDir).Load().AutoPingEnabled);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void PlannedMeasurementsRespectBlockedPinnedAndOverlappingSelectors()
    {
        ServerNode[] nodes = [.. Enumerable.Range(1, 180).Select(i => new ServerNode
            { Name = $"Node #{i}", CountryCode = "DE", Protocol = "vless" })];
        var main = new RecoveryRoute("MAIN-VPN", new() { Enabled = true }, "DE", null, nodes[..60]);
        var other = main with { Group = "TUNNEL_work", Eligible = [nodes[1], nodes[2], nodes[119]] };
        string[] favorites = ["Node #150", "Node #5", "Node #170", "Missing Node"];
        var targets = PingOrchestrator.SelectAutoPingTargets([main, other], nodes[179], favorites, 0);
        Assert.Equal(["Node #1", "Node #5", "Node #2", "Node #3", "Node #120"], targets.Select(n => n.Name));
        Assert.Empty(PingOrchestrator.SelectAutoPingTargets([main with { Eligible = [] }], nodes[0], favorites, 0));
        Assert.Equal(nodes[120], Assert.Single(PingOrchestrator.SelectAutoPingTargets([], nodes[120], favorites, 0)));
        Assert.Empty(PingOrchestrator.SelectAutoPingTargets([], null, favorites, 1));
        var wrap = PingOrchestrator.SelectAutoPingTargets([main], null, favorites, uint.MaxValue);
        Assert.Equal(3, wrap.Select(n => n.Name).Distinct().Count());
        Assert.All(wrap, n => Assert.Contains(n, main.Eligible));
    }

    [Fact]
    public void AppUpdateService_VersionComparisonAndReleaseParsing_SelectsMatchingAssetByInstallMode()
    {
        Assert.True(AppUpdateService.IsNewerVersion("1.0.2", "v1.0.3"));
        Assert.True(AppUpdateService.IsNewerVersion("1.0.2-beta1", "1.0.2"));
        Assert.False(AppUpdateService.IsNewerVersion("1.0.3", "v1.0.3"));
        Assert.False(AppUpdateService.IsNewerVersion("1.1.0", "1.0.9"));

        const string sampleReleaseJson = """
            {
              "tag_name": "v1.0.4",
              "html_url": "https://github.com/MisterAnchous/CarbonVPN/releases/tag/v1.0.4",
              "published_at": "2026-12-08T21:00:00Z",
              "body": "Changelog line 1\nChangelog line 2",
              "assets": [
                {
                  "name": "CarbonVPN-Setup-1.0.4-win-x64.exe",
                  "browser_download_url": "https://github.com/MisterAnchous/CarbonVPN/releases/download/v1.0.4/CarbonVPN-Setup-1.0.4-win-x64.exe",
                  "size": 76683318,
                  "digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                },
                {
                  "name": "CarbonVPN-v1.0.4-win-x64.zip",
                  "browser_download_url": "https://github.com/MisterAnchous/CarbonVPN/releases/download/v1.0.4/CarbonVPN-v1.0.4-win-x64.zip",
                  "size": 38205306
                }
              ]
            }
            """;

        AppUpdateInfo installerInfo = AppUpdateService.ParseReleaseJson(sampleReleaseJson, "1.0.3", "installer");
        Assert.True(installerInfo.UpdateAvailable);
        Assert.Equal("available", installerInfo.Status);
        Assert.Equal("1.0.4", installerInfo.LatestVersion);
        Assert.Equal("installer", installerInfo.AssetKind);
        Assert.Equal("CarbonVPN-Setup-1.0.4-win-x64.exe", installerInfo.AssetName);
        Assert.Equal("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", installerInfo.ExpectedSha256);

        AppUpdateInfo portableInfo = AppUpdateService.ParseReleaseJson(sampleReleaseJson, "1.0.3", "portable");
        Assert.True(portableInfo.UpdateAvailable);
        Assert.Equal("portable", portableInfo.AssetKind);
        Assert.Equal("CarbonVPN-v1.0.4-win-x64.zip", portableInfo.AssetName);

        AppUpdateInfo upToDate = AppUpdateService.ParseReleaseJson(sampleReleaseJson, "1.0.4", "portable");
        Assert.False(upToDate.UpdateAvailable);
        Assert.Equal("up_to_date", upToDate.Status);
    }

    [Fact]
    public async Task AppUpdateService_InstallModeDetectionAndPreviewGuard_WorkSafely()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_UpdMode_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            Assert.Equal("portable", AppUpdateService.DetectInstallMode(tempDir));

            File.WriteAllText(Path.Combine(tempDir, "unins000.exe"), "marker");
            Assert.Equal("installer", AppUpdateService.DetectInstallMode(tempDir));

            string psInstaller = AppUpdateService.BuildInstallerHelperScript(
                installerPath: @"C:\Temp\CarbonVPN-Setup-1.0.4-win-x64.exe",
                installDir: @"C:\Program Files\CarbonVPN",
                parentPid: 1234,
                relaunchWithStartOnLaunch: true,
                workDir: @"C:\Temp\upd");
            Assert.Contains("/VERYSILENT", psInstaller);
            Assert.Contains("--start-on-launch", psInstaller);

            string psPortable = AppUpdateService.BuildPortableHelperScript(
                sourceDir: @"C:\Temp\upd\extracted",
                installDir: @"C:\Tools\CarbonVPN",
                parentPid: 1234,
                relaunchWithStartOnLaunch: false,
                workDir: @"C:\Temp\upd");
            Assert.Contains("robocopy.exe", psPortable);
            Assert.Contains("subscription.dat", psPortable);

            // Preview mode must never run actual self-update installation.
            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null)
            {
                IsPreviewMode = true
            };
            await controller.InitializeAsync();
            Assert.Equal("idle", controller.GetSnapshot().AppUpdate.Status);
            PreparedAppUpdate? blocked = await controller.PrepareAppUpdateAsync();
            Assert.Null(blocked);
            Assert.Equal("error", controller.GetSnapshot().AppUpdate.Status);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void ConfigStore_PersistsFaceitRoutingSettings_AndNormalizesValues()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_FaceitCfg_" + Guid.NewGuid().ToString("N"));
        try
        {
            ConfigStore store = new(tempDir);
            AppConfig initial = store.Load();
            Assert.False(initial.FaceitMoscowWhitelistEnabled);
            Assert.Null(initial.FaceitMoscowServer);
            Assert.Null(initial.FaceitFarServer);

            initial.FaceitMoscowWhitelistEnabled = true;
            initial.FaceitMoscowServer = "  direct  ";
            initial.FaceitFarServer = "  🇦🇺 Австралия | Hysteria2  ";
            store.Save(initial);

            AppConfig reloaded = store.Load();
            Assert.True(reloaded.FaceitMoscowWhitelistEnabled);
            Assert.Equal("DIRECT", reloaded.FaceitMoscowServer);
            Assert.Equal("🇦🇺 Австралия | Hysteria2", reloaded.FaceitFarServer);

            reloaded.FaceitMoscowServer = "   ";
            reloaded.FaceitFarServer = "";
            store.Save(reloaded);

            AppConfig cleared = store.Load();
            Assert.Null(cleared.FaceitMoscowServer);
            Assert.Null(cleared.FaceitFarServer);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public void IsFaceitMoscowWhitelistConnection_MatchesProbesAndProtectsGameAndServiceConnections()
    {
        // Matches non-loopback UDP faceitservice.exe (by Process and by ProcessPath).
        Assert.True(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "f1",
            Chains = ["DIRECT"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "udp",
                Process = "faceitservice.exe",
                DestinationIP = "92.38.138.10",
                DestinationPort = "27015"
            }
        }, siteRouteChanged: true));
        Assert.True(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "f2",
            Chains = ["FACEIT-FAR-UDP"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "UDP",
                ProcessPath = @"C:\Program Files\FACEIT AC\faceitservice.exe",
                DestinationIP = "185.158.113.5",
                DestinationPort = "27015"
            }
        }, siteRouteChanged: true));

        // Matches Host and SniffHost for ping.faceit.com and visp.gg.
        Assert.True(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "f3",
            Chains = ["MOSCOW-AUTO"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                Host = "moscow.eu.ping.faceit.com",
                DestinationIP = "1.2.3.4"
            }
        }, siteRouteChanged: true));
        Assert.True(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "f4",
            Chains = ["MAIN-VPN"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                SniffHost = "api.visp.gg",
                DestinationIP = "5.6.7.8"
            }
        }, siteRouteChanged: true));

        // Does NOT match cs2.exe, TCP :443 faceitservice.exe, loopback, or PROBE-SELECT*.
        Assert.False(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "n1",
            Chains = ["DIRECT"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "udp",
                Process = "cs2.exe",
                DestinationIP = "162.254.199.10",
                DestinationPort = "27015"
            }
        }, siteRouteChanged: true));
        Assert.False(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "n2",
            Chains = ["MAIN-VPN"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                Process = "faceitservice.exe",
                Host = "api.faceit.com",
                DestinationIP = "104.18.20.1",
                DestinationPort = "443"
            }
        }, siteRouteChanged: true));
        Assert.False(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "n3",
            Chains = ["DIRECT"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "udp",
                Process = "faceitservice.exe",
                DestinationIP = "127.0.0.1",
                DestinationPort = "27015"
            }
        }, siteRouteChanged: true));
        Assert.False(RoutingEngine.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "n4",
            Chains = ["PROBE-SELECT-1"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                Host = "ping.faceit.com",
                DestinationIP = "1.2.3.4"
            }
        }, siteRouteChanged: true));
    }

    [Theory]
    [InlineData("faceit.com", "", "chrome.exe", true)]
    [InlineData("", "API.FACEIT.COM.", "msedge.exe", true)]
    [InlineData("www.faceit.com", "", "cs2.exe", false)]
    [InlineData("notfaceit.com", "", "chrome.exe", false)]
    [InlineData("faceit.com.example.org", "", "chrome.exe", false)]
    public void FaceitSiteConnections_ResetOnlyWhenSiteRouteChanges(string host, string sniffHost, string process, bool expected)
    {
        MihomoConnectionItem conn = new()
        {
            Chains = ["MAIN-VPN"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "udp", Process = process, Host = host, SniffHost = sniffHost,
                DestinationIP = "192.0.2.1", DestinationPort = "443"
            }
        };
        Assert.Equal(expected, RoutingEngine.IsFaceitMoscowWhitelistConnection(conn, siteRouteChanged: true));
        Assert.False(RoutingEngine.IsFaceitMoscowWhitelistConnection(conn, siteRouteChanged: false));
    }

    [Fact]
    public async Task VpnController_SetFaceitRoutingSettings_SelfTestHotReloadsRulesWithoutDroppingCore()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_FaceitSelfTest_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(tempDir);
            const string cacheYaml = """
                proxies:
                  - name: "🇩🇪 Германия Тест"
                    type: socks5
                    server: 127.0.0.2
                    port: 1080
                  - name: "🇷🇺 🎮 ⚡️ Россия, Москва | Hysteria2"
                    type: hysteria2
                    server: 198.51.100.30
                    port: 30443
                    password: moscow-hy2-password
                  - name: "🇦🇺 Австралия | Hysteria2"
                    type: hysteria2
                    server: 198.51.100.80
                    port: 30443
                    password: au-hy2-password
                """;
            File.WriteAllText(Path.Combine(tempDir, "subscription_cache.yaml"), cacheYaml);

            int mixedPort = GetFreeLoopbackPort();
            int apiPort = GetFreeLoopbackPort();
            int probePort = GetFreeLoopbackPort();

            ConfigStore store = new(tempDir);
            AppConfig cfg = store.Load();
            cfg.MixedPort = mixedPort;
            cfg.ApiPort = apiPort;
            cfg.ProbePort = probePort;
            cfg.MainVpnEnabled = false;
            cfg.FaceitMoscowWhitelistEnabled = false;
            store.Save(cfg);

            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            Assert.True(controller.GetSnapshot().FaceitHasAutoFarUdpNodes);

            await controller.StartCoreAsync(bypassForeignCheck: true);
            using MihomoApiClient api = new(Assert.IsType<int>(controller.ActiveApiPort), Assert.IsType<string>(controller.ActiveApiSecret));

            // Initially OFF -> no FACEIT rules.
            List<MihomoRuleInfo> initialRules = await api.GetRulesAsync();
            Assert.DoesNotContain(initialRules, r => r.Payload.Contains("faceit.com", StringComparison.OrdinalIgnoreCase));

            // Turn ON in auto mode without a manual tunnel.
            AppStateSnapshot enabledSnap = await controller.SetFaceitRoutingSettingsAsync(true, null, null);
            Assert.True(enabledSnap.CoreRunning);
            Assert.True(enabledSnap.FaceitMoscowWhitelistEnabled);
            List<MihomoRuleInfo> enabledRules = await api.GetRulesAsync();
            Assert.Contains(enabledRules, r => r.Payload == "faceit.com" && r.Proxy == "MOSCOW-AUTO");
            Assert.Contains(enabledRules, r => r.Payload.Equals("moscow.eu.ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == "MOSCOW-AUTO");
            Assert.Contains(enabledRules, r => r.Payload.Equals("ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == MihomoConfigGenerator.FaceitFarUdpGroupName);
            Assert.Contains(enabledRules, r => r.Payload.Equals("visp.gg", StringComparison.OrdinalIgnoreCase) && r.Proxy == "DIRECT");

            // Switch Moscow to DIRECT and Far to custom server -> hot-reload updates rules cleanly.
            AppStateSnapshot customSnap = await controller.SetFaceitRoutingSettingsAsync(true, "DIRECT", "🇩🇪 Германия Тест");
            Assert.True(customSnap.CoreRunning);
            Assert.Equal("DIRECT", customSnap.FaceitMoscowServer);
            Assert.Equal("🇩🇪 Германия Тест", customSnap.Servers.Single(s => s.Id == customSnap.FaceitFarServer).Name);
            List<MihomoRuleInfo> customRules = await api.GetRulesAsync();
            Assert.Contains(customRules, r => r.Payload == "faceit.com" && r.Proxy == "DIRECT");
            Assert.Contains(customRules, r => r.Payload.Equals("moscow.eu.ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == "DIRECT");
            Assert.Contains(customRules, r => r.Payload.Equals("ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == MihomoConfigGenerator.FaceitFarUdpGroupName);

            // Turn OFF -> FACEIT rules removed cleanly without dropping core.
            AppStateSnapshot disabledSnap = await controller.SetFaceitRoutingSettingsAsync(false, "DIRECT", "🇩🇪 Германия Тест");
            Assert.True(disabledSnap.CoreRunning);
            Assert.False(disabledSnap.FaceitMoscowWhitelistEnabled);
            List<MihomoRuleInfo> disabledRules = await api.GetRulesAsync();
            Assert.DoesNotContain(disabledRules, r => r.Payload.Contains("faceit.com", StringComparison.OrdinalIgnoreCase));

            await controller.StopCoreAsync();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    [Fact]
    public void GeneratedMihomoConfig_AllSelectorTargets_StaysRawEvenIfInitialStatusesAreMutated()
    {
        List<ServerNode> nodes =
        [
            new ServerNode
            {
                Name = "🇩🇪 Германия #1",
                CountryCode = "DE",
                Protocol = "vless",
                Server = "198.51.100.1",
                Port = 443,
                RawProxy = new Dictionary<string, object?>
                {
                    ["name"] = "🇩🇪 Германия #1",
                    ["type"] = "socks5",
                    ["server"] = "127.0.0.2",
                    ["port"] = 1080
                }
            },
            new ServerNode
            {
                Name = "🇷🇺 Россия, Москва #1",
                CountryCode = "RU",
                Protocol = "vless",
                Server = "198.51.100.2",
                Port = 443,
                RawProxy = new Dictionary<string, object?>
                {
                    ["name"] = "🇷🇺 Россия, Москва #1",
                    ["type"] = "socks5",
                    ["server"] = "127.0.0.3",
                    ["port"] = 1080
                }
            }
        ];

        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "cs2",
                    Name = "CS2 Direct",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Direct,
                    Processes = ["cs2.exe", "steam.exe"]
                },
                new TunnelRule
                {
                    Id = "de_work",
                    Name = "DE Work",
                    Enabled = true,
                    AlwaysOn = false,
                    RouteMode = TunnelRouteMode.CountryAuto,
                    TargetKey = "DE",
                    Domains = ["example.com"]
                },
                new TunnelRule
                {
                    Id = "ru_bank",
                    Name = "RU Bank",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.MoscowAuto,
                    Domains = ["bank.example"]
                }
            ]
        };

        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

        // Simulate UI humanization mutating InitialTunnelStatuses in place.
        foreach (TunnelRuntimeStatus st in generated.InitialTunnelStatuses.Values)
        {
            st.EffectiveTarget = "Напрямую (без VPN)";
        }

        Dictionary<string, string> allTargets = generated.AllSelectorTargets(cfg.Tunnels);
        Assert.Equal("DIRECT", allTargets["TUNNEL_cs2"]);
        Assert.Equal("COUNTRY_DE", allTargets["TUNNEL_de_work"]);
        Assert.Equal("MOSCOW-AUTO", allTargets["TUNNEL_ru_bank"]);

        Assert.False(RoutingEngine.UsesPreviousSelection(["DIRECT", "TUNNEL_cs2"], allTargets));
        Assert.False(RoutingEngine.UsesPreviousSelection(["🇩🇪 Германия #1", "COUNTRY_DE", "TUNNEL_de_work"], allTargets));
        Assert.False(RoutingEngine.UsesPreviousSelection(["🇷🇺 Россия, Москва #1", "MOSCOW-AUTO", "TUNNEL_ru_bank"], allTargets));
    }

    [Fact]
    public void MihomoConfigGenerator_TunSection_StaysIdenticalAcrossSubscriptionRefreshAndTunnelEdits()
    {
        static string ExtractTunSection(string yaml)
        {
            string[] lines = yaml.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
            int start = Array.FindIndex(lines, l => l == "tun:");
            Assert.True(start >= 0, "Generated YAML must contain tun: section");
            List<string> section = [lines[start]];
            for (int i = start + 1; i < lines.Length; i++)
            {
                if (lines[i].Length > 0 && !char.IsWhiteSpace(lines[i][0]))
                {
                    break;
                }
                section.Add(lines[i]);
            }
            return string.Join("\n", section);
        }

        List<ServerNode> v1Nodes =
        [
            new ServerNode
            {
                Name = "🇩🇪 Германия V1",
                CountryCode = "DE",
                Protocol = "socks5",
                Server = "198.51.100.10",
                Port = 1080,
                RawProxy = new Dictionary<string, object?> { ["name"] = "🇩🇪 Германия V1", ["type"] = "socks5", ["server"] = "198.51.100.10", ["port"] = 1080 }
            }
        ];

        List<ServerNode> v2Nodes =
        [
            new ServerNode
            {
                Name = "🇳🇱 Нидерланды V2",
                CountryCode = "NL",
                Protocol = "socks5",
                Server = "198.51.100.20",
                Port = 1080,
                RawProxy = new Dictionary<string, object?> { ["name"] = "🇳🇱 Нидерланды V2", ["type"] = "socks5", ["server"] = "198.51.100.20", ["port"] = 1080 }
            }
        ];

        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            HotspotLteMode = false,
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "cs2",
                    Name = "CS2",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Direct,
                    Processes = ["cs2.exe", "steam.exe"]
                }
            ]
        };

        string tunBefore = ExtractTunSection(MihomoConfigGenerator.Generate(cfg, v1Nodes, enableTun: true).Yaml);

        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "extra",
            Name = "Extra",
            Enabled = true,
            AlwaysOn = true,
            RouteMode = TunnelRouteMode.Direct,
            Domains = ["example.org"]
        });
        cfg.FaceitMoscowWhitelistEnabled = true;
        cfg.GeminiCalibrationEnabled = true;

        string tunAfter = ExtractTunSection(MihomoConfigGenerator.Generate(cfg, v2Nodes, enableTun: true).Yaml);
        Assert.Equal(tunBefore, tunAfter);
    }

    [Fact]
    public async Task VpnController_RefreshSubscriptionAndNonTunEdits_PreserveActiveDirectTcpAndUdpConnections()
    {
        System.Net.IPAddress? lanIp = ResolveLocalNonLoopbackIpv4();
        Assert.NotNull(lanIp);

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_DirectSurvive_" + Guid.NewGuid().ToString("N"));
        using CancellationTokenSource bgCts = new();

        int echoPort = GetFreeTcpUdpPort(lanIp!);
        int subPort = GetFreeLoopbackPort();
        int mixedPort = GetFreeLoopbackPort();
        int apiPort = GetFreeLoopbackPort();
        int probePort = GetFreeLoopbackPort();

        const string subV1 = """
            proxies:
              - name: "🇩🇪 Германия V1"
                type: socks5
                server: 127.0.0.2
                port: 1081
              - name: "🇺🇸 США V1"
                type: socks5
                server: 127.0.0.3
                port: 1082
            """;

        const string subV2 = """
            proxies:
              - name: "🇩🇪 Германия V2"
                type: socks5
                server: 127.0.0.4
                port: 1083
              - name: "🇳🇱 Нидерланды V2"
                type: socks5
                server: 127.0.0.5
                port: 1084
            """;

        string currentSubPayload = subV1;

        using System.Net.Sockets.TcpListener tcpEchoServer = new(lanIp!, echoPort);
        using System.Net.Sockets.UdpClient udpEchoServer = new(new System.Net.IPEndPoint(lanIp!, echoPort));
        using System.Net.Sockets.TcpListener subServer = new(System.Net.IPAddress.Loopback, subPort);

        tcpEchoServer.Start();
        subServer.Start();

        Task tcpEchoLoop = Task.Run(async () =>
        {
            while (!bgCts.IsCancellationRequested)
            {
                try
                {
                    System.Net.Sockets.TcpClient accepted = await tcpEchoServer.AcceptTcpClientAsync(bgCts.Token);
                    _ = Task.Run(async () =>
                    {
                        using (accepted)
                        {
                            try
                            {
                                System.Net.Sockets.NetworkStream ns = accepted.GetStream();
                                byte[] buf = new byte[1024];
                                while (!bgCts.IsCancellationRequested)
                                {
                                    int read = await ns.ReadAsync(buf, bgCts.Token);
                                    if (read <= 0) break;
                                    await ns.WriteAsync(buf.AsMemory(0, read), bgCts.Token);
                                    await ns.FlushAsync(bgCts.Token);
                                }
                            }
                            catch { }
                        }
                    });
                }
                catch { break; }
            }
        });

        Task udpEchoLoop = Task.Run(async () =>
        {
            while (!bgCts.IsCancellationRequested)
            {
                try
                {
                    System.Net.Sockets.UdpReceiveResult recv = await udpEchoServer.ReceiveAsync(bgCts.Token);
                    await udpEchoServer.SendAsync(recv.Buffer, recv.RemoteEndPoint, bgCts.Token);
                }
                catch { break; }
            }
        });

        Task subServerLoop = Task.Run(async () =>
        {
            while (!bgCts.IsCancellationRequested)
            {
                try
                {
                    using System.Net.Sockets.TcpClient client = await subServer.AcceptTcpClientAsync(bgCts.Token);
                    using System.Net.Sockets.NetworkStream ns = client.GetStream();
                    byte[] reqBuf = new byte[2048];
                    _ = await ns.ReadAsync(reqBuf, bgCts.Token);
                    byte[] bodyBytes = Encoding.UTF8.GetBytes(Volatile.Read(ref currentSubPayload));
                    string headers = $"HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
                    byte[] headerBytes = Encoding.ASCII.GetBytes(headers);
                    await ns.WriteAsync(headerBytes, bgCts.Token);
                    await ns.WriteAsync(bodyBytes, bgCts.Token);
                    await ns.FlushAsync(bgCts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            Directory.CreateDirectory(tempDir);
            File.WriteAllText(Path.Combine(tempDir, "subscription_cache.yaml"), subV1);

            ConfigStore store = new(tempDir);
            AppConfig cfg = store.Load();
            cfg.SubscriptionUrl = $"http://127.0.0.1:{subPort}/sub";
            cfg.MixedPort = mixedPort;
            cfg.ApiPort = apiPort;
            cfg.ProbePort = probePort;
            cfg.MainVpnEnabled = true;
            cfg.MainCountryCode = "DE";
            cfg.AutoPingEnabled = false;
            cfg.Tunnels =
            [
                new TunnelRule
                {
                    Id = "cs2",
                    Name = "CS2",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Direct,
                    Processes = ["cs2.exe", "steam.exe"],
                    IpCidrs = [$"{lanIp}/32"]
                }
            ];
            store.Save(cfg);

            using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null)
            {
                IsSelfTestMode = true
            };
            await controller.InitializeAsync();
            await controller.StartCoreAsync(bypassForeignCheck: true);

            using MihomoApiClient api = new(Assert.IsType<int>(controller.ActiveApiPort), Assert.IsType<string>(controller.ActiveApiSecret));

            // 1. Open persistent TCP connection routed through TUNNEL_cs2 -> DIRECT
            using System.Net.Sockets.TcpClient tcpClient = new();
            await tcpClient.ConnectAsync(System.Net.IPAddress.Loopback, mixedPort);
            System.Net.Sockets.NetworkStream tcpStream = tcpClient.GetStream();
            tcpStream.ReadTimeout = 3000;
            byte[] connectReq = Encoding.ASCII.GetBytes($"CONNECT {lanIp}:{echoPort} HTTP/1.1\r\nHost: {lanIp}:{echoPort}\r\n\r\n");
            await tcpStream.WriteAsync(connectReq);
            await tcpStream.FlushAsync();
            byte[] respBuf = new byte[1024];
            int connectRead = await tcpStream.ReadAsync(respBuf);
            Assert.Contains("200", Encoding.ASCII.GetString(respBuf, 0, connectRead), StringComparison.Ordinal);

            async Task<string> TcpEchoAsync(string text)
            {
                byte[] outBytes = Encoding.ASCII.GetBytes(text);
                await tcpStream.WriteAsync(outBytes);
                await tcpStream.FlushAsync();
                using CancellationTokenSource readCts = new(TimeSpan.FromSeconds(3));
                int n = await tcpStream.ReadAsync(respBuf, readCts.Token);
                return Encoding.ASCII.GetString(respBuf, 0, n);
            }

            Assert.Equal("TCP-BEFORE", await TcpEchoAsync("TCP-BEFORE"));

            // 2. Open persistent UDP session via SOCKS5 UDP ASSOCIATE routed through TUNNEL_cs2 -> DIRECT
            using System.Net.Sockets.TcpClient socksCtrl = new();
            await socksCtrl.ConnectAsync(System.Net.IPAddress.Loopback, mixedPort);
            System.Net.Sockets.NetworkStream socksStream = socksCtrl.GetStream();
            await socksStream.WriteAsync(new byte[] { 0x05, 0x01, 0x00 });
            byte[] s5Buf = new byte[16];
            Assert.Equal(2, await socksStream.ReadAsync(s5Buf.AsMemory(0, 2)));
            Assert.Equal(0x00, s5Buf[1]);
            await socksStream.WriteAsync(new byte[] { 0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0 });
            Assert.Equal(10, await socksStream.ReadAsync(s5Buf.AsMemory(0, 10)));
            int relayPort = (s5Buf[8] << 8) | s5Buf[9];

            using System.Net.Sockets.UdpClient udpClient = new();
            byte[] lanBytes = lanIp!.GetAddressBytes();

            async Task<string> UdpEchoAsync(string text)
            {
                byte[] payload = Encoding.ASCII.GetBytes(text);
                byte[] pkt = new byte[10 + payload.Length];
                pkt[3] = 0x01; // IPv4
                Buffer.BlockCopy(lanBytes, 0, pkt, 4, 4);
                pkt[8] = (byte)((echoPort >> 8) & 0xFF);
                pkt[9] = (byte)(echoPort & 0xFF);
                Buffer.BlockCopy(payload, 0, pkt, 10, payload.Length);
                await udpClient.SendAsync(pkt, new System.Net.IPEndPoint(System.Net.IPAddress.Loopback, relayPort));
                using CancellationTokenSource recvCts = new(TimeSpan.FromSeconds(3));
                System.Net.Sockets.UdpReceiveResult recv = await udpClient.ReceiveAsync(recvCts.Token);
                return Encoding.ASCII.GetString(recv.Buffer, 10, recv.Buffer.Length - 10);
            }

            Assert.Equal("UDP-BEFORE", await UdpEchoAsync("UDP-BEFORE"));

            MihomoConnectionsSnapshot snapBefore = await api.GetConnectionsAsync();
            MihomoConnectionItem? tcpBefore = snapBefore.Connections.FirstOrDefault(c =>
                c.Metadata.Network.Equals("tcp", StringComparison.OrdinalIgnoreCase) &&
                c.Metadata.DestinationIP == lanIp.ToString() &&
                c.Chains.Contains("TUNNEL_cs2", StringComparer.Ordinal) &&
                c.Chains.Contains("DIRECT", StringComparer.Ordinal));
            MihomoConnectionItem? udpBefore = snapBefore.Connections.FirstOrDefault(c =>
                c.Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase) &&
                c.Metadata.DestinationIP == lanIp.ToString() &&
                c.Chains.Contains("TUNNEL_cs2", StringComparer.Ordinal) &&
                c.Chains.Contains("DIRECT", StringComparer.Ordinal));

            Assert.NotNull(tcpBefore);
            Assert.NotNull(udpBefore);

            // 3. Refresh subscription to v2 (completely new proxy list)
            Volatile.Write(ref currentSubPayload, subV2);
            AppStateSnapshot refreshedSnap = await controller.RefreshSubscriptionAsync();
            Assert.True(refreshedSnap.CoreRunning);
            Assert.Contains(refreshedSnap.Servers, s => s.Name == "🇩🇪 Германия V2");
            Assert.Contains(refreshedSnap.Servers, s => s.Name == "🇳🇱 Нидерланды V2");

            Dictionary<string, MihomoProxyInfo> proxiesAfterRefresh = await api.GetProxiesAsync();
            string provider = Assert.Single(refreshedSnap.Subscriptions).Id;
            foreach (string display in new[] { "🇩🇪 Германия V2", "🇳🇱 Нидерланды V2" })
            {
                string key = SubscriptionCatalog.Key(provider, display);
                Assert.Equal(key, refreshedSnap.Servers.Single(s => s.Name == display).Id);
                Assert.Contains(key, proxiesAfterRefresh.Keys);
            }

            // Both active DIRECT TCP and UDP sessions MUST survive with the exact same IDs!
            MihomoConnectionsSnapshot snapAfterRefresh = await api.GetConnectionsAsync();
            Assert.Contains(snapAfterRefresh.Connections, c => c.Id == tcpBefore!.Id);
            Assert.Contains(snapAfterRefresh.Connections, c => c.Id == udpBefore!.Id);
            Assert.Equal("TCP-AFTER-REFRESH", await TcpEchoAsync("TCP-AFTER-REFRESH"));
            Assert.Equal("UDP-AFTER-REFRESH", await UdpEchoAsync("UDP-AFTER-REFRESH"));

            // 4. Add an unrelated tunnel -> active TUNNEL_cs2 DIRECT connections MUST still survive
            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "unrelated_direct",
                Name = "Unrelated",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.Direct,
                Domains = ["example.org"]
            });

            MihomoConnectionsSnapshot snapAfterUnrelated = await api.GetConnectionsAsync();
            Assert.Contains(snapAfterUnrelated.Connections, c => c.Id == tcpBefore!.Id);
            Assert.Contains(snapAfterUnrelated.Connections, c => c.Id == udpBefore!.Id);
            Assert.Equal("TCP-AFTER-OTHER", await TcpEchoAsync("TCP-AFTER-OTHER"));
            Assert.Equal("UDP-AFTER-OTHER", await UdpEchoAsync("UDP-AFTER-OTHER"));

            // 5. Edit TUNNEL_cs2 without changing its DIRECT route (add extra process) -> MUST still survive
            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "cs2",
                Name = "CS2",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["cs2.exe", "steam.exe", "steamwebhelper.exe"],
                IpCidrs = [$"{lanIp}/32"]
            });

            MihomoConnectionsSnapshot snapAfterCs2Edit = await api.GetConnectionsAsync();
            Assert.Contains(snapAfterCs2Edit.Connections, c => c.Id == tcpBefore!.Id);
            Assert.Contains(snapAfterCs2Edit.Connections, c => c.Id == udpBefore!.Id);
            Assert.Equal("TCP-AFTER-EDIT", await TcpEchoAsync("TCP-AFTER-EDIT"));
            Assert.Equal("UDP-AFTER-EDIT", await UdpEchoAsync("UDP-AFTER-EDIT"));

            await controller.StopCoreAsync();
        }
        finally
        {
            bgCts.Cancel();
            try { tcpEchoServer.Stop(); } catch { }
            try { udpEchoServer.Close(); } catch { }
            try { subServer.Stop(); } catch { }
            await Task.WhenAll(
                tcpEchoLoop.ContinueWith(_ => { }),
                udpEchoLoop.ContinueWith(_ => { }),
                subServerLoop.ContinueWith(_ => { }));
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    [Theory]
    [InlineData(1)]
    [InlineData(24)]
    public async Task VpnController_AutoUpdateSubscription_PersistsNormalizesAndRefreshesInBackgroundWhenDue(int hours)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_AutoSub_" + Guid.NewGuid().ToString("N"));
        using CancellationTokenSource bgCts = new();
        int subPort = GetFreeLoopbackPort();

        const string subV1 = """
            proxies:
              - name: "🇩🇪 Германия AutoV1"
                type: socks5
                server: 127.0.0.2
                port: 1081
            """;

        const string subV2 = """
            proxies:
              - name: "🇳🇱 Нидерланды AutoV2"
                type: socks5
                server: 127.0.0.3
                port: 1082
            """;

        string payload = subV2;
        bool unmetered = false;
        int requests = 0;
        using System.Net.Sockets.TcpListener subServer = new(System.Net.IPAddress.Loopback, subPort);
        subServer.Start();

        Task subLoop = Task.Run(async () =>
        {
            while (!bgCts.IsCancellationRequested)
            {
                try
                {
                    using System.Net.Sockets.TcpClient client = await subServer.AcceptTcpClientAsync(bgCts.Token);
                    using System.Net.Sockets.NetworkStream ns = client.GetStream();
                    byte[] reqBuf = new byte[1024];
                    _ = await ns.ReadAsync(reqBuf, bgCts.Token);
                    Interlocked.Increment(ref requests);
                    byte[] body = Encoding.UTF8.GetBytes(Volatile.Read(ref payload));
                    byte[] hdr = Encoding.ASCII.GetBytes(
                        $"HTTP/1.1 200 OK\r\nContent-Type: text/yaml; charset=utf-8\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
                    await ns.WriteAsync(hdr, bgCts.Token);
                    await ns.WriteAsync(body, bgCts.Token);
                    await ns.FlushAsync(bgCts.Token);
                }
                catch { break; }
            }
        });

        try
        {
            Directory.CreateDirectory(tempDir);
            File.WriteAllText(Path.Combine(tempDir, "subscription_cache.yaml"), subV1);

            ConfigStore store = new(tempDir);
            AppConfig cfg = store.Load();
            cfg.SubscriptionUrl = $"http://127.0.0.1:{subPort}/sub";
            cfg.CachedMeta = new SubscriptionMeta
            {
                HasSourceUrl = true,
                UpdatedAt = DateTimeOffset.UtcNow.AddHours(-hours)
            };
            store.Save(cfg);

            using (VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedSubscriptionFile: null)
            {
                IsSelfTestMode = true,
                TestUnmetered = () => Volatile.Read(ref unmetered),
                AutoUpdateSubscriptionCheckIntervalOverride = TimeSpan.FromMilliseconds(80)
            })
            {
                await controller.InitializeAsync();
                Assert.False(controller.GetSnapshot().AutoUpdateSubscriptionEnabled);
                Assert.Equal(12, controller.GetSnapshot().AutoUpdateSubscriptionIntervalHours);

                AppStateSnapshot enabledSnap = await controller.SetAutoUpdateSubscriptionAsync(true, hours);
                Assert.True(enabledSnap.AutoUpdateSubscriptionEnabled);
                Assert.Equal(hours, enabledSnap.AutoUpdateSubscriptionIntervalHours);

                using var wakeLimit = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                while (controller.BackgroundMaintenanceWakeCountForTests < 2) await Task.Delay(10, wakeLimit.Token);
                Assert.Equal(0, Volatile.Read(ref requests));
                Volatile.Write(ref unmetered, true);
                // Wait for background auto-update tick to fetch subV2
                DateTime deadline = DateTime.UtcNow.AddSeconds(4);
                while (DateTime.UtcNow < deadline &&
                       !controller.GetSnapshot().Servers.Any(s => s.Name == "🇳🇱 Нидерланды AutoV2"))
                {
                    await Task.Delay(50);
                }

                Assert.Contains(controller.GetSnapshot().Servers, s => s.Name == "🇳🇱 Нидерланды AutoV2");
            }

            // Verify persistence & normalization across reload
            AppConfig reloaded = store.Load();
            Assert.True(reloaded.AutoUpdateSubscriptionEnabled);
            Assert.Equal(hours, reloaded.AutoUpdateSubscriptionIntervalHours);
            Assert.Equal(12, VpnController.NormalizeAutoUpdateSubscriptionIntervalHours(0));
            Assert.Equal(168, VpnController.NormalizeAutoUpdateSubscriptionIntervalHours(999));
        }
        finally
        {
            bgCts.Cancel();
            try { subServer.Stop(); } catch { }
            await subLoop.ContinueWith(_ => { });
            if (Directory.Exists(tempDir))
            {
                try { Directory.Delete(tempDir, recursive: true); } catch { }
            }
        }
    }

    private static System.Net.IPAddress? ResolveLocalNonLoopbackIpv4()
    {
        foreach (System.Net.NetworkInformation.NetworkInterface nic in
                 System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != System.Net.NetworkInformation.OperationalStatus.Up ||
                nic.NetworkInterfaceType == System.Net.NetworkInformation.NetworkInterfaceType.Loopback ||
                nic.Name.Contains("TUN", StringComparison.OrdinalIgnoreCase) ||
                nic.Name.Contains("VPN", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            foreach (System.Net.NetworkInformation.UnicastIPAddressInformation uni in nic.GetIPProperties().UnicastAddresses)
            {
                if (uni.Address.AddressFamily != System.Net.Sockets.AddressFamily.InterNetwork)
                {
                    continue;
                }

                string ipText = uni.Address.ToString();
                if (!ipText.StartsWith("127.", StringComparison.Ordinal) &&
                    !ipText.StartsWith("169.254.", StringComparison.Ordinal) &&
                    !ipText.StartsWith("198.18.", StringComparison.Ordinal))
                {
                    return uni.Address;
                }
            }
        }

        return null;
    }

    private static int GetFreeLoopbackPort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    private static int GetFreeTcpUdpPort(System.Net.IPAddress address)
    {
        for (int attempt = 0; attempt < 16; attempt++)
        {
            try
            {
                using System.Net.Sockets.UdpClient udp = new(new System.Net.IPEndPoint(address, 0));
                int port = ((System.Net.IPEndPoint)udp.Client.LocalEndPoint!).Port;
                using System.Net.Sockets.TcpListener tcp = new(address, port);
                tcp.Start();
                return port;
            }
            catch (System.Net.Sockets.SocketException)
            {
                // Skip ports excluded on TCP or already bound.
            }
        }

        return CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
    }
}
