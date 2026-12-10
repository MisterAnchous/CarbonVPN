using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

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
            Assert.Equal(32, cfg.ApiSecret.Length);
            Assert.Matches("^[0-9a-f]{32}$", cfg.ApiSecret);

            Assert.Empty(cfg.Tunnels);
            Assert.Equal(string.Empty, cfg.SubscriptionUrl);
            Assert.False(File.Exists(store.SubscriptionDataPath));

            string persistedConfigJson = File.ReadAllText(store.ConfigPath, Encoding.UTF8);
            Assert.DoesNotContain("subscriptionUrl", persistedConfigJson, StringComparison.OrdinalIgnoreCase);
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

            // 2. Plaintext subscriptionUrl stripped from config.json on disk
            string updatedConfigJson = File.ReadAllText(store.ConfigPath, Encoding.UTF8);
            Assert.DoesNotContain("legacySecretToken42", updatedConfigJson, StringComparison.Ordinal);
            Assert.DoesNotContain("legacy.example.org", updatedConfigJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("subscriptionUrl", updatedConfigJson, StringComparison.OrdinalIgnoreCase);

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
            Assert.True(media.IsHidden);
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
        Assert.Equal("https://sub.example.com/YZFj...skQ", masked);
        Assert.DoesNotContain("1234567890abcdef", masked);

        string maskedWithQuery = ConfigStore.MaskUrl("https://example.com/sub/secretToken999?token=abc");
        Assert.StartsWith("https://example.com/sub/...999?***", maskedWithQuery);
        Assert.DoesNotContain("secretToken", maskedWithQuery);
        Assert.DoesNotContain("abc", maskedWithQuery);
    }

    [Fact]
    public void ConfigStore_ResolveDefaultDataDirectory_RespectsEnvOverrides()
    {
        string? prevDataDir = Environment.GetEnvironmentVariable("CARBONVPN_DATA_DIR");
        string? prevLocalAppData = Environment.GetEnvironmentVariable("LOCALAPPDATA");
        try
        {
            string customLocal = Path.Combine(Path.GetTempPath(), "CarbonVPN_EnvLocal_" + Guid.NewGuid().ToString("N"));
            string customData = Path.Combine(Path.GetTempPath(), "CarbonVPN_EnvData_" + Guid.NewGuid().ToString("N"));

            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", null);
            Environment.SetEnvironmentVariable("LOCALAPPDATA", customLocal);
            Assert.Equal(Path.Combine(customLocal, "CarbonVPN"), ConfigStore.ResolveDefaultDataDirectory());

            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", customData);
            Assert.Equal(customData, ConfigStore.ResolveDefaultDataDirectory());
        }
        finally
        {
            Environment.SetEnvironmentVariable("CARBONVPN_DATA_DIR", prevDataDir);
            Environment.SetEnvironmentVariable("LOCALAPPDATA", prevLocalAppData);
        }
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

    [Fact]
    public void ForeignVpnDetector_DetectsReadOnlyWithoutModifyingLiveAdapters()
    {
        ForeignVpnWarning warning = ForeignVpnDetector.Detect();
        Assert.NotNull(warning);
        Assert.NotNull(warning.ActiveAdapters);
        Assert.NotNull(warning.ActiveProcesses);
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
        Assert.True(VpnController.HasCoreWorkArguments(args.TrimEnd(), dir));
        Assert.False(VpnController.HasCoreWorkArguments(args.Replace("work", "work-other"), dir));
        Assert.False(VpnController.HasCoreWorkArguments(args.Replace("config.yaml", "other.yaml"), dir));
        Assert.True(ForeignVpnDetector.IsBlockingForeignProcess("mihomo", @"C:\Clash\mihomo.exe", args, @"C:\CarbonVPN\runtime"));
    }

    [Fact]
    public void HotspotNetworkAdvisor_ExcludesVirtualTunAdapters()
    {
        List<AdapterCandidate> adapters = HotspotNetworkAdvisor.GetAdapters();
        Assert.DoesNotContain(adapters, a => a.Name.Contains("CarbonVPN-TUN", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(adapters, a => a.Name.Contains("Meta Tunnel", StringComparison.OrdinalIgnoreCase));
        Assert.DoesNotContain(adapters, a => a.Name.Contains("sing-tun", StringComparison.OrdinalIgnoreCase));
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
                Domains = ["example.com", "chatgpt.com"]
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
            AppStateSnapshot snap2 = await controller.ReassignRadarItemAsync("chrome.exe", "chatgpt.com", "dst_tunnel");
            TunnelRule src2 = snap2.Tunnels.Single(t => t.Id == "src_tunnel");
            TunnelRule dst2 = snap2.Tunnels.Single(t => t.Id == "dst_tunnel");

            Assert.DoesNotContain("chatgpt.com", src2.Domains, StringComparer.OrdinalIgnoreCase);
            Assert.Contains("chatgpt.com", dst2.Domains, StringComparer.OrdinalIgnoreCase);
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
        Assert.True(VpnController.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, ruleAlwaysOff, statusDirect, subscriptionHost: null));
        Assert.False(VpnController.ShouldCloseConnectionForTunnelChange(
            freshDirectConn, ruleAlwaysOn, statusVpn, ruleAlwaysOff, statusDirect, subscriptionHost: null));
        Assert.False(VpnController.ShouldCloseConnectionForTunnelChange(
            otherTunnelConn, ruleAlwaysOn, statusVpn, ruleAlwaysOff, statusDirect, subscriptionHost: null));

        // AlwaysOn false -> true (Main VPN off): old DIRECT socket MUST close, new VPN socket stays.
        Assert.True(VpnController.ShouldCloseConnectionForTunnelChange(
            freshDirectConn, ruleAlwaysOff, statusDirect, ruleAlwaysOn, statusVpn, subscriptionHost: null));
        Assert.False(VpnController.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOff, statusDirect, ruleAlwaysOn, statusVpn, subscriptionHost: null));

        // Tunnel disabled or deleted: active TUNNEL_telegram socket MUST close, unrelated tunnel stays.
        var ruleDisabled = ruleAlwaysOn.Clone();
        ruleDisabled.Enabled = false;
        Assert.True(VpnController.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, ruleDisabled, null, subscriptionHost: null));
        Assert.True(VpnController.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, null, null, subscriptionHost: null));
        Assert.False(VpnController.ShouldCloseConnectionForTunnelChange(
            otherTunnelConn, ruleAlwaysOn, statusVpn, null, null, subscriptionHost: null));

        // Tunnel re-enabled: existing Telegram.exe connection on MAIN-VPN MUST close to pick up TUNNEL_telegram.
        var preExistingMainConn = new MihomoConnectionItem
        {
            Id = "c4",
            Chains = ["DIRECT", "MAIN-VPN"],
            Metadata = new MihomoConnectionMetadata { Process = "Telegram.exe", DestinationIP = "149.154.167.91" }
        };
        Assert.True(VpnController.ShouldCloseConnectionForTunnelChange(
            preExistingMainConn, ruleDisabled, null, ruleAlwaysOn, statusVpn, subscriptionHost: null));

        // RouteMode switch CountryAuto DE -> CountryAuto NL: old DE socket MUST close.
        var ruleNl = ruleAlwaysOn.Clone();
        ruleNl.TargetKey = "NL";
        var statusNl = new TunnelRuntimeStatus { TunnelId = "telegram", EffectiveTarget = "COUNTRY_NL" };
        Assert.True(VpnController.ShouldCloseConnectionForTunnelChange(
            activeVpnConn, ruleAlwaysOn, statusVpn, ruleNl, statusNl, subscriptionHost: null));

        // Cosmetic rename only: MUST NOT close existing connections.
        var renamed = ruleAlwaysOn.Clone();
        renamed.Name = "Telegram Desktop";
        Assert.False(VpnController.ShouldCloseConnectionForTunnelChange(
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
                new ServerNode { Name = "🇷🇺 Москва Тест", CountryCode = "RU", CountryNameRu = "Россия", Protocol = "hysteria2", IsGaming = true },
                new ServerNode { Name = "🇩🇪 Тест", CountryCode = "DE", CountryNameRu = "Германия", Protocol = "vless" }
            ];
            ConfigStore checkStore = new(tempDir);
            string yamlBefore = MihomoConfigGenerator.Generate(checkStore.Load(), sampleNodes).Yaml;

            AppStateSnapshot afterPin = await controller.SetTunnelFavoriteAsync(targetId, true);
            Assert.Equal(baselineIds, [.. afterPin.Tunnels.Select(t => t.Id)]);
            Assert.True(afterPin.Tunnels.Single(t => t.Id == targetId).IsFavorite);

            // Simulate full app restart by loading directly from disk.
            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.Equal(baselineIds, [.. reloaded.Tunnels.Select(t => t.Id)]);
            Assert.True(reloaded.Tunnels.Single(t => t.Id == targetId).IsFavorite);
            Assert.Equal(yamlBefore, MihomoConfigGenerator.Generate(reloaded, sampleNodes).Yaml);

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
    public async Task SetTunnelHidden_HidesDisablesAndRestoresAcrossRestart()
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

            AppStateSnapshot afterHide = await controller.SetTunnelHiddenAsync(target.Id, true);
            TunnelRule hidden = afterHide.Tunnels.Single(t => t.Id == target.Id);
            Assert.True(hidden.IsHidden);
            Assert.False(hidden.Enabled);

            AppConfig reloadedHidden = new ConfigStore(tempDir).Load();
            TunnelRule persistedHidden = reloadedHidden.Tunnels.Single(t => t.Id == target.Id);
            Assert.True(persistedHidden.IsHidden);
            Assert.False(persistedHidden.Enabled);

            AppStateSnapshot afterRestore = await controller.SetTunnelHiddenAsync(target.Id, false);
            TunnelRule restored = afterRestore.Tunnels.Single(t => t.Id == target.Id);
            Assert.False(restored.IsHidden);

            AppConfig reloadedRestored = new ConfigStore(tempDir).Load();
            Assert.False(reloadedRestored.Tunnels.Single(t => t.Id == target.Id).IsHidden);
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
    public async Task ReorderTunnels_PersistsNewOrderAndPreservesHiddenTunnelsAtEnd()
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

            await controller.SetTunnelHiddenAsync("t2", true);

            AppStateSnapshot reordered = await controller.ReorderTunnelsAsync(["t4", "t1", "unknown_id", "t4", "t3"]);
            Assert.Equal(["t4", "t1", "t3", "t2"], [.. reordered.Tunnels.Select(t => t.Id)]);
            Assert.True(reordered.Tunnels.Single(t => t.Id == "t2").IsHidden);

            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.Equal(["t4", "t1", "t3", "t2"], [.. reloaded.Tunnels.Select(t => t.Id)]);
            Assert.True(reloaded.Tunnels.Single(t => t.Id == "t2").IsHidden);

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
    public void SelectAutoPingTargets_PingsAllUpTo60AndPrioritizesFavoritesActiveAndTop40ForLargeLists()
    {
        List<ServerNode> smallList =
        [
            .. Enumerable.Range(1, 60).Select(i => new ServerNode
            {
                Name = $"Node #{i}",
                CountryCode = "DE",
                CountryNameRu = "Германия",
                Protocol = "vless"
            })
        ];

        List<ServerNode> smallTargets = VpnController.SelectAutoPingTargets(
            smallList,
            favoriteServers: ["Node #50"],
            activeMainNode: "Node #10",
            mainPinnedServer: null);
        Assert.Equal(60, smallTargets.Count);

        List<ServerNode> largeList =
        [
            .. Enumerable.Range(1, 180).Select(i => new ServerNode
            {
                Name = $"Node #{i}",
                CountryCode = "DE",
                CountryNameRu = "Германия",
                Protocol = "vless"
            })
        ];

        List<ServerNode> largeTargets = VpnController.SelectAutoPingTargets(
            largeList,
            favoriteServers: ["Node #150", "Node #5", "Node #170", "Missing Node"],
            activeMainNode: "Node #120",
            mainPinnedServer: "Node #130");

        // Favorites (3 valid: #150, #5, #170), active (#120), pinned (#130), plus top 40 (#1..#40, minus #5 already added) = 44 unique nodes.
        Assert.Equal(44, largeTargets.Count);
        Assert.Equal(largeTargets.Count, largeTargets.Select(n => n.Name).Distinct(StringComparer.Ordinal).Count());
        Assert.Equal("Node #150", largeTargets[0].Name);
        Assert.Equal("Node #5", largeTargets[1].Name);
        Assert.Equal("Node #170", largeTargets[2].Name);
        Assert.Equal("Node #120", largeTargets[3].Name);
        Assert.Equal("Node #130", largeTargets[4].Name);
        Assert.Contains(largeTargets, n => n.Name == "Node #1");
        Assert.Contains(largeTargets, n => n.Name == "Node #40");
        Assert.DoesNotContain(largeTargets, n => n.Name == "Node #41");
        Assert.DoesNotContain(largeTargets, n => n.Name == "Node #180");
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
    public void IsFaceitMoscowWhitelistConnection_MatchesOnlyFaceitUdpAndPingVispDomains()
    {
        // Matches non-loopback UDP faceitservice.exe (by Process and by ProcessPath).
        Assert.True(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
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
        }));
        Assert.True(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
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
        }));

        // Matches Host and SniffHost for ping.faceit.com and visp.gg.
        Assert.True(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "f3",
            Chains = ["MOSCOW-AUTO"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                Host = "moscow.eu.ping.faceit.com",
                DestinationIP = "1.2.3.4"
            }
        }));
        Assert.True(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "f4",
            Chains = ["MAIN-VPN"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                SniffHost = "api.visp.gg",
                DestinationIP = "5.6.7.8"
            }
        }));

        // Does NOT match cs2.exe, TCP :443 faceitservice.exe, faceit.com, loopback, or PROBE-SELECT*.
        Assert.False(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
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
        }));
        Assert.False(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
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
        }));
        Assert.False(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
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
        }));
        Assert.False(VpnController.IsFaceitMoscowWhitelistConnection(new MihomoConnectionItem
        {
            Id = "n4",
            Chains = ["PROBE-SELECT-1"],
            Metadata = new MihomoConnectionMetadata
            {
                Network = "tcp",
                Host = "ping.faceit.com",
                DestinationIP = "1.2.3.4"
            }
        }));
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
            using MihomoApiClient api = new(apiPort, cfg.ApiSecret);

            // Initially OFF -> no FACEIT rules.
            List<MihomoRuleInfo> initialRules = await api.GetRulesAsync();
            Assert.DoesNotContain(initialRules, r => r.Payload.Contains("ping.faceit.com", StringComparison.OrdinalIgnoreCase));

            // Turn ON in auto mode -> hot-reload emits all 7 FACEIT rules without stopping core.
            AppStateSnapshot enabledSnap = await controller.SetFaceitRoutingSettingsAsync(true, null, null);
            Assert.True(enabledSnap.CoreRunning);
            Assert.True(enabledSnap.FaceitMoscowWhitelistEnabled);
            List<MihomoRuleInfo> enabledRules = await api.GetRulesAsync();
            Assert.Contains(enabledRules, r => r.Payload.Equals("moscow.eu.ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == "MOSCOW-AUTO");
            Assert.Contains(enabledRules, r => r.Payload.Equals("ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == MihomoConfigGenerator.FaceitFarUdpGroupName);
            Assert.Contains(enabledRules, r => r.Payload.Equals("visp.gg", StringComparison.OrdinalIgnoreCase) && r.Proxy == "DIRECT");

            // Switch Moscow to DIRECT and Far to custom server -> hot-reload updates rules cleanly.
            AppStateSnapshot customSnap = await controller.SetFaceitRoutingSettingsAsync(true, "DIRECT", "🇩🇪 Германия Тест");
            Assert.True(customSnap.CoreRunning);
            Assert.Equal("DIRECT", customSnap.FaceitMoscowServer);
            Assert.Equal("🇩🇪 Германия Тест", customSnap.FaceitFarServer);
            List<MihomoRuleInfo> customRules = await api.GetRulesAsync();
            Assert.Contains(customRules, r => r.Payload.Equals("moscow.eu.ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == "DIRECT");
            Assert.Contains(customRules, r => r.Payload.Equals("ping.faceit.com", StringComparison.OrdinalIgnoreCase) && r.Proxy == MihomoConfigGenerator.FaceitFarUdpGroupName);

            // Turn OFF -> FACEIT rules removed cleanly without dropping core.
            AppStateSnapshot disabledSnap = await controller.SetFaceitRoutingSettingsAsync(false, "DIRECT", "🇩🇪 Германия Тест");
            Assert.True(disabledSnap.CoreRunning);
            Assert.False(disabledSnap.FaceitMoscowWhitelistEnabled);
            List<MihomoRuleInfo> disabledRules = await api.GetRulesAsync();
            Assert.DoesNotContain(disabledRules, r => r.Payload.Contains("ping.faceit.com", StringComparison.OrdinalIgnoreCase));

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

    private static int GetFreeLoopbackPort()
    {
        using System.Net.Sockets.TcpListener listener = new(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        return ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
    }
}
