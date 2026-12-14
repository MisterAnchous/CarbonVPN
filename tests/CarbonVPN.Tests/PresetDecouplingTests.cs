using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

// Isolated tests for preset decoupling (DNS regional presets, FACEIT preset,
// provider naming heuristics, universal defaults, and legacy profile migration).
public sealed class PresetDecouplingTests
{
    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_preset_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch { }
    }

    [Fact]
    public void EmbeddedPresets_LoadCleanlyWithExpectedCatalogData()
    {
        DnsPresetsCatalog dns = PresetCatalog.Dns;
        Assert.Contains(dns.DnsProfiles, p => p.Id == "auto");
        Assert.Contains(dns.DnsProfiles, p => p.Id == "cloudflare-dot");
        Assert.Contains(dns.DnsProfiles, p => p.Id == "quad9");
        Assert.Contains(dns.DnsProfiles, p => p.Id == "adguard");
        Assert.Contains(dns.RegionalPresets, p => p.Id == "none" && p.Domains.Count == 0);
        Assert.Contains(dns.RegionalPresets, p => p.Id == "ru" && p.Domains.Contains("+.ru") && p.DirectServers.Contains("77.88.8.8"));

        Assert.Equal(["1.1.1.1", "8.8.8.8"], dns.GetWanProbeIps("none"));
        Assert.Equal(["1.1.1.1", "8.8.8.8", "77.88.8.8"], dns.GetWanProbeIps("ru"));

        FaceitPreset faceit = PresetCatalog.Faceit;
        Assert.Equal("faceitservice.exe", faceit.ServiceProcessName);
        Assert.Equal("cs2.exe", faceit.GameProcessName);
        Assert.Equal(27015, faceit.UdpProbePort);
        Assert.Equal(3, faceit.MoscowDirectCidrs.Count);
        Assert.Contains("92.38.138.0/24", faceit.MoscowDirectCidrs);

        ProviderHeuristicsCatalog heuristics = PresetCatalog.ProviderHeuristics;
        Assert.NotEmpty(heuristics.CountryRules);
        Assert.Contains(heuristics.CountryRules, c => c.Code == "SG");
        Assert.Contains(heuristics.CountryRules, c => c.Code == "HK");
        Assert.Contains(heuristics.ProviderPresets, p => p.Id == "cis-providers");
        Assert.Empty(heuristics.Universal.SectionDividers);
        Assert.Empty(heuristics.Universal.ProtocolIntegrityGuards);
    }

    [Fact]
    public async Task UniversalDefaultConfig_HasNoRussianOrYandexDnsHardcodes_AndValidatesWithMihomo()
    {
        string workDir = CreateTempDir("universal-dns");
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            Assert.Equal(DnsPresetsCatalog.UniversalRegionalId, cfg.RegionalDnsPreset);

            List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml("""
                proxies:
                  - name: "Singapore-01 (Auto)"
                    type: vless
                    server: 198.51.100.50
                    port: 443
                    uuid: "00000000-0000-0000-0000-000000000050"
                  - name: "Frankfurt Bridge | P2P"
                    type: trojan
                    server: 198.51.100.51
                    port: 443
                    password: test-password
                """).Nodes;

            Assert.Equal("SG", nodes[0].CountryCode);
            Assert.True(nodes[0].IsAuto);
            Assert.Equal("DE", nodes[1].CountryCode);
            Assert.True(nodes[1].IsBridge);
            Assert.True(nodes[1].IsTorrentFriendly);

            cfg.MainCountryCode = "SG";
            cfg.SubscriptionHosts = ["sub.global.invalid"];
            cfg.Tunnels =
            [
                new TunnelRule
                {
                    Id = "direct_site",
                    Name = "Local Portal",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Direct,
                    Domains = ["intranet.example.com"]
                }
            ];

            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.DoesNotContain("77.88.8.8", generated.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("+.ru:", generated.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("+.xn--p1ai:", generated.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("+.su:", generated.Yaml, StringComparison.Ordinal);

            YamlStream stream = new();
            stream.Load(new StringReader(generated.Yaml));
            YamlMappingNode dns = (YamlMappingNode)stream.Documents[0].RootNode["dns"];
            YamlSequenceNode bootstrap = (YamlSequenceNode)dns["default-nameserver"];
            Assert.Contains(bootstrap.Children, c => c.ToString() == "1.1.1.1");
            Assert.Contains(bootstrap.Children, c => c.ToString() == "8.8.8.8");
            YamlSequenceNode directNs = (YamlSequenceNode)dns["direct-nameserver"];
            Assert.Equal(["system", "1.1.1.1"], directNs.Children.Select(c => c.ToString()).ToArray());

            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, workDir);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public void ConfigStore_MigratesExistingLegacyProfileToRuRegionalDns_WhileFreshInstallStaysUniversal()
    {
        string legacyDir = CreateTempDir("legacy-migrate");
        string freshDir = CreateTempDir("fresh-universal");
        try
        {
            // Simulate a pre-3.4 user config.json (no regionalDnsPreset key, has tunnels/favorites).
            string legacyJson = """
                {
                  "mainVpnEnabled": true,
                  "mainCountryCode": "DE",
                  "tunnels": [
                    {
                      "id": "bank",
                      "name": "Bank Direct",
                      "enabled": true,
                      "alwaysOn": true,
                      "routeMode": "Direct",
                      "domains": ["example.ru"]
                    }
                  ]
                }
                """;
            File.WriteAllText(Path.Combine(legacyDir, "config.json"), legacyJson, Encoding.UTF8);

            ConfigStore legacyStore = new(legacyDir);
            AppConfig migrated = legacyStore.Load();
            Assert.Equal(DnsPresetsCatalog.RussiaRegionalId, migrated.RegionalDnsPreset);

            // User can later switch migrated profile back to universal "none" and it persists.
            migrated.RegionalDnsPreset = DnsPresetsCatalog.UniversalRegionalId;
            legacyStore.Save(migrated);
            Assert.Equal(DnsPresetsCatalog.UniversalRegionalId, legacyStore.Load().RegionalDnsPreset);

            // Brand new installation defaults to universal "none".
            ConfigStore freshStore = new(freshDir);
            AppConfig fresh = freshStore.Load();
            Assert.Equal(DnsPresetsCatalog.UniversalRegionalId, fresh.RegionalDnsPreset);
        }
        finally
        {
            CleanupDir(legacyDir);
            CleanupDir(freshDir);
        }
    }

    [Fact]
    public void NodeCatalog_UniversalProfileHasNoProviderHardcodes_AndCustomPresetOverridesWork()
    {
        List<Dictionary<string, object?>> raw =
        [
            new(StringComparer.Ordinal)
            {
                ["name"] = "Fast Node до 10 Гбит",
                ["type"] = "vless",
                ["server"] = "198.51.100.70",
                ["port"] = 443,
                ["uuid"] = "00000000-0000-0000-0000-000000000070"
            },
            new(StringComparer.Ordinal)
            {
                ["name"] = "🇬🇧 Cambridge Server",
                ["type"] = "vless",
                ["server"] = "198.51.100.71",
                ["port"] = 443,
                ["uuid"] = "00000000-0000-0000-0000-000000000071"
            },
            new(StringComparer.Ordinal)
            {
                ["name"] = "🇩🇪 Autobahn Direct",
                ["type"] = "vless",
                ["server"] = "198.51.100.72",
                ["port"] = 443,
                ["uuid"] = "00000000-0000-0000-0000-000000000072"
            }
        ];

        // Pure universal profile does NOT drop nodes containing CIS provider divider text,
        // and does NOT falsely tag "Cambridge" as Bridge or "Autobahn" as Auto.
        List<ServerNode> universalNodes = NodeCatalog.ParseNodes(raw, "YAML", PresetCatalog.ProviderHeuristics.Universal);
        Assert.Equal(3, universalNodes.Count);
        Assert.Contains(universalNodes, n => n.Name == "Fast Node до 10 Гбит");
        Assert.False(universalNodes.Single(n => n.Name == "🇬🇧 Cambridge Server").IsBridge);
        Assert.False(universalNodes.Single(n => n.Name == "🇩🇪 Autobahn Direct").IsAuto);

        // Effective default includes cis-providers preset so CIS divider entry is treated as divider.
        List<ServerNode> defaultNodes = NodeCatalog.ParseNodes(raw, "YAML");
        Assert.Equal(2, defaultNodes.Count);
        Assert.DoesNotContain(defaultNodes, n => n.Name == "Fast Node до 10 Гбит");
        Assert.Equal("Быстрые · до 10 Гбит/с", defaultNodes[0].Section);
    }

    [Fact]
    public void FaceitPreset_DrivesRulesFromCustomJsonWithoutCodeChanges()
    {
        FaceitPreset custom = PresetCatalog.LoadFaceitPreset("""
            {
              "version": 1,
              "id": "custom-faceit-test",
              "serviceProcessName": "custom_ac.exe",
              "gameProcessName": "game.exe",
              "siteDomain": "arena.example.org",
              "moscowPingDomain": "eu1.ping.arena.example.org",
              "globalPingDomain": "ping.arena.example.org",
              "directDomains": ["probe.example.org"],
              "resetDomains": ["ping.arena.example.org", "probe.example.org"],
              "udpProbePort": 28000,
              "moscowDirectCidrs": ["203.0.113.0/24"],
              "farUdpProtocols": ["tuic"],
              "farPrimaryCountries": ["JP"],
              "farFallbackCountries": ["SG"],
              "moscowDnsFallbackResolver": "9.9.9.9"
            }
            """);

        string[] rules = MihomoConfigGenerator.BuildFaceitMoscowWhitelistRules("LOCAL-GROUP", "FAR-GROUP", custom);
        Assert.Contains("AND,((PROCESS-NAME,custom_ac.exe),(NETWORK,UDP),(DST-PORT,28000),(IP-CIDR,203.0.113.0/24,no-resolve)),DIRECT", rules);
        Assert.Contains("AND,((PROCESS-NAME,custom_ac.exe),(NETWORK,UDP),(DST-PORT,28000)),FAR-GROUP", rules);
        Assert.Contains("DOMAIN-SUFFIX,eu1.ping.arena.example.org,LOCAL-GROUP", rules);
        Assert.Contains("DOMAIN-SUFFIX,ping.arena.example.org,FAR-GROUP", rules);
        Assert.Contains("DOMAIN-SUFFIX,arena.example.org,LOCAL-GROUP", rules);
        Assert.Contains("DOMAIN-SUFFIX,probe.example.org,DIRECT", rules);
    }
}
