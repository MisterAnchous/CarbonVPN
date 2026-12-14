extern alias guard;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using G = guard::CarbonVPN.Protection;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

// Isolated tests for custom DNS (DoH/DoT/DoQ), fake-ip, IPv6, allow-lan,
// x-hwid privacy toggle, CoreYamlValidator enforcement, SettingsBackup round-trip,
// and live no-TUN hot-reload verification against real mihomo.exe.
[Collection("ClashLoopback")]
public sealed class AdvancedSettingsTests
{
    private const string ValidSecret = "0123456789abcdef0123456789abcdef";

    private const string SampleDeVlessUri =
        "vless://33333333-3333-3333-3333-333333333333@127.0.0.2:443?encryption=none&security=tls&sni=de.example.com&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20Frankfurt";

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_adv_{prefix}_{Guid.NewGuid():N}");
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

    private static int GetFreePort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    [Theory]
    [InlineData("https://1.1.1.1/dns-query", "https://1.1.1.1/dns-query")]
    [InlineData("https://dns.quad9.net", "https://dns.quad9.net/dns-query")]
    [InlineData("https://dns.nextdns.io/abc123", "https://dns.nextdns.io/abc123")]
    [InlineData("tls://1.1.1.1:853", "tls://1.1.1.1:853")]
    [InlineData("tls://dns.adguard-dns.com", "tls://dns.adguard-dns.com:853")]
    [InlineData("quic://dns.adguard-dns.com:853", "quic://dns.adguard-dns.com:853")]
    [InlineData("9.9.9.9", "9.9.9.9")]
    [InlineData("9.9.9.9:5353", "9.9.9.9:5353")]
    [InlineData("2606:4700:4700::1111", "[2606:4700:4700::1111]")]
    public void DnsSettings_AcceptsValidDoHDoTDoQAndIpResolvers(string input, string expected)
    {
        Assert.True(DnsSettings.TryNormalizeCustomServer(input, out string normalized, out string? error), error);
        Assert.Equal(expected, normalized);
    }

    [Theory]
    [InlineData("")]
    [InlineData("http://1.1.1.1/dns-query")]
    [InlineData("file:///etc/hosts")]
    [InlineData("https://1.1.1.1/dns-query#DIRECT")]
    [InlineData("tls://user:pass@dns.google:853")]
    [InlineData("https://127.0.0.1/dns-query")]
    [InlineData("https://localhost/dns-query")]
    [InlineData("127.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::1")]
    [InlineData("169.254.1.1")]
    [InlineData("dns.google")]
    [InlineData("tls://1.1.1.1:853/path")]
    [InlineData("https://1.1.1.1/dns-query\nallow-lan: true")]
    public void DnsSettings_RejectsUnsafeOrMalformedCustomResolvers(string input)
    {
        Assert.False(DnsSettings.TryNormalizeCustomServer(input, out _, out string? error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public async Task Generate_CustomDoHAndDoT_FakeIp_Ipv6_AndAllowLan_PassValidatorAndMihomo()
    {
        string workDir = CreateTempDir("full-advanced");
        try
        {
            List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(SampleDeVlessUri).Nodes;
            AppConfig cfg = new()
            {
                MainVpnEnabled = true,
                MainCountryCode = "DE",
                ApiPort = 28756,
                MixedPort = 28757,
                ApiSecret = ValidSecret,
                DnsPreset = "custom",
                CustomDnsServers = ["https://dns.quad9.net/dns-query", "tls://1.1.1.1:853"],
                RegionalDnsPreset = "none",
                DnsFakeIpEnabled = true,
                Ipv6Enabled = true,
                AllowLanEnabled = true,
                SubscriptionHosts = ["sub.example.invalid"],
                Tunnels =
                [
                    new TunnelRule
                    {
                        Id = "direct_v6",
                        Name = "Direct IPv6 & Site",
                        Enabled = true,
                        AlwaysOn = true,
                        RouteMode = TunnelRouteMode.Direct,
                        Domains = ["intranet.example.org"],
                        IpCidrs = ["2001:db8::/32", "198.51.100.5"]
                    },
                    new TunnelRule
                    {
                        Id = "vpn_custom_dns",
                        Name = "VPN Tunnel",
                        Enabled = true,
                        AlwaysOn = true,
                        RouteMode = TunnelRouteMode.CountryAuto,
                        TargetKey = "DE",
                        Domains = ["secure.example.com"]
                    }
                ]
            };

            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: true);

            // Both Core and Guard YAML validators must accept the generated config.
            Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, ValidSecret, out string? coreErr), coreErr);
            Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, ValidSecret, out string? guardErr), guardErr);

            // Parse YAML structure and verify all advanced settings.
            YamlStream yaml = new();
            yaml.Load(new StringReader(generated.Yaml));
            YamlMappingNode root = (YamlMappingNode)yaml.Documents[0].RootNode;

            Assert.Equal("true", root["allow-lan"].ToString());
            Assert.Equal("*", root["bind-address"].ToString());
            Assert.Equal("true", root["ipv6"].ToString());
            Assert.Equal("127.0.0.1:28756", root["external-controller"].ToString());

            YamlMappingNode profile = (YamlMappingNode)root["profile"];
            Assert.Equal("false", profile["store-selected"].ToString());
            Assert.Equal("false", profile["store-fake-ip"].ToString());

            YamlMappingNode dns = (YamlMappingNode)root["dns"];
            Assert.Equal("true", dns["ipv6"].ToString());
            Assert.Equal("fake-ip", dns["enhanced-mode"].ToString());
            Assert.Equal("198.18.0.1/16", dns["fake-ip-range"].ToString());
            Assert.Equal("fc00::/18", dns["fake-ip-range6"].ToString());

            List<string> fakeFilter = [.. ((YamlSequenceNode)dns["fake-ip-filter"]).Children.Select(c => c.ToString())];
            Assert.Contains("*.local", fakeFilter);
            Assert.Contains("dns.msftncsi.com", fakeFilter);
            Assert.Contains("sub.example.invalid", fakeFilter);
            Assert.Contains("+.intranet.example.org", fakeFilter);

            List<string> nameservers = [.. ((YamlSequenceNode)dns["nameserver"]).Children.Select(c => c.ToString())];
            Assert.Equal(
                ["https://dns.quad9.net/dns-query#MAIN-VPN", "tls://1.1.1.1:853#MAIN-VPN"],
                nameservers);

            YamlMappingNode policy = (YamlMappingNode)dns["nameserver-policy"];
            List<string> tunnelDns = [.. ((YamlSequenceNode)policy["+.secure.example.com"]).Children.Select(c => c.ToString())];
            Assert.Equal(
                ["https://dns.quad9.net/dns-query#TUNNEL_vpn_custom_dns", "tls://1.1.1.1:853#TUNNEL_vpn_custom_dns"],
                tunnelDns);

            List<string> rules = [.. ((YamlSequenceNode)root["rules"]).Children.Select(c => c.ToString())];
            Assert.Contains("IP-CIDR6,::1/128,DIRECT,no-resolve", rules);
            Assert.Contains("IP-CIDR6,fe80::/10,DIRECT,no-resolve", rules);
            Assert.Contains("IP-CIDR6,fc00::/7,DIRECT,no-resolve", rules);
            Assert.Contains("IP-CIDR6,2001:db8::/32,TUNNEL_direct_v6,no-resolve", rules);
            Assert.Contains("IP-CIDR,198.51.100.5/32,TUNNEL_direct_v6,no-resolve", rules);

            // Real mihomo.exe -t validation (both TUN and no-TUN).
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, workDir);
            GeneratedMihomoConfig noTun = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), noTun.Yaml, workDir);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Theory]
    [InlineData("auto")]
    [InlineData("cloudflare")]
    [InlineData("cloudflare-dot")]
    [InlineData("google")]
    [InlineData("quad9")]
    [InlineData("adguard")]
    public async Task Generate_AllBuiltInDnsPresets_PassValidatorAndMihomo(string presetId)
    {
        string workDir = CreateTempDir($"dns-{presetId}");
        try
        {
            List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(SampleDeVlessUri).Nodes;
            AppConfig cfg = new()
            {
                MainVpnEnabled = true,
                MainCountryCode = "DE",
                ApiPort = 28756,
                MixedPort = 28757,
                ApiSecret = ValidSecret,
                DnsPreset = presetId
            };

            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, ValidSecret, out string? err), err);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, workDir);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public void CoreYamlValidator_RejectsTamperedStoreFakeIpAndInvalidLanBindAddress()
    {
        List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(SampleDeVlessUri).Nodes;
        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiPort = 28756,
            MixedPort = 28757,
            ApiSecret = ValidSecret,
            DnsFakeIpEnabled = true,
            AllowLanEnabled = true
        };

        string validYaml = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false).Yaml;
        Assert.True(CoreYamlValidator.Validate(validYaml, cfg.ApiPort, ValidSecret, out _));

        string badFakeIpStore = validYaml.Replace("store-fake-ip: false", "store-fake-ip: true", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(badFakeIpStore, cfg.ApiPort, ValidSecret, out _));
        Assert.False(G.CoreYamlValidator.Validate(badFakeIpStore, cfg.ApiPort, ValidSecret, out _));

        string badBind = validYaml.Replace("bind-address: '*'", "bind-address: not-an-ip-host", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(badBind, cfg.ApiPort, ValidSecret, out _));
        Assert.False(G.CoreYamlValidator.Validate(badBind, cfg.ApiPort, ValidSecret, out _));
    }

    [Fact]
    public async Task VpnController_LiveSelfTest_HotReloadsDnsFakeIpIpv6AndAllowLanInRunningMihomo()
    {
        string dir = CreateTempDir("live-hotreload");
        try
        {
            ConfigStore store = new(dir);
            AppConfig cfg = store.Load();
            cfg.ApiPort = GetFreePort();
            cfg.MixedPort = GetFreePort();
            cfg.ProbePort = GetFreePort();
            cfg.AutoPingEnabled = false;
            store.Save(cfg);

            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri));
            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            Assert.False(started.AllowLanEnabled);
            Assert.False(started.Ipv6Enabled);
            Assert.False(started.DnsFakeIpEnabled);

            using MihomoApiClient api = new(Assert.IsType<int>(controller.ActiveApiPort), Assert.IsType<string>(controller.ActiveApiSecret));

            using (JsonDocument initialDoc = await api.GetConfigsAsync())
            {
                Assert.False(initialDoc.RootElement.GetProperty("allow-lan").GetBoolean());
                Assert.False(initialDoc.RootElement.GetProperty("ipv6").GetBoolean());
            }

            // Custom DoH + DoT + regional RU preset
            AppStateSnapshot dnsSnap = await controller.SetDnsSettingsAsync(
                "custom",
                ["https://1.1.1.1/dns-query", "tls://1.1.1.1:853"],
                "ru");
            Assert.Equal("custom", dnsSnap.DnsPreset);
            Assert.Equal(["https://1.1.1.1/dns-query", "tls://1.1.1.1:853"], dnsSnap.CustomDnsServers);
            Assert.Equal("ru", dnsSnap.RegionalDnsPreset);

            // Empty custom DNS must be rejected without corrupting state
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                controller.SetDnsSettingsAsync("custom", []));

            // Fake-IP + IPv6 + Allow-LAN live hot-reload (allow-lan uses force=true so mihomo rebinds listener)
            AppStateSnapshot fakeSnap = await controller.SetDnsFakeIpAsync(true);
            Assert.True(fakeSnap.DnsFakeIpEnabled);

            AppStateSnapshot v6Snap = await controller.SetIpv6EnabledAsync(true);
            Assert.True(v6Snap.Ipv6Enabled);

            AppStateSnapshot lanSnap = await controller.SetAllowLanAsync(true);
            Assert.True(lanSnap.AllowLanEnabled);

            using (JsonDocument updatedDoc = await api.GetConfigsAsync())
            {
                Assert.True(updatedDoc.RootElement.GetProperty("allow-lan").GetBoolean());
                Assert.Equal("*", updatedDoc.RootElement.GetProperty("bind-address").GetString());
                Assert.True(updatedDoc.RootElement.GetProperty("ipv6").GetBoolean());
            }

            // Turn Allow-LAN back off and verify listener reverts live
            await controller.SetAllowLanAsync(false);
            using (JsonDocument revertedDoc = await api.GetConfigsAsync())
            {
                Assert.False(revertedDoc.RootElement.GetProperty("allow-lan").GetBoolean());
                Assert.Equal("127.0.0.1", revertedDoc.RootElement.GetProperty("bind-address").GetString());
            }

            // Verify persisted in config.json
            AppConfig persisted = store.Load();
            Assert.Equal("custom", persisted.DnsPreset);
            Assert.Equal(["https://1.1.1.1/dns-query", "tls://1.1.1.1:853"], persisted.CustomDnsServers);
            Assert.Equal("ru", persisted.RegionalDnsPreset);
            Assert.True(persisted.DnsFakeIpEnabled);
            Assert.True(persisted.Ipv6Enabled);
            Assert.False(persisted.AllowLanEnabled);

            await controller.StopCoreAsync();
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task HideDeviceHwidToggle_SuppressesDeviceIdentityHeadersOnSubscriptionFetch()
    {
        List<Dictionary<string, string>> capturedHeaders = [];
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using CancellationTokenSource stop = new();
        Task serverTask = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using TcpClient client = await listener.AcceptTcpClientAsync(stop.Token);
                    using NetworkStream stream = client.GetStream();
                    using StreamReader reader = new(stream, Encoding.ASCII, leaveOpen: true);
                    _ = await reader.ReadLineAsync(stop.Token);
                    Dictionary<string, string> headers = new(StringComparer.OrdinalIgnoreCase);
                    while (await reader.ReadLineAsync(stop.Token) is { Length: > 0 } headerLine)
                    {
                        int colon = headerLine.IndexOf(':');
                        if (colon > 0)
                        {
                            headers[headerLine[..colon].Trim()] = headerLine[(colon + 1)..].Trim();
                        }
                    }

                    lock (capturedHeaders)
                    {
                        capturedHeaders.Add(headers);
                    }

                    byte[] bodyBytes = Encoding.UTF8.GetBytes(SampleDeVlessUri);
                    string resp = $"HTTP/1.1 200 OK\r\nContent-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), stop.Token);
                    await stream.WriteAsync(bodyBytes, stop.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        });

        string dir = CreateTempDir("hwid-privacy");
        try
        {
            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            Assert.False(controller.GetSnapshot().HideDeviceHwid);

            // 1. Stage 12 default: new subscriptions are private by default and do NOT send HWID without consent.
            string subUrl = $"http://127.0.0.1:{port}/sub";
            AppStateSnapshot added = await controller.ManageSubscriptionAsync(new("add", Source: subUrl));
            Assert.Single(capturedHeaders);
            Assert.False(capturedHeaders[0].ContainsKey("x-hwid"));
            Assert.False(capturedHeaders[0].ContainsKey("x-device-os"));
            Assert.False(capturedHeaders[0].ContainsKey("x-ver-os"));
            Assert.False(capturedHeaders[0].ContainsKey("x-device-model"));
            Assert.True(capturedHeaders[0].ContainsKey("User-Agent"));
            Assert.StartsWith("CarbonVPN/", capturedHeaders[0]["User-Agent"], StringComparison.Ordinal);

            // 2. Explicit one-time consent for this profile sends a per-provider pseudonym when global hide is OFF.
            string profileId = Assert.Single(added.Subscriptions).Id;
            await controller.ManageSubscriptionAsync(new("refresh", Id: profileId, HwidConsent: true));
            Assert.Equal(2, capturedHeaders.Count);
            Assert.True(capturedHeaders[1].ContainsKey("x-hwid"));
            Assert.Equal(32, capturedHeaders[1]["x-hwid"].Length);
            Assert.Equal("Windows", capturedHeaders[1]["x-device-os"]);
            Assert.Equal("CarbonVPN Desktop", capturedHeaders[1]["x-device-model"]);

            // 3. Global privacy ON (HideDeviceHwid = true): x-hwid and device headers are omitted even for consented profiles.
            AppStateSnapshot hiddenSnap = await controller.SetHideDeviceHwidAsync(true);
            Assert.True(hiddenSnap.HideDeviceHwid);
            await controller.RefreshSubscriptionAsync();

            Assert.Equal(3, capturedHeaders.Count);
            Assert.False(capturedHeaders[2].ContainsKey("x-hwid"));
            Assert.False(capturedHeaders[2].ContainsKey("x-device-os"));
            Assert.False(capturedHeaders[2].ContainsKey("x-ver-os"));
            Assert.False(capturedHeaders[2].ContainsKey("x-device-model"));
            Assert.True(capturedHeaders[2].ContainsKey("User-Agent"));
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            try { await serverTask; } catch { }
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task SettingsBackup_RoundTripsAdvancedSettings_AndAcceptsLegacyV1Backups()
    {
        string dir = CreateTempDir("backup-adv");
        try
        {
            string backupPath = Path.Combine(dir, "advanced.carbonbackup");
            using VpnController first = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await first.InitializeAsync();
            await first.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri, Title: "Main"));
            await first.SetDnsSettingsAsync("custom", ["https://dns.quad9.net/dns-query", "tls://1.1.1.1:853"], "ru");
            await first.SetDnsFakeIpAsync(true);
            await first.SetIpv6EnabledAsync(true);
            await first.SetAllowLanAsync(true);
            await first.SetHideDeviceHwidAsync(true);
            await first.SetProviderRulesAsync(true);
            await first.ExportBackupAsync(backupPath);

            string otherDir = Directory.CreateDirectory(Path.Combine(dir, "other")).FullName;
            using VpnController second = new(otherDir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await second.InitializeAsync();
            var (backup, _) = second.InspectBackup(backupPath);
            AppStateSnapshot restored = await second.RestoreBackupAsync(backup);

            Assert.Equal("custom", restored.DnsPreset);
            Assert.Equal(["https://dns.quad9.net/dns-query", "tls://1.1.1.1:853"], restored.CustomDnsServers);
            Assert.Equal("ru", restored.RegionalDnsPreset);
            Assert.True(restored.DnsFakeIpEnabled);
            Assert.True(restored.Ipv6Enabled);
            Assert.True(restored.AllowLanEnabled);
            Assert.True(restored.HideDeviceHwid);
            Assert.True(restored.ProviderRulesEnabled);

            // Legacy v1.2.0 backup without advanced settings still deserializes and validates cleanly.
            string legacyBackupPath = Path.Combine(dir, "legacy-v120.carbonbackup");
            File.WriteAllText(legacyBackupPath, """
                {
                  "version": 1,
                  "createdAt": "2026-12-13T12:00:00Z",
                  "accent": "amethyst",
                  "chromeCompatibility": true,
                  "autoPing": true,
                  "hotspotLte": false,
                  "gemini": false,
                  "faceit": false,
                  "faceitMoscow": null,
                  "faceitFar": null,
                  "selectionMode": "CountryAuto",
                  "country": "DE",
                  "pinned": null,
                  "favorites": [],
                  "tunnels": [],
                  "profiles": []
                }
                """);
            SettingsBackup legacyParsed = SettingsBackup.Read(legacyBackupPath);
            Assert.Equal(1, legacyParsed.Version);
            Assert.False(legacyParsed.DnsFakeIp);
            Assert.False(legacyParsed.AllowLan);

            // Malicious customDnsServers injection inside backup is rejected.
            string badBackupPath = Path.Combine(dir, "bad-dns.carbonbackup");
            File.WriteAllText(badBackupPath, """
                {
                  "version": 1,
                  "createdAt": "2026-12-13T12:00:00Z",
                  "accent": "amethyst",
                  "chromeCompatibility": true,
                  "autoPing": true,
                  "hotspotLte": false,
                  "gemini": false,
                  "faceit": false,
                  "faceitMoscow": null,
                  "faceitFar": null,
                  "selectionMode": "CountryAuto",
                  "country": "DE",
                  "pinned": null,
                  "favorites": [],
                  "tunnels": [],
                  "profiles": [],
                  "dnsPreset": "custom",
                  "customDnsServers": ["https://1.1.1.1/dns-query#DIRECT"]
                }
                """);
            Assert.Throws<InvalidDataException>(() => SettingsBackup.Read(badBackupPath));
        }
        finally
        {
            CleanupDir(dir);
        }
    }
}
