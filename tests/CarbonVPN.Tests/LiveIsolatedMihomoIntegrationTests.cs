using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[CollectionDefinition("LiveNetwork", DisableParallelization = true)]
public sealed class LiveNetworkCollection { }

[Collection("LiveNetwork")]
public sealed class LiveIsolatedMihomoIntegrationTests
{
    public const string TestSubscriptionEnvVar = "CARBONVPN_TEST_SUBSCRIPTION_FILE";

    private static string? ResolveTestSubscriptionFile()
    {
        string? path = Environment.GetEnvironmentVariable(TestSubscriptionEnvVar);
        return !string.IsNullOrWhiteSpace(path) && File.Exists(path) ? path : null;
    }

    private static string CreateWorkDirWithGeo(string runtimeDir)
    {
        string dir = Path.Combine(Path.GetTempPath(), "CarbonVPN_LiveE2E_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        foreach (string file in new[] { "Country.mmdb", "ASN.mmdb", "geoip.dat", "geosite.dat" })
        {
            string src = Path.Combine(runtimeDir, file);
            if (File.Exists(src))
            {
                File.Copy(src, Path.Combine(dir, file), overwrite: true);
            }
        }

        return dir;
    }

    private static int GetFreeLoopbackPort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    private static string InjectBypassInterfaceForTest(string yaml, string? adapterName)
    {
        if (string.IsNullOrWhiteSpace(adapterName))
        {
            return yaml;
        }

        // In isolated no-TUN test mode while another TUN is active,
        // bind upstream sockets directly to the physical uplink adapter without modifying live TUN.
        if (!yaml.Contains("interface-name:", StringComparison.Ordinal))
        {
            return $"interface-name: \"{adapterName.Replace("\"", "\\\"")}\"\n" + yaml;
        }

        return yaml;
    }

    private static async Task<string> FetchTextViaProxyAsync(int proxyPort, string url, int timeoutSeconds = 15)
    {
        using SocketsHttpHandler handler = new()
        {
            UseProxy = true,
            Proxy = new WebProxy($"http://127.0.0.1:{proxyPort}"),
            ConnectTimeout = TimeSpan.FromSeconds(10)
        };
        using HttpClient client = new(handler)
        {
            Timeout = TimeSpan.FromSeconds(timeoutSeconds)
        };
        using HttpResponseMessage resp = await client.GetAsync(url);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync();
    }

    private static string? ReadFirstSubscriptionUrl(string filePath)
    {
        return File.ReadLines(filePath)
            .Select(l => l.Trim())
            .FirstOrDefault(l => l.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
                              || l.StartsWith("http://", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task LiveSubscriptionRefresh_FetchesNodesAndMetadata()
    {
        string? subFile = ResolveTestSubscriptionFile();
        if (subFile is null)
        {
            return;
        }

        string? url = ReadFirstSubscriptionUrl(subFile);
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        string runtimeDir = TestPaths.ResolveRuntimeDir();
        string tempDir = CreateWorkDirWithGeo(runtimeDir);
        try
        {
            SubscriptionService service = new(tempDir, seedYamlPath: null);
            SubscriptionLoadResult result = await service.RefreshAsync(url, localProxyPort: null);

            Assert.NotEmpty(result.Nodes);
            Assert.True(result.Meta.HasSourceUrl);
            Assert.NotEmpty(result.Meta.MaskedSourceUrl);
            Assert.NotEmpty(NodeCatalog.BuildCountries(result.Nodes));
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
    public async Task LiveIsolatedMihomo_VerifiesDeToNlSwap_ZeroDropMainOff_KillSwitchReject_AndHotReload()
    {
        string? subFile = ResolveTestSubscriptionFile();
        string runtimeDir = TestPaths.ResolveRuntimeDir();
        string mihomoExe = Path.Combine(runtimeDir, "mihomo.exe");
        if (subFile is null || !File.Exists(mihomoExe))
        {
            return;
        }

        string? url = ReadFirstSubscriptionUrl(subFile);
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        string workDir = CreateWorkDirWithGeo(runtimeDir);
        using MihomoProcessSupervisor supervisor = new();

        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.SubscriptionUrl = url;
            cfg.MixedPort = GetFreeLoopbackPort();
            cfg.ApiPort = GetFreeLoopbackPort();
            store.Save(cfg);

            SubscriptionService subSvc = new(workDir);
            SubscriptionLoadResult sub = await subSvc.RefreshAsync(cfg.SubscriptionUrl, localProxyPort: null);
            List<ServerNode> nodes = sub.Nodes;

            ServerNode? moscowCandidate = NodeCatalog.GetCleanMoscowNodes(nodes, lteMode: false).FirstOrDefault();
            ServerNode? deCandidate = nodes.FirstOrDefault(n => n.CountryCode == "DE" && !n.IsLte && !n.IsBridge);
            List<ServerNode> nlCandidates =
            [
                .. nodes
                    .Where(n => n.CountryCode == "NL" && !n.IsLte && !n.IsBridge)
                    .OrderByDescending(n => n.Protocol is "hysteria2" or "hy2")
            ];
            if (moscowCandidate is null || deCandidate is null || nlCandidates.Count == 0)
            {
                return;
            }

            cfg.MainVpnEnabled = true;
            cfg.MainSelectionMode = "PinnedServer";
            cfg.MainCountryCode = "DE";
            cfg.MainPinnedServer = deCandidate.Name;

            List<AdapterCandidate> adapters = await HotspotNetworkAdvisor.ProbeAdaptersAsync();
            string? uplinkAdapter = adapters.FirstOrDefault(a => a.HasInternetAccess)?.Name
                                    ?? adapters.FirstOrDefault(a => a.IsUp)?.Name;

            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "trace_moscow",
                Name = "Test Moscow Trace",
                Enabled = true,
                AlwaysOn = true,
                KillSwitch = true,
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = moscowCandidate.Name,
                Domains = ["one.one.one.one"]
            });

            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "ks_broken",
                Name = "Test Broken KillSwitch",
                Enabled = true,
                AlwaysOn = true,
                KillSwitch = true,
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = "NonExistent_Node_XYZ",
                Domains = ["example.org"]
            });

            GeneratedMihomoConfig gen = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            string yaml = InjectBypassInterfaceForTest(gen.Yaml, uplinkAdapter);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, yaml, workDir);
            await supervisor.StartAsync(yaml, workDir, mihomoExe, cfg.ApiPort, cfg.ApiSecret);

            int initialPid = supervisor.ProcessId!.Value;
            MihomoApiClient api = supervisor.ApiClient!;

            // A: Main = DE (www.cloudflare.com) & Pinned Tunnel = RU (one.one.one.one)
            string cfTraceDe = await FetchTextViaProxyAsync(cfg.MixedPort, "https://www.cloudflare.com/cdn-cgi/trace");
            Assert.Contains("loc=DE", cfTraceDe);

            string moscowTrace1 = await FetchTextViaProxyAsync(cfg.MixedPort, "https://one.one.one.one/cdn-cgi/trace");
            Assert.Contains("loc=RU", moscowTrace1);

            // B: Hot-swap MAIN-VPN to a reachable NL node (or COUNTRY_NL) with zero core restart
            string? nlTarget = null;
            foreach (ServerNode candidate in nlCandidates)
            {
                int? delay = await api.MeasureDelayAsync(candidate.Name, timeoutMs: 3000);
                if (delay is > 0)
                {
                    nlTarget = candidate.Name;
                    break;
                }
            }

            if (nlTarget is null)
            {
                int? groupDelay = await api.MeasureDelayAsync("COUNTRY_NL", timeoutMs: 3000);
                if (groupDelay is > 0)
                {
                    nlTarget = "COUNTRY_NL";
                }
            }

            Assert.False(string.IsNullOrWhiteSpace(nlTarget), "Expected at least one reachable NL node or COUNTRY_NL group");

            await supervisor.SwitchSelectorAsync("MAIN-VPN", nlTarget!);
            Assert.Equal(initialPid, supervisor.ProcessId);

            string cfTraceNl = await FetchTextViaProxyAsync(cfg.MixedPort, "https://www.cloudflare.com/cdn-cgi/trace");
            Assert.Contains("loc=NL", cfTraceNl);

            // C: Turn Main VPN OFF (DIRECT) while Pinned Moscow tunnel stays alive via RU
            await supervisor.SwitchSelectorAsync("MAIN-VPN", "DIRECT");
            Assert.Equal(initialPid, supervisor.ProcessId);

            Dictionary<string, MihomoProxyInfo> proxiesAfterOff = await api.GetProxiesAsync();
            Assert.Equal("DIRECT", proxiesAfterOff["MAIN-VPN"].Now);
            Assert.Equal("REJECT", proxiesAfterOff["TUNNEL_ks_broken"].Now);

            string moscowTraceAfterMainOff = await FetchTextViaProxyAsync(cfg.MixedPort, "https://one.one.one.one/cdn-cgi/trace");
            Assert.Contains("loc=RU", moscowTraceAfterMainOff);

            // D: Verify Kill-Switch REJECT strictly blocks example.org (must fail, never leak)
            await Assert.ThrowsAnyAsync<Exception>(async () =>
                await FetchTextViaProxyAsync(cfg.MixedPort, "https://example.org/", timeoutSeconds: 6));

            // E: Hot-reload adding a new rule with zero PID restart
            cfg.Tunnels.Add(new TunnelRule
            {
                Id = "hot_added",
                Name = "Hot Added Direct",
                Enabled = true,
                AlwaysOn = true,
                KillSwitch = false,
                RouteMode = TunnelRouteMode.Direct,
                Domains = ["ifconfig.me"]
            });

            GeneratedMihomoConfig gen2 = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            string yaml2 = InjectBypassInterfaceForTest(gen2.Yaml, uplinkAdapter);
            await supervisor.HotReloadAsync(yaml2);
            Assert.Equal(initialPid, supervisor.ProcessId);

            List<MihomoRuleInfo> liveRules = await api.GetRulesAsync();
            Assert.Contains(liveRules, r => r.Payload == "ifconfig.me" && r.Proxy == "TUNNEL_hot_added");

            // F: Connections snapshot succeeds cleanly
            MihomoConnectionsSnapshot conns = await api.GetConnectionsAsync();
            Assert.NotNull(conns);

            await supervisor.StopAsync();
            Assert.False(supervisor.IsRunning);
        }
        finally
        {
            await supervisor.StopAsync();
            if (Directory.Exists(workDir))
            {
                try
                {
                    Directory.Delete(workDir, recursive: true);
                }
                catch
                {
                    // Best effort temp cleanup.
                }
            }
        }
    }

    [Fact]
    public async Task ProbePing_InPreviewMode_MeasuresRealDistinctLatenciesNotFake1ms()
    {
        string? subFile = ResolveTestSubscriptionFile();
        string runtimeDir = TestPaths.ResolveRuntimeDir();
        string mihomoExe = Path.Combine(runtimeDir, "mihomo.exe");
        if (subFile is null || !File.Exists(mihomoExe))
        {
            return;
        }

        string? url = ReadFirstSubscriptionUrl(subFile);
        if (string.IsNullOrWhiteSpace(url))
        {
            return;
        }

        string tempDir = CreateWorkDirWithGeo(runtimeDir);
        try
        {
            using VpnController controller = new(tempDir, runtimeDir, seedSubscriptionFile: null)
            {
                IsPreviewMode = true
            };
            await controller.InitializeAsync();
            await controller.SetSubscriptionUrlAsync(url);
            if (controller.GetSnapshot().Servers.Count == 0)
            {
                await controller.RefreshSubscriptionAsync();
            }

            AppStateSnapshot initial = controller.GetSnapshot();
            List<string> probeNames =
            [
                .. initial.Servers
                    .Where(s => !s.IsLte)
                    .Take(6)
                    .Select(s => s.Name)
            ];
            if (probeNames.Count < 3)
            {
                return;
            }

            AppStateSnapshot pinged = await controller.PingServersBatchAsync(probeNames);
            List<int> measured =
            [
                .. pinged.Servers
                    .Where(s => probeNames.Contains(s.Name) && s.PingMs is > 0)
                    .Select(s => s.PingMs!.Value)
            ];

            Assert.True(measured.Count >= 2, $"Expected at least 2 reachable nodes, got {measured.Count}");
            Assert.All(measured, ms => Assert.True(ms > 10, $"Expected real RTT > 10ms, got fake {ms}ms"));
            Assert.True(measured.Distinct().Count() >= 2 || measured.Max() >= 25,
                $"Expected distinct real latencies instead of uniform localhost values: {string.Join(", ", measured)}");
        }
        finally
        {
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
}
