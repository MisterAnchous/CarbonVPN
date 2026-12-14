extern alias guard;

using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;
using YamlDotNet.RepresentationModel;
using G = guard::CarbonVPN.Protection;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class RoutingAndIpcTests : IDisposable
{
    private const string ValidSecret = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-Routing-").FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
            // Ignore transient temp cleanup errors.
        }
    }

    private static List<ServerNode> SampleNodes() => SubscriptionService.ParseSubscriptionYaml("""
        proxies:
          - name: "🇩🇪 Germany-01"
            type: vless
            server: 198.51.100.10
            port: 443
            uuid: "00000000-0000-0000-0000-000000000010"
          - name: "🇳🇱 Netherlands-01"
            type: trojan
            server: 198.51.100.20
            port: 443
            password: trojan-test-password
        """).Nodes;

    [Fact]
    public async Task WfpGuardActive_PreventsRegionalDnsAndSubscriptionHostsDirectLeak()
    {
        AppConfig cfg = new()
        {
            ConnectionMode = ConnectionModes.Tun,
            GuardEnabled = true,
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiPort = 28756,
            MixedPort = 28757,
            ApiSecret = ValidSecret,
            RegionalDnsPreset = DnsPresetsCatalog.RussiaRegionalId,
            DnsFakeIpEnabled = true,
            SubscriptionUrl = "https://panel.example.invalid/api/sub",
            SubscriptionHosts = ["sub-a.example.invalid", "sub-b.example.invalid"]
        };

        GeneratedMihomoConfig guarded = MihomoConfigGenerator.Generate(cfg, SampleNodes(), enableTun: true);
        Assert.True(CoreYamlValidator.Validate(guarded.Yaml, cfg.ApiPort, ValidSecret, out string? coreErr), coreErr);
        Assert.True(G.CoreYamlValidator.Validate(guarded.Yaml, cfg.ApiPort, ValidSecret, out string? guardErr), guardErr);

        YamlStream stream = new();
        stream.Load(new StringReader(guarded.Yaml));
        YamlMappingNode root = (YamlMappingNode)stream.Documents[0].RootNode;
        YamlMappingNode dns = (YamlMappingNode)root["dns"];
        List<string> rules = [.. ((YamlSequenceNode)root["rules"]).Children.Select(c => c.ToString())];
        List<string> bootstrap = [.. ((YamlSequenceNode)dns["default-nameserver"]).Children.Select(c => c.ToString())];
        List<string> fakeIpFilter = [.. ((YamlSequenceNode)dns["fake-ip-filter"]).Children.Select(c => c.ToString())];

        // No DIRECT bypass for subscription hosts under WFP Guard.
        Assert.DoesNotContain("DOMAIN,panel.example.invalid,DIRECT", rules);
        Assert.DoesNotContain("DOMAIN,sub-a.example.invalid,DIRECT", rules);
        Assert.DoesNotContain("DOMAIN,sub-b.example.invalid,DIRECT", rules);
        Assert.DoesNotContain("panel.example.invalid", fakeIpFilter);
        Assert.DoesNotContain("sub-a.example.invalid", fakeIpFilter);
        Assert.DoesNotContain("sub-b.example.invalid", fakeIpFilter);

        // No regional ISP/Yandex DNS leak under WFP Guard.
        Assert.DoesNotContain("77.88.8.8", bootstrap);
        if (dns.Children.TryGetValue(new YamlScalarNode("nameserver-policy"), out YamlNode? policyNode) &&
            policyNode is YamlMappingNode policy)
        {
            Assert.False(policy.Children.ContainsKey(new YamlScalarNode("+.ru")));
            Assert.False(policy.Children.ContainsKey(new YamlScalarNode("+.xn--p1ai")));
            Assert.False(policy.Children.ContainsKey(new YamlScalarNode("+.su")));
            Assert.False(policy.Children.ContainsKey(new YamlScalarNode("panel.example.invalid")));
            Assert.False(policy.Children.ContainsKey(new YamlScalarNode("sub-a.example.invalid")));
            Assert.False(policy.Children.ContainsKey(new YamlScalarNode("sub-b.example.invalid")));
        }

        string workDir = Path.Combine(_root, "guard");
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), guarded.Yaml, workDir);

        // When Guard is OFF, regional DNS and subscription hosts continue working normally.
        cfg.GuardEnabled = false;
        GeneratedMihomoConfig unguarded = MihomoConfigGenerator.Generate(cfg, SampleNodes(), enableTun: true);
        Assert.Contains("DOMAIN,panel.example.invalid,DIRECT", unguarded.Yaml);
        Assert.Contains("DOMAIN,sub-a.example.invalid,DIRECT", unguarded.Yaml);
        Assert.Contains("+.ru:", unguarded.Yaml);
    }

    [Fact]
    public async Task NameserverPolicy_MatchesFirstTunnelWinsPriorityWithRoutingRules()
    {
        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiPort = 28756,
            ApiSecret = ValidSecret,
            RegionalDnsPreset = DnsPresetsCatalog.RussiaRegionalId,
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "first",
                    Name = "First DE Tunnel",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.CountryAuto,
                    TargetKey = "DE",
                    Domains = ["overlap.example.com", "parent.example.org", "custom.ru"]
                },
                new TunnelRule
                {
                    Id = "blocked_first",
                    Name = "Blocked Domain",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Block,
                    Domains = ["blocked.example.com"]
                },
                new TunnelRule
                {
                    Id = "second",
                    Name = "Second NL Tunnel",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.CountryAuto,
                    TargetKey = "NL",
                    Domains = ["overlap.example.com", "sub.parent.example.org", "blocked.example.com", "only-second.example.net"]
                }
            ]
        };

        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, SampleNodes(), enableTun: false);
        YamlStream stream = new();
        stream.Load(new StringReader(generated.Yaml));
        YamlMappingNode root = (YamlMappingNode)stream.Documents[0].RootNode;
        YamlMappingNode policy = (YamlMappingNode)root["dns"]["nameserver-policy"];

        // First tunnel must win over second tunnel for identical domains.
        Assert.All(((YamlSequenceNode)policy["+.overlap.example.com"]).Children,
            c => Assert.Contains("#TUNNEL_first", c.ToString(), StringComparison.Ordinal));
        // Second tunnel must NOT emit a more-specific subdomain policy that shadows First tunnel's parent rule.
        Assert.False(policy.Children.ContainsKey(new YamlScalarNode("+.sub.parent.example.org")));
        // Second tunnel must NOT override a domain claimed by an earlier Block tunnel.
        Assert.False(policy.Children.ContainsKey(new YamlScalarNode("+.blocked.example.com")));
        // Non-overlapping domain of second tunnel still gets its DNS policy.
        Assert.All(((YamlSequenceNode)policy["+.only-second.example.net"]).Children,
            c => Assert.Contains("#TUNNEL_second", c.ToString(), StringComparison.Ordinal));
        // User tunnel still overrides regional +.ru default.
        Assert.All(((YamlSequenceNode)policy["+.custom.ru"]).Children,
            c => Assert.Contains("#TUNNEL_first", c.ToString(), StringComparison.Ordinal));

        string workDir = Path.Combine(_root, "dns-priority");
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, workDir);
    }

    [Fact]
    public void KillSwitchAndSmartGoogleAi_OmitUnreachableDuplicateRejectRules_WhileEnforcingGroupReject()
    {
        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiPort = 28756,
            ApiSecret = ValidSecret,
            GeminiCalibrationEnabled = true,
            GeminiCalibrationActiveNode = null,
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "ks_missing",
                    Name = "Missing Pinned",
                    Enabled = true,
                    AlwaysOn = true,
                    KillSwitch = true,
                    RouteMode = TunnelRouteMode.PinnedServer,
                    TargetKey = "NonExistentNode",
                    Processes = ["secretapp.exe"],
                    Domains = ["secret.example.invalid"],
                    IpCidrs = ["203.0.113.42/32"]
                }
            ]
        };

        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, SampleNodes(), enableTun: false);

        // Groups enforce REJECT directly.
        Assert.Equal("REJECT", generated.ActiveSmartGoogleAiNode);
        Assert.True(generated.InitialTunnelStatuses["ks_missing"].IsBlockedKillSwitch);
        Assert.Equal("REJECT", generated.InitialTunnelStatuses["ks_missing"].EffectiveTarget);

        // Routing rules target the groups only — no unreachable duplicate REJECT rules after them.
        Assert.Contains("PROCESS-NAME,secretapp.exe,TUNNEL_ks_missing", generated.Yaml);
        Assert.Contains("DOMAIN-SUFFIX,secret.example.invalid,TUNNEL_ks_missing", generated.Yaml);
        Assert.Contains("IP-CIDR,203.0.113.42/32,TUNNEL_ks_missing,no-resolve", generated.Yaml);
        Assert.DoesNotContain("PROCESS-NAME,secretapp.exe,REJECT", generated.Yaml);
        Assert.DoesNotContain("DOMAIN-SUFFIX,secret.example.invalid,REJECT", generated.Yaml);
        Assert.DoesNotContain("IP-CIDR,203.0.113.42/32,REJECT", generated.Yaml);
        Assert.DoesNotContain("DOMAIN-SUFFIX,gemini.google.com,REJECT", generated.Yaml);
        Assert.DoesNotContain("PROCESS-NAME,Gemini.exe,REJECT", generated.Yaml);
    }

    [Fact]
    public async Task RoutingEngine_MatchesAndClosesExactRadarHosts_WithoutSubstringCollisions()
    {
        static MihomoConnectionItem MakeConn(string id, string proc, string host, string destIp) => new()
        {
            Id = id,
            Metadata = new MihomoConnectionMetadata
            {
                Process = proc,
                Host = host,
                DestinationIP = destIp
            }
        };

        // Exact and subdomain matches succeed; substring collisions like netflix.com for x.com MUST NOT match!
        Assert.True(RoutingEngine.MatchesRadarItemConnection(MakeConn("1", "a.exe", "x.com", "104.244.42.1"), "", "x.com"));
        Assert.True(RoutingEngine.MatchesRadarItemConnection(MakeConn("2", "a.exe", "api.x.com", "104.244.42.2"), "", "x.com"));
        Assert.True(RoutingEngine.MatchesRadarItemConnection(MakeConn("3", "a.exe", "X.COM.", "104.244.42.1"), "", "x.com"));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(MakeConn("4", "a.exe", "netflix.com", "54.1.2.3"), "", "x.com"));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(MakeConn("5", "a.exe", "myx.com", "54.1.2.4"), "", "x.com"));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(MakeConn("6", "a.exe", "x.com.evil.invalid", "54.1.2.5"), "", "x.com"));

        // Exact IPv4 / canonical IPv6 matching.
        Assert.True(RoutingEngine.MatchesRadarItemConnection(MakeConn("7", "a.exe", "", "1.1.1.1"), "", "1.1.1.1"));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(MakeConn("8", "a.exe", "", "11.1.1.1"), "", "1.1.1.1"));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(MakeConn("9", "a.exe", "", "1.1.1.10"), "", "1.1.1.1"));
        Assert.True(RoutingEngine.MatchesRadarItemConnection(MakeConn("10", "a.exe", "", "2001:0db8::1"), "", "2001:db8::1"));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(MakeConn("11", "a.exe", "", "2001:db8::10"), "", "2001:db8::1"));

        // Verify live CloseRadarItemConnectionsBestEffortAsync against a loopback stub API.
        List<string> closedIds = [];
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
        Task server = Task.Run(async () =>
        {
            while (!cts.IsCancellationRequested)
            {
                try
                {
                    using TcpClient client = await listener.AcceptTcpClientAsync(cts.Token);
                    using NetworkStream stream = client.GetStream();
                    using StreamReader reader = new(stream, Encoding.ASCII, leaveOpen: true);
                    string? requestLine = await reader.ReadLineAsync(cts.Token);
                    while (await reader.ReadLineAsync(cts.Token) is { Length: > 0 }) { }

                    if (requestLine is null) continue;
                    if (requestLine.StartsWith("GET /connections", StringComparison.Ordinal))
                    {
                        const string body = """
                            {"uploadTotal":0,"downloadTotal":0,"connections":[
                              {"id":"keep-netflix","metadata":{"process":"chrome.exe","host":"netflix.com","destinationIP":"198.51.100.1"}},
                              {"id":"close-x-root","metadata":{"process":"chrome.exe","host":"x.com","destinationIP":"198.51.100.2"}},
                              {"id":"close-x-sub","metadata":{"process":"chrome.exe","host":"api.x.com","destinationIP":"198.51.100.3"}}
                            ]}
                            """;
                        byte[] bytes = Encoding.UTF8.GetBytes(body);
                        string header = $"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {bytes.Length}\r\nConnection: close\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(header), cts.Token);
                        await stream.WriteAsync(bytes, cts.Token);
                    }
                    else if (requestLine.StartsWith("DELETE /connections/", StringComparison.Ordinal))
                    {
                        string id = requestLine.Split(' ')[1]["/connections/".Length..];
                        lock (closedIds) closedIds.Add(id);
                        byte[] resp = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray();
                        await stream.WriteAsync(resp, cts.Token);
                    }
                }
                catch
                {
                    break;
                }
            }
        });

        try
        {
            using MihomoApiClient api = new(port, "test-secret");
            RoutingEngine engine = new();
            await engine.CloseRadarItemConnectionsBestEffortAsync(api, isRunning: true, normProc: "", normHost: "x.com", cts.Token);
            Assert.Contains("close-x-root", closedIds);
            Assert.Contains("close-x-sub", closedIds);
            Assert.DoesNotContain("keep-netflix", closedIds);
        }
        finally
        {
            cts.Cancel();
            listener.Stop();
            try { await server; } catch { }
        }
    }

    [Fact]
    public void SubscriptionService_DeviceLimitDetection_DoesNotFalsePositiveOnQuotaHeaders()
    {
        static HttpResponseMessage MakeResponse(HttpStatusCode code, params (string Name, string Value)[] headers)
        {
            HttpResponseMessage resp = new(code);
            foreach ((string name, string value) in headers)
            {
                resp.Headers.TryAddWithoutValidation(name, value);
            }
            return resp;
        }

        // Numeric quota headers on unrelated 403/404/409/429 responses MUST NOT be misclassified as device limit exceeded.
        using HttpResponseMessage expired403 = MakeResponse(HttpStatusCode.Forbidden, ("x-hwid-limit", "3"), ("flclashx-device-limit", "5"));
        Assert.False(SubscriptionService.IsDeviceLimitErrorResponse(expired403, "Subscription expired"));

        using HttpResponseMessage missing404 = MakeResponse(HttpStatusCode.NotFound, ("x-hwid-limit", "5"));
        Assert.False(SubscriptionService.IsDeviceLimitErrorResponse(missing404, "Subscription not found"));

        using HttpResponseMessage rateLimit429 = MakeResponse(HttpStatusCode.TooManyRequests, ("x-device-limit", "3"));
        Assert.False(SubscriptionService.IsDeviceLimitErrorResponse(rateLimit429, "Too many requests"));

        // Explicit limit-reached flags and body messages MUST be recognized.
        using HttpResponseMessage exceededFlag = MakeResponse(HttpStatusCode.Forbidden, ("x-hwid-limit", "true"));
        Assert.True(SubscriptionService.IsDeviceLimitErrorResponse(exceededFlag, null));

        using HttpResponseMessage exceededDedicated = MakeResponse(HttpStatusCode.Conflict, ("x-hwid-limit-reached", "1"));
        Assert.True(SubscriptionService.IsDeviceLimitErrorResponse(exceededDedicated, null));

        using HttpResponseMessage exceededBodyRu = MakeResponse(HttpStatusCode.Forbidden, ("flclashx-device-limit", "3"));
        Assert.True(SubscriptionService.IsDeviceLimitErrorResponse(exceededBodyRu, "Превышен лимит устройств"));

        // 200 OK is never an error response.
        using HttpResponseMessage okResp = MakeResponse(HttpStatusCode.OK, ("x-hwid-limit", "true"));
        Assert.False(SubscriptionService.IsDeviceLimitErrorResponse(okResp, "HWID limit exceeded"));

        // ApplyResponseHeaders captures both numeric quota and explicit reached flag when sent together.
        SubscriptionMeta meta = new();
        SubscriptionService.ApplyResponseHeaders(
            new Dictionary<string, IEnumerable<string>>(StringComparer.OrdinalIgnoreCase)
            {
                ["flclashx-device-limit"] = ["3"],
                ["x-hwid-limit"] = ["true"]
            },
            meta);
        Assert.Equal(3, meta.DeviceLimit);
        Assert.True(meta.DeviceLimitReached);
    }

    [Fact]
    public void SubscriptionService_DecodeProfileTitle_HandlesUrlSafeUnpaddedAndInvalidBase64()
    {
        // Standard padded UTF-8
        Assert.Equal("UltraVPN Pro", SubscriptionService.DecodeProfileTitle("base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("UltraVPN Pro"))));

        // Unpadded Base64 (missing '=' / '==') including short title
        string unpadded = Convert.ToBase64String(Encoding.UTF8.GetBytes("Мой VPN 🔥")).TrimEnd('=');
        Assert.Equal("Мой VPN 🔥", SubscriptionService.DecodeProfileTitle("base64:" + unpadded));
        Assert.Equal("VPN", SubscriptionService.DecodeProfileTitle("base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("VPN")).TrimEnd('=')));

        // URL-safe Base64 containing '-' and '_' without padding
        byte[] bytesWithPlusAndSlash = Encoding.UTF8.GetBytes("Провайдер ?>? 2026");
        string b64Url = Convert.ToBase64String(bytesWithPlusAndSlash).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        Assert.True(b64Url.Contains('-') || b64Url.Contains('_'));
        Assert.Equal("Провайдер ?>? 2026", SubscriptionService.DecodeProfileTitle("base64:" + b64Url));

        // Invalid Base64 or invalid UTF-8 falls back safely to original trimmed title
        Assert.Equal("base64:!!!not-base64!!!", SubscriptionService.DecodeProfileTitle("  base64:!!!not-base64!!!  "));
        Assert.Equal("base64:////", SubscriptionService.DecodeProfileTitle("base64:////"));
        Assert.Equal("Plain Title", SubscriptionService.DecodeProfileTitle("  Plain Title  "));
    }

    [Theory]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases", true)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/latest", true)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/tag/v2.0.0", true)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/../../evil/repo", false)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/tag/%2e%2e/%2e%2e/evil", false)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/tag/%252e%252e/evil", false)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases\\..\\evil", false)]
    [InlineData("http://github.com/MisterAnchous/CarbonVPN/releases/latest", false)]
    [InlineData("https://github.com:8443/MisterAnchous/CarbonVPN/releases/latest", false)]
    [InlineData("https://user@github.com/MisterAnchous/CarbonVPN/releases/latest", false)]
    [InlineData("https://github.com.evil.invalid/MisterAnchous/CarbonVPN/releases/latest", false)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/issues/1", false)]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/latest\r\n", false)]
    public void TryNormalizeTrustedReleasePageUrl_RejectsTraversalAndUntrustedUrls(string url, bool expectedValid)
    {
        bool actual = AppUpdateService.TryNormalizeTrustedReleasePageUrl(url, out string safeUrl);
        Assert.Equal(expectedValid, actual);
        if (expectedValid)
        {
            Assert.StartsWith("https://github.com/MisterAnchous/CarbonVPN/releases", safeUrl, StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            Assert.Equal(string.Empty, safeUrl);
        }
    }

    [Fact]
    public async Task RadarService_PausesBackgroundStreamingWhenUiInactive_AndWakesImmediatelyWhenActive()
    {
        string tempDir = Path.Combine(_root, "radar-pause");
        Directory.CreateDirectory(tempDir);
        string seedYaml = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedYaml, """
            proxies:
              - name: "🇩🇪 Germany-01"
                type: vless
                server: 198.51.100.10
                port: 443
                uuid: "00000000-0000-0000-0000-000000000010"
            """);

        static int FreeTcpUdpPort()
        {
            for (int attempt = 0; attempt < 64; attempt++)
            {
                using TcpListener tcp = new(IPAddress.Loopback, 0);
                tcp.Start();
                int port = ((IPEndPoint)tcp.LocalEndpoint).Port;
                try
                {
                    using UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, port));
                    return port;
                }
                catch (SocketException)
                {
                    // Skip Windows Hyper-V excluded UDP port ranges.
                }
            }

            throw new InvalidOperationException("Could not allocate a free TCP+UDP port.");
        }

        int mixedPort = FreeTcpUdpPort();
        int apiPort = FreeTcpUdpPort();

        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.MixedPort = mixedPort;
        cfg.ApiPort = apiPort;
        cfg.ProbePort = 0;
        cfg.AutoPingEnabled = false;
        store.Save(cfg);

        using VpnController controller = new(tempDir, TestPaths.ResolveRuntimeDir(), seedYaml)
        {
            IsSelfTestMode = true
        };

        int radarEvents = 0;
        int telemetryEvents = 0;
        TaskCompletionSource<bool> resumedRadar = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<bool> resumedTelemetry = new(TaskCreationOptions.RunContinuationsAsynchronously);

        controller.RadarUpdated += _ =>
        {
            Interlocked.Increment(ref radarEvents);
            resumedRadar.TrySetResult(true);
        };
        controller.TelemetryUpdated += _ =>
        {
            Interlocked.Increment(ref telemetryEvents);
            resumedTelemetry.TrySetResult(true);
        };

        try
        {
            await controller.InitializeAsync();
            controller.SetUiStreamingActive(false);
            Assert.False(controller.IsUiStreamingActive);

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning, $"Core failed to start: {started.LastError}");
            await Task.Delay(2500);

            // While hidden in tray, ZERO radar/telemetry events should be emitted.
            Assert.True(controller.GetSnapshot().CoreRunning, $"Core stopped during delay: {controller.GetSnapshot().LastError}");
            Assert.Equal(0, Volatile.Read(ref radarEvents));
            Assert.Equal(0, Volatile.Read(ref telemetryEvents));

            // Waking up should immediately resume streaming without waiting a full 2-second interval.
            var sw = System.Diagnostics.Stopwatch.StartNew();
            controller.SetUiStreamingActive(true);
            Assert.True(controller.IsUiStreamingActive);

            Task completed = await Task.WhenAny(
                Task.WhenAll(resumedRadar.Task, resumedTelemetry.Task),
                Task.Delay(TimeSpan.FromSeconds(3)));
            sw.Stop();
            Assert.True(
                resumedRadar.Task.IsCompleted && resumedTelemetry.Task.IsCompleted,
                $"Timeout waiting for wake streaming: radar={Volatile.Read(ref radarEvents)}, telemetry={Volatile.Read(ref telemetryEvents)}, coreRunning={controller.GetSnapshot().CoreRunning}, lastError={controller.GetSnapshot().LastError}, apiPort={controller.ActiveApiPort}");
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Expected rapid wake refresh, took {sw.Elapsed}");
        }
        finally
        {
            await controller.StopCoreAsync();
        }
    }

    [Fact]
    public void RoutingEngine_ReassignBrowserSite_ClosesOnlySiteConnectionsNotOtherBrowserTabs()
    {
        static MihomoConnectionItem MakeConn(string id, string proc, string host, string destIp) => new()
        {
            Id = id,
            Metadata = new MihomoConnectionMetadata
            {
                Process = proc,
                Host = host,
                DestinationIP = destIp
            }
        };

        AppConfig cfg = new();
        RoutingEngine engine = new();

        RadarReassignMutation browserMutation = engine.ApplyReassignRadarItem(
            cfg,
            processName: "chrome.exe",
            host: "x.com",
            targetTunnelId: "__new__",
            routeMode: TunnelRouteMode.CountryAuto,
            targetKey: "DE",
            newTunnelName: "X");

        Assert.Empty(browserMutation.Target.Processes);
        Assert.Contains("x.com", browserMutation.Target.Domains);
        Assert.Equal(string.Empty, browserMutation.NormalizedProcess);
        Assert.Equal("x.com", browserMutation.NormalizedHost);

        Assert.True(RoutingEngine.MatchesRadarItemConnection(
            MakeConn("1", "chrome.exe", "x.com", "104.244.42.1"),
            browserMutation.NormalizedProcess,
            browserMutation.NormalizedHost));
        Assert.True(RoutingEngine.MatchesRadarItemConnection(
            MakeConn("2", "chrome.exe", "api.x.com", "104.244.42.2"),
            browserMutation.NormalizedProcess,
            browserMutation.NormalizedHost));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(
            MakeConn("3", "chrome.exe", "youtube.com", "142.250.74.206"),
            browserMutation.NormalizedProcess,
            browserMutation.NormalizedHost));

        // Browser IPv6 target must also avoid closing all browser connections and preserve the IPv6 address.
        RadarReassignMutation browserIpv6Mutation = engine.ApplyReassignRadarItem(
            cfg,
            processName: "msedge.exe",
            host: "2001:db8::1",
            targetTunnelId: "__new__",
            routeMode: TunnelRouteMode.CountryAuto,
            targetKey: "NL",
            newTunnelName: "EdgeIPv6");
        Assert.Equal(string.Empty, browserIpv6Mutation.NormalizedProcess);
        Assert.Equal("2001:db8::1", browserIpv6Mutation.NormalizedHost);
        Assert.True(RoutingEngine.MatchesRadarItemConnection(
            MakeConn("4", "msedge.exe", "", "2001:0db8::1"),
            browserIpv6Mutation.NormalizedProcess,
            browserIpv6Mutation.NormalizedHost));
        Assert.False(RoutingEngine.MatchesRadarItemConnection(
            MakeConn("5", "msedge.exe", "example.com", "93.184.216.34"),
            browserIpv6Mutation.NormalizedProcess,
            browserIpv6Mutation.NormalizedHost));

        // Non-browser app reassignment still binds and closes the process itself.
        RadarReassignMutation appMutation = engine.ApplyReassignRadarItem(
            cfg,
            processName: "Telegram.exe",
            host: "149.154.167.50",
            targetTunnelId: "__new__",
            routeMode: TunnelRouteMode.CountryAuto,
            targetKey: "DE",
            newTunnelName: "Telegram");
        Assert.Equal("Telegram.exe", appMutation.NormalizedProcess);
        Assert.Contains("Telegram.exe", appMutation.Target.Processes);
    }

    [Fact]
    public async Task WfpGuardActive_ExcludesRegionalDnsFromDirectNameserversAndDirectTunnels()
    {
        AppConfig cfg = new()
        {
            ConnectionMode = ConnectionModes.Tun,
            GuardEnabled = true,
            MainVpnEnabled = false,
            MainCountryCode = "DE",
            ApiPort = 28756,
            MixedPort = 28757,
            ApiSecret = ValidSecret,
            RegionalDnsPreset = DnsPresetsCatalog.RussiaRegionalId,
            DnsFakeIpEnabled = true,
            FaceitMoscowWhitelistEnabled = true,
            FaceitMoscowServer = MihomoConfigGenerator.FaceitDirectTarget,
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "direct_local",
                    Name = "Direct Site",
                    Enabled = true,
                    AlwaysOn = true,
                    RouteMode = TunnelRouteMode.Direct,
                    Domains = ["direct.example.invalid"]
                }
            ]
        };

        GeneratedMihomoConfig guarded = MihomoConfigGenerator.Generate(cfg, SampleNodes(), enableTun: true);
        Assert.True(CoreYamlValidator.Validate(guarded.Yaml, cfg.ApiPort, ValidSecret, out string? coreErr), coreErr);
        Assert.True(G.CoreYamlValidator.Validate(guarded.Yaml, cfg.ApiPort, ValidSecret, out string? guardErr), guardErr);

        Assert.DoesNotContain("77.88.8.8", guarded.Yaml, StringComparison.Ordinal);

        YamlStream stream = new();
        stream.Load(new StringReader(guarded.Yaml));
        YamlMappingNode dns = (YamlMappingNode)stream.Documents[0].RootNode["dns"];
        List<string> directNs = [.. ((YamlSequenceNode)dns["direct-nameserver"]).Children.Select(c => c.ToString())];
        List<string> defaultNs = [.. ((YamlSequenceNode)dns["nameserver"]).Children.Select(c => c.ToString())];
        YamlMappingNode policy = (YamlMappingNode)dns["nameserver-policy"];
        List<string> directTunnelNs = [.. ((YamlSequenceNode)policy["+.direct.example.invalid"]).Children.Select(c => c.ToString())];

        string[] expectedGuardDirectDns =
        [
            "https://1.1.1.1/dns-query#DIRECT",
            "https://8.8.8.8/dns-query#DIRECT"
        ];
        Assert.Equal(expectedGuardDirectDns, directNs);
        Assert.Equal(expectedGuardDirectDns, defaultNs);
        Assert.Equal(expectedGuardDirectDns, directTunnelNs);

        string workDir = Path.Combine(_root, "direct-dns");
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), guarded.Yaml, workDir);
    }

    [Fact]
    public async Task SingleInstanceChannel_EnforcesCurrentUserAclAndVerifiesPipeOwner()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string testPipe = $"CarbonVPN.Test.Instance.{Guid.NewGuid():N}";
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        SecurityIdentifier currentUserSid = Assert.IsType<SecurityIdentifier>(identity.User);

        using (NamedPipeServerStream serverPipe = SingleInstanceChannel.CreateServerPipe(testPipe))
        {
            PipeSecurity sec = serverPipe.GetAccessControl();
            SecurityIdentifier? owner = sec.GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            Assert.Equal(currentUserSid, owner);
            Assert.True(sec.AreAccessRulesProtected);

            List<PipeAccessRule> rules = [.. sec.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
                .Cast<PipeAccessRule>()];
            Assert.Contains(rules, r =>
                r.AccessControlType == AccessControlType.Deny &&
                r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.NetworkSid, null)));
            Assert.Contains(rules, r =>
                r.AccessControlType == AccessControlType.Deny &&
                r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.AnonymousSid, null)));
            Assert.Single(rules, r => r.AccessControlType == AccessControlType.Allow);
            Assert.Contains(rules, r =>
                r.AccessControlType == AccessControlType.Allow &&
                r.IdentityReference.Equals(currentUserSid));
        }

        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(10));
        List<SingleInstanceMessage> received = [];
        TaskCompletionSource<SingleInstanceMessage> accepted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        Task serverTask = SingleInstanceChannel.StartServerAsync(msg =>
        {
            lock (received) received.Add(msg);
            accepted.TrySetResult(msg);
        }, cts.Token, testPipe);

        await Task.Delay(80);

        // Simulated owner mismatch must abort before transmitting the payload.
        bool rejected = SingleInstanceChannel.TrySend(
            new SingleInstanceMessage("deepLink", "clash://install-config?url=https%3A%2F%2Fsecret.example.invalid"),
            TimeSpan.FromSeconds(2),
            testPipe,
            verifyServerOwner: pipe => SingleInstanceChannel.VerifyCurrentUserPipeOwner(
                pipe,
                new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.False(rejected);
        await Task.Delay(120);
        lock (received) Assert.Empty(received);

        // Matching current-user owner succeeds with Anonymous impersonation level.
        bool sent = SingleInstanceChannel.TrySend(
            new SingleInstanceMessage("activate"),
            TimeSpan.FromSeconds(2),
            testPipe);
        Assert.True(sent);

        SingleInstanceMessage delivered = await accepted.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.Equal("activate", delivered.Action);

        cts.Cancel();
        await serverTask;
    }

    [Fact]
    public async Task ValidateWithMihomoAsync_LargeValidAndInvalidConfigs_DoNotDeadlock()
    {
        List<ServerNode> manyNodes = [];
        for (int i = 0; i < 650; i++)
        {
            manyNodes.Add(new ServerNode
            {
                Name = $"DE-Large-Node-{i:D4}",
                Protocol = "vless",
                Server = "198.51.100.10",
                Port = 443,
                CountryCode = "DE",
                RawProxy = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = $"DE-Large-Node-{i:D4}",
                    ["type"] = "vless",
                    ["server"] = "198.51.100.10",
                    ["port"] = 443,
                    ["uuid"] = $"00000000-0000-0000-0000-{i:D12}",
                    ["udp"] = true
                }
            });
        }

        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainCountryCode = "DE",
            ApiPort = 28756,
            MixedPort = 28757,
            ApiSecret = ValidSecret
        };

        GeneratedMihomoConfig largeValid = MihomoConfigGenerator.Generate(cfg, manyNodes, enableTun: false);
        Assert.True(largeValid.Yaml.Length > 128 * 1024, $"Expected >128KB YAML, got {largeValid.Yaml.Length}");

        string workDir = Path.Combine(_root, "large-validate");
        using CancellationTokenSource timeout = new(TimeSpan.FromSeconds(15));
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), largeValid.Yaml, workDir, timeout.Token);

        // Large invalid YAML (>128KB with syntax error near the top) must report mihomo error cleanly without deadlock or IOException.
        string largeInvalid = "proxies: [unclosed\n" + largeValid.Yaml;
        InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), largeInvalid, workDir, timeout.Token));
        Assert.Contains("Mihomo config validation failed", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void SubscriptionService_MalformedPercentEncodingInUri_DoesNotAbortSubscriptionParsing()
    {
        const string subscription = """
            vless://bad%ZZuuid@198.51.100.1:443#BrokenVless
            trojan://pass%2Gword@198.51.100.2:443#BrokenTrojan
            hysteria2://hy%1password@198.51.100.3:443#BrokenHy2
            tuic://uuid%ZZ:pass%9@198.51.100.4:443#BrokenTuic
            vless://00000000-0000-0000-0000-000000000099@198.51.100.99:443#ValidNode
            """;

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(subscription);

        Assert.Contains(nodes, n => n.Name == "ValidNode" && n.Server == "198.51.100.99");
        Assert.Equal(5, nodes.Count);
        Assert.Equal("bad%ZZuuid", nodes.Single(n => n.Name == "BrokenVless").RawProxy["uuid"]);
        Assert.Equal("pass%2Gword", nodes.Single(n => n.Name == "BrokenTrojan").RawProxy["password"]);
        Assert.Equal("hy%1password", nodes.Single(n => n.Name == "BrokenHy2").RawProxy["password"]);
        Assert.Equal("uuid%ZZ", nodes.Single(n => n.Name == "BrokenTuic").RawProxy["uuid"]);
        Assert.Equal("pass%9", nodes.Single(n => n.Name == "BrokenTuic").RawProxy["password"]);
    }
}
