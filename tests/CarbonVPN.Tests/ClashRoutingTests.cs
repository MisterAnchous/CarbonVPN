extern alias guard;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[CollectionDefinition("ClashLoopback", DisableParallelization = true)]
public sealed class ClashLoopbackCollection { }

[Collection("ClashLoopback")]
public sealed class ClashRoutingTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-Clash-").FullName;
    public void Dispose() => Directory.Delete(_root, recursive: true);

    private const string Profile = """
        proxies:
          - {name: 001, type: http, server: 127.0.0.2, port: 18080}
          - {name: Berlin, type: http, server: 127.0.0.3, port: 18081, dialer-proxy: MAIN-VPN}
          - {name: Last, type: http, server: 127.0.0.4, port: 18082, dialer-proxy: Berlin}
        proxy-groups:
          - {name: MAIN-VPN, type: select, proxies: [Hop]}
          - {name: Hop, type: select, proxies: [001]}
          - {name: Optional, type: fallback, proxies: [Last, Berlin], url: 'http://forbidden.invalid', interval: 1}
          - {name: Other, type: url-test, proxies: [Optional], filter: '('}
          - {name: Balance, type: load-balance, proxies: [Last, Berlin]}
          - {name: DirectGroup, type: select, proxies: [DIRECT, Last]}
          - {name: Nested, type: select, proxies: [DirectGroup]}
        rules:
          - DOMAIN,private.invalid,Optional
          - DOMAIN-SUFFIX,protected.invalid,DIRECT
          - PROCESS-NAME,game.exe,Nested
          - DOMAIN-KEYWORD,example,Berlin
          - IP-CIDR,192.0.2.0/24,Other
          - IP-CIDR6,2001:db8::/32,REJECT,no-resolve
          - DOMAIN,blocked.invalid,REJECT
        """;

    private static CatalogEntry Entry(string body)
    {
        var nodes = SubscriptionService.ParseSubscriptionYaml(body).Nodes;
        return SubscriptionCatalog.Create(new(), new("", body), nodes, new());
    }

    private static AppConfig Config(CatalogEntry entry) => new()
    {
        ApiSecret = Guid.NewGuid().ToString("N"),
        ProviderRuleApprovals = entry.Nodes[0].Routing?.Offer is { } offer ? [offer.Fingerprint] : [],
        MainSelectionMode = "PinnedServer", MainPinnedServer = entry.Nodes[1].Name
    };

    [Fact]
    public async Task ConsentBindsTheActualExitAndGuardRejectsAnIndirectDirectHop()
    {
        string profile = Profile.Replace("proxies: [001]", "proxies: [DIRECT, 001]");
        var entry = Entry(profile);
        var cfg = Config(entry);
        cfg.ProviderRulesEnabled = true;
        Assert.Contains("DOMAIN,private.invalid,", await Validate(cfg, entry.Nodes));
        cfg.GuardEnabled = true;
        string guarded = await Validate(cfg, entry.Nodes);
        Assert.DoesNotContain("DOMAIN,private.invalid,", guarded);
        var yaml = new YamlDotNet.RepresentationModel.YamlStream();
        yaml.Load(new StringReader(guarded));
        var groups = (YamlDotNet.RepresentationModel.YamlSequenceNode)yaml.Documents[0].RootNode["proxy-groups"];
        var required = groups.Children.Where(gr => gr["name"].ToString().StartsWith("cvpn-group-", StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(required);
        // A group with a discarded DIRECT member must never justify opening
        // the chained exit itself as an allowed network endpoint under Guard.
        Assert.False(entry.Nodes[1].Routing!.CanStartAt(entry.Nodes[1], entry.Nodes[1]));
        Assert.True(entry.Nodes[1].Routing!.CanStartAt(entry.Nodes[1], entry.Nodes[0]));
        Assert.All(required, gr => Assert.DoesNotContain("DIRECT",
            ((YamlDotNet.RepresentationModel.YamlSequenceNode)gr["proxies"]).Children.Select(item => item.ToString())));
        cfg.GuardEnabled = false;
        string fresh = profile.Replace("18080", "18099");
        var replacement = SubscriptionCatalog.Create(entry.Profile, new("", fresh),
            SubscriptionService.ParseSubscriptionYaml(fresh).Nodes, new());
        Assert.False(replacement.Nodes[0].Routing!.Approved(cfg));
        Assert.DoesNotContain("DOMAIN,private.invalid,", await Validate(cfg, replacement.Nodes));
        cfg.ProviderRuleApprovals = null;
        Assert.DoesNotContain("DOMAIN,private.invalid,", await Validate(cfg, entry.Nodes));
    }

    [Fact]
    public async Task GuardCannotUseAnExplicitDirectDialerOrChangeTheStoredProfile()
    {
        var entry = Entry(Profile.Replace("dialer-proxy: MAIN-VPN", "dialer-proxy: DIRECT"));
        var cfg = Config(entry);
        cfg.ProviderRulesEnabled = true;
        Assert.Contains("dialer-proxy: DIRECT", await Validate(cfg, entry.Nodes));
        cfg.GuardEnabled = true;
        string guarded = await Validate(cfg, entry.Nodes);
        Assert.DoesNotContain("dialer-proxy: DIRECT", guarded);
        Assert.Contains("dialer-proxy: REJECT", guarded);
        Assert.DoesNotContain("DOMAIN,private.invalid,", guarded);
        Assert.False(entry.Nodes[1].Routing!.CanStartAt(entry.Nodes[1], entry.Nodes[1]));
        cfg.GuardEnabled = false;
        Assert.Contains("dialer-proxy: DIRECT", await Validate(cfg, entry.Nodes));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ChromeQuicAndTcpHonorTheSameAdAndProviderBlocks(bool ad)
    {
        var entry = Entry(ad ? Profile : Profile.Replace("blocked.invalid", "gemini.google.com"));
        var cfg = Config(entry);
        cfg.ChromeCompatibilityEnabled = false;
        cfg.ProviderRulesEnabled = true;
        cfg.AdBlockEnabled = ad;
        cfg.SmartLists.AdBlock = new(["gemini.google.com"], DateTimeOffset.UtcNow);
        cfg.Google = new();
        cfg.GeminiCalibrationEnabled = true;
        var plan = MihomoConfigGenerator.Generate(cfg, entry.Nodes, false).Plan;
        var analyzer = new RouteAnalyzer(plan);
        foreach (var network in new[] { "tcp", "udp" })
            Assert.Equal("REJECT", analyzer.Predict(new("chrome.exe", Host: "gemini.google.com",
                Network: network, DestinationPort: "443")).Target);
        Assert.False(plan.DnsPolicy.ContainsKey("gemini.google.com"));
        await Validate(cfg, entry.Nodes);
    }

    [Fact]
    public async Task GuardBootstrapAndPresetNeverIntroduceAnUnprotectedRoute()
    {
        var entry = Entry(Profile);
        var cfg = Config(entry);
        cfg.GuardEnabled = cfg.FaceitMoscowWhitelistEnabled = true;
        cfg.FaceitMoscowServer = "DIRECT";
        var plan = MihomoConfigGenerator.Generate(cfg, entry.Nodes, false).Plan;
        Assert.Contains(plan.Rules, r => r.Source == RouteSource.Faceit);
        Assert.DoesNotContain(plan.Rules, r => r.Source == RouteSource.Faceit && r.Target == "DIRECT");
        Assert.Equal("REJECT", new RouteAnalyzer(plan).Predict(new(Host: "2001:db8::1")).Target);
        string yaml = await Validate(cfg, entry.Nodes);
        var parsed = new YamlDotNet.RepresentationModel.YamlStream();
        parsed.Load(new StringReader(yaml));
        var bootstrap = (YamlDotNet.RepresentationModel.YamlSequenceNode)parsed.Documents[0].RootNode["dns"]["default-nameserver"];
        Assert.NotEmpty(bootstrap.Children);
        Assert.All(bootstrap.Children, n => Assert.StartsWith("https://", n.ToString()));
        cfg.MainVpnEnabled = cfg.GuardEnabled = cfg.FaceitMoscowWhitelistEnabled = false;
        cfg.Tunnels = [new() { Id = "missing", Domains = ["blocked.invalid"], AlwaysOn = true, KillSwitch = true,
            RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "gone" },
            new() { Id = "app", Processes = ["demo.exe"], AlwaysOn = true, KillSwitch = true,
            RouteMode = TunnelRouteMode.PinnedServer, TargetKey = entry.Nodes[0].Name }];
        yaml = await Validate(cfg, entry.Nodes);
        Assert.Contains("rcode://refused", yaml);
        Assert.Contains("enhanced-mode: fake-ip", yaml);
        foreach (string ip in new[] { "10.0.0.1", "192.168.10.1", "172.20.1.1", "100.64.1.1", "fd00::2" })
            Assert.False(DnsSettings.TryNormalizeCustomServer(ip, out _, out _));
    }

    [Fact]
    public async Task NumericIpv6PolicyClosesLoopbackTcpAndUdpOnReloadAndMatchesTheAnalyzer()
    {
        // IPv6 is only the destination in the SOCKS header. All traffic stays on IPv4 loopback.
        using var exit = new LoopbackExit.TaggedFakeSocks5Proxy("V6");
        exit.Start();
        var entry = Entry($"proxies:\n  - {{name: Berlin, type: socks5, server: 127.0.0.2, port: {exit.Port}, udp: true}}");
        var node = Assert.Single(entry.Nodes);
        var cfg = new AppConfig
        {
            ApiPort = FreePort(), MixedPort = FreePort(), ApiSecret = Guid.NewGuid().ToString("N"),
            MainSelectionMode = "PinnedServer", MainPinnedServer = node.Name, MainVpnEnabled = true, AutoPingEnabled = false
        };
        const string address = "2001:db8::1";
        string Generate(bool enabled)
        {
            cfg.Ipv6Enabled = enabled;
            var generated = MihomoConfigGenerator.Generate(cfg, entry.Nodes, enableTun: false,
                overrideMixedPort: cfg.MixedPort, overrideApiPort: cfg.ApiPort, overrideProbePorts: []);
            var analyzer = new RouteAnalyzer(generated.Plan);
            foreach (var protocol in new[] { "tcp", "udp" })
            {
                string Target(string ip) => analyzer.Predict(new(DestinationIp: ip, Network: protocol, DestinationPort: "8080")).Target;
                Assert.Equal(enabled ? "DIRECT" : "REJECT", Target("::1"));
                Assert.Equal(enabled ? node.Name : "REJECT", Target(address));
                Assert.Equal("DIRECT", Target("127.0.0.1"));
            }
            Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out var error), error);
            return generated.Yaml;
        }
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = limit.Token;
        using var core = new MihomoProcessSupervisor();
        await core.StartAsync(Generate(true), _root, TestPaths.ResolveMihomoExe(), cfg.ApiPort, cfg.ApiSecret, ct);
        using var packets = new LoopbackExit.TaggedUdp();
        await packets.OpenAsync(cfg.MixedPort, ct);
        using var initial = await LoopbackExit.OpenHttpConnectTunnelAsync(cfg.MixedPort, $"[{address}]", 8080);
        Assert.Equal("V6:PING", await LoopbackExit.TaggedEchoAsync(initial));
        Assert.Equal("V6", await packets.EchoAsync(IPAddress.Parse(address), ct));
        Assert.Equal(1, exit.Datagrams);

        await core.HotReloadAsync(Generate(false), ct);
        await LoopbackExit.AssertClientClosedAsync(initial);
        using var refused = await LoopbackExit.OpenHttpConnectTunnelAsync(cfg.MixedPort, $"[{address}]", 8080);
        await LoopbackExit.AssertClientClosedAsync(refused);
        using (var silence = new CancellationTokenSource(TimeSpan.FromMilliseconds(400)))
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => packets.EchoAsync(IPAddress.Parse(address), silence.Token));
        Assert.Equal(1, exit.Datagrams);
        Assert.Equal("V6", await packets.EchoAsync((byte)1, ct));

        await core.HotReloadAsync(Generate(true), ct);
        Assert.Equal("V6", await packets.EchoAsync(IPAddress.Parse(address), ct));
        Assert.Equal(3, exit.Datagrams);
        await core.StopAsync();
    }

    private async Task<string> Validate(AppConfig cfg, List<ServerNode> nodes, bool tun = false)
    {
        var yaml = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: tun).Yaml;
        Assert.True(CoreYamlValidator.Validate(yaml, cfg.ApiPort, cfg.ApiSecret, out var error), error);
        Assert.True(guard::CarbonVPN.Protection.CoreYamlValidator.Validate(yaml, cfg.ApiPort, cfg.ApiSecret, out error), error);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), yaml, _root);
        return yaml;
    }

    [Fact]
    public async Task RequiredGroupsOnlyByDefault_AndReferencesAreLocalAcrossIdenticalProfiles()
    {
        var a = Entry(Profile);
        var b = Entry(Convert.ToBase64String(Encoding.UTF8.GetBytes(Profile)));
        List<ServerNode> nodes = [.. a.Nodes, .. b.Nodes];
        var cfg = Config(a);
        Assert.False(cfg.ProviderRulesEnabled);
        string yaml = await Validate(cfg, nodes);
        Assert.DoesNotContain("private.invalid", yaml);
        Assert.Equal(4, yaml.Split("name: cvpn-group-").Length - 1);
        cfg.ProviderRulesEnabled = true;
        cfg.ProviderRuleApprovals = [.. new[] { a, b }.Select(e => e.Nodes[0].Routing!.Offer!.Fingerprint)];
        string enabled = await Validate(cfg, nodes, tun: true);
        Assert.DoesNotContain("forbidden.invalid", enabled);
        foreach (var e in new[] { a, b })
        {
            string Group(string name) => SubscriptionCatalog.Key("group-" + e.Profile.Id, name);
            Assert.Equal(Group("MAIN-VPN"), e.Nodes[1].RawProxy["dialer-proxy"]);
            Assert.Equal(e.Nodes[1].Name, e.Nodes[2].RawProxy["dialer-proxy"]);
            Assert.Contains("name: " + Group("Hop"), yaml);
            Assert.DoesNotContain(Group("Optional"), yaml);
            Assert.Contains("DOMAIN,private.invalid," + Group("Optional"), enabled);
            Assert.Contains("DOMAIN-KEYWORD,example," + e.Nodes[1].Name, enabled);
            Assert.Contains($"IP-CIDR,192.0.2.0/24,{Group("Other")},no-resolve", enabled);
        }
        Assert.Contains("IP-CIDR6,2001:db8::/32,REJECT,no-resolve", enabled);
        cfg.ProviderRulesEnabled = false;
        Assert.Equal(yaml, await Validate(cfg, nodes));
    }

    [Fact]
    public async Task ProviderRulesAreBelowAllProtectionsAndCannotOverrideRejectOrVpnOff()
    {
        var entry = Entry(Profile);
        var cfg = Config(entry);
        cfg.ProviderRulesEnabled = cfg.FaceitMoscowWhitelistEnabled = cfg.GeminiCalibrationEnabled = true;
        cfg.Tunnels = [new() { Id = "game", Name = "Game", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "missing", KillSwitch = true, Domains = ["protected.invalid"], Processes = ["game.exe"] }];
        string yaml = await Validate(cfg, entry.Nodes);
        int start = yaml.IndexOf("DOMAIN,private.invalid,", StringComparison.Ordinal);
        foreach (string prior in new[] { "DOMAIN-SUFFIX,faceit.com,", "DOMAIN-SUFFIX,gemini.google.com,",
            "PROCESS-NAME,game.exe,TUNNEL_game", "DOMAIN-SUFFIX,protected.invalid,TUNNEL_game",
            "192.168.0.0/16,DIRECT", "chrome.exe)),CHROME-UDP-443" })
            Assert.InRange(yaml.IndexOf(prior, StringComparison.Ordinal), 0, start - 1);
        Assert.DoesNotContain("PROCESS-NAME,game.exe,REJECT", yaml);
        Assert.DoesNotContain("DOMAIN-SUFFIX,protected.invalid,REJECT", yaml);
        Assert.Contains("DOMAIN-SUFFIX,protected.invalid,DIRECT", yaml);
        Assert.Equal(2, yaml.Split("MATCH,").Length);
        Assert.EndsWith("MATCH,MAIN-VPN", yaml.TrimEnd());
        cfg.GuardEnabled = true;
        yaml = await Validate(cfg, entry.Nodes);
        Assert.DoesNotContain("DOMAIN-SUFFIX,protected.invalid,DIRECT", yaml);
        Assert.DoesNotContain("PROCESS-NAME,game.exe,cvpn-group-", yaml);
        Assert.Contains("DOMAIN,private.invalid,", yaml);
        cfg.MainVpnEnabled = false;
        Assert.DoesNotContain("private.invalid", await Validate(cfg, entry.Nodes));
        cfg.MainVpnEnabled = true;
        cfg.MainPinnedServer = "cvpn-missing";
        Assert.DoesNotContain("private.invalid", await Validate(cfg, entry.Nodes));
    }

    [Fact]
    public async Task BrokenMixedCyclesAndForeignReferencesNeverBecomeUnchainedNodes()
    {
        var foreign = Entry(Profile);
        var bad = Entry($$"""
            proxies:
              - {name: Good, type: http, server: 127.0.0.5, port: 9999}
              - {name: Foreign, type: http, server: 127.0.0.5, port: 9999, dialer-proxy: {{foreign.Nodes[1].Name}}}
              - {name: Missing, type: http, server: 127.0.0.5, port: 9999, dialer-proxy: MAIN-VPN}
              - {name: Indirect, type: http, server: 127.0.0.5, port: 9999, dialer-proxy: Missing}
              - {name: Loop, type: http, server: 127.0.0.5, port: 9999, dialer-proxy: Mixed}
              - {name: Self, type: http, server: 127.0.0.5, port: 9999, dialer-proxy: Self}
              - {name: Invalid, type: http, server: 127.0.0.5, port: 9999, dialer-proxy: [Good]}
            proxy-groups:
              - {name: Mixed, type: select, proxies: [Good, Loop]}
              - {name: A, type: select, proxies: [B]}
              - {name: B, type: select, proxies: [A]}
              - {name: Empty, type: select, proxies: []}
              - {name: Broken, type: select, proxies: [Missing, DIRECT]}
              - {name: Legacy, type: relay, proxies: [Good]}
              - {name: Dynamic, type: select, proxies: [DIRECT], include-all: true}
              - {name: Remote, type: fallback, proxies: [DIRECT], use: [external]}
              - {name: Duplicate, type: select, proxies: [Good]}
              - {name: Duplicate, type: select, proxies: [DIRECT]}
            rules:
              - DOMAIN,discard.invalid,Mixed
              - DOMAIN,discard.invalid,A
              - DOMAIN,discard.invalid,Empty
              - DOMAIN,discard.invalid,Broken
              - DOMAIN,discard.invalid,Legacy
              - DOMAIN,discard.invalid,Dynamic
              - DOMAIN,discard.invalid,Remote
              - DOMAIN,discard.invalid,Duplicate
              - DOMAIN,discard.invalid,{{foreign.Nodes[1].Name}}
              - DOMAIN,discard.invalid,MAIN-VPN
            """);
        Assert.Equal("Good", Assert.Single(bad.Nodes).DisplayName);
        var cfg = Config(foreign);
        cfg.ProviderRulesEnabled = true;
        string yaml = await Validate(cfg, [.. foreign.Nodes, .. bad.Nodes]);
        Assert.DoesNotContain("discard.invalid", yaml);
        Assert.DoesNotContain("cvpn-group-" + bad.Profile.Id, yaml);
    }

    [Fact]
    public async Task UnmanagedYamlHandlesAliasesAndRejectsExcessiveDepthWithoutLosingOtherNodes()
    {
        string deep = string.Join("\n", Enumerable.Range(1, 24).Select(i =>
            $"  - {{name: g{i}, type: select, proxies: [{(i == 1 ? "Good" : $"g{i-1}")}]}}"));
        string body = $$"""
            proxies:
              - {name: Good, type: http, server: 127.0.0.5, port: 9000}
              - {name: Exit, type: http, server: 127.0.0.6, port: 9001, dialer-proxy: g24}
              - {name: Via, type: http, server: 127.0.0.6, port: 9002, dialer-proxy: Alias}
            members: &members [Good]
            proxy-groups:
            {{deep}}
              - {name: Alias, type: select, proxies: *members}
            rules:
              - DOMAIN,keep.invalid,Via
              - DOMAIN,discard.invalid,Exit
            """;
        var parsed = SubscriptionService.ParseSubscriptionYaml(body);
        Assert.Equal(["Good", "Via"], parsed.Nodes.Select(n => n.Name));
        var cfg = new AppConfig { ApiSecret = Guid.NewGuid().ToString("N"), ProviderRulesEnabled = true,
            ProviderRuleApprovals = [parsed.Nodes[0].Routing!.Offer!.Fingerprint],
            MainSelectionMode = "PinnedServer", MainPinnedServer = "Via" };
        string yaml = await Validate(cfg, parsed.Nodes);
        Assert.Contains("DOMAIN,keep.invalid,Via", yaml);
        Assert.DoesNotContain("discard.invalid", yaml);
    }

    [Fact]
    public async Task UntrustedSectionsAndMalformedRulesCannotReachTheService()
    {
        var e = Entry(Profile + "\n" + """
              - MATCH,DIRECT
              - FINAL,REJECT
              - GEOIP,discard,DIRECT
              - GEOSITE,discard,REJECT
              - RULE-SET,discard,DIRECT
              - AND,((NETWORK,TCP)),DIRECT
              - DOMAIN-REGEX,(,REJECT
              - DOMAIN,discard.invalid,PROBE-SELECT
              - DOMAIN,discard.invalid,TUNNEL_game
              - DOMAIN,discard.invalid,DIRECT,extra
              - DOMAIN,discard.invalid,PASS
              - DOMAIN,discard.invalid,GLOBAL
              - DOMAIN,*,DIRECT
              - DOMAIN-SUFFIX,.,DIRECT
              - DOMAIN,-edge.example.com,DIRECT
              - DOMAIN-SUFFIX,edge-.example.com,REJECT
              - PROCESS-NAME,.helper.exe,DIRECT
              - IP-CIDR6,::ffff:192.0.2.1/128,DIRECT
              - IP-CIDR,0.0.0.0/0,DIRECT
              - IP-CIDR,192.0.2.0/33,DIRECT
              - IP-CIDR6,192.0.2.0/24,DIRECT
              - IP-CIDR,192.0.2.0/24,DIRECT,src
              - "DOMAIN,discard.invalid,DIRECT\nallow-lan: true"
              - {type: discard}
            allow-lan: true
            external-controller: 0.0.0.0:1234
            script: discard
            rule-providers: {discard: {url: 'http://discard.invalid'}}
            dns: {nameserver: [discard]}
            listeners: [{type: discard}]
            """);
        var cfg = Config(e);
        cfg.ProviderRulesEnabled = true;
        // Keep the same stable namespace for a byte-for-byte comparison.
        var clean = SubscriptionCatalog.Create(e.Profile, new("", Profile), SubscriptionService.ParseSubscriptionYaml(Profile).Nodes, new());
        Assert.Equal(await Validate(cfg, clean.Nodes), await Validate(cfg, e.Nodes));
    }

    [Fact]
    public async Task LargeCombinedRuleSetsFallBackToRequiredGroupsWithinServiceBudget()
    {
        string body = Profile + string.Concat(Enumerable.Repeat(
            "\n  - DOMAIN-KEYWORD," + new string('a', 240) + ",Berlin", 10_000));
        var a = Entry(body);
        var b = Entry(body);
        var c = Entry(body);
        var cfg = Config(a);
        cfg.ProviderRulesEnabled = true;
        cfg.ProviderRuleApprovals = [.. new[] { a, b, c }.Select(e => e.Nodes[0].Routing!.Offer!.Fingerprint)];
        cfg.AdBlockEnabled = true;
        cfg.SmartLists.AdBlock = new(["+.ads.example.org"], DateTimeOffset.UtcNow);
        var result = MihomoConfigGenerator.Generate(cfg, [.. a.Nodes, .. b.Nodes, .. c.Nodes], enableTun: false);
        Assert.Contains("RULE-SET,carbon-ads,REJECT", result.Yaml);
        Assert.Contains(AppLocalization.T("mihomo.warn.providerRulesSizeLimit", cfg.Language), result.Warnings);
        Assert.DoesNotContain("private.invalid", result.Yaml);
        Assert.Contains("name: " + a.Nodes[1].RawProxy["dialer-proxy"], result.Yaml);
        Assert.True(CoreYamlValidator.Validate(result.Yaml, cfg.ApiPort, cfg.ApiSecret, out var error), error);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), result.Yaml, _root);
    }

    [Fact]
    public async Task GuardOnlyOpensTheCataloguedFirstHopAndProvesTheExit()
    {
        var entry = Entry(Profile.Replace("127.0.0.2", "hop.invalid"));
        var first = entry.Nodes[0];
        var exit = entry.Nodes[1];
        bool switchMidProbe = false;
        var calls = new List<GuardRequest>();
        string endpoint = first.Name;
        var monitor = new GuardMonitor(51, entry.Nodes.ToDictionary(n => n.Name),
            (resolve, _) => Task.FromResult(new MihomoApiClient.MainRoute(exit.Name,
                resolve ? ["192.0.2.9"] : [], endpoint)),
            (id, _) =>
            {
                Assert.Equal(exit.Name, id);
                if (switchMidProbe) endpoint = "DIRECT";
                return Task.FromResult(true);
            },
            (request, _) => { Assert.True(request.Valid); calls.Add(request); return Task.FromResult(41L); });
        Assert.True(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Resolve, GuardMode.Probe, GuardMode.Connected], calls.Select(c => c.Mode));
        Assert.Equal(first.Port, calls[1].Port);
        Assert.Equal("192.0.2.9", Assert.Single(calls[1].Addresses).ToString());
        calls.Clear();
        switchMidProbe = true;
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal([GuardMode.Validate, GuardMode.Lock], calls.Select(c => c.Mode));
        calls.Clear();
        endpoint = entry.Nodes[2].Name; // Same provider, but not a possible first hop.
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal(GuardMode.Lock, Assert.Single(calls).Mode);
    }

    [Fact]
    public void AnalyzerHonorsSmartDomainSemanticsAndGuardProviderFiltering()
    {
        var entry = Entry(Profile);
        var cfg = Config(entry);
        cfg.AdBlockEnabled = cfg.RuDirectEnabled = cfg.ProviderRulesEnabled = true;
        cfg.SmartLists.RuDirect = new(["+.ru"], DateTimeOffset.UtcNow);
        cfg.SmartLists.AdBlock = new(["+.ads.ru", "only.invalid"], DateTimeOffset.UtcNow);
        RouteAnalyzer Build() => new(MihomoConfigGenerator.Generate(cfg, entry.Nodes, false).Plan);
        var normal = Build();
        Assert.Equal("REJECT", normal.Predict(new(Host: "sub.ads.ru")).Target);
        Assert.Equal("Smart", normal.Predict(new(Host: "only.invalid")).Source);
        Assert.Equal("Default", normal.Predict(new(Host: "other.only.invalid")).Source);
        Assert.Equal("DIRECT", normal.Predict(new(Host: "site.ru")).Target);
        Assert.Equal("Subscription", normal.Predict(new(Host: "protected.invalid")).Source);
        Assert.Equal("Subscription", normal.Predict(new(Host: "some-example.net")).Source);
        cfg.GuardEnabled = true;
        var guarded = Build();
        Assert.Equal("Default", guarded.Predict(new(Host: "site.ru")).Source);
        Assert.Equal("Default", guarded.Predict(new(Host: "protected.invalid")).Source);
        Assert.Equal("Default", guarded.Predict(new("game.exe", Host: "test.invalid")).Source);
        Assert.Equal("REJECT", guarded.Predict(new(Host: "blocked.invalid")).Target);
    }

    [Fact]
    public async Task ExplicitRulesAndBlocksPrecedeRegionalDirectAndGuardRemovesIt()
    {
        var entry = Entry(Profile);
        var cfg = Config(entry);
        cfg.AdBlockEnabled = cfg.RuDirectEnabled = true;
        Assert.DoesNotContain("RULE-SET", await Validate(cfg, entry.Nodes));
        cfg.SmartLists.RuDirect = new(["+.ru", "+.xn--p1ai"], DateTimeOffset.UtcNow);
        cfg.SmartLists.AdBlock = new(["+.ads.ru", "ad.example.net"], DateTimeOffset.UtcNow);
        cfg.ProviderRulesEnabled = cfg.FaceitMoscowWhitelistEnabled = cfg.GeminiCalibrationEnabled = true;
        cfg.Tunnels = [new() { Id = "game", Name = "Game", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "missing", KillSwitch = true, Domains = ["ads.ru"], Processes = ["game.exe"] }];
        string yaml = await Validate(cfg, entry.Nodes, tun: true);
        int ads = yaml.IndexOf("RULE-SET,carbon-ads,REJECT", StringComparison.Ordinal);
        int ru = yaml.IndexOf("RULE-SET,carbon-ru,DIRECT", StringComparison.Ordinal);
        foreach (string prior in new[] { "DOMAIN-SUFFIX,faceit.com,", "DOMAIN-SUFFIX,gemini.google.com,",
            "PROCESS-NAME,game.exe,TUNNEL_game", "DOMAIN-SUFFIX,ads.ru,TUNNEL_game",
            "192.168.0.0/16,DIRECT", "chrome.exe)),CHROME-UDP-443" })
            Assert.InRange(yaml.IndexOf(prior, StringComparison.Ordinal), 0, ads - 1);
        Assert.DoesNotContain("PROCESS-NAME,game.exe,REJECT", yaml);
        Assert.DoesNotContain("DOMAIN-SUFFIX,ads.ru,REJECT", yaml);
        int provider = yaml.IndexOf("DOMAIN,private.invalid,", StringComparison.Ordinal);
        Assert.True(ads < provider && provider < ru);
        var conflict = Entry(Profile.Replace("blocked.invalid", "blocked.ru"));
        var conflicting = Config(conflict);
        conflicting.RuDirectEnabled = conflicting.ProviderRulesEnabled = true;
        conflicting.SmartLists.RuDirect = cfg.SmartLists.RuDirect;
        var analyzer = new RouteAnalyzer(MihomoConfigGenerator.Generate(conflicting, conflict.Nodes, false).Plan);
        Assert.Equal("REJECT", analyzer.Predict(new(Host: "blocked.ru")).Target);
        Assert.Equal("DIRECT", analyzer.Predict(new(Host: "ordinary.ru")).Target);
        Assert.EndsWith("MATCH,MAIN-VPN", yaml.TrimEnd());
        foreach (var bad in new[] { "type: file", "type: http", "path: bad", "url: https://example.invalid", "type: inline\n    path: bad" })
        {
            string injected = yaml.Replace("type: inline", bad);
            Assert.False(CoreYamlValidator.Validate(injected, cfg.ApiPort, cfg.ApiSecret, out _));
            Assert.False(guard::CarbonVPN.Protection.CoreYamlValidator.Validate(injected, cfg.ApiPort, cfg.ApiSecret, out _));
        }
        cfg.GuardEnabled = true;
        string guarded = await Validate(cfg, entry.Nodes);
        Assert.DoesNotContain("carbon-ru", guarded);
        Assert.Contains("RULE-SET,carbon-ads,REJECT", guarded);
        cfg.GuardEnabled = false;
        cfg.MainVpnEnabled = false;
        Assert.DoesNotContain("rule-providers", await Validate(cfg, entry.Nodes));
        cfg.MainVpnEnabled = true;
        cfg.MainPinnedServer = "cvpn-missing";
        Assert.DoesNotContain("RULE-SET", await Validate(cfg, entry.Nodes));
    }

    [Fact]
    public async Task SpeedLimitsPersistAndChangeWithoutRestartingCore()
    {
        var entry = new SubscriptionCatalog(_root).Stage(Entry(Profile));
        var cfg = Config(entry);
        cfg.AutoPingEnabled = false;
        cfg.Profiles = [entry.Profile];
        var store = new ConfigStore(_root);
        store.Save(cfg);
        string runtime = Path.GetDirectoryName(TestPaths.ResolveMihomoExe())!;
        using (var first = new VpnController(_root, runtime) { IsSelfTestMode = true })
        {
            await first.InitializeAsync();
            Assert.Empty(first.GetSnapshot().SpeedLimits);
            await first.SetSpeedLimitAsync("chrome.exe", 60, 0);
            await Assert.ThrowsAsync<ArgumentException>(() => first.SetSpeedLimitAsync("chrome.exe", -1, 0));
            await Assert.ThrowsAsync<ArgumentException>(() => first.SetSpeedLimitAsync("chrome.exe", 0, 10001));
            await Assert.ThrowsAsync<ArgumentException>(() => first.SetSpeedLimitAsync("dir/app.exe", 60, 0));
        }

        using var app = new VpnController(_root, runtime) { IsSelfTestMode = true };
        await app.InitializeAsync();
        var state = await app.StartCoreAsync(bypassForeignCheck: true);
        Assert.Equal(new AppSpeedLimit("chrome.exe", 60, 0), Assert.Single(state.SpeedLimits));
        var pid = app.CoreProcessId;
        Assert.NotNull(pid);
        await app.SetSpeedLimitAsync("CHROME.exe", 50, 5);
        Assert.Equal(new AppSpeedLimit("CHROME.exe", 50, 5), Assert.Single(store.Load().SpeedLimits));
        await app.SetSpeedLimitAsync("steam.exe", 20, 0);
        await app.SetSpeedLimitAsync("chrome.exe", 0, 0);
        Assert.Equal("steam.exe", Assert.Single(store.Load().SpeedLimits).Process);
        Assert.Empty((await app.SetSpeedLimitAsync("steam.exe", 0, 0)).SpeedLimits);
        Assert.Equal(pid, app.CoreProcessId);
        await app.StopCoreAsync();
    }

    [Fact]
    public async Task CachedSmartRulesCanSwitchAndSurviveMainChangesWithoutTun()
    {
        var entry = new SubscriptionCatalog(_root).Stage(Entry(Profile));
        var cfg = Config(entry);
        // Force port reassignment to cover the same fallback as a parallel test run.
        using var occupied = new TcpListener(IPAddress.Loopback, 0);
        occupied.Start();
        cfg.ApiPort = ((IPEndPoint)occupied.LocalEndpoint).Port;
        cfg.MixedPort = FreePort();
        cfg.ProbePort = FreePort();
        cfg.AutoPingEnabled = false;
        cfg.Profiles = [entry.Profile];
        cfg.RuDirectEnabled = true;
        new ConfigStore(_root).Save(cfg);
        string[] domains = [.. Enumerable.Range(1, 120).Select(i => $"site{i}.example.org")];
        new SmartRuleSource(_root, true).Save(new(["+.ru", .. domains], DateTimeOffset.UtcNow.AddDays(-3)));
        new SmartRuleSource(_root, false).Save(new(["+.doubleclick.net", .. domains], DateTimeOffset.UtcNow));

        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await app.InitializeAsync();
        Assert.True((await app.StartCoreAsync(bypassForeignCheck: true)).RuDirect.Applied);
        Assert.NotEqual(cfg.ApiPort, app.ActiveApiPort);
        using var api = new MihomoApiClient(Assert.IsType<int>(app.ActiveApiPort), Assert.IsType<string>(app.ActiveApiSecret));
        var pid = app.CoreProcessId;
        Assert.Contains(await api.GetRulesAsync(), r => r.Payload == "carbon-ru" && r.Proxy == "DIRECT");
        Assert.True((await app.SetSmartRuleAsync("adBlock", true)).AdBlock.Applied);
        Assert.Contains(await api.GetRulesAsync(), r => r.Payload == "carbon-ads" && r.Proxy == "REJECT");
        await app.ToggleMainVpnAsync(false);
        Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload.StartsWith("carbon-"));
        await app.ToggleMainVpnAsync(true);
        Assert.Equal(2, (await api.GetRulesAsync()).Count(r => r.Payload.StartsWith("carbon-")));
        await app.SetSmartRuleAsync("ruDirect", false);
        Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload == "carbon-ru");
        Assert.Equal(pid, app.CoreProcessId);
        await app.StopCoreAsync();
    }

    private static int FreePort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    [Fact]
    public void SectionAndRecognisedTrafficMultiplierSurviveMissingLteInAName()
    {
        var entry = Entry("""
            proxies:
              - {name: "Germany 0.5X", type: http, server: 127.0.0.2, port: 18080}
              - {name: "⬇️ Для моб. операторов ⬇️", type: http, server: 127.0.0.1, port: 1}
              - {name: "Germany Mobile", type: http, server: 127.0.0.3, port: 18081}
              - {name: "⬇️ Остальные по алфавиту ⬇️", type: http, server: 127.0.0.1, port: 1}
              - {name: "Germany Ordinary", type: http, server: 127.0.0.4, port: 18082}
            """);
        Assert.Equal([true, true, false], entry.Nodes.Select(n => n.IsLte));
        var cfg = new AppConfig { InitialSetupPending = true };
        VpnController.PrepareFirstConnection(cfg, entry, new(true, false));
        Assert.Equal(entry.Nodes[2].Name, RecoveryRoute.Create(cfg, entry.Nodes)!.Initial);
    }

    [Theory]
    [InlineData("Germany LTE", true)]
    [InlineData("Germany Relay", false)]
    public void FirstConnectionChecksTheTariffOfIndirectHops(string name, bool charged)
    {
        var entry = Entry($$"""
            proxies:
              - {name: Germany Exit, type: http, server: 127.0.0.2, port: 18080, dialer-proxy: Ring}
              - {name: Germany Inner, type: http, server: 127.0.0.3, port: 18081, dialer-proxy: Via}
              - {name: {{name}}, type: http, server: 127.0.0.4, port: 18082}
              - {name: Germany Free, type: http, server: 127.0.0.5, port: 18083}
            proxy-groups:
              - {name: Ring, type: select, proxies: [Germany Inner]}
              - {name: Via, type: fallback, proxies: [Germany Free, {{name}}]}
            """);
        var cfg = new AppConfig { InitialSetupPending = true };
        VpnController.PrepareFirstConnection(cfg, entry, new(true, false));
        var generated = MihomoConfigGenerator.Generate(cfg, entry.Nodes, false);
        Assert.Equal(entry.Nodes[charged ? 3 : 0].Name, generated.ActiveMainNode);
        Assert.Equal(charged, entry.Nodes[0].IsLte);
        Assert.Equal(charged, entry.Nodes[1].IsLte);
        Assert.False(entry.Nodes[3].IsLte);
        if (!charged) return;
        Assert.Equal([entry.Nodes[3]], RecoveryRoute.AutomaticServices(cfg, entry.Nodes));
        cfg.MainRecovery = cfg.MainRecovery with { Enabled = false };
        var legacy = MihomoConfigGenerator.Generate(cfg, entry.Nodes, false);
        Assert.Equal([entry.Nodes[3].Name], legacy.Plan.AutoGroupMembers[legacy.ActiveMainNode]);
        cfg.HotspotLteMode = true;
        Assert.Contains(entry.Nodes[0], RecoveryRoute.AutomaticServices(cfg, entry.Nodes));
    }

    [Theory]
    [InlineData("url-test")]
    [InlineData("fallback")]
    [InlineData("load-balance")]
    public async Task DormantProviderChainsDoNotProbePaidRelaysUntilChosen(string kind)
    {
        using var relay = new LoopbackExit.TaggedFakeSocks5Proxy("relay");
        relay.Start();
        var catalog = new SubscriptionCatalog(_root);
        var entry = catalog.Stage(Entry($$"""
            proxies:
              - {name: Germany Basic, type: socks5, server: 127.0.0.2, port: 18080}
              - {name: Germany Via, type: socks5, server: 127.0.0.2, port: 18081, dialer-proxy: Inner}
              - {name: Germany LTE, type: socks5, server: 127.0.0.2, port: {{relay.Port}}}
            proxy-groups:
              - {name: Inner, type: select, proxies: [Relay]}
              - {name: Relay, type: {{kind}}, proxies: [Germany LTE]}
            """));
        var cfg = Config(entry);
        cfg.MainPinnedServer = entry.Nodes[0].Name;
        cfg.ApiPort = FreePort();
        cfg.MixedPort = FreePort();
        cfg.ProbePort = FreePort();
        cfg.AutoPingEnabled = false;
        cfg.Profiles = [entry.Profile];
        new ConfigStore(_root).Save(cfg);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir())
            { IsSelfTestMode = true, ForeignVpnForTests = new() };
        await app.InitializeAsync();
        Assert.True((await app.StartCoreAsync()).CoreRunning);
        try
        {
            await Task.Delay(750);
            Assert.Equal(0, relay.Accepted);
            var pid = app.CoreProcessId;
            var state = await app.SelectMainCountryAsync("DE", entry.Nodes[1].Name);
            Assert.Equal(entry.Nodes[1].Name, state.MainPinnedServer);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6));
            while (relay.Accepted == 0) await Task.Delay(20, timeout.Token);
            Assert.Equal(pid, app.CoreProcessId);
            await app.SelectMainCountryAsync("DE", entry.Nodes[0].Name);
            using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
            var providers = await api.GetProxiesAsync();
            Assert.Equal(entry.Nodes[0].Name, providers["MAIN-VPN"].Now);
            Assert.Equal("Selector", providers[SubscriptionCatalog.Key("group-" + entry.Profile.Id, "Relay")].Type);
            await Task.Delay(250);
            int after = relay.Accepted;
            await Task.Delay(750);
            Assert.Equal(after, relay.Accepted);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Fact]
    public async Task EncryptedReloadAndHotSwitch_RealCoreUsesTheCorrectLocalFirstHopWithoutTun()
    {
        using TcpListener hop = new(IPAddress.Parse("127.0.0.2"), 0);
        hop.Start();
        int port = ((IPEndPoint)hop.LocalEndpoint).Port;
        var catalog = new SubscriptionCatalog(_root);
        var first = catalog.Stage(Entry(Profile.Replace("18080", port.ToString())));
        var second = catalog.Stage(Entry(Profile.Replace("127.0.0.2", "127.0.0.6")));
        var store = new ConfigStore(_root);
        var cfg = Config(first);
        cfg.ApiPort = FreePort();
        cfg.MixedPort = FreePort();
        cfg.ProbePort = FreePort();
        cfg.AutoPingEnabled = false;
        cfg.Profiles = [first.Profile, second.Profile];
        store.Save(cfg);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await app.InitializeAsync();
        Assert.False(app.GetSnapshot().ProviderRulesEnabled);
        Assert.True((await app.StartCoreAsync(bypassForeignCheck: true)).CoreRunning);
        using var api = new MihomoApiClient(Assert.IsType<int>(app.ActiveApiPort), Assert.IsType<string>(app.ActiveApiSecret));
        Assert.Equal(MihomoProcessSupervisor.RequiredVersion, await api.GetVersionAsync());
        var route = await api.ReadMainAsync(true, default);
        Assert.Equal(first.Nodes[1].Name, route.Id);
        Assert.Equal(first.Nodes[0].Name, route.FirstHop);
        Assert.Equal("127.0.0.2", Assert.Single(route.Addresses));
        Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload == "private.invalid");
        using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(6)))
        {
            // Simulate both HTTP proxies on one stream, never opening an external connection.
            var delay = api.MeasureDelayAsync(first.Nodes[1].Name, "http://127.0.0.7:8080/", ct: timeout.Token);
            while (true)
            {
                using var client = await hop.AcceptTcpClientAsync(timeout.Token);
                using var stream = client.GetStream();
                using var reader = new StreamReader(stream);
                async Task<bool> AcceptConnect(string target)
                {
                    if (await reader.ReadLineAsync(timeout.Token) != $"CONNECT {target} HTTP/1.1") return false;
                    while (await reader.ReadLineAsync(timeout.Token) is { Length: > 0 }) { }
                    await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), timeout.Token);
                    return true;
                }
                // Ignore the country groups' concurrent automatic latency checks.
                if (!await AcceptConnect("127.0.0.3:18081") || !await AcceptConnect("127.0.0.7:8080")) continue;
                Assert.Contains("HTTP/1.1", await reader.ReadLineAsync(timeout.Token));
                await stream.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(), timeout.Token);
                break;
            }
            await delay;
        }
        var reviewed = app.GetSnapshot().Subscriptions.Select(p => p.ClashRules!.Fingerprint).Distinct().ToArray();
        Assert.Equal(2, reviewed.Length);
        var state = await app.SetProviderRulesAsync(true, reviewed: reviewed);
        Assert.True(state.ProviderRulesEnabled);
        Assert.True(store.Load().ProviderRulesEnabled);
        Assert.DoesNotContain("private.invalid", JsonSerializer.Serialize(state));
        Assert.DoesNotContain("private.invalid", File.ReadAllText(store.ConfigPath));
        var active = (await api.GetRulesAsync()).Where(r => r.Payload == "private.invalid").ToArray();
        Assert.Equal(2, active.Length);
        Assert.Contains(first.Profile.Id, active[0].Proxy);
        Assert.Contains(second.Profile.Id, active[1].Proxy);
        await app.ToggleMainVpnAsync(false);
        Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload == "private.invalid");
        await app.ToggleMainVpnAsync(true);
        await app.ManageSubscriptionAsync(new("edit", second.Profile.Id, Enabled: false));
        Assert.Single(await api.GetRulesAsync(), r => r.Payload == "private.invalid");
        await app.SetProviderRulesAsync(false);
        Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload == "private.invalid");
        Assert.Equal(first.Nodes[1].Name, (await api.GetProxiesAsync())["MAIN-VPN"].Now);
        await app.StopCoreAsync();
    }

    [Fact]
    public void OfferFingerprintReflectsLteSectionDividerAndCanonicalizesNestedOptions()
    {
        const string normalYaml = """
            proxies:
              - {name: "Germany 1", type: vless, server: 198.51.100.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, network: ws, ws-opts: {path: /a, headers: {Host: a.invalid, X-Test: "1"}}}
            proxy-groups:
              - {name: ProviderExit, type: select, proxies: ["Germany 1"]}
            rules:
              - DOMAIN,corp.invalid,ProviderExit
            """;
        const string reorderedNestedYaml = """
            proxies:
              - {name: "Germany 1", type: vless, server: 198.51.100.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, network: ws, ws-opts: {headers: {X-Test: "1", Host: a.invalid}, path: /a}}
            proxy-groups:
              - {name: ProviderExit, type: select, proxies: ["Germany 1"]}
            rules:
              - DOMAIN,corp.invalid,ProviderExit
            """;
        const string lteSectionYaml = """
            proxies:
              - {name: "💎 LTE 💎", type: socks5, server: 127.0.0.1, port: 1}
              - {name: "Germany 1", type: vless, server: 198.51.100.1, port: 443, uuid: 11111111-1111-1111-1111-111111111111, tls: true, network: ws, ws-opts: {path: /a, headers: {Host: a.invalid, X-Test: "1"}}}
            proxy-groups:
              - {name: ProviderExit, type: select, proxies: ["Germany 1"]}
            rules:
              - DOMAIN,corp.invalid,ProviderExit
            """;

        var sharedProfile = new SubscriptionProfile();
        CatalogEntry WithSharedProfile(string body)
        {
            var parsed = SubscriptionService.ParseSubscriptionYaml(body).Nodes;
            return SubscriptionCatalog.Create(sharedProfile, new("", body), parsed, new());
        }

        var normalNode = WithSharedProfile(normalYaml).Nodes[0];
        var reorderedNode = WithSharedProfile(reorderedNestedYaml).Nodes[0];
        var lteNode = WithSharedProfile(lteSectionYaml).Nodes.Single(n => n.OriginalName == "Germany 1");

        Assert.False(normalNode.IsLte);
        Assert.True(lteNode.IsLte);
        Assert.Equal(normalNode.Routing!.Offer!.Fingerprint, reorderedNode.Routing!.Offer!.Fingerprint);
        Assert.NotEqual(normalNode.Routing!.Offer!.Fingerprint, lteNode.Routing!.Offer!.Fingerprint);
    }

    [Fact]
    public void RouteAnalyzerProhibitsRevokedClashDirectAndProviderGroupsAndDetectsTcpOnlyProviderGroup()
    {
        const string tcpOnlyProviderYaml = """
            proxies:
              - {name: TcpExit, type: http, server: 127.0.0.2, port: 18080}
              - {name: UdpExit, type: socks5, server: 127.0.0.3, port: 18081, udp: true}
            proxy-groups:
              - {name: TcpGroup, type: select, proxies: [TcpExit]}
            rules:
              - DOMAIN,tcp-only.invalid,TcpGroup
              - DOMAIN,direct-rule.invalid,DIRECT
            """;
        var entry = Entry(tcpOnlyProviderYaml);
        var cfg = Config(entry);
        cfg.ProviderRulesEnabled = true;
        cfg.MainSelectionMode = "PinnedServer";
        cfg.MainPinnedServer = entry.Nodes[1].Name;

        var plan = MihomoConfigGenerator.Generate(cfg, entry.Nodes, enableTun: false).Plan;
        var analyzer = new RouteAnalyzer(plan);

        var udpPrediction = analyzer.Predict(new RouteQuery("app.exe", Host: "tcp-only.invalid", Network: "udp", DestinationPort: "443"));
        Assert.Equal("REJECT", udpPrediction.Target);
        Assert.Equal("udpUnsupported", udpPrediction.Reason);

        // Revoking Clash DIRECT or cvpn-group-* must be flagged by Prohibits when a new stricter tunnel claims the domain.
        var revokedDirectSocket = new MihomoConnectionItem
        {
            Id = "clash-direct",
            Rule = "DOMAIN",
            RulePayload = "direct-rule.invalid",
            Chains = ["DIRECT"],
            Metadata = new() { Network = "tcp", Host = "direct-rule.invalid", DestinationPort = "443" }
        };
        var providerGroup = plan.Rules.First(r => r.Expression.Contains("tcp-only.invalid")).Target;
        Assert.StartsWith("cvpn-group-", providerGroup, StringComparison.Ordinal);
        var providerGroupSocket = new MihomoConnectionItem
        {
            Id = "clash-group",
            Rule = "DOMAIN",
            RulePayload = "tcp-only.invalid",
            Chains = [entry.Nodes[0].Name, providerGroup],
            Metadata = new() { Network = "tcp", Host = "tcp-only.invalid", DestinationPort = "443" }
        };

        cfg.Tunnels =
        [
            new() { Id = "claim-direct", RouteMode = TunnelRouteMode.MainVpn, Domains = ["direct-rule.invalid"] },
            new() { Id = "claim-group", RouteMode = TunnelRouteMode.MainVpn, Domains = ["tcp-only.invalid"] }
        ];
        var nextPlan = MihomoConfigGenerator.Generate(cfg, entry.Nodes, enableTun: false).Plan;
        var nextAnalyzer = new RouteAnalyzer(nextPlan);
        string[] prohibited = nextAnalyzer.Prohibited([revokedDirectSocket, providerGroupSocket]);
        Assert.Contains("clash-direct", prohibited);
        Assert.Contains("clash-group", prohibited);
    }
}
