using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class RecoveryScopeTests
{
    private const string Home = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string Other = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    private static ServerNode Node(string profile, string title, string country = "DE", bool lte = false) => new()
    {
        Name = SubscriptionCatalog.Key(profile, title), OriginalName = title, ProviderId = profile,
        CountryCode = country, IsLte = lte, Protocol = "socks5", Server = "127.0.0.1", Port = 7890,
        RawProxy = new() { ["type"] = "socks5", ["name"] = SubscriptionCatalog.Key(profile, title),
            ["server"] = "127.0.0.1", ["port"] = 7890 }
    };

    private static AppConfig Pinned(ServerNode node) => new()
    {
        MainRecovery = new() { Enabled = true }, MainSelectionMode = "PinnedServer",
        MainPinnedServer = node.Name
    };

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UdpForecastAccountsForEveryEligibleExitAndDoesNotAffectOtherProtocols(bool pin)
    {
        var current = Node(Home, "tcp");
        var neighbour = Node(Other, "udp");
        current.RawProxy["udp"] = false;
        neighbour.RawProxy["udp"] = true;
        var cfg = Pinned(current);
        cfg.MainRecovery = new() { ProfileIds = [Home] };
        if (!pin)
        {
            cfg.MainSelectionMode = "CountryAuto";
            cfg.MainPinnedServer = null;
        }
        RouteAnalyzer Build() => new(MihomoConfigGenerator.Generate(cfg, [current, neighbour], false).Plan);
        var analyzer = Build();
        var blocked = analyzer.Predict(new(Host: "work.invalid", Network: "UDP"));
        Assert.Equal("REJECT", blocked.Target);
        Assert.Equal("udpUnsupported", blocked.Reason);
        Assert.Equal("REJECT", blocked.Fallback);
        var tcp = analyzer.Predict(new(Host: "work.invalid", Network: "TCP"));
        Assert.NotEqual("REJECT", tcp.Target);
        Assert.Equal(tcp.Target, analyzer.Predict(new(Host: "work.invalid")).Target);
        current.RawProxy["udp"] = true;
        Assert.Equal(tcp.Target, Build().Predict(new(Host: "work.invalid", Network: "udp")).Target);
    }

    [Theory]
    [InlineData("tuic", false, false, false)]
    [InlineData("hysteria2", false, false, false)]
    [InlineData("vless", true, false, false)]
    [InlineData("vless", true, true, true)]
    [InlineData("vless", false, false, true)]
    public void UdpForecastMatchesTheConfiguredTransportWithoutGrantingGameOrChainConsent(
        string protocol, bool mux, bool tcpOnlyMux, bool blocked)
    {
        var node = Node(Home, "demo");
        node.Protocol = protocol;
        node.RawProxy["type"] = protocol;
        node.RawProxy["udp"] = false;
        var cfg = Pinned(node);
        cfg.SmuxEnabled = mux;
        cfg.SmuxOnlyTcp = tcpOnlyMux;
        var plan = MihomoConfigGenerator.Generate(cfg, [node], false).Plan;
        var result = new RouteAnalyzer(plan).Predict(new(Host: "work.invalid", Network: "udp"));
        Assert.Equal(blocked ? "REJECT" : node.Name, result.Target);
        Assert.False(ServerNodeDto.FromNode(node).CarriesUdp);
    }

    [Fact]
    public void DormantGroupsDoNotProbeTheWholeCatalogWhileUsingRestrictedOrPinnedRoutes()
    {
        var current = Node(Home, "primary");
        ServerNode[] catalog = [current, Node(Other, "forbidden"), Node(Home, "paid", "DE", true),
            Node(Home, "off-region", "FI")];
        var cfg = Pinned(current);
        string Build() => MihomoConfigGenerator.Generate(cfg, catalog, false).Yaml;
        Assert.DoesNotContain("type: url-test", Build());
        cfg.MainRecovery = new();
        Assert.DoesNotContain("type: url-test", Build());
        cfg.MainRecovery = new() { ProfileIds = [Home] };
        cfg.MainSelectionMode = "CountryAuto";
        cfg.MainPinnedServer = null;
        var active = Build();
        Assert.Contains("AUTO_MAIN_DE", active);
        Assert.Equal(1, active.Split("type: url-test").Length - 1);
        cfg.Tunnels.Add(new() { Id = "voice", RouteMode = TunnelRouteMode.CountryAuto, TargetKey = "FI", AlwaysOn = false,
            Recovery = new() { ProfileIds = [Home] }, Domains = ["voice.invalid"] });
        Assert.Equal(2, Build().Split("type: url-test").Length - 1);
        cfg.MainVpnEnabled = false;
        Assert.DoesNotContain("type: url-test", Build());
        cfg.Tunnels[0].AlwaysOn = true;
        Assert.Equal(1, Build().Split("type: url-test").Length - 1);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ManagedPanelAddressIsNotAnImplicitExceptionForOtherApplications(bool working)
    {
        var first = Node(Home, "first");
        var cfg = Pinned(first);
        cfg.Profiles = [new() { Id = Home }];
        cfg.SubscriptionUrl = "https://panel.example.org/";
        cfg.SubscriptionHosts = ["panel.example.org", "other.example.org"];
        cfg.DnsFakeIpEnabled = true;
        var generated = MihomoConfigGenerator.Generate(cfg, working ? [first] : [], false);
        foreach (var host in cfg.SubscriptionHosts)
        {
            var prediction = new RouteAnalyzer(generated.Plan).Predict(new(ProcessName: "chrome.exe", Host: host, Network: "tcp"));
            Assert.NotEqual("DIRECT", prediction.Target);
            if (!working) Assert.Equal("REJECT", prediction.Target);
            Assert.DoesNotContain(host, generated.Yaml);
        }
    }

    [Fact]
    public void ServiceAutoSelectionCannotUseAForeignOrMeteredExitWithoutPermission()
    {
        var first = Node(Home, "first");
        var foreign = Node(Other, "foreign");
        var metered = Node(Home, "paid", "AU", true);
        metered.Protocol = "hysteria2";
        var moscow = Node(Other, "Москва", "RU");
        var cfg = Pinned(first);
        cfg.GeminiCalibrationEnabled = cfg.FaceitMoscowWhitelistEnabled = true;
        cfg.GeminiCalibrationActiveNode = foreign.Name;
        GeneratedMihomoConfig Build() => MihomoConfigGenerator.Generate(cfg, [first, foreign, metered, moscow], false);
        var restricted = Build();
        Assert.Equal("REJECT", restricted.ActiveSmartGoogleAiNode);
        Assert.Equal("REJECT", restricted.FaceitWeb);
        Assert.Equal("REJECT", restricted.FaceitFar);
        cfg.GeminiCalibrationActiveNode = metered.Name;
        Assert.Equal("REJECT", Build().ActiveSmartGoogleAiNode);
        cfg.HotspotLteMode = true;
        Assert.Equal(metered.Name, Build().ActiveSmartGoogleAiNode);
        cfg.HotspotLteMode = false;
        cfg.MainRecovery = cfg.MainRecovery with { ProfileIds = [Home, Other] };
        cfg.GeminiCalibrationActiveNode = foreign.Name;
        Assert.Equal(foreign.Name, Build().ActiveSmartGoogleAiNode);
        Assert.Equal("MOSCOW-AUTO", Build().FaceitWeb);
        cfg.MainRecovery = cfg.MainRecovery with { Restricted = true, Countries = ["DE"] };
        Assert.Equal("REJECT", Build().FaceitWeb);
    }

    [Fact]
    public void RestrictingAutomaticServicesStopsAnOldExitWithoutTouchingAnotherRuleOnIt()
    {
        var main = Node(Home, "primary");
        var old = Node(Other, "previous");
        var cfg = Pinned(main);
        cfg.GeminiCalibrationEnabled = true;
        cfg.GeminiCalibrationActiveNode = old.Name;
        cfg.Tunnels = [new() { Id = "call", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = old.Name, Domains = ["call.example.org"] }];
        var plan = MihomoConfigGenerator.Generate(cfg, [main, old], false).Plan;
        var active = new MihomoConnectionItem { Id = "old", Metadata = new() { Host = "gemini.google.com" },
            Chains = [old.Name, MihomoConfigGenerator.SmartGoogleAiGroupName] };
        var neighbour = new MihomoConnectionItem { Id = "keep", Metadata = new() { Host = "call.example.org" },
            Chains = [old.Name, "TUNNEL_call"] };
        Assert.Equal(["old"], new RouteAnalyzer(plan).Prohibited([active, neighbour]));
    }

    [Theory]
    [InlineData("tcp")]
    [InlineData("udp")]
    public void SameAutoGroupNameDoesNotAuthorizeAnOldMainOrIndependentExit(string network)
    {
        var home = Node(Home, "allowed");
        var old = Node(Other, "previous");
        var config = new AppConfig
        {
            MainVpnEnabled = true, MainCountryCode = "DE", MainRecovery = new() { ProfileIds = [Home] },
            Tunnels = [
                new() { Id = "site", RouteMode = TunnelRouteMode.CountryAuto, TargetKey = "DE", KillSwitch = false,
                    Recovery = new() { ProfileIds = [Home] }, Domains = ["site.example.org"] },
                new() { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
                    TargetKey = old.Name, Domains = ["voice.example.org"] }
            ]
        };
        var plan = MihomoConfigGenerator.Generate(config, [home, old], false).Plan;
        var check = new RouteAnalyzer(plan);
        MihomoConnectionItem Socket(string id, string host, params string[] chains) =>
            new() { Id = id, Metadata = new() { Host = host, Network = network }, Chains = [.. chains] };
        var sockets = new[]
        {
            Socket("old", "work.example.org", old.Name, "AUTO_MAIN_DE", "MAIN-VPN"),
            Socket("keep", "work.example.org", home.Name, "AUTO_MAIN_DE", "MAIN-VPN"),
            Socket("site", "site.example.org", old.Name, "AUTO_TUNNEL_site_DE", "TUNNEL_site"),
            Socket("voice", "voice.example.org", old.Name, "TUNNEL_voice")
        };
        Assert.Equal(["old", "site"], check.Prohibited(sockets));
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(false, false)]
    public void ABlockedOrReplacedMainExitCannotKeepItsOldSockets(bool allowHome, bool pinned)
    {
        var next = Node(Home, "allowed");
        var old = Node(Other, "previous");
        var cfg = Pinned(next);
        if (!pinned)
        {
            cfg.MainSelectionMode = "CountryAuto";
            cfg.MainPinnedServer = null;
        }
        cfg.MainRecovery = new() { Enabled = true, ProfileIds = allowHome ? [Home] : [] };
        cfg.Tunnels = [new() { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = old.Name, Domains = ["voice.example.org"] }];
        var plan = MihomoConfigGenerator.Generate(cfg, [next, old], false).Plan;
        var check = new RouteAnalyzer(plan);
        MihomoConnectionItem Socket(string id, string host, params string[] chains) =>
            new() { Id = id, Metadata = new() { Host = host, Network = "udp" }, Chains = [.. chains] };
        var sockets = new[]
        {
            Socket("old", "work.example.org", old.Name, "MAIN-VPN"),
            Socket("late", "work.example.org", next.Name, "MAIN-VPN"),
            Socket("voice", "voice.example.org", old.Name, "TUNNEL_voice"),
            Socket("attempt", "work.example.org", old.Name, "PROBE-SELECT-0"),
            Socket("blocked", "work.example.org", "REJECT", "MAIN-VPN")
        };
        Assert.Equal(allowHome ? ["old"] : new[] { "old", "late" }, check.Prohibited(sockets));
        Assert.True(plan.RequiresSocketCheck);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MainFollowersAndIndependentManagedPinsRespectTheirExitWithoutAKillSwitch(bool follow)
    {
        var permitted = Node(Home, "allowed");
        var old = Node(Other, "previous");
        var cfg = Pinned(permitted);
        cfg.Tunnels = [new() { Id = "site", Domains = ["site.example.org"],
            RouteMode = follow ? TunnelRouteMode.MainVpn : TunnelRouteMode.PinnedServer,
            TargetKey = follow ? "" : permitted.Name, KillSwitch = false }];
        var plan = MihomoConfigGenerator.Generate(cfg, [permitted, old], false).Plan;
        MihomoConnectionItem Socket(string id, string exit) => new()
        {
            Id = id, Metadata = new() { Host = "site.example.org" },
            Chains = follow ? [exit, "MAIN-VPN", "TUNNEL_site"] : [exit, "TUNNEL_site"]
        };
        Assert.Equal(["stale"], new RouteAnalyzer(plan).Prohibited(
            [Socket("stale", old.Name), Socket("keep", permitted.Name)]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TheFirstChainEntryMustBeTheAuthorizedExit(bool pinned)
    {
        var permitted = Node(Home, "allowed");
        var old = Node(Other, "previous");
        var cfg = pinned ? Pinned(permitted) : new AppConfig
        {
            MainCountryCode = "DE", MainRecovery = new() { ProfileIds = [Home] }
        };
        var analyzer = new RouteAnalyzer(MihomoConfigGenerator.Generate(cfg, [permitted, old], false).Plan);
        static MihomoConnectionItem Socket(string id, params string[] chains) =>
            new() { Id = id, Metadata = new() { Host = "work.example.org" }, Chains = [.. chains] };
        Assert.Equal(["stale"], analyzer.Prohibited([
            Socket("stale", old.Name, permitted.Name, "MAIN-VPN"),
            Socket("keep", permitted.Name, "MAIN-VPN")
        ]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RemovingADirectListExceptionClosesThatFlowButNotAnExplicitDirectRule(bool mainBlocked)
    {
        var permitted = Node(Home, "allowed");
        var cfg = Pinned(permitted);
        cfg.Tunnels = [new() { Id = "bank", Domains = ["bank.example.org"], RouteMode = TunnelRouteMode.Direct }];
        var plan = MihomoConfigGenerator.Generate(cfg, mainBlocked ? [] : [permitted], false).Plan;
        static MihomoConnectionItem Socket(string id, string host) => new()
        {
            Id = id, Metadata = new() { Host = host }, Chains = ["DIRECT"],
            Rule = "RuleSet", RulePayload = "carbon-ru"
        };
        Assert.Equal(["stale"], new RouteAnalyzer(plan).Prohibited([
            Socket("stale", "work.example.org"), Socket("keep", "bank.example.org")
        ]));
    }

    [Fact]
    public void SameLabelNeverMakesAnotherSubscriptionAnImplicitBackup()
    {
        var first = Node(Home, "A");
        var second = Node(Home, "B");
        var foreign = Node(Other, "A");
        var cfg = Pinned(first);
        var tunnel = new TunnelRule { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = foreign.Name, Recovery = new() { Enabled = true } };
        ServerNode[] catalog = [foreign, first, second, Node(Home, "Extra", "FI", lte: true)];
        Assert.Equal([first.Name, second.Name], RecoveryRoute.Create(cfg, catalog)!.Options());
        Assert.Equal([foreign.Name], RecoveryRoute.Create(cfg, catalog, tunnel)!.Options());
        Assert.Equal(["REJECT"], RecoveryRoute.Create(cfg, [foreign])!.Options());
        Assert.Equal(["REJECT"], RecoveryRoute.Create(cfg, [second], tunnel)!.Options());
    }

    [Theory]
    [InlineData(true, "outdated label")]
    [InlineData(false, "outdated label")]
    [InlineData(true, "")]
    [InlineData(false, "")]
    public void UnresolvedLegacyPinInManagedCatalogCannotPickTheLastRemainingProvider(bool search, string label)
    {
        var other = Node(Other, "Berlin");
        var cfg = new AppConfig
        {
            Profiles = [new() { Id = Other }], MainSelectionMode = "PinnedServer", MainPinnedServer = label,
            MainRecovery = new() { Enabled = search }, MainCountryCode = "DE",
            Tunnels = [new() { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = label, Recovery = new() { Enabled = search }, Domains = ["voice.invalid"] }]
        };
        var generated = MihomoConfigGenerator.Generate(cfg, [other], false);
        Assert.Equal("REJECT", generated.ActiveMainNode);
        Assert.Equal("REJECT", generated.RawTunnelTargets!["voice"]);
        Assert.Empty(RecoveryRoute.AutomaticServices(cfg, [other]));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MissingRequiredHopNeverRevertsToDirectOrAnAutomaticPreset(bool exists)
    {
        var first = Node(Home, "first");
        var exit = Node(Home, "with required hop");
        exit.RawProxy["dialer-proxy"] = first.Name;
        first.RawProxy["udp"] = true;
        var cfg = Pinned(exit);
        cfg.Profiles = [new() { Id = Home }];
        cfg.GeminiCalibrationEnabled = true;
        cfg.GeminiCalibrationActiveNode = first.Name;
        cfg.Tunnels = [new() { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = exit.Name, AlwaysOn = false, Domains = ["voice.invalid"] }];
        ServerNode[] catalog = exists ? [first, exit] : [first];
        var generated = MihomoConfigGenerator.Generate(cfg, catalog, false);
        Assert.Equal("REJECT", generated.ActiveSmartGoogleAiNode);
        Assert.Empty(GameRoutes.Eligible(cfg, catalog));
        cfg.MainVpnEnabled = false;
        generated = MihomoConfigGenerator.Generate(cfg, catalog, false);
        string expected = exists ? exit.Name : "REJECT";
        Assert.Equal(expected, generated.RawTunnelTargets!["voice"]);
        var engine = new RoutingEngine();
        engine.UpdateGeneratedStatus(generated, cfg, catalog, []);
        Assert.Equal(engine.HumanizeTargetName(expected, cfg, []), engine.CloneTunnelStatuses()["voice"].EffectiveTarget);
    }

    [Theory]
    [InlineData(true, "ru")]
    [InlineData(false, "ru")]
    [InlineData(false, "en")]
    [InlineData(false, "zh-CN")]
    public void ADirectPathIsMarkedIndependentlyOfTheDisplayLanguageAndHasNoServerPing(bool main, string language)
    {
        var exit = Node(Home, "Germany");
        exit.PingMs = 16;
        var cfg = Pinned(exit);
        cfg.MainVpnEnabled = main;
        cfg.Language = language;
        cfg.Tunnels = [
            new() { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = exit.Name, AlwaysOn = false, Domains = ["voice.invalid"] },
            new() { Id = "follow", RouteMode = TunnelRouteMode.MainVpn, AlwaysOn = true, Domains = ["follow.invalid"] },
            new() { Id = "keep", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = exit.Name, AlwaysOn = true, Domains = ["keep.invalid"] },
            new() { Id = "web", RouteMode = TunnelRouteMode.Direct, Domains = ["web.invalid"] },
            new() { Id = "block", RouteMode = TunnelRouteMode.Block, AlwaysOn = false, Domains = ["block.invalid"] }
        ];
        var generated = MihomoConfigGenerator.Generate(cfg, [exit], false);
        var engine = new RoutingEngine();
        engine.UpdateGeneratedStatus(generated, cfg, [exit], []);
        void Check()
        {
            var statuses = engine.CloneTunnelStatuses();
            foreach (var (id, status) in statuses)
            {
                bool direct = id == "web" || !main && id is "voice" or "follow";
                if (direct) Assert.Null(status.PingMs);
                var view = System.Text.Json.JsonSerializer.SerializeToElement(status, System.Text.Json.JsonSerializerOptions.Web);
                Assert.Equal(direct, view.GetProperty("isDirect").GetBoolean());
            }
            Assert.Equal(5, statuses.Count);
            Assert.Equal(16, statuses["keep"].PingMs);
        }
        Check();
        var selectors = generated.RawTunnelTargets!.ToDictionary(p => "TUNNEL_" + p.Key, p => p.Value);
        selectors["MAIN-VPN"] = generated.ActiveMainNode;
        engine.SyncTunnelStatusMetadata(cfg, [exit], [], selectors);
        Check();
    }

    [Fact]
    public void MissingPinnedTunnelNeverFallsThroughToAnUnrelatedCountryGroup()
    {
        var other = Node(Other, "A");
        var cfg = Pinned(other);
        cfg.Tunnels.Add(new() { Id = "voice", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = Node(Home, "A").Name, Domains = ["voice.invalid"] });
        var result = MihomoConfigGenerator.Generate(cfg, [other], enableTun: false);
        Assert.Equal("REJECT", result.RawTunnelTargets!["voice"]);
        Assert.Equal(other.Name, result.ActiveMainNode);
    }

    [Fact]
    public void ExplicitScopeIsValidatedCopiedAndCombinedWithCountryAndCost()
    {
        var pinned = Node(Home, "Pinned");
        var extra = Node(Other, "Allowed", "NL");
        var cfg = Pinned(pinned);
        var policy = new RecoveryPolicy { Enabled = true, Restricted = true,
            Countries = ["DE", "NL"], ProfileIds = [Home, Other] };
        cfg.MainRecovery = policy.Copy();
        policy.ProfileIds[1] = Home;
        Assert.False(RecoveryPolicy.Valid(policy));
        Assert.False(RecoveryPolicy.Valid(policy with { ProfileIds = ["DIRECT"] }));
        Assert.False(RecoveryPolicy.Valid(policy with { ProfileIds = [null!] }));
        Assert.False(policy.SameRules(cfg.MainRecovery));
        cfg.Profiles = [new() { Id = Home }, new() { Id = Other }];
        var serialized = SettingsBackup.Capture(cfg, "carbon").SerializeToUtf8Bytes();
        var restored = new AppConfig();
        var backup = SettingsBackup.ReadBytes(serialized);
        ServerNode[] catalog = [extra, Node(Other, "Unknown", "OTHER"), Node(Home, "No", "FI"),
            Node(Other, "Billed", "DE", true), pinned];
        backup.Apply(restored, []);
        Assert.True(cfg.MainRecovery.SameRules(restored.MainRecovery));
        Assert.Equal(["REJECT"], RecoveryRoute.Create(restored, catalog)!.Options());
        backup.Apply(restored, [.. cfg.Profiles.Select(p => new CatalogEntry(p, new SourcePayload("", "local"),
            [.. catalog.Where(n => n.ProviderId == p.Id)]))]);
        Assert.True(cfg.MainRecovery.SameRules(restored.MainRecovery));
        Assert.Equal([pinned.Name, extra.Name], RecoveryRoute.Create(restored, catalog)!.Options());
        cfg.MainRecovery = cfg.MainRecovery with { ProfileIds = [Home], Current = extra.Name };
        Assert.Equal([pinned.Name], RecoveryRoute.Create(cfg, catalog)!.Options());
    }

    [Fact]
    public void ChainSelectionRequiresAnAllowedExitBeforeCommit()
    {
        var entry = Node(Home, "Entry");
        var exit = Node(Other, "Exit", "NL");
        exit.RawProxy["udp"] = true;
        var chain = new UserChain($"cvpn-{Other}-chain-{new string('c', 32)}", entry.Name, exit.Name);
        var nodes = new List<ServerNode> { entry, exit };
        UserChains.Expand(nodes, [chain]);
        var draft = Pinned(nodes.Single(n => n.Name == chain.Id));
        draft.UserChains = [chain];
        draft.MainRecovery = new() { Enabled = true, ProfileIds = [Home] };
        Assert.Throws<InvalidOperationException>(() => RecoveryRoute.ValidateMainChain(draft, nodes));
        Assert.Equal([Home], draft.MainRecovery.ProfileIds);
        draft.MainRecovery = new() { Enabled = true, ProfileIds = [Home, Other], Restricted = true, Countries = ["DE"] };
        Assert.Throws<InvalidOperationException>(() => RecoveryRoute.ValidateMainChain(draft, nodes));
        draft.MainRecovery = draft.MainRecovery with { Countries = ["NL"] };
        RecoveryRoute.ValidateMainChain(draft, nodes);
        Assert.Equal(chain.Id, MihomoConfigGenerator.Generate(draft, nodes, false).ActiveMainNode);
        Assert.Throws<InvalidOperationException>(() => RecoveryRoute.ValidateMainChain(draft, [entry, exit]));
    }

    [Fact]
    public void RemovingOrDisablingAProfileCannotReassignCountryRoutes()
    {
        var a = Node(Home, "A");
        var b = Node(Other, "B");
        var policy = new RecoveryPolicy().BindCountry([new() { Id = Home }]);
        var cfg = new AppConfig { MainRecovery = policy, Tunnels = [
            new() { Id = "chat", RouteMode = TunnelRouteMode.CountryAuto, TargetKey = "DE",
                Recovery = policy, Domains = ["voice.invalid"] }] };
        var generated = MihomoConfigGenerator.Generate(cfg, [a, b], false);
        Assert.StartsWith("AUTO_", generated.ActiveMainNode);
        Assert.StartsWith("AUTO_", generated.RawTunnelTargets!["chat"]);
        var gone = MihomoConfigGenerator.Generate(cfg, [b], false);
        Assert.Equal("REJECT", gone.ActiveMainNode);
        Assert.Equal("REJECT", gone.RawTunnelTargets!["chat"]);
        var ambiguous = new RecoveryPolicy { Enabled = true }.BindCountry([new() { Id = Home }, new() { Id = Other }]);
        cfg.MainRecovery = ambiguous.BindCountry([new() { Id = Other }]);
        Assert.Equal(["REJECT"], RecoveryRoute.Create(cfg, [b])!.Options());
    }
}
