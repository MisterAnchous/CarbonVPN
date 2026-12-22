using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public class RouteSafetyTests
{
    [Theory]
    [InlineData("DOMAIN", "bank.invalid", "Domain", "DomainSuffix")]
    [InlineData("DOMAIN-SUFFIX", "bank.invalid", "DomainSuffix", "Domain")]
    [InlineData("PROCESS-NAME", "browser.exe", "ProcessName", "ProcessPath")]
    [InlineData("IP-CIDR6", "2001:db8::/32", "IPCIDR", "SrcIPCIDR")]
    public void AcknowledgingTheSameTextAndTargetDoesNotProveTheSameScope(
        string kind, string value, string expected, string broader)
    {
        var plan = new RoutePlan { Source = RouteSource.Tunnel };
        plan.Add($"{kind},{value},TUNNEL_one");
        Assert.True(plan.MatchesLiveRules([new(expected, value, "TUNNEL_one")]));
        Assert.False(plan.MatchesLiveRules([new(broader, value, "TUNNEL_one")]));
        Assert.False(plan.MatchesLiveRules([new(expected, value, "TUNNEL_other")]));
        Assert.False(plan.MatchesLiveRules([]));
    }

    [Fact]
    public void StaleDirectDomainsListsAndProtocolFiltersCannotPassLiveVerification()
    {
        var plan = new RoutePlan { Source = RouteSource.Subscription };
        plan.Add("DOMAIN,bank.invalid,DIRECT");
        plan.Add("RULE-SET,carbon-ads,REJECT");
        plan.Add("AND,((NETWORK,UDP),(DST-PORT,443),(PROCESS-NAME,chrome.exe)),DIRECT");
        MihomoRuleInfo[] live = [new("Domain", "bank.invalid", "DIRECT"), new("RuleSet", "carbon-ads", "REJECT"),
            new("AND", "((Network,udp) && (DstPort,443) && (ProcessName,chrome.exe))", "DIRECT")];
        Assert.True(plan.MatchesLiveRules(live));
        string[] old = ["different.invalid", "carbon-ru", live[2].Payload.Replace("udp", "tcp")];
        for (int i = 0; i < live.Length; i++)
        {
            var stale = live.ToArray();
            stale[i] = stale[i] with { Payload = old[i] };
            Assert.False(plan.MatchesLiveRules(stale));
        }
    }

    [Theory]
    [InlineData("www.faceit.com")]
    [InlineData("gemini.google.com")]
    [InlineData("panel.example.org")]
    public void ExplicitBlockWinsOverServiceAndSubscriptionExceptions(string host)
    {
        var config = new AppConfig
        {
            GeminiCalibrationEnabled = true, FaceitMoscowWhitelistEnabled = true,
            SubscriptionHosts = ["panel.example.org"],
            Tunnels = [new() { Id = "ban", Name = "Private", RouteMode = TunnelRouteMode.Block,
                Domains = ["faceit.com", "google.com", "panel.example.org"] }]
        };
        var generated = MihomoConfigGenerator.Generate(config, [], false);
        var prediction = new RouteAnalyzer(generated.Plan).Predict(new(Host: host));
        Assert.Equal("ban", prediction.TunnelId);
        Assert.Equal("REJECT", prediction.Target);
        Assert.DoesNotContain(generated.Plan.Rules, r => r.Value == host && r.Dns != null && r.TunnelId == null);
    }

    [Fact]
    public void AStrictMissingExitCannotFallThroughToASpecialRoute()
    {
        var config = new AppConfig
        {
            SubscriptionHosts = ["panel.example.org"],
            Tunnels = [new() { Id = "private", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = "gone", KillSwitch = true, Domains = ["panel.example.org"] }]
        };
        var prediction = new RouteAnalyzer(MihomoConfigGenerator.Generate(config, [], false).Plan)
            .Predict(new(Host:"panel.example.org"));
        Assert.Equal("REJECT", prediction.Target);
        Assert.Equal("private", prediction.TunnelId);
    }
    [Fact]
    public async Task SingleSiteRequiresConsentAndLeavesSubdomainsAndBlocksAlone()
    {
        var dir = Directory.CreateTempSubdirectory("routes-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.Tunnels = [new() { Id = "ban", RouteMode = TunnelRouteMode.Block, Domains = ["blocked.invalid"] }];
            store.Save(cfg);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.SaveTunnelAsync(
                new() { Id = "web", Domains = ["site.example"], RouteMode = TunnelRouteMode.Direct }, confirmDirect: false));
            var query = new RouteQuery(Host: "example.org");
            var assignment = new RouteAssignment("", query.Host, "__new__", TunnelRouteMode.Direct,
                ExactDomains: true, Context: query);
            var preview = await app.AnalyzeRouteAsync(query, assignment: assignment);
            Assert.NotNull(preview.Before);
            Assert.False(preview.Overridden);
            Assert.Equal("DIRECT", preview.Prediction!.Target);
            Assert.Equal("DOMAIN", preview.Prediction.Kind);
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.AssignRouteAsync(assignment));
            await Assert.ThrowsAsync<ArgumentException>(() => app.AssignRouteAsync(assignment with { Context = null }));
            await Assert.ThrowsAsync<ArgumentException>(() => app.AssignRouteAsync(assignment with { ProcessName = "extra.exe", ConfirmDirect = true }));
            await Assert.ThrowsAsync<ArgumentException>(() => app.AssignRouteAsync(assignment with { Host = "other.org", ConfirmDirect = true }));
            Assert.Single(store.Load().Tunnels);
            var saved = await app.AssignRouteAsync(assignment with { ConfirmDirect = true });
            Assert.True(saved.CanUndoRoute);
            Assert.Equal("DIRECT", (await app.AnalyzeRouteAsync(query)).Prediction!.Target);
            Assert.NotEqual("DIRECT", (await app.AnalyzeRouteAsync(new(Host: "child.example.org"))).Prediction!.Target);
            var blocked = assignment with { Host = "blocked.invalid", Context = new(Host:"blocked.invalid"), ConfirmDirect = true };
            Assert.True((await app.AnalyzeRouteAsync(blocked.Context, assignment: blocked)).Overridden);
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.AssignRouteAsync(blocked));
            Assert.Equal(2, store.Load().Tunnels.Count);
            var undone = await app.UndoRouteAsync();
            Assert.Equal("ban", Assert.Single(undone.Tunnels).Id);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(TunnelRouteMode.MainVpn, true)]
    [InlineData(TunnelRouteMode.MainVpn, false)]
    [InlineData(TunnelRouteMode.CountryAuto, false)]
    [InlineData(TunnelRouteMode.MoscowAuto, false)]
    public async Task TunnelsOnlyModeRequiresConsentToAnEffectiveDirectRule(TunnelRouteMode mode, bool always)
    {
        var dir = Directory.CreateTempSubdirectory("routes-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.MainVpnEnabled = false;
            store.Save(cfg);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var rule = new TunnelRule
            {
                Id = "voice", Domains = ["voice.example"], RouteMode = mode, AlwaysOn = always,
                TargetKey = mode == TunnelRouteMode.CountryAuto ? "DE" : "", KillSwitch = true
            };
            var query = new RouteQuery(Host: "voice.example");
            Assert.Equal("DIRECT", (await app.AnalyzeRouteAsync(query, tunnel: rule)).Prediction!.Target);
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.SaveTunnelAsync(rule, confirmDirect: false));
            Assert.Empty(store.Load().Tunnels);
            var saved = await app.SaveTunnelAsync(rule, confirmDirect: true);
            Assert.False(saved.MainVpnEnabled);
            Assert.Equal(mode, Assert.Single(saved.Tunnels).RouteMode);
            Assert.Equal("DIRECT", (await app.AnalyzeRouteAsync(query)).Prediction!.Target);

            rule.Enabled = false;
            Assert.False(Assert.Single((await app.SaveTunnelAsync(rule, confirmDirect: false)).Tunnels).Enabled);
            rule.Enabled = true;
            rule.RouteMode = TunnelRouteMode.Block;
            await app.SaveTunnelAsync(rule, confirmDirect: false);
            Assert.Equal("REJECT", (await app.AnalyzeRouteAsync(query)).Prediction!.Target);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task ExplicitDirectStillRequiresConsentUnderGuardAndDoesNotDisableIt()
    {
        var dir = Directory.CreateTempSubdirectory("routes-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            app.SetGuardEnabledForTests(true);
            var rule = new TunnelRule { Id = "web", Domains = ["site.example"], RouteMode = TunnelRouteMode.Direct };
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.SaveTunnelAsync(rule, confirmDirect: false));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.AssignRouteAsync(
                new("", "site.example", "__new__", TunnelRouteMode.Direct, Context: new(Host: "site.example"))));
            Assert.Empty(store.Load().Tunnels);
            Assert.True((await app.SaveTunnelAsync(rule, confirmDirect: true)).GuardEnabled);
            Assert.Equal(TunnelRouteMode.Direct, Assert.Single(store.Load().Tunnels).RouteMode);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void NewBlockAppliesEvenToLateUdpAndStaleChainWhileOtherConnectionsRemain()
    {
        var cfg = new AppConfig
        {
            Tunnels = [new() { Id = "ban", Domains = ["blocked.invalid"], RouteMode = TunnelRouteMode.Block }]
        };
        var analyzer = new RouteAnalyzer(MihomoConfigGenerator.Generate(cfg, [], false).Plan);
        static MihomoConnectionItem Socket(string id, string host, string via, string network = "udp") =>
            new() { Id = id, Metadata = new() { Host = host, Network = network }, Chains = [via] };
        var rejected = analyzer.Prohibited([
            Socket("late", "blocked.invalid", "DIRECT"),
            Socket("old", "child.blocked.invalid", "old-server", "tcp"),
            Socket("voice", "unrelated.invalid", "DIRECT"),
            Socket("already", "blocked.invalid", "REJECT")
        ]);
        Assert.Equal(["late", "old"], rejected);
    }

    [Fact]
    public void ExactDomainDnsIsNotInheritedByChildren()
    {
        var cfg = new AppConfig
        {
            Tunnels = [new() { Id = "site", Domains = ["sample.invalid"], RouteMode = TunnelRouteMode.Direct, ExactDomains = true }]
        };
        var generated = MihomoConfigGenerator.Generate(cfg, [], false);
        Assert.True(generated.Plan.DnsPolicy.ContainsKey("sample.invalid"));
        Assert.False(generated.Plan.DnsPolicy.ContainsKey("+.sample.invalid"));
        Assert.Equal("site", new RouteAnalyzer(generated.Plan).Predict(new(Host:"sample.invalid")).TunnelId);
        Assert.Null(new RouteAnalyzer(generated.Plan).Predict(new(Host:"sub.sample.invalid")).TunnelId);
    }
}
