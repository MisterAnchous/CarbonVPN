using System.Net;
using System.Net.NetworkInformation;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class RouteRecoveryTests
{
    [Fact]
    public void OfflineDetectionExcludesTheRunningVpnAndHostOnlyAdaptersButSupportsMobileAndIpv6()
    {
        var eth = NetworkInterfaceType.Ethernet;
        IPAddress[] v4 = [IPAddress.Parse("192.0.2.1")];
        Assert.False(HotspotNetworkAdvisor.IsUplink(eth, "CarbonVPN-TUN", "", true, v4));
        Assert.False(HotspotNetworkAdvisor.IsUplink(eth, "VPN", "Wintun adapter", true, v4));
        Assert.False(HotspotNetworkAdvisor.IsUplink(NetworkInterfaceType.Tunnel, "VPN", "", true, v4));
        Assert.False(HotspotNetworkAdvisor.IsUplink(eth, "Hyper-V", "", true, []));
        Assert.False(HotspotNetworkAdvisor.IsUplink(eth, "LAN", "", false, v4));
        Assert.False(HotspotNetworkAdvisor.IsUplink(eth, "LAN", "", true, [IPAddress.Any, IPAddress.IPv6Any]));
        Assert.True(HotspotNetworkAdvisor.IsUplink(eth, "LAN", "", true, v4));
        Assert.True(HotspotNetworkAdvisor.IsUplink(NetworkInterfaceType.Wireless80211,
            "Wi-Fi", "", true, [IPAddress.Parse("fe80::1")]));
        Assert.True(HotspotNetworkAdvisor.IsUplink(NetworkInterfaceType.Wwanpp, "4G", "", true, []));
    }

    private static ServerNode Node(string name, string country) => new()
    {
        Name = name, CountryCode = country, Protocol = "socks5", Server = "127.0.0.1", Port = 7890,
        RawProxy = new() { ["type"] = "socks5", ["name"] = name, ["server"] = "127.0.0.1", ["port"] = 7890 }
    };
    private static RecoveryPolicy Strict => new() { Enabled = true, Restricted = true, Countries = ["DE", "NL"] };

    [Fact]
    public void StrictAndOpenRoutesAreIndependentAndHaveNoDirectFallback()
    {
        var cfg = new AppConfig
        {
            MainRecovery = Strict, MainSelectionMode = "PinnedServer", MainPinnedServer = "de",
            Tunnels = [
                new() { Id = "chat", RouteMode = TunnelRouteMode.CountryAuto, TargetKey = "DE",
                    Recovery = new() { Enabled = true }, Domains = ["voice.invalid"] },
                new() { Id = "inherit", RouteMode = TunnelRouteMode.MainVpn, Domains = ["mail.invalid"] },
                new() { Id = "game", RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "fi",
                    Recovery = Strict, Domains = ["game.invalid"] }
            ]
        };
        ServerNode[] nodes = [Node("fi", "FI"), Node("nl", "NL"), Node("de", "DE"), Node("de2", "DE")];
        var result = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
        var routes = result.RecoveryRoutes.ToDictionary(r => r.Group);
        Assert.Equal(["de", "de2", "nl"], routes["MAIN-VPN"].Options());
        Assert.Equal(["de", "de2", "fi", "nl"], routes["TUNNEL_chat"].Options());
        Assert.DoesNotContain("fi", routes["TUNNEL_game"].Options());
        Assert.DoesNotContain("TUNNEL_inherit", routes.Keys);
        Assert.Equal("MAIN-VPN", result.RawTunnelTargets!["inherit"]);
        var missing = MihomoConfigGenerator.Generate(cfg, [nodes[0]], enableTun: false);
        Assert.Equal("REJECT", missing.ActiveMainNode);
        Assert.Equal("REJECT", missing.RawTunnelTargets!["game"]);
        Assert.Equal("fi", missing.RawTunnelTargets!["chat"]);
    }

    [Fact]
    public void MissingPinWithKillSwitchAndMandatoryChainsNeverChangeToOtherNodes()
    {
        var cfg = new AppConfig();
        var tunnel = new TunnelRule { Id = "a", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "expired", KillSwitch = true, Recovery = Strict };
        Assert.Equal(["REJECT"], RecoveryRoute.Create(cfg, [Node("de","DE")], tunnel)!.Options());
        tunnel.KillSwitch = false;
        Assert.Equal("de", RecoveryRoute.Create(cfg, [Node("de","DE")], tunnel)!.Initial);
        tunnel.TargetKey = "cvpn-" + new string('a',32) + "-chain-" + new string('b',32);
        Assert.True(UserChains.IsChain(tunnel.TargetKey));
        Assert.Null(RecoveryRoute.Create(cfg, [Node("de","DE")], tunnel));
        Assert.Null(RecoveryRoute.Create(cfg, [Node("de","DE")]));
    }

    [Fact]
    public void RequiredProviderHopNeitherChangesNorBecomesAnUnrelatedStandby()
    {
        var cfg = new AppConfig { MainRecovery = Strict, MainSelectionMode = "PinnedServer", MainPinnedServer = "via" };
        var chain = Node("via", "DE");
        chain.RawProxy["dialer-proxy"] = "hop";
        ServerNode[] nodes = [chain, Node("hop", "DE"), Node("other", "NL")];
        var rule = new TunnelRule { Id = "chat", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "via", Recovery = Strict };
        Assert.Null(RecoveryRoute.Create(cfg, nodes));
        Assert.Null(RecoveryRoute.Create(cfg, nodes, rule));
        Assert.True(ServerNodeDto.FromNode(chain).RequiresHop);
        Assert.False(ServerNodeDto.FromNode(nodes[1]).RequiresHop);
        cfg.MainRecovery = new();
        _ = VpnController.ConfigureSimpleMode(cfg, [new(new(), new("", ""), [.. nodes])], new(true, Express: true));
        Assert.False(cfg.MainRecovery.Enabled);
        cfg.MainRecovery = Strict;
        cfg.MainPinnedServer = "hop";
        Assert.Equal(["hop", "other"], RecoveryRoute.Create(cfg, nodes)!.Options());
    }

    [Fact]
    public void RequiredHopsStayInsideTheCountryPolicyAfterCatalogChanges()
    {
        var cfg = new AppConfig
        {
            MainRecovery = Strict, MainSelectionMode = "PinnedServer", MainPinnedServer = "via",
            Tunnels = [new() { Id = "chat", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = "via", Recovery = Strict, Processes = ["Discord.exe"] }]
        };
        var exit = Node("via", "FI");
        exit.RawProxy["dialer-proxy"] = "hop";
        ServerNode[] catalog = [Node("hop", "DE"), exit, Node("other", "NL")];
        var denied = MihomoConfigGenerator.Generate(cfg, catalog, enableTun: false);
        Assert.Equal("REJECT", denied.ActiveMainNode);
        Assert.Equal("REJECT", denied.AllSelectorTargets(cfg.Tunnels)["TUNNEL_chat"]);
        Assert.All(denied.RecoveryRoutes, r => Assert.Empty(r.Eligible));

        exit.CountryCode = "DE";
        cfg.HotspotLteMode = true;
        catalog[0].IsLte = true;
        var approved = MihomoConfigGenerator.Generate(cfg, catalog, enableTun: false);
        Assert.Equal("via", approved.ActiveMainNode);
        Assert.Equal("via", approved.AllSelectorTargets(cfg.Tunnels)["TUNNEL_chat"]);
        Assert.Empty(approved.RecoveryRoutes);
    }

    [Fact]
    public void OldSettingsOptOutAndBackupKeepsRulesWithoutTemporaryReplacement()
    {
        var legacy = JsonSerializer.Deserialize<AppConfig>("{}")!;
        Assert.False(legacy.MainRecovery.Enabled);
        var cfg = new AppConfig { MainRecovery = Strict with { Current = "temporary" }, SimpleMode = true,
            Tunnels = [new() { Id = "voice", Recovery = Strict, RouteMode = TunnelRouteMode.CountryAuto, TargetKey = "DE" }] };
        var backup = SettingsBackup.Capture(cfg, "carbon");
        var restored = SettingsBackup.ReadBytes(backup.SerializeToUtf8Bytes());
        restored.Apply(legacy, []);
        Assert.True(legacy.SimpleMode);
        Assert.True(legacy.MainRecovery.SameRules(Strict));
        Assert.Null(legacy.MainRecovery.Current);
        Assert.True(legacy.Tunnels.Single().Recovery.SameRules(Strict));
        Assert.False(RecoveryPolicy.Valid(Strict with { Countries = [] }));
        Assert.False(RecoveryPolicy.Valid(Strict with { Countries = ["DIRECT"] }));
        Assert.False(RecoveryPolicy.Valid(Strict with { Countries = ["FI", "FI"] }));
        Assert.False(RecoveryPolicy.Valid(Strict with { Countries = [null!] }));
        Assert.Throws<InvalidDataException>(() =>
            (backup with { MainRecovery = Strict with { Countries = [] } }).SerializeToUtf8Bytes());
        var clone = cfg.Tunnels[0].Clone();
        clone.Recovery.Countries[1] = "CA";
        Assert.Equal("NL", cfg.Tunnels[0].Recovery.Countries[1]);
        Assert.False(RoutingEngine.HasOnlyVisualFavoriteChanged(cfg.Tunnels[0], clone));
    }

    [Fact]
    public void SiblingChangesCanReuseTheBatchButReplacementCredentialsCannot()
    {
        var cfg = new AppConfig { MainRecovery = Strict, MainCountryCode = "DE" };
        var active = Node("a", "DE");
        var reserve = Node("b", "NL");
        var route = RecoveryRoute.Create(cfg, [active, reserve])!;
        var regenerated = RecoveryRoute.Create(cfg, [active, reserve])!;
        Assert.True(route.SameStandbys(regenerated));
        Assert.False(route.SameStandbys(regenerated with { Group = "TUNNEL_other" }));
        Assert.False(route.SameStandbys(regenerated with { Policy = Strict with { Restricted = false } }));
        var newCatalog = RecoveryRoute.Create(cfg, [active, Node("b", "NL")])!;
        Assert.True(route.SameSelection(newCatalog));
        Assert.False(route.SameStandbys(newCatalog));
        Assert.False(route.SameStandbys(RecoveryRoute.Create(cfg, [Node("a", "DE"), reserve])!));
        var pending = new RouteRecovery(route);
        Assert.Equal(["b"], pending.Batch("a"));
        pending.Update(newCatalog);
        Assert.False(pending.Exhausted);
    }

    [Fact]
    public void ReplacingCredentialsUnderTheSameNameRequiresANewCheck()
    {
        var config = new AppConfig { MainRecovery = Strict };
        var first = Node("server", "DE");
        var item = new RouteRecovery(RecoveryRoute.Create(config, [first])!);
        item.Complete("verified", 1000);
        item.Update(RecoveryRoute.Create(config, [first, Node("standby", "NL")])!);
        Assert.False(item.Due(1100, false));
        item.Update(RecoveryRoute.Create(config, [Node("server", "DE")])!);
        Assert.True(item.Due(1150, false));
        Assert.Equal("checking", item.State);
    }

    [Fact]
    public async Task BatchesRotateAtAFixedDelayAndUsePreferenceOrder()
    {
        var cfg = new AppConfig { MainRecovery = Strict };
        ServerNode[] nodes = [Node("nl","NL"), .. Enumerable.Range(1, 5).Select(i => Node("d"+i,"DE"))];
        var job = new RouteRecovery(RecoveryRoute.Create(cfg, nodes)!);
        Assert.Equal(["d2", "d3", "d4"], job.Batch("d1"));
        Assert.Equal(["d5", "nl"], job.Batch("d1"));
        Assert.Equal("d2", await job.FindAsync("d1", (_, _) => Task.FromResult(true), CancellationToken.None));
        foreach (long now in new long[] { 10, 100000, 9000000 })
        {
            job.Complete("retrying", now);
            Assert.False(job.Due(now + RouteRecovery.RetryMs - 1, false));
            Assert.True(job.Due(now + RouteRecovery.RetryMs, false));
            Assert.True(job.Due(now, true));
        }
    }

    [Fact]
    public async Task EarlierStandbyWinsOnlyBeforeTheSelectionWindowCloses()
    {
        var cfg = new AppConfig { MainRecovery = Strict };
        ServerNode[] nodes = [Node("d1", "DE"), Node("d2", "DE"), Node("d3", "DE"), Node("d4", "DE")];
        foreach (int arrivalMs in new[] { 20, 39, 40, 41 })
        {
            var job = new RouteRecovery(RecoveryRoute.Create(cfg, nodes)!);
            var preferred = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            CancellationTokenSource? window = null;
            int deadline = -1;
            var selection = job.FindAsync("d1", (name, token) => name == "d2"
                ? preferred.Task.WaitAsync(token) : Task.FromResult(true), limit.Token,
                (stop, delay) =>
                {
                    Assert.Null(window);
                    window = stop;
                    deadline = delay;
                });
            Assert.NotNull(window);
            Assert.Equal(40, deadline);
            Assert.False(selection.IsCompleted);
            // At the boundary, deliver expiration first. The real timer is exercised below.
            if (arrivalMs >= deadline) window.Cancel();
            preferred.SetResult(true);
            Assert.Equal(arrivalMs < 40 ? "d2" : "d3", await selection);
            Assert.False(limit.IsCancellationRequested);
        }
    }

    [Fact]
    public async Task LateSuccessfulResponseCannotReplaceWinnerAfterWindowIsClosed()
    {
        var cfg = new AppConfig { MainRecovery = Strict };
        var job = new RouteRecovery(RecoveryRoute.Create(cfg,
            [Node("current", "DE"), Node("late", "DE"), Node("working", "DE")])!);
        // An HTTP response can have completed in the transport before cancellation
        // is observed. Deliver it to the caller only after the selection has closed.
        var late = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var selection = job.FindAsync("current", (name, _) => name == "late" ? late.Task : Task.FromResult(true),
            limit.Token, (window, _) => window.Cancel());
        Assert.False(selection.IsCompleted);
        late.SetResult(true);
        Assert.Equal("working", await selection.WaitAsync(limit.Token));
    }

    [Fact]
    public async Task VerifiedStandbyCancelsOtherProbesInItsTierWithoutLeavingTasksBehind()
    {
        var cfg = new AppConfig { MainRecovery = Strict, MainCountryCode = "DE" };
        var job = new RouteRecovery(RecoveryRoute.Create(cfg,
            [Node("current", "DE"), Node("slow", "DE"), Node("working", "DE")])!);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        bool released = false;
        var winner = await job.FindAsync("current", async (name, token) =>
        {
            if (name == "working") return true;
            try { await Task.Delay(Timeout.Infinite, token); return false; }
            finally { released = true; }
        }, limit.Token);
        Assert.Equal("working", winner);
        Assert.True(released);
        Assert.False(limit.IsCancellationRequested);
    }

    [Theory]
    [InlineData(true, false, "second-de")]
    [InlineData(false, false, "fi")]
    [InlineData(true, true, "second-de")]
    [InlineData(false, true, "fi")]
    public async Task ForeignStandbyOnlyReceivesATestAfterLocalFailure(bool localWorks, bool strict, string expected)
    {
        var cfg = new AppConfig { MainRecovery = new() { Enabled = true, Restricted = strict, Countries = ["DE", "FI"] }, MainCountryCode = "DE" };
        var job = new RouteRecovery(RecoveryRoute.Create(cfg,
            [Node("first-de","DE"), Node("fi","FI"), Node("second-de","DE")])!);
        bool answered = false;
        int remoteChecks = 0;
        Assert.Equal(expected, await job.FindAsync("first-de", async (name, ct) =>
        {
            if (name == "second-de")
            {
                await Task.Delay(20, ct);
                answered = true;
                return localWorks;
            }
            Assert.True(answered);
            ++remoteChecks;
            return true;
        }, CancellationToken.None));
        Assert.Equal(localWorks ? 0 : 1, remoteChecks);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AmbiguousPutRollsBackAndFailedRollbackIsReported(bool rollbackWorks)
    {
        string selected = "old";
        bool closed = false;
        await Assert.ThrowsAsync<IOException>(() => RouteRecovery.SwitchAsync("old", "new", (value, _) =>
        {
            if (value == "old" && !rollbackWorks) throw new IOException();
            selected = value;
            if (value == "new") throw new IOException();
            return Task.CompletedTask;
        }, _ => Task.FromResult(selected), _ => Task.FromResult(true),
        () => { closed = true; return Task.CompletedTask; }, CancellationToken.None));
        Assert.Equal(!rollbackWorks, closed);
        Assert.Equal(rollbackWorks ? "old" : "new", selected);
    }

    [Fact]
    public async Task ASelectedServerMustPassAnActualRequestAndCancellationCannotLeaveItSelected()
    {
        foreach (bool cancel in new[] { false, true })
        {
            using var source = new CancellationTokenSource();
            string selected = "old";
            var failure = await Record.ExceptionAsync(() => RouteRecovery.SwitchAsync("old", "new",
                (value, ct) => { ct.ThrowIfCancellationRequested(); selected = value; return Task.CompletedTask; },
                _ => Task.FromResult(selected), _ => { if (cancel) source.Cancel(); return Task.FromResult(cancel); },
                () => throw new InvalidOperationException(), source.Token));
            Assert.NotNull(failure);
            Assert.Equal("old", selected);
        }
    }
}
