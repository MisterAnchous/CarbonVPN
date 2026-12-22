using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class GameModeTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("Cs2-");
    public void Dispose() => _root.Delete(true);
    private const string Region = "eu-central-1";
    private const string Catalog = """
        proxies:
          - { name: "🇩🇪 Germany", type: socks5, server: 127.0.0.2, port: 31231, udp: true }
          - { name: "🇩🇪 Germany TCP", type: socks5, server: 127.0.0.2, port: 31232, udp: false }
          - { name: "🇳🇱 Netherlands", type: socks5, server: 127.0.0.2, port: 31233, udp: true }
          - { name: "🇫🇮 Finland", type: socks5, server: 127.0.0.2, port: 31234, udp: true }
        """;
    private static List<ServerNode> Nodes()
    {
        var nodes = SubscriptionService.ParseSubscriptionYaml(Catalog).Nodes;
        return SubscriptionCatalog.Create(new(), new SourcePayload("", Catalog), nodes, new()).Nodes;
    }

    [Fact]
    public void NoChoiceOutsidePermittedCountryOrExistingRulesAndNoDirectFallback()
    {
        var nodes = Nodes();
        AppConfig config = new() { MainRecovery = new() { Enabled = true, Restricted = true, Countries = ["DE","NL"] } };
        Assert.Equal([nodes[0], nodes[2]], GameRoutes.Eligible(config, nodes));
        config.GameServer = nodes[2].Name;
        Assert.Equal(nodes[2].Name, GameRoutes.Target(config, nodes));
        config.GameServer = nodes[3].Name;
        Assert.Equal("REJECT", GameRoutes.Target(config, nodes));
        config.GameServer = nodes[0].Name;
        var before = new RouteAnalyzer(MihomoConfigGenerator.Generate(config, nodes, enableTun: false).Plan);
        Assert.Equal(nodes[0].Name, before.Predict(new(ProcessName: "CS2.exe", Network: "udp")).Target);
        Assert.NotEqual("Game", before.Predict(new(ProcessName: "Discord.exe", Network: "udp")).Source);
        var missing = new RouteAnalyzer(MihomoConfigGenerator.Generate(config, nodes.Skip(1).ToList(), enableTun: false).Plan);
        Assert.Equal("REJECT", missing.Predict(new(ProcessName: "cs2.exe")).Target);
        var oldGame = new MihomoConnectionItem { Id = "game", Chains = [nodes[0].Name],
            Metadata = new() { Process = "cs2.exe", Network = "udp" } };
        var chat = new MihomoConnectionItem { Id = "voice", Chains = [nodes[0].Name],
            Metadata = new() { Process = "Discord.exe", Network = "udp" } };
        var stale = new MihomoConnectionItem { Id = "stale", Chains = [nodes[2].Name], Metadata = oldGame.Metadata };
        Assert.Equal("game", Assert.Single(before.Changes(missing, [oldGame, chat, stale])).Id);
        Assert.Equal(["game", "stale"], missing.Prohibited([oldGame, chat, stale]));
        Assert.Empty(before.Changes(before, [oldGame, chat, stale]));
        config.Tunnels = [new() { Id = "custom", Processes = ["cs2.exe"], RouteMode = TunnelRouteMode.Block }];
        Assert.Empty(GameRoutes.Eligible(config, nodes));
        var after = new RouteAnalyzer(MihomoConfigGenerator.Generate(config, nodes, enableTun: false).Plan);
        Assert.Equal("custom", after.Predict(new(ProcessName: "CS2.exe")).TunnelId);
        Assert.Equal("REJECT", after.Predict(new(ProcessName: "CS2.exe")).Target);
        config.GameServer = "DIRECT";
        Assert.False(GameRoutes.ValidSettings(config));
    }

    [Fact]
    public void MandatoryChainCannotBeReplacedByOneGameServer()
    {
        var nodes = Nodes();
        AppConfig config = new()
        {
            GameServer = nodes[0].Name,
            MainSelectionMode = "PinnedServer",
            MainPinnedServer = "cvpn-" + new string('a', 32) + "-chain-" + new string('b', 32)
        };
        Assert.Empty(GameRoutes.Eligible(config, nodes));
        Assert.Equal("REJECT", GameRoutes.Target(config, nodes));
        config.MainPinnedServer = nodes[3].Name;
        nodes[3].RawProxy["dialer-proxy"] = nodes[0].Name;
        Assert.Empty(GameRoutes.Eligible(config, nodes));
        Assert.Equal("REJECT", GameRoutes.Target(config, nodes));
    }

    [Fact]
    public void StableResultsBeatLowMedianWithOutliersAndLoss()
    {
        var stable = GameScore.Calculate("stable", [40, 40, 41, 42, 42, 41, 40, 40]);
        var spikes = GameScore.Calculate("spikes", [10, 10, 11, 12, 12, 10, 130, 170]);
        var loss = GameScore.Calculate("loss", [10, 10, 10, 10, 10, 10, 10, 0]);
        Assert.Equal(2, spikes.Spikes);
        Assert.Equal(7, loss.Replies);
        var ranked = GameScore.Rank([loss, stable, spikes], spikes.Server);
        Assert.Equal("stable", ranked[0].Server);
        Assert.DoesNotContain(ranked, r => r.Suggested);
        var input = GameScore.Calculate("old", [78, 70, 71, 72, 73, 74, 73, 76]);
        Assert.True(GameScore.Rank([stable, input], "old")[0].Suggested);
        Assert.False(GameScore.Rank([stable], null)[0].Suggested);
        Assert.Throws<InvalidDataException>(() => GameScore.Calculate("bad", [1]));
    }

    [Fact]
    public void PriorityKeepsStricterPermanentRulesAndAvoidsVoice()
    {
        AppSpeedLimit[] normal = [new("Steam.exe", 5, 0), new("browser.exe", 1, 2)];
        var caps = GameRoutes.WithPriority(normal, new("steam.exe", 10, 2));
        Assert.Equal(new AppSpeedLimit("Steam.exe", 5, 2), caps[0]);
        Assert.Equal(normal[1], caps[1]);
        Assert.Equal(0, normal[0].Upload);
        Assert.True(GameRoutes.ValidPriority(new("STEAM.exe", 5, 0)));
        Assert.False(GameRoutes.ValidPriority(new("other.exe", 5, 5)));
        Assert.False(GameRoutes.ValidPriority(new("CS2.exe", 5, 5)));
        Assert.False(GameRoutes.ValidPriority(new("DiscordPTB.exe", 5, 5)));
        Assert.False(GameRoutes.ValidPriority(new("CarbonVPN.exe", 5, 5)));
        Assert.False(GameRoutes.ValidPriority(new("bad path/steam.exe", 5, 5)));
        Assert.Same(normal, GameRoutes.WithPriority(normal, null));
    }

    private static GameMatch Record(string id, int ping, bool loaded = false, int minute = 0) =>
        new(Region, id, loaded, ping, ping + 5, 0.1m, 1, 25, 0, 1, DateTimeOffset.UnixEpoch.AddMinutes(minute));

    [Fact]
    public void MatchComparisonRequiresPriorBaselineSameRegionLoadAndRepeatableImprovement()
    {
        string server = Nodes()[0].Name;
        GameMatch[] before = [Record("baseline", 42), Record("baseline", 44), Record("baseline", 46)];
        GameMatch[] after = [Record(server, 35, minute: 1), Record(server, 36, minute: 2), Record(server, 37, minute: 3)];
        GameComparison Evaluate(GameMatch[] later) => GameHistory.Compare([.. before, .. later], Region, false).Comparisons.Last();
        Assert.Equal("better", Evaluate(after).Outcome);
        Assert.Equal("moreMatches", Evaluate(after[..2]).Outcome);
        Assert.Equal("moreMatches", Evaluate([.. after.Select(m => m with { SavedAt = DateTimeOffset.UnixEpoch })]).Outcome);
        Assert.Equal("moreMatches", Evaluate([.. after[..2], after[2] with { Loaded = true }]).Outcome);
        Assert.Equal("worse", Evaluate([.. after[..2], after[2] with { Voice = 2 }]).Outcome);
        Assert.Equal("voiceNeeded", Evaluate([.. after[..2], after[2] with { Voice = 0 }]).Outcome);
        Assert.Equal("worse", Evaluate([.. after.Select(m => m with { P95Ms = 180 })]).Outcome);
        Assert.Equal("same", Evaluate([.. after.Select(m => m with { TypicalMs = 43, P95Ms = 48 })]).Outcome);
        Assert.Empty(GameHistory.Compare(before, "stockholm", false).Matches);
    }

    [Fact]
    public void LocalJournalRejectsMalformedStatisticsAndCanUndoByRegion()
    {
        var history = new GameHistory(_root.FullName);
        var observation = Record("baseline", 48);
        var current = history.Update(Region, false, observation, false, false);
        Assert.Single(current.Matches);
        Assert.DoesNotContain("baseline", Encoding.UTF8.GetString(File.ReadAllBytes(Path.Combine(_root.FullName, "cs2-matches.dat"))));
        Assert.Throws<InvalidDataException>(() => history.Update(Region, false, observation with { P95Ms = 0 }, false, false));
        Assert.Throws<InvalidDataException>(() => history.Update(Region, false, observation with { Route = "private.name" }, false, false));
        Assert.Empty(history.Update(Region, false, null, false, true).Matches);
    }

    [Fact]
    public async Task IsolatedControllerAppliesOnlyVerifiedExitKeepsMainAndRollsBackBackgroundLimits()
    {
        var store = new ConfigStore(_root.FullName);
        var cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort();
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort();
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort();
        cfg.AutoPingEnabled = false;
        cfg.SpeedLimits = [new("steam.exe", 8, 0)];
        store.Save(cfg);
        bool game = true;
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, TestProcess = name => game && name == "cs2",
            TestRegion = (_, selected, _) => Task.FromResult(selected.Select((_, i) => i == 0
                ? new[] { 23, 23, 24, 25, 26, 22, 23, 23 } : new int[8]).ToArray())
        };
        await controller.InitializeAsync();
        var imported = await controller.ManageSubscriptionAsync(new("add", Source: Catalog));
        var route = imported.Servers.First(s => s.CountryCode == "NL").Id;
        var other = imported.Servers.First(s => s.CountryCode == "FI").Id;
        var chain = Assert.Single((await controller.ChangeChainAsync(null, route, other)).UserChains);
        await controller.StartCoreAsync(true);
        try
        {
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            var original = await api.SelectorAsync("MAIN-VPN", CancellationToken.None);
            var state = await controller.GameAsync(new("status"));
            Assert.True(state.Status!.Cs2);
            Assert.False(state.Status.Discord);
            Assert.Equal(3, state.Status.Eligible.Length);
            Assert.Equal("input", (await controller.GameAsync(new("measure", Region, ["DIRECT"]))).State);
            var result = await controller.GameAsync(new("measure", Region, [route, other]));
            Assert.Equal("measured", result.State);
            Assert.Equal("expired", (await controller.GameAsync(new("apply", Server: other, Token: result.Token))).State);
            Assert.Equal("expired", (await controller.GameAsync(new("apply", Server: route, Token: "stale"))).State);
            Assert.Equal("applied", (await controller.GameAsync(new("apply", Server: route, Token: result.Token))).State);
            Assert.Equal(route, store.Load().GameServer);
            Assert.Equal(original, await api.SelectorAsync("MAIN-VPN", CancellationToken.None));
            Assert.Contains(await api.GetRulesAsync(CancellationToken.None), rule => rule.Payload == "cs2.exe" && rule.Proxy == route);
            var priority = await controller.GameAsync(new("priority", Priority: new("steam.exe", 2, 1)));
            Assert.Equal("priority", priority.State);
            Assert.True(controller.GetSnapshot().GamePriorityActive);
            Assert.Equal(8, store.Load().SpeedLimits.Single().Download);
            game = false;
            using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            while (controller.GetSnapshot().GamePriorityActive) await Task.Delay(50, wait.Token);
            await controller.SelectMainCountryAsync("FI", chain.Id);
            Assert.Equal(chain.Id, await api.SelectorAsync("MAIN-VPN", CancellationToken.None));
            Assert.Contains(await api.GetRulesAsync(CancellationToken.None), rule => rule.Payload == "cs2.exe" && rule.Proxy == "REJECT");
            await controller.SelectMainCountryAsync("DE");
            Assert.Contains(await api.GetRulesAsync(CancellationToken.None), rule => rule.Payload == "cs2.exe" && rule.Proxy == route);
            Assert.Equal("reset", (await controller.GameAsync(new("reset"))).State);
            Assert.DoesNotContain(await api.GetRulesAsync(CancellationToken.None), rule => rule.Payload == "cs2.exe");
            Assert.Null(store.Load().GameServer);
            Assert.Equal("eu", state.Status.Areas![route]);
            Assert.Equal("input", (await controller.GameAsync(new("auto", "invalid"))).State);
            Assert.Equal("input", (await controller.GameAsync(new("manual", Server: "DIRECT"))).State);
            Assert.Equal("none", (await controller.GameAsync(new("auto", "oc"))).State);
            Assert.Equal("applied", (await controller.GameAsync(new("auto", "eu"))).State);
            Assert.Equal("eu", store.Load().GameRegion);
            Assert.Contains(store.Load().GameServer, state.Status.Eligible);
            Assert.Equal("applied", (await controller.GameAsync(new("manual", Server: other))).State);
            Assert.Equal(other, store.Load().GameServer);
            Assert.Null(store.Load().GameRegion);
            Assert.Contains(await api.GetRulesAsync(CancellationToken.None), rule => rule.Payload == "cs2.exe" && rule.Proxy == other);
            Assert.Equal("reset", (await controller.GameAsync(new("reset"))).State);
            Assert.Null(store.Load().GameServer);
        }
        finally { await controller.StopCoreAsync(); }
    }
}
