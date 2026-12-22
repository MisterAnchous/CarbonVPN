using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class RoutePlanTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonRoutes-").FullName;
    public void Dispose() => Directory.Delete(_root, true);

    [Fact]
    public async Task LegacyPrioritySurvivesCardsAndOnlyExplicitApplyChangesDnsAndRules()
    {
        var store = new ConfigStore(_root);
        var config = store.Load();
        config.Tunnels = [
            new() { Id = "block", Domains = ["example.org"], RouteMode = TunnelRouteMode.Block },
            new() { Id = "direct", Domains = ["child.example.org"], RouteMode = TunnelRouteMode.Direct }
        ];
        store.Save(config);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await app.InitializeAsync();
        string[] ids = ["direct", "block"];
        var before = File.ReadAllBytes(Path.Combine(_root, "config.json"));
        var preview = await app.PreviewPriorityAsync(ids);
        Assert.Equal("direct", preview.First().Dns);
        Assert.Equal(before, File.ReadAllBytes(Path.Combine(_root, "config.json")));
        await app.ReorderTunnelsAsync(ids);
        await app.SetTunnelFavoriteAsync("direct", true);
        Assert.DoesNotContain("+.child.example.org", MihomoConfigGenerator.Generate(store.Load(), [], false).Plan.DnsPolicy.Keys);
        await Assert.ThrowsAsync<ArgumentException>(() => app.ApplyPriorityAsync(["direct", "direct"]));
        await app.ReorderTunnelsAsync(["block", "direct"]);
        var committed = await app.ApplyPriorityAsync(ids);
        Assert.Equal(ids, committed.TunnelPriority);
        Assert.Equal("block", committed.Tunnels.First().Id);
        Assert.Equal(ids, store.Load().Tunnels.Select(t => t.Id));
        var generated = MihomoConfigGenerator.Generate(store.Load(), [], false);
        var yaml = new YamlStream();
        yaml.Load(new StringReader(generated.Yaml));
        var rules = (YamlSequenceNode)yaml.Documents[0].RootNode["rules"];
        Assert.Equal(generated.Plan.Rules.Select(r => r.Expression), rules.Children.Select(n => n.ToString()));
        Assert.Contains("+.child.example.org", generated.Plan.DnsPolicy.Keys);
        Assert.Equal(RouteSource.Default, generated.Plan.Rules.Last().Source);
    }

    [Fact]
    public async Task MissingValidatorCannotPublishDraftEvenOffline()
    {
        using var app = new VpnController(_root, _root) { IsSelfTestMode = true };
        await app.InitializeAsync();
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.SaveTunnelAsync(new() { Id = "missing" }));
        Assert.Empty(app.GetSnapshot().Tunnels);
        Assert.Empty(new ConfigStore(_root).Load().Tunnels);
    }

    [Fact]
    public async Task LockedProfileRollsBackActualSelectorsAndReassignmentWithoutTun()
    {
        var store = new ConfigStore(_root);
        var cfg = store.Load();
        cfg.AutoPingEnabled = false;
        cfg.Tunnels = [new() { Id = "test", Domains = ["one.example"], RouteMode = TunnelRouteMode.Direct }];
        store.Save(cfg);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await app.InitializeAsync();
        await app.ManageSubscriptionAsync(new("add", Source:
            "vless://11111111-2222-3333-4444-555555555555@127.0.0.2:443?security=tls&type=tcp#Berlin"));
        var started = await app.StartCoreAsync(bypassForeignCheck: true);
        Assert.True(started.IsSelfTestMode && started.CoreRunning);
        using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
        try
        {
            using (File.Open(Path.Combine(_root, "config.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    app.ReassignRadarItemAsync("chrome.exe", "two.example", "test", TunnelRouteMode.Block));
            }
            Assert.Equal("DIRECT", (await api.GetSelectorTargetsAsync())["TUNNEL_test"]);
            Assert.Equal(["one.example"], app.GetSnapshot().Tunnels.Single().Domains);
            Assert.Equal(TunnelRouteMode.Direct, store.Load().Tunnels.Single().RouteMode);
            Assert.Empty(Directory.GetFiles(_root, "config.json.tmp.*"));
            await app.ReassignRadarItemAsync("chrome.exe", "two.example", "test", TunnelRouteMode.Block);
            Assert.Equal("REJECT", (await api.GetSelectorTargetsAsync())["TUNNEL_test"]);

            // Simulate an unwritable core config for both reload and recovery.
            using (File.Open(Path.Combine(_root, "work", "config.yaml"), FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read))
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() => app.DeleteTunnelAsync("test"));
            }
            Assert.False(app.GetSnapshot().CoreRunning);
            Assert.False(string.IsNullOrEmpty(app.GetSnapshot().LastError));
            Assert.Equal("test", store.Load().Tunnels.Single().Id);
        }
        finally { await app.StopCoreAsync(); }
    }
}
