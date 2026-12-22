using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class FirstSetupTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("FirstSetup-");
    public void Dispose() => _root.Delete(true);

    [Fact]
    public void NewStoreUsesSimpleViewButExistingEmptySettingsDoNotChange()
    {
        var store = new ConfigStore(_root.FullName);
        var config = store.Load();
        Assert.True(config.SimpleMode);
        Assert.True(config.InitialSetupPending);
        Assert.False(config.AutostartEnabled || config.GuardEnabled || config.ProviderRulesEnabled || config.RuDirectEnabled);
        config.SimpleMode = false;
        store.SaveProfileJson(config);
        Assert.False(store.Load().SimpleMode);
        string old = Directory.CreateDirectory(Path.Combine(_root.FullName, "old")).FullName;
        var legacy = new ConfigStore(old);
        File.WriteAllText(legacy.ConfigPath, """{"profiles":[]}""");
        var loaded = legacy.Load();
        Assert.False(loaded.SimpleMode || loaded.InitialSetupPending);
    }

    [Fact]
    public async Task ReplacementReviewUsesTheCorrectProfileAndOnlyCommitsOnApproval()
    {
        using var app = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await app.InitializeAsync();
        static string Node(int i) => $"  - {{name: Server {i}, type: http, server: 127.0.0.2, port: {18080 + i}}}";
        const string prefix = "proxies:\n";
        var first = await app.ManageSubscriptionAsync(new("add", Source: prefix + Node(1)));
        string id = Assert.Single(first.Subscriptions).Id;
        await app.ManageSubscriptionAsync(new("add", Source: prefix + Node(2)));
        string replacement = prefix + Node(3) + "\n" + Node(4);
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.ReviewImportAsync(new("add", id, replacement)));
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.ReviewImportAsync(new("remove", id)));
        var review = await app.ReviewImportAsync(new("replace", id, replacement));
        Assert.Equal(2, review.Count);
        Assert.Equal(["Server 1", "Server 2"], app.GetSnapshot().Servers.Select(n => n.Name));
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.AcceptFirstConnectionAsync(review, new(true, true)));
        var saved = await app.AcceptImportAsync(review);
        Assert.Equal(2, saved.Subscriptions.Count);
        Assert.Equal(id, saved.Subscriptions[0].Id);
        Assert.Equal(["Server 3", "Server 4", "Server 2"], saved.Servers.Select(n => n.Name));
        Assert.False(saved.CoreRunning);
    }

    [Fact]
    public async Task SwitchViewBeforeImportDoesNotEnableAnyFeature()
    {
        var store = new ConfigStore(_root.FullName);
        var config = store.Load();
        config.MainVpnEnabled = false;
        config.MainRecovery = new() { Enabled = false, Restricted = true, Countries = ["FI"] };
        store.SaveProfileJson(config);
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await controller.InitializeAsync();
        foreach (bool enabled in new[] { false, true, true, false })
        {
            var state = await controller.SetSimpleModeAsync(new(enabled));
            Assert.Equal(enabled, state.SimpleMode);
            Assert.False(state.MainVpnEnabled || state.AutostartEnabled || state.MainRecovery.Enabled);
            Assert.True(config.MainRecovery.SameRules(store.Load().MainRecovery));
            Assert.False(state.InitialSetupPending);
        }
    }

    [Fact]
    public void InitialAutomaticChoiceKeepsTheSuggestedExitAheadOfAClassifierBridge()
    {
        var cfg = new AppConfig { InitialSetupPending = true };
        var first = new ServerNode { Name = "Berlin", CountryCode = "DE" };
        var bridge = new ServerNode { Name = "Relay", CountryCode = "DE", IsBridge = true };
        var source = SubscriptionCatalog.Create(new(), new SourcePayload("", "fixture"), [bridge, first], new());
        VpnController.PrepareFirstConnection(cfg, source, new(true, false));
        Assert.Equal(first.Name, RecoveryRoute.Create(cfg, source.Nodes)!.Initial);
        Assert.Null(cfg.MainPinnedServer);
    }

    [Fact]
    public void AProtocolMismatchCannotBeChosenByLegacyCountrySelectionOrAnAutomaticPreset()
    {
        var source = SubscriptionCatalog.Create(new(), new SourcePayload("", "fixture"),
        [
            new() { Name = "🎮 Germany Test | Hysteria2", Protocol = "http", IsGaming = true,
                CountryCode = "DE", RawProxy = new() { ["type"] = "http", ["server"] = "127.0.0.2", ["port"] = 18080 } }
        ], new());
        var cfg = new AppConfig { InitialSetupPending = true, MainCountryCode = "DE" };
        Assert.Equal("REJECT", MihomoConfigGenerator.Generate(cfg, source.Nodes, false).ActiveMainNode);
        Assert.Empty(RecoveryRoute.AutomaticServices(cfg, source.Nodes));
        Assert.Throws<InvalidOperationException>(() =>
            VpnController.PrepareFirstConnection(cfg, source, new(true, false)));
        Assert.True(cfg.InitialSetupPending);
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    public void SetupRespectsProviderOrderCostAndDependencies(bool backup, bool chain)
    {
        var config = new AppConfig { InitialSetupPending = true, SimpleMode = true };
        var first = new ServerNode { Name = "first", CountryCode = "FI" };
        if (chain) first.RawProxy["dialer-proxy"] = "via";
        var entry = SubscriptionCatalog.Create(new(), new SourcePayload("https://test.invalid", "synthetic"),
            [new() { Name = "billed", IsLte = true }, first, new() { Name = "second", CountryCode = "DE" }], new());
        var saved = VpnController.PrepareFirstConnection(config, entry, new(backup, true));
        Assert.True(saved.Profile.AutoUpdate);
        Assert.Equal("FI", config.MainCountryCode);
        Assert.Equal(backup && !chain, config.MainRecovery.Enabled);
        if (backup && !chain)
        {
            Assert.Null(config.MainPinnedServer);
            Assert.Equal([first.Name, entry.Nodes[2].Name], RecoveryRoute.Create(config, entry.Nodes)!.Options());
        }
        else Assert.Equal(first.Name, config.MainPinnedServer);
        Assert.Throws<InvalidOperationException>(() => VpnController.PrepareFirstConnection(config, entry, new(true, true)));
    }
}
