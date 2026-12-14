using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class CatalogAndInsightsTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-Local-").FullName;
    public void Dispose() => Directory.Delete(_root, true);
    private VpnController Create(string? dir = null) =>
        new(dir ?? _root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };

    private const string Proxy = "vless://11111111-2222-3333-4444-555555555555@a.example.invalid:443?security=tls&type=tcp#Berlin";
    private const string Second = "vless://11111111-2222-3333-4444-555555555555@b.example.invalid:443?security=tls&type=tcp#Berlin";

    [Fact]
    public async Task SameCountrySameLabelKeepsExactMainAndTunnelAcrossReloadWithoutTun()
    {
        static int FreePort()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        var store = new ConfigStore(_root);
        var cfg = store.Load();
        cfg.ApiPort = FreePort();
        cfg.MixedPort = FreePort();
        cfg.ProbePort = FreePort();
        cfg.AutoPingEnabled = false;
        store.Save(cfg);
        using var app = Create();
        await app.InitializeAsync();
        var first = await app.ManageSubscriptionAsync(new("add", Source: Proxy.Replace("a.example.invalid", "127.0.0.2")));
        var merged = await app.ManageSubscriptionAsync(new("add", Source: Second.Replace("b.example.invalid", "127.0.0.3")));
        Assert.Equal(2, merged.Subscriptions.Select(p => p.Title).Distinct().Count());
        Assert.Equal(2, merged.Servers.Select(p => p.ProviderTitle).Distinct().Count());
        string main = merged.Servers[1].Id, tunnel = first.Servers[0].Id;
        await app.SelectMainCountryAsync("DE", main);
        await app.SaveTunnelAsync(new TunnelRule { Id = "bound", Name = "Test", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = tunnel, KillSwitch = true, Processes = ["sample.exe"] });
        var started = await app.StartCoreAsync(bypassForeignCheck: true);
        Assert.True(started.IsSelfTestMode);
        Assert.True(started.CoreRunning);
        Assert.Equal(main, started.ActiveMainNode);
        Assert.Equal(merged.Subscriptions[1].Title, started.Subscription.Title);
        using var api = new MihomoApiClient(Assert.IsType<int>(app.ActiveApiPort), Assert.IsType<string>(app.ActiveApiSecret));
        var selectors = await api.GetProxiesAsync();
        Assert.Equal(main, selectors["MAIN-VPN"].Now);
        Assert.Equal(tunnel, selectors["TUNNEL_bound"].Now);
        if ((await api.GetVersionAsync())!.Contains("-carbon.", StringComparison.Ordinal))
        {
            var actual = await api.ReadMainAsync(true, default);
            Assert.Equal(main, actual.Id);
            Assert.Equal("127.0.0.3", Assert.Single(actual.Addresses));
            Assert.Null((await app.GetTrafficAsync(true)).Warning);
            var watch = Guid.Parse(await app.StartDnsAsync());
            Assert.NotNull(await app.GetDnsAsync(watch, 0));
            await app.StopDnsAsync(watch);
            Assert.Null(await app.GetDnsAsync(watch, 0));
        }
        string id = merged.Subscriptions[1].Id;
        var blocked = await app.ManageSubscriptionAsync(new("edit", id, Enabled: false));
        Assert.True(blocked.MainBlocked);
        selectors = await api.GetProxiesAsync();
        Assert.Equal("REJECT", selectors["MAIN-VPN"].Now);
        Assert.Equal(tunnel, selectors["TUNNEL_bound"].Now);
        await app.ManageSubscriptionAsync(new("edit", id, Enabled: true));
        Assert.Equal(main, (await api.GetProxiesAsync())["MAIN-VPN"].Now);
        await app.StopCoreAsync();
    }

    [Fact]
    public async Task DamagedManifestOrLegacyCiphertextDoesNotGetOverwritten()
    {
        var store = new ConfigStore(_root);
        File.WriteAllText(store.ConfigPath, "{broken");
        Assert.Throws<InvalidDataException>(() => store.Load());
        Assert.Equal("{broken", File.ReadAllText(store.ConfigPath));
        File.WriteAllText(store.ConfigPath, """{"profiles":[{"id":"invalid"}]}""");
        Assert.Throws<InvalidDataException>(() => store.Load());
        File.WriteAllText(store.ConfigPath, "{}");
        File.WriteAllText(store.SubscriptionDataPath, "damaged");
        string cache = Path.Combine(_root, "subscription_cache.yaml");
        File.WriteAllText(cache, Proxy);
        using var app = Create();
        await Assert.ThrowsAsync<InvalidDataException>(() => app.InitializeAsync());
        Assert.Equal("damaged", File.ReadAllText(store.SubscriptionDataPath));
        Assert.Equal(Proxy, File.ReadAllText(cache));
    }

    [Fact]
    public async Task GuardDnsIsOptInAndMismatchedGamingProtocolIsBlocked()
    {
        var nodes = SubscriptionService.ParseSubscriptionYaml(Proxy).Nodes;
        var node = Assert.Single(nodes);
        node.OriginalName = "🎮 Test | Hysteria2";
        node.IsGaming = true;
        var cfg = new AppConfig
        {
            MainCountryCode = "DE", ApiSecret = Guid.NewGuid().ToString("N"),
            Tunnels = [new() { Id = "play", Name = "Play", KillSwitch = true,
                Processes = ["demo.exe"], TargetKey = node.Name, RouteMode = TunnelRouteMode.PinnedServer }]
        };
        var ordinary = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
        Assert.DoesNotContain("dns-query#DIRECT", ordinary.Yaml);
        Assert.True(ordinary.InitialTunnelStatuses["play"].IsBlockedKillSwitch);
        cfg.GuardEnabled = true;
        var guarded = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
        Assert.Contains("https://1.1.1.1/dns-query#DIRECT", guarded.Yaml);
        Assert.Contains("https://8.8.8.8/dns-query#DIRECT", guarded.Yaml);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), guarded.Yaml, _root);
        Assert.DoesNotContain("GuardEnabled", JsonSerializer.Serialize(cfg));
    }

    [Fact]
    public async Task DuplicateLabelsAreScopedAndPinsStayOnTheirOriginalSource()
    {
        string favorite;
        using (var app = Create())
        {
            await app.InitializeAsync();
            var a = await app.ManageSubscriptionAsync(new("add", Source: Proxy, Title: "One"));
            var b = await app.ManageSubscriptionAsync(new("add", Source: Second, Title: "Two"));
            Assert.Equal(2, b.Subscriptions.Count);
            Assert.All(b.Servers, n => Assert.Equal("Berlin", n.Name));
            Assert.Equal(2, b.Servers.Select(n => n.Id).Distinct().Count());
            favorite = Assert.Single(a.Servers).Id;
            await app.SetFavoriteServersAsync([favorite]);
            await app.SaveTunnelAsync(new TunnelRule { Id = "bound", Name = "Game", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = favorite, KillSwitch = true, Processes = ["sample.exe"] });
            var id = a.Subscriptions[0].Id;
            var off = await app.ManageSubscriptionAsync(new("edit", id, Enabled: false));
            Assert.True(off.TunnelStatuses["bound"].IsBlockedKillSwitch);
            Assert.NotEqual(favorite, Assert.Single(off.Servers).Id);
            var on = await app.ManageSubscriptionAsync(new("edit", id, Title: "Renamed", Enabled: true));
            Assert.Equal(favorite, on.Servers[0].Id);
            Assert.False(on.TunnelStatuses["bound"].IsBlockedKillSwitch);
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.ManageSubscriptionAsync(new("add", Source: Second)));
            await Assert.ThrowsAsync<InvalidDataException>(() => app.ManageSubscriptionAsync(new("replace", id, "bad source")));
            Assert.Equal(2, app.GetSnapshot().Servers.Count);
            Assert.DoesNotContain("example.invalid", JsonSerializer.Serialize(on));
            Assert.DoesNotContain("11111111", File.ReadAllText(Path.Combine(_root, "config.json")));
            foreach (var file in Directory.GetFiles(Path.Combine(_root, "profiles")))
                Assert.DoesNotContain("11111111", Encoding.UTF8.GetString(File.ReadAllBytes(file)));
        }
        using var restarted = Create();
        await restarted.InitializeAsync();
        var snapshot = restarted.GetSnapshot();
        Assert.Equal(favorite, Assert.Single(snapshot.FavoriteServers));
        Assert.Equal(favorite, snapshot.Tunnels.Single().TargetKey);
        Assert.Equal("Renamed", snapshot.Subscriptions[0].Title);
        Assert.Equal(2, snapshot.Servers.Count);
    }

    [Fact]
    public async Task LegacySourceMigratesOnceAndNewInstallDoesNotReadStaleCache()
    {
        var store = new ConfigStore(_root);
        var cfg = store.Load();
        cfg.SubscriptionUrl = "https://example.invalid/ref/dummy-token";
        cfg.FavoriteServers = ["Berlin"];
        cfg.MainPinnedServer = "Berlin";
        cfg.MainSelectionMode = "PinnedServer";
        cfg.FaceitFarServer = "Berlin";
        cfg.Tunnels = [new() { Id = "rule", Name = "Test", RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "Berlin" }];
        store.Save(cfg);
        string cached = Path.Combine(_root, "subscription_cache.yaml");
        File.WriteAllText(cached, Proxy);
        using (var app = Create())
        {
            await app.InitializeAsync();
            var snapshot = app.GetSnapshot();
            string key = snapshot.Servers.Single().Id;
            Assert.Equal(key, snapshot.MainPinnedServer);
            Assert.Equal(key, snapshot.FaceitFarServer);
            Assert.Equal(key, snapshot.FavoriteServers.Single());
            Assert.Equal(key, snapshot.Tunnels.Single().TargetKey);
            Assert.DoesNotContain("dummy-token", JsonSerializer.Serialize(snapshot));
            Assert.False(File.Exists(store.SubscriptionDataPath));
            Assert.False(File.Exists(cached));
            await app.ManageSubscriptionAsync(new("remove", snapshot.Subscriptions.Single().Id));
        }
        File.WriteAllText(cached, Proxy);
        using var after = Create();
        await after.InitializeAsync();
        Assert.Empty(after.GetSnapshot().Servers);
        Assert.Empty(after.GetSnapshot().Subscriptions);
    }

    [Fact]
    public async Task RefreshAllCommitsHealthySourceAndKeepsLastGoodCacheOnFailure()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        bool next = false;
        using var stop = new CancellationTokenSource();
        var worker = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using var client = await listener.AcceptTcpClientAsync(stop.Token);
                    using var stream = client.GetStream();
                    using var reader = new StreamReader(stream);
                    var line = await reader.ReadLineAsync(stop.Token);
                    while (!string.IsNullOrEmpty(await reader.ReadLineAsync(stop.Token))) { }
                    string body = line!.Contains("/first") ? (next ? Proxy.Replace("Berlin", "Frankfurt") : Proxy)
                        : next ? "<html>error</html>" : Second;
                    await stream.WriteAsync(Encoding.UTF8.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n{body}"), stop.Token);
                }
                catch (OperationCanceledException) { return; }
            }
        });
        try
        {
            using var app = Create();
            await app.InitializeAsync();
            var a = await app.ManageSubscriptionAsync(new("add", Source: $"http://127.0.0.1:{port}/first"));
            await app.ManageSubscriptionAsync(new("add", Source: $"http://127.0.0.1:{port}/other"));
            next = true;
            var result = await app.RefreshSubscriptionAsync();
            Assert.Contains(result.Servers, n => n.Name == "Frankfurt");
            Assert.Contains(result.Servers, n => n.Name == "Berlin" && n.Id != a.Servers.Single().Id);
            Assert.Null(result.Subscriptions[0].Meta.LastError);
            Assert.NotNull(result.Subscriptions[1].Meta.LastError);
            Assert.DoesNotContain("/other", JsonSerializer.Serialize(result));
        }
        finally { stop.Cancel(); await worker; }
    }

    [Fact]
    public void HistoryPersistsWithoutReplaysAndPrunesExpiredRows()
    {
        var ledger = new TrafficHistory(_root);
        string provider = Guid.NewGuid().ToString("N");
        var today = new DateTime(2026, 12, 13);
        var frame = new CoreTraffic(Guid.NewGuid().ToString("N"), [
            new(20261213, provider, "YouTube", 342, 6000000000),
            new(20251212, provider, "Old", 150, 7),
            new(20261101, provider, "Other", 100, 3)]);
        ledger.Record(frame, today);
        ledger.Record(frame, today);
        ledger.Record(frame with { Session = Guid.NewGuid().ToString("N") }, today);
        var reopened = new TrafficHistory(_root);
        var todayRows = reopened.Read(today, false);
        Assert.Equal(12000000000, Assert.Single(todayRows).Download);
        Assert.Equal(684, todayRows[0].Upload);
        Assert.Equal(2, reopened.Read(today, true).Count);
        reopened.Clear();
        Assert.Empty(ledger.Read(today, true));
    }

    [Fact]
    public async Task RestoreWithoutSecretsPreservesLocalSecretsAndCanUndo()
    {
        string path = Path.Combine(_root, "export.carbonbackup");
        using var first = Create();
        await first.InitializeAsync();
        var before = await first.ManageSubscriptionAsync(new("add", Source: Proxy, Title: "One"));
        await first.SetFavoriteServersAsync([before.Servers.Single().Id]);
        await first.SetChromeCompatibilityAsync(false);
        var prefs = new UiPreferencesStore(_root);
        prefs.Save(new("sakura"));
        await first.ExportBackupAsync(path);
        string backup = File.ReadAllText(path);
        Assert.DoesNotContain("11111111", backup);
        Assert.DoesNotContain("example.invalid", backup);
        Assert.DoesNotContain("apiSecret", backup);
        Assert.DoesNotContain("maskedSourceUrl", backup);
        Assert.DoesNotContain("vless://", backup);
        string other = Directory.CreateDirectory(Path.Combine(_root,"other")).FullName;
        using var second = Create(other);
        await second.InitializeAsync();
        var saved = await second.ManageSubscriptionAsync(new("add", Source: Second, Title: "Two"));
        var summary = second.InspectBackup(path);
        Assert.Equal(1, summary.Summary.MissingSources);
        var restored = await second.RestoreBackupAsync(summary.Backup);
        Assert.True(restored.Subscriptions[0].NeedsSource);
        Assert.False(restored.ChromeCompatibilityEnabled);
        Assert.Equal("sakura", new UiPreferencesStore(other).Read().Accent);
        Assert.Equal(saved.Servers.Single().Id, restored.Servers.Single().Id);
        var linked = await second.ManageSubscriptionAsync(new("link", restored.Subscriptions[0].Id,
            MatchId: saved.Subscriptions[0].Id));
        Assert.Equal(saved.Servers.Single().Id, linked.FavoriteServers.Single());
        var undone = await second.RestoreBackupAsync(second.InspectBackup(null).Backup);
        Assert.True(undone.ChromeCompatibilityEnabled);
        Assert.Empty(undone.FavoriteServers);
        Assert.Single(undone.Subscriptions);
        File.WriteAllText(path, """{"version":1,"apiSecret":"no"}""");
        Assert.Throws<InvalidDataException>(() => SettingsBackup.Read(path));
    }

    [Fact]
    public void QrImportIsLocalAndReturnsAOneTimeMaskedPreview()
    {
        const string url = "https://example.invalid/sub/test-only";
        var writer = new ZXing.BarcodeWriterPixelData
        {
            Format = ZXing.BarcodeFormat.QR_CODE,
            Options = new ZXing.Common.EncodingOptions { Width = 360, Height = 360, Margin = 4 }
        };
        var pixels = writer.Write("incy://add/" + url);
        var qr = new QrImport();
        var preview = qr.Decode(pixels.Pixels, pixels.Width, pixels.Height);
        Assert.NotNull(preview);
        Assert.DoesNotContain("test-only", preview.Description);
        Assert.Equal(url, qr.Resolve(preview.Token));
        qr.Forget();
        Assert.Throws<InvalidOperationException>(() => qr.Resolve(preview.Token));
        Assert.Throws<InvalidDataException>(() => SubscriptionCatalog.Inspect("file:///C:/test"));
        Assert.True(SubscriptionCatalog.Inspect(Proxy).Local);
        Assert.Null(qr.Decode(new byte[64 * 64 * 4], 64, 64));
    }
}
