using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public class CatalogIdentityTests
{
    private static string Endpoint(string label, string host = "one") =>
        $"vless://11111111-1111-1111-1111-111111111111@{host}.example.org:443#{label}";

    [Fact]
    public async Task ReorderedTransportFieldsDoNotBreakAPin()
    {
        static string Config(string options) => $$"""
            proxies:
              - name: Germany A
                type: vless
                server: 127.0.0.2
                port: 31242
                uuid: 11111111-1111-1111-1111-111111111111
                network: ws
                ws-opts: {{options}}
            """;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = limit.Token;
        string body = Config("{path: /one, headers: {Host: test.invalid}}");
        var dir = Directory.CreateTempSubdirectory("order-");
        using var panel = new LocalHttpServer((_, _) => (200, "OK", [], Encoding.UTF8.GetBytes(body)));
        try
        {
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync(ct);
            var server = Assert.Single((await app.ManageSubscriptionAsync(new("add", Source: panel.Origin), ct)).Servers);
            await app.SelectMainCountryAsync("DE", server.Id, ct);
            body = Config("{headers: {Host: test.invalid}, path: /one}");
            Assert.Equal(server.Id, (await app.RefreshSubscriptionAsync(ct: ct)).MainPinnedServer);
            body = Config("{headers: {Host: test.invalid}, path: /two}");
            Assert.NotEqual(server.Id, (await app.RefreshSubscriptionAsync(ct: ct)).MainPinnedServer);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData("same")]
    [InlineData("renamed")]
    [InlineData("reused")]
    [InlineData("returned")]
    [InlineData("duplicate")]
    public async Task BackupDoesNotTransferPinsToAReplacementWithTheSameLabel(string change)
    {
        string body = Endpoint("A") + "\n" + Endpoint("Keep", "two");
        var dir = Directory.CreateTempSubdirectory("restore-bindings-");
        string path = Path.Combine(dir.FullName, "before.carbonbackup");
        using var panel = new LocalHttpServer((_, _) => (200, "OK", [], Encoding.UTF8.GetBytes(body)));
        try
        {
            VpnController Create() => new(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            string key, neighbour, provider;
            using (var app = Create())
            {
                await app.InitializeAsync();
                var initial = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
                key = initial.Servers[0].Id;
                neighbour = initial.Servers[1].Id;
                provider = initial.Servers[0].ProviderId;
                await app.SelectMainCountryAsync(initial.Servers[0].CountryCode, key);
                await app.SaveTunnelAsync(new() { Id = "call", Name = "Call", Domains = ["voice.example.org"],
                    RouteMode = TunnelRouteMode.PinnedServer, TargetKey = key, KillSwitch = true });
                await app.SetFavoriteServersAsync([key, neighbour]);
                await app.ExportBackupAsync(path);
                body = Endpoint("Keep", "two");
                if (change == "returned") await app.RefreshSubscriptionAsync();
                body += "\n" + (change switch
                {
                    "same" => Endpoint("A"),
                    "renamed" => Endpoint("New") + "\n" + Endpoint("A", "other"),
                    "duplicate" => Endpoint("New") + "\n" + Endpoint("Twin") + "\n" + Endpoint("A", "other"),
                    _ => Endpoint("A", "other")
                });
                await app.RefreshSubscriptionAsync();
            }
            using var next = Create();
            await next.InitializeAsync();
            var review = next.InspectBackup(path);
            Assert.Equal(change is "same" or "renamed" ? 0 : 1, review.Summary.UnresolvedServers);
            var restored = await next.RestoreBackupAsync(review.Backup);
            Assert.Equal(restored.MainPinnedServer, restored.Tunnels.Single().TargetKey);
            Assert.Contains(neighbour, restored.FavoriteServers);
            Assert.Contains(restored.MainPinnedServer!, restored.FavoriteServers);
            if (change is "same" or "renamed")
                Assert.Equal(change == "same" ? key : SubscriptionCatalog.Key(provider, "New"), restored.MainPinnedServer);
            else
                Assert.DoesNotContain(restored.Servers, n => n.Id == restored.MainPinnedServer);

            // Explicitly selecting the replacement creates a new, restorable choice.
            await next.SelectMainCountryAsync(restored.Servers.Single(n => n.Id == key).CountryCode, key);
            await next.ExportBackupAsync(path);
            string backup = await File.ReadAllTextAsync(path);
            Assert.DoesNotContain("example.org:443", backup);
            Assert.DoesNotContain("11111111-", backup);
            var fresh = await next.RestoreBackupAsync(next.InspectBackup(path).Backup);
            Assert.Equal(key, fresh.MainPinnedServer);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AttachingAMissingSourceDoesNotSilentlyRemoveARequiredHop(bool linkExisting)
    {
        const string original = """
            proxies:
              - {name: Germany Relay, type: socks5, server: 127.0.0.2, port: 11001, udp: true}
              - {name: Germany Call, type: socks5, server: 127.0.0.2, port: 11002, udp: true, dialer-proxy: Germany Relay}
            """;
        const string other = """
            proxies:
              - {name: Germany Call, type: socks5, server: 127.0.0.3, port: 11003, udp: true}
            """;
        var root = Directory.CreateTempSubdirectory("restore-relay-");
        try
        {
            string file = Path.Combine(root.FullName, "before.carbonbackup");
            using (var first = new VpnController(root.CreateSubdirectory("a").FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true })
            {
                await first.InitializeAsync();
                var saved = await first.ManageSubscriptionAsync(new("add", Source: original));
                var call = saved.Servers.Single(n => n.Name == "Germany Call");
                Assert.True(call.RequiresHop);
                await first.SelectMainCountryAsync(call.CountryCode, call.Id);
                await first.SaveTunnelAsync(new() { Id = "call", Name = "Call", Domains = ["voice.example.org"],
                    RouteMode = TunnelRouteMode.PinnedServer, TargetKey = call.Id });
                await first.ExportBackupAsync(file);
            }
            string second = root.CreateSubdirectory("b").FullName;
            using (var app = new VpnController(second, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                string? match = linkExisting
                    ? (await app.ManageSubscriptionAsync(new("add", Source: other))).Subscriptions.Single().Id : null;
                var review = app.InspectBackup(file);
                var restored = await app.RestoreBackupAsync(review.Backup);
                var slot = restored.Subscriptions.Single(p => p.NeedsSource);
                var result = await app.ManageSubscriptionAsync(linkExisting
                    ? new("link", slot.Id, MatchId: match) : new("replace", slot.Id, Source: other));
                var replacement = Assert.Single(result.Servers);
                Assert.False(replacement.RequiresHop);
                Assert.NotEqual(replacement.Id, result.MainPinnedServer);
                Assert.NotEqual(replacement.Id, Assert.Single(result.Tunnels).TargetKey);
                Assert.Equal(1, review.Summary.UnresolvedServers);
            }
            using var reopened = new VpnController(second, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await reopened.InitializeAsync();
            Assert.Equal("REJECT", (await reopened.AnalyzeRouteAsync(new(Host: "voice.example.org"))).Prediction!.Target);
            Assert.Equal("REJECT", (await reopened.AnalyzeRouteAsync(new(Host: "normal.example.org"))).Prediction!.Target);
            var plain = reopened.GetSnapshot().Servers.Single();
            Assert.Equal(1, reopened.InspectBackup(file).Summary.UnresolvedServers);
            await reopened.SelectMainCountryAsync(plain.CountryCode, plain.Id);
            Assert.Equal(plain.Id, (await reopened.AnalyzeRouteAsync(new(Host: "normal.example.org"))).Prediction!.Target);
            Assert.Equal("REJECT", (await reopened.AnalyzeRouteAsync(new(Host: "voice.example.org"))).Prediction!.Target);
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReopeningTheSameLocalRevisionKeepsPinsButAnUnrelatedReplacementCannotClaimThem(bool reopen)
    {
        var root = Directory.CreateTempSubdirectory("lost-profile-");
        try
        {
            var store = new ConfigStore(root.FullName);
            var cfg = store.Load();
            var profile = new SubscriptionProfile();
            var catalog = new SubscriptionCatalog(root.FullName);
            string body = Endpoint("A");
            var entry = catalog.Stage(SubscriptionCatalog.Create(profile, new SourcePayload("", body),
                SubscriptionService.ParseSubscriptionYaml(body).Nodes, new()));
            var key = entry.Nodes.Single().Name;
            cfg.MainSelectionMode = "PinnedServer";
            cfg.Profiles = [entry.Profile];
            cfg.MainPinnedServer = cfg.GameServer = key;
            cfg.Tunnels = [new() { Id = "voice", Name = "Voice", Domains = ["voice.example.org"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = key }];
            store.Save(cfg);
            string backup = Path.Combine(root.FullName, "saved.carbonbackup");
            await File.WriteAllBytesAsync(backup, SettingsBackup.Capture(cfg, "carbon").SerializeToUtf8Bytes());
            string path = Path.Combine(root.FullName, "profiles", entry.Profile.Revision + ".dat");
            using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
            using (File.Open(path + ".bak", FileMode.Open, FileAccess.Read, FileShare.None))
                await app.InitializeAsync();
            Assert.Empty(app.GetSnapshot().Servers);
            var result = await app.ManageSubscriptionAsync(reopen ? new("retryLocal", profile.Id)
                : new("replace", profile.Id, Source: Endpoint("A", "other")));
            Assert.Equal(key, Assert.Single(result.Servers).Id);
            Assert.Equal(reopen, result.MainPinnedServer == key);
            Assert.Equal(result.MainPinnedServer, Assert.Single(result.Tunnels).TargetKey);
            Assert.Equal(result.MainPinnedServer, store.Load().GameServer);
            Assert.Equal(reopen ? key : "REJECT",
                (await app.AnalyzeRouteAsync(new(Host: "voice.example.org"))).Prediction!.Target);
            Assert.Equal(reopen ? 0 : 1, app.InspectBackup(backup).Summary.UnresolvedServers);
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void BackupServerTokenCannotBeReusedAcrossProfilesOrForMultipleServers()
    {
        var first = Guid.NewGuid().ToString("N");
        string a = SubscriptionCatalog.Key(first, "one");
        string b = SubscriptionCatalog.Key(first, "two");
        string token = SubscriptionCatalog.Key(first, "earlier");
        string foreign = SubscriptionCatalog.Key(Guid.NewGuid().ToString("N"), "earlier");
        var backup = SettingsBackup.Capture(new AppConfig { FavoriteServers = [a, b] }, "carbon");
        foreach (Dictionary<string, string> invalid in new Dictionary<string, string>[]
            { new() { [a] = foreign }, new() { [a] = token, [b] = token }, new() { [b] = "unknown" } })
            Assert.Throws<InvalidDataException>(() => (backup with { BackupKeys = invalid }).SerializeToUtf8Bytes());
    }

    [Fact]
    public void RestoreNeverRemovesLocalRequestRestrictionsAndTransfersExplicitRestrictions()
    {
        var strict = new AppConfig { HideDeviceHwid = true, SubscriptionRequestsPaused = true };
        var loose = SettingsBackup.Capture(new AppConfig(), "carbon");
        var copy = SettingsBackup.ReadBytes(SettingsBackup.Capture(strict, "carbon").SerializeToUtf8Bytes());
        loose.Apply(strict, []);
        Assert.True(strict.HideDeviceHwid);
        Assert.True(strict.SubscriptionRequestsPaused);
        var fresh = new AppConfig();
        copy.Apply(fresh, []);
        Assert.True(fresh.HideDeviceHwid);
        Assert.True(fresh.SubscriptionRequestsPaused);
    }

    [Theory]
    [InlineData("renamed")]
    [InlineData("replaced")]
    [InlineData("ambiguous")]
    [InlineData("deleted")]
    [InlineData("credentials")]
    public async Task ALabelIsNotProofOfIdentity(string change)
    {
        string body = Endpoint("A") + "\n" + Endpoint("Keep", "two");
        var dir = Directory.CreateTempSubdirectory("identity-");
        using LocalHttpServer panel = new((_, _) => (200, "OK", [], Encoding.UTF8.GetBytes(body)));
        try
        {
            using (var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
            }
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            string provider = Assert.Single(cfg.Profiles!).Id;
            string Key(string label) => SubscriptionCatalog.Key(provider, label);
            cfg.MainSelectionMode = "PinnedServer";
            cfg.MainPinnedServer = cfg.GameServer = Key("A");
            cfg.FavoriteServers = [Key("A"), Key("Keep")];
            cfg.Tunnels = [new() { Id = "voice", Name = "Voice", Domains = ["voice.example.org"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = Key("A"), KillSwitch = true },
                new() { Id = "work", Name = "Work", Domains = ["work.example.org"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = Key("Keep") }];
            store.Save(cfg);
            using var next = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await next.InitializeAsync();
            body = Endpoint("Keep", "two") + (change switch
            {
                "renamed" => "\n" + Endpoint("Renamed"),
                "ambiguous" => "\n" + Endpoint("Renamed") + "\n" + Endpoint("Duplicate"),
                "replaced" => "\n" + Endpoint("A", "other"),
                "credentials" => "\n" + Endpoint("A").Replace("11111111-", "22222222-"),
                _ => ""
            });
            var after = await next.RefreshSubscriptionAsync();
            Assert.Null(after.Subscription.LastError);
            var saved = store.Load();
            Assert.Equal(Key("Keep"), saved.Tunnels[1].TargetKey);
            Assert.Contains(Key("Keep"), saved.FavoriteServers);
            Assert.True(saved.Tunnels[0].KillSwitch);
            Assert.Equal(saved.MainPinnedServer, saved.Tunnels[0].TargetKey);
            Assert.Equal(saved.MainPinnedServer, saved.GameServer);
            if (change == "renamed")
            {
                Assert.Equal(Key("Renamed"), saved.MainPinnedServer);
                Assert.Contains(Key("Renamed"), saved.FavoriteServers);
                Assert.DoesNotContain(Key("A"), saved.FavoriteServers);
            }
            else
            {
                Assert.DoesNotContain(after.Servers, n => n.Id == saved.MainPinnedServer);
                // Even if the label returns later, a missing pin stays closed pending a user decision.
                body = Endpoint("Keep", "two") + "\n" + Endpoint("A", "other");
                var again = await next.RefreshSubscriptionAsync();
                Assert.DoesNotContain(again.Servers, n => n.Id == again.MainPinnedServer);
            }
        }
        finally { dir.Delete(true); }
    }
}
