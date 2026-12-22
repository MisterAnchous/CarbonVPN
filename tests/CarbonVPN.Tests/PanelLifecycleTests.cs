using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public class PanelLifecycleTests
{
    private const string Good = "vless://11111111-1111-1111-1111-111111111111@fixture.example.org:443#Device%20limit%20reached";
    private const string Status = "socks://192.0.2.1:1#Device%20limit%20reached";
    private const string StatusYaml = """
        proxies:
          - { name: Device limit reached, type: socks5, server: 192.0.2.1, port: 1 }
        """;
    private const string StatusJson = """
        [{"remarks":"Device limit reached","outbounds":[{"tag":"proxy","protocol":"blackhole","settings":{}}]}]
        """;

    [Theory]
    [InlineData(Status)]
    [InlineData(StatusYaml)]
    [InlineData(StatusJson)]
    [InlineData("encoded")]
    public async Task Http200StatusIsNotAnExitAndDoesNotTriggerMoreRequests(string response)
    {
        int calls = 0;
        if (response == "encoded") response = Convert.ToBase64String(Encoding.UTF8.GetBytes(Status));
        using LocalHttpServer panel = new((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return (200, "OK", new() { ["Announce"] = "base64:" + Convert.ToBase64String("Device limit reached"u8),
                ["X-Hwid-Active"] = "true" }, Encoding.UTF8.GetBytes(response));
        });
        await Assert.ThrowsAsync<SubscriptionDeviceLimitException>(() =>
            SubscriptionService.DownloadDetailedAsync(panel.Origin, null, null, null, null, null, CancellationToken.None));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ARealEndpointWithAStatusLikeLabelStillWorks()
    {
        using LocalHttpServer panel = new((_, _) =>
            (200, "OK", new() { ["Announce"] = "Device limit reached" }, Encoding.UTF8.GetBytes(Good)));
        var (_, _, result) = await SubscriptionService.DownloadDetailedAsync(panel.Origin, null, null, null, null, null, CancellationToken.None);
        Assert.Equal("fixture.example.org", Assert.Single(result.Nodes).Server);
    }

    [Theory]
    [InlineData("automatic")]
    [InlineData("profile")]
    [InlineData("global")]
    public async Task RevokingPermissionCancelsTheOutstandingRequestBeforeAnyRedirect(string action)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        var dir = Directory.CreateTempSubdirectory("panel-permission-");
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0, redirected = 0, manualIdentity = 0;
        using LocalHttpServer panel = new((url, headers) =>
        {
            if (url == "/continued") Interlocked.Increment(ref redirected);
            int call = Interlocked.Increment(ref calls);
            if (call == 2)
            {
                entered.TrySetResult();
                release.Wait(TimeSpan.FromSeconds(8));
                return (302, "Found", new() { ["Location"] = "/continued" }, []);
            }
            if (call >= 3 && headers.ContainsKey("x-hwid")) Interlocked.Increment(ref manualIdentity);
            return (200, "OK", [], Encoding.UTF8.GetBytes(Good));
        });
        VpnController Create() => new(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, TestUnmetered = () => true };
        try
        {
            string id;
            using (var setup = Create())
            {
                await setup.InitializeAsync(ct);
                var state = await setup.ManageSubscriptionAsync(new("add", Source: panel.Origin,
                    HwidConsent: true, AutoUpdate: true), ct);
                id = Assert.Single(state.Subscriptions).Id;
            }

            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            var profile = Assert.Single(cfg.Profiles!);
            var old = DateTimeOffset.UtcNow.AddDays(-2);
            profile.Meta.UpdatedAt = old;
            store.SaveProfileJson(cfg);
            using var app = Create();
            await app.InitializeAsync(ct);
            var refresh = app.ManageSubscriptionAsync(new("scheduled"), ct);
            await entered.Task.WaitAsync(ct);
            try
            {
                Task<AppStateSnapshot> change = action switch
                {
                    "automatic" => app.ManageSubscriptionAsync(new("edit", id, AutoUpdate: false), ct),
                    "profile" => app.ManageSubscriptionAsync(new("edit", id, HwidMode: "denied"), ct),
                    _ => app.SetHideDeviceHwidAsync(true, ct)
                };
                await Task.WhenAll(refresh, change).WaitAsync(TimeSpan.FromSeconds(3), ct);
            }
            finally { release.Set(); }
            var saved = Assert.Single(store.Load().Profiles!);
            Assert.Equal(old, saved.Meta.UpdatedAt);
            Assert.Null(saved.Meta.LastError);
            Assert.Equal(action != "automatic", saved.AutoUpdate);
            Assert.Equal(0, redirected);
            var manual = await app.ManageSubscriptionAsync(new("refresh", id), ct);
            Assert.Equal(3, calls);
            Assert.Equal(action == "automatic" ? 1 : 0, manualIdentity);
            Assert.True(Assert.Single(manual.Subscriptions).Meta.UpdatedAt > old);
        }
        finally { release.Set(); dir.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReplacingSourceCancelsAStalledManualRefreshAndAllowsTheNewRequest(bool preview)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = limit.Token;
        var dir = Directory.CreateTempSubdirectory("panel-replace-");
        using var release = new ManualResetEventSlim();
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int oldCalls = 0, replacements = 0;
        using LocalHttpServer old = new((_, _) =>
        {
            if (Interlocked.Increment(ref oldCalls) == 1) return (200, "OK", [], Encoding.UTF8.GetBytes(Good));
            entered.TrySetResult();
            release.Wait(TimeSpan.FromSeconds(10));
            return (302, "Found", new() { ["Location"] = "/stale" }, []);
        });
        using LocalHttpServer replacement = new((_, _) =>
        {
            Interlocked.Increment(ref replacements);
            return (200, "OK", [], Encoding.UTF8.GetBytes(Good.Replace("fixture.", "new.").Replace("Device", "Replacement")));
        });
        try
        {
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync(ct);
            var first = await app.ManageSubscriptionAsync(new("add", Source: old.Origin), ct);
            string id = Assert.Single(first.Subscriptions).Id;
            var refresh = app.ManageSubscriptionAsync(new("refresh", id), ct);
            await entered.Task.WaitAsync(ct);
            SubscriptionChange change = new("replace", id, Source: replacement.Origin);
            async Task<AppStateSnapshot> ReplaceAsync() => preview
                ? await app.AcceptImportAsync(await app.ReviewImportAsync(change, ct), ct)
                : await app.ManageSubscriptionAsync(change, ct);
            var replacing = ReplaceAsync();
            await Task.WhenAll(refresh, replacing).WaitAsync(TimeSpan.FromSeconds(3), ct);
            Assert.False(release.IsSet);
            release.Set();
            Assert.Equal(1, replacements);
            Assert.Equal(id, Assert.Single((await replacing).Subscriptions).Id);
            Assert.Contains("Replacement", Assert.Single((await replacing).Servers).Name);
            await app.ManageSubscriptionAsync(new("refresh", id), ct);
            Assert.Equal(2, replacements);
            Assert.Equal(2, oldCalls);
        }
        finally { release.Set(); dir.Delete(true); }
    }

    [Fact]
    public async Task Http403WithoutFormatNegotiationMustNotChangeIdentity()
    {
        int calls = 0;
        using LocalHttpServer panel = new((_, _) => Interlocked.Increment(ref calls) == 1
            ? (403, "Forbidden", [], "Access denied"u8.ToArray()) : (200, "OK", [], Encoding.UTF8.GetBytes(Good)));
        var failure = await Assert.ThrowsAsync<SubscriptionAccessException>(() =>
            SubscriptionService.DownloadDetailedAsync(panel.Origin, null, null, null, null, null, CancellationToken.None));
        Assert.Equal(SubscriptionIssue.SUBSCRIPTION_FORBIDDEN, failure.Issue);
        Assert.Equal(1, calls);
    }

    [Theory]
    [InlineData("<html><p>If your subscription expired, contact support.</p></html>")]
    [InlineData("Subscription expired: false")]
    [InlineData("Has your subscription expired?")]
    [InlineData("Если подписка истекла, откройте страницу помощи.")]
    [InlineData("HWID is not required for this request")]
    [InlineData("{\"description\":\"Subscription disabled\", \"active\":true}")]
    public async Task AmbiguousPanelDenialDoesNotRevokeAccessOrRequestAnId(string text)
    {
        var dir = Directory.CreateTempSubdirectory("panel-message-");
        bool fail = false;
        int requests = 0;
        using var panel = new LocalHttpServer((_, _) =>
        {
            Interlocked.Increment(ref requests);
            return fail ? (403, "Forbidden", [], Encoding.UTF8.GetBytes(text)) :
                (200, "OK", [], Encoding.UTF8.GetBytes(Good));
        });
        try
        {
            using (var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
                fail = true;
                var denied = await app.RefreshSubscriptionAsync();
                Assert.Equal("SUBSCRIPTION_FORBIDDEN", denied.Subscription.AccessIssue);
                Assert.Single(denied.Servers);
            }
            using var next = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await next.InitializeAsync();
            Assert.Single(next.GetSnapshot().Servers);
            Assert.Equal(2, requests);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData("Your subscription has expired. Contact support.")]
    [InlineData("Ваша подписка отключена!")]
    [InlineData("{\"detail\":\"Subscription disabled\"}")]
    [InlineData("{\"message\":\"Subscription is disabled\"}")]
    [InlineData("Подписка истекла")]
    public void DirectPanelDecisionStillBlocksAccess(string text)
    {
        Assert.Equal(SubscriptionIssue.SUBSCRIPTION_INACTIVE,
            SubscriptionAccess.Classify([], System.Net.HttpStatusCode.Forbidden, text));
    }

    [Fact]
    public async Task ExplicitWithdrawalPersistsAcrossErrorsAndOfflineRestartUntilRenewal()
    {
        var dir = Directory.CreateTempSubdirectory("panel-");
        int status = 200;
        using LocalHttpServer panel = new((_, _) => status switch
        {
            200 => (200, "OK", [], Encoding.UTF8.GetBytes(Good)),
            403 => (403, "Forbidden", [], "Subscription disabled"u8.ToArray()),
            201 => (200, "OK", new() { ["Subscription-Userinfo"] = "expire=1700000000" }, Encoding.UTF8.GetBytes(Good)),
            202 => (200, "OK", [], "<html>Connect first</html>"u8.ToArray()),
            203 => (200, "OK", [], "Your subscription is disabled."u8.ToArray()),
            404 => (403, "Forbidden", [], []),
            _ => (500, "Unavailable", [], [])
        });
        try
        {
            using (var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
                Assert.Single(added.Servers);
                status = 201;
                Assert.Single((await app.RefreshSubscriptionAsync()).Servers);
                status = 203;
                Assert.Single((await app.RefreshSubscriptionAsync()).Servers);
                status = 403;
                var denied = await app.RefreshSubscriptionAsync();
                Assert.Empty(denied.Servers);
                Assert.Equal("SUBSCRIPTION_INACTIVE", denied.Subscription.AccessIssue);
                foreach (int failure in new[] { 500, 404, 202, 201 })
                {
                    status = failure;
                    var failed = await app.RefreshSubscriptionAsync();
                    Assert.Empty(failed.Servers);
                    Assert.Equal("SUBSCRIPTION_INACTIVE", failed.Subscription.AccessIssue);
                    Assert.True(Assert.Single(failed.Subscriptions).AccessWithdrawn);
                }
            }
            using var next = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await next.InitializeAsync();
            Assert.Empty(next.GetSnapshot().Servers);
            status = 200;
            var renewed = await next.RefreshSubscriptionAsync();
            Assert.Single(renewed.Servers);
            Assert.Null(renewed.Subscription.AccessIssue);
        }
        finally { dir.Delete(true); }
    }
    [Theory]
    [InlineData(true, true)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public async Task CountrySourceLossNeverPresentsAnotherSubscriptionUntilExplicitRepair(bool remove, bool automatic)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        var dir = Directory.CreateTempSubdirectory("source-loss-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.AutoPingEnabled = false;
            store.Save(cfg);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true, ForeignVpnForTests = new(), RecoveryProbeForTests = (_, _) => Task.FromResult(true) };
            await app.InitializeAsync(ct);
            using var first = new LoopbackExit.TaggedFakeSocks5Proxy("A");
            using var second = new LoopbackExit.TaggedFakeSocks5Proxy("B");
            first.Start();
            second.Start();
            string Source(int port) => $"proxies:\n  - {{name: Germany, type: socks5, server: 127.0.0.2, port: {port}}}";
            var original = await app.ManageSubscriptionAsync(new("add", Source: Source(first.Port), Title: "Home"), ct);
            string home = Assert.Single(original.Subscriptions).Id;
            var both = await app.ManageSubscriptionAsync(new("add", Source: Source(second.Port), Title: "Other"), ct);
            string other = Assert.Single(both.Subscriptions, p => p.Id != home).Id;
            await app.SelectMainCountryAsync("DE", null, ct);
            await app.SetMainRecoveryAsync(new() { Enabled = automatic, ProfileIds = [home] }, ct);
            await app.StartCoreAsync(ct: ct);
            try
            {
                using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
                var blocked = await app.ManageSubscriptionAsync(remove ? new("remove", home) : new("edit", home, Enabled: false), ct);
                Assert.Equal("REJECT", await api.SelectorAsync("MAIN-VPN", ct));
                Assert.Equal(home, Assert.Single(Assert.IsType<string[]>(blocked.MainRecovery.ProfileIds)));
                Assert.Equal(0, second.Accepted);
                Assert.NotEqual("Other", blocked.Subscription.Title);
                Assert.Equal(0, blocked.Subscription.NodeCount);
                var fixedSource = await app.SetMainRecoveryAsync(blocked.MainRecovery with { ProfileIds = [other] }, ct);
                Assert.Equal("Other", fixedSource.Subscription.Title);
                Assert.NotEqual("REJECT", await api.SelectorAsync("MAIN-VPN", ct));
                Assert.Equal(automatic, fixedSource.MainRecovery.Enabled);
                Assert.Equal(other, Assert.Single(Assert.IsType<string[]>(store.Load().MainRecovery.ProfileIds)));
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task MainWithdrawalPointsToItsOwnProfileWhileAnotherProviderIsStillAvailable(bool pinned)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = limit.Token;
        bool denied = false;
        using var first = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var second = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        first.Start();
        second.Start();
        string Source(int port) => $"proxies:\n  - {{name: Germany, type: socks5, server: 127.0.0.2, port: {port}}}";
        using LocalHttpServer panel = new((_, _) => denied
            ? (403, "Forbidden", [], "Subscription disabled"u8.ToArray())
            : (200, "OK", [], Encoding.UTF8.GetBytes(Source(second.Port))));
        var dir = Directory.CreateTempSubdirectory("renewal-two-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            store.Save(cfg);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true, ForeignVpnForTests = new(), RecoveryProbeForTests = (_, _) => Task.FromResult(true) };
            await app.InitializeAsync(ct);
            var original = await app.ManageSubscriptionAsync(new("add", Source: Source(first.Port)), ct);
            var other = Assert.Single(original.Subscriptions);
            var both = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin, AutoUpdate: false), ct);
            var main = Assert.Single(both.Servers, n => n.ProviderId != other.Id);
            await app.SelectMainCountryAsync("DE", pinned ? main.Id : null, ct);
            if (!pinned) await app.SetMainRecoveryAsync(new() { Enabled = true, ProfileIds = [main.ProviderId] }, ct);
            await app.StartCoreAsync(ct: ct);
            try
            {
                using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
                Assert.Equal(main.Id, await api.SelectorAsync("MAIN-VPN", ct));
                denied = true;
                var blocked = await app.RefreshSubscriptionAsync(ct: ct);
                Assert.Equal(other.Id, Assert.Single(blocked.Servers).ProviderId);
                Assert.Equal("REJECT", await api.SelectorAsync("MAIN-VPN", ct));
                Assert.Equal("access", app.GetTrayState().RecoveryIssue);
                Assert.True(blocked.MainAccessWithdrawn);
                Assert.Equal("SUBSCRIPTION_INACTIVE", blocked.Subscription.AccessIssue);
                Assert.Equal(0, first.Accepted);
                denied = false;
                var renewed = await app.RefreshSubscriptionAsync(ct: ct);
                Assert.False(renewed.MainAccessWithdrawn);
                Assert.Null(renewed.Subscription.AccessIssue);
                Assert.Equal(main.Id, await api.SelectorAsync("MAIN-VPN", ct));
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LogonAfterWithdrawalKeepsTheBlockUntilRenewedUnlessManuallyStopped(bool stop)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        int requests = 0;
        bool denied = false;
        using LocalHttpServer panel = new((_, _) =>
        {
            Interlocked.Increment(ref requests);
            return denied ? (403, "Forbidden", [], "Subscription disabled"u8.ToArray())
                : (200, "OK", [], "proxies:\n  - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}"u8.ToArray());
        });
        var dir = Directory.CreateTempSubdirectory("renewal-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.AutoPingEnabled = false;
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            store.Save(cfg);
            VpnController Create() => new(dir.FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true, ForeignVpnForTests = new(), RecoveryProbeForTests = (_, _) => Task.FromResult(true) };
            string server;
            using (var app = Create())
            {
                await app.InitializeAsync(ct);
                var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin, AutoUpdate: false), ct);
                server = Assert.Single(added.Servers).Id;
                await app.SelectMainCountryAsync("DE", server, ct);
                denied = true;
                var blocked = await app.RefreshSubscriptionAsync(ct: ct);
                Assert.True(Assert.Single(blocked.Subscriptions).AccessWithdrawn);
                Assert.Empty(blocked.Servers);
            }
            int before = requests;
            using var next = Create();
            await next.InitializeAsync(ct);
            await next.StartAtLogonAsync(ct);
            try
            {
                Assert.Equal(before, requests);
                var blocked = next.GetTrayState();
                Assert.True(blocked.CoreRunning && blocked.MainBlocked && !blocked.MainConfirmed);
                Assert.Equal("access", blocked.RecoveryIssue);
                using var api = new MihomoApiClient(next.ActiveApiPort!.Value, next.ActiveApiSecret!);
                Assert.Equal("REJECT", await api.SelectorAsync("MAIN-VPN", ct));
                var pid = next.CoreProcessId;
                if (stop) await next.StopCoreAsync(ct);
                denied = false;
                var renewed = await next.RefreshSubscriptionAsync(ct: ct);
                Assert.False(Assert.Single(renewed.Subscriptions).AccessWithdrawn);
                Assert.Equal(server, Assert.Single(renewed.Servers).Id);
                Assert.Equal(before + 1, requests);
                if (stop)
                {
                    Assert.False(renewed.CoreRunning);
                    Assert.False(next.GetTrayState().Starting);
                }
                else
                {
                    while (!next.GetTrayState().MainConfirmed) await Task.Delay(20, ct);
                    Assert.Equal(pid, next.CoreProcessId);
                    Assert.Equal(server, await api.SelectorAsync("MAIN-VPN", ct));
                }
            }
            finally { await next.StopCoreAsync(); }
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task MissingReviewAndBackupUndoNeverAuthorizeDirectRules()
    {
        const string body = """
            proxies:
              - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}
            rules:
              - DOMAIN,fixture.invalid,DIRECT
            """;
        var dir = Directory.CreateTempSubdirectory("review-undo-");
        try
        {
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var added = await app.ManageSubscriptionAsync(new("add", Source: body));
            string fingerprint = Assert.Single(added.Subscriptions).ClashRules!.Fingerprint;
            string backup = Path.Combine(dir.FullName, "off.carbonbackup");
            await app.ExportBackupAsync(backup);
            var store = new ConfigStore(dir.FullName);
            void Check(AppStateSnapshot state, bool approved)
            {
                Assert.Equal(approved, Assert.Single(state.Subscriptions).ClashRules!.Approved);
                var cfg = store.Load();
                Assert.Equal(approved, cfg.ProviderRuleApprovals?.Contains(fingerprint) == true);
                var nodes = new SubscriptionCatalog(dir.FullName).Load(Assert.Single(cfg.Profiles!)).Nodes;
                var generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
                Assert.Equal(approved, generated.Yaml.Contains("DOMAIN,fixture.invalid,DIRECT", StringComparison.Ordinal));
            }
            Check(await app.SetProviderRulesAsync(true), false);
            Check(await app.SetProviderRulesAsync(true, reviewed: [fingerprint]), true);
            Check(await app.RestoreBackupAsync(app.InspectBackup(backup).Backup), false);
            var undone = await app.RestoreBackupAsync(app.InspectBackup(null).Backup);
            Assert.True(undone.ProviderRulesEnabled);
            Check(undone, false);
            Check(await app.SetProviderRulesAsync(true, reviewed: [fingerprint]), true);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task ChangedClashPermissionsMustWaitForANewReview()
    {
        const string catalog = "proxies:\n  - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}\nrules:\n  - DOMAIN,fixture.invalid,";
        string body = catalog + "Berlin";
        using LocalHttpServer panel = new((_, _) => (200, "OK", [], Encoding.UTF8.GetBytes(body)));
        var dir = Directory.CreateTempSubdirectory("review-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            string Rules()
            {
                var current = store.Load();
                var nodes = new SubscriptionCatalog(dir.FullName).Load(Assert.Single(current.Profiles!)).Nodes;
                return MihomoConfigGenerator.Generate(current, nodes, enableTun: false).Yaml;
            }
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
            var reviewed = Assert.Single(added.Subscriptions).ClashRules!.Fingerprint;
            var enabled = await app.SetProviderRulesAsync(true, reviewed: [reviewed]);
            var original = Assert.Single(enabled.Subscriptions).ClashRules!;
            Assert.True(original.Approved);
            Assert.Contains("DOMAIN,fixture.invalid,", Rules());
            body = catalog + "DIRECT";
            var snapshot = await app.RefreshSubscriptionAsync();
            var changed = Assert.Single(snapshot.Subscriptions).ClashRules!;
            Assert.Equal(1, changed.DirectCount);
            Assert.False(changed.Approved);
            Assert.DoesNotContain("DOMAIN,fixture.invalid,DIRECT", Rules());
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.SetProviderRulesAsync(true, reviewed: [original.Fingerprint]));
            await app.SetProviderRulesAsync(true, reviewed: [changed.Fingerprint]);
            Assert.Contains("DOMAIN,fixture.invalid,DIRECT", Rules());
            Assert.DoesNotContain("fixture.invalid", File.ReadAllText(store.ConfigPath));
        }
        finally { dir.Delete(true); }
    }
    [Fact]
    public async Task ValidButIncompleteFormatDoesNotSilentlyRemoveRequiredFeatures()
    {
        const string yaml = """
            proxies:
              - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}
              - {name: Work, type: http, server: 127.0.0.3, port: 18081, dialer-proxy: Berlin}
            rules:
              - DOMAIN,fixture.invalid,Work
            """;
        string body = yaml;
        using LocalHttpServer panel = new((_, _) => (200, "OK", [], Encoding.UTF8.GetBytes(body)));
        var dir = Directory.CreateTempSubdirectory("incomplete-");
        try
        {
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
            Assert.Equal(2, added.Servers.Count);
            body = Good;
            var partial = await app.RefreshSubscriptionAsync();
            Assert.Equal(added.Servers.Select(n => n.Id), partial.Servers.Select(n => n.Id));
            Assert.Equal("SUBSCRIPTION_INCOMPLETE", partial.Subscription.AccessIssue);
            body = yaml.Replace("dialer-proxy: Berlin", "dialer-proxy: Deleted");
            Assert.Equal(2, (await app.RefreshSubscriptionAsync()).Servers.Count);
            body = yaml;
            Assert.Null((await app.RefreshSubscriptionAsync()).Subscription.AccessIssue);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task WithdrawalWhileRunningBlocksAndRenewalRestoresTheSameRuntime()
    {
        bool denied = false;
        string rule = "Berlin";
        using LocalHttpServer panel = new((_, _) => denied
            ? (403, "Forbidden", [], "Subscription disabled"u8.ToArray())
            : (200, "OK", [], Encoding.UTF8.GetBytes("proxies:\n  - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}\nrules:\n  - DOMAIN,fixture.invalid," + rule)));
        var dir = Directory.CreateTempSubdirectory("withdraw-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            cfg.AutoPingEnabled = false;
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            store.Save(cfg);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
            var id = Assert.Single(added.Servers).Id;
            await app.SelectMainCountryAsync("DE", id);
            await app.SetProviderRulesAsync(true, reviewed: [Assert.Single(added.Subscriptions).ClashRules!.Fingerprint]);
            Assert.True((await app.StartCoreAsync(bypassForeignCheck: true)).CoreRunning);
            try
            {
                using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
                Assert.Contains(await api.GetRulesAsync(), r => r.Payload == "fixture.invalid" && r.Proxy == id);
                rule = "DIRECT";
                var changed = await app.RefreshSubscriptionAsync();
                Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload == "fixture.invalid");
                await app.SetProviderRulesAsync(true, reviewed: [Assert.Single(changed.Subscriptions).ClashRules!.Fingerprint]);
                Assert.Contains(await api.GetRulesAsync(), r => r.Payload == "fixture.invalid" && r.Proxy == "DIRECT");
                string path = Path.Combine(dir.FullName, "before.carbonbackup");
                await app.ExportBackupAsync(path);
                denied = true;
                var blocked = await app.RefreshSubscriptionAsync();
                Assert.Empty(blocked.Servers);
                Assert.True(blocked.CoreRunning);
                Assert.Equal("REJECT", (await api.GetProxiesAsync())["MAIN-VPN"].Now);
                Assert.DoesNotContain(await api.GetRulesAsync(), r => r.Payload == "fixture.invalid");
                var restored = await app.RestoreBackupAsync(app.InspectBackup(path).Backup);
                Assert.Empty(restored.Servers);
                Assert.True(Assert.Single(restored.Subscriptions).AccessWithdrawn);
                Assert.Equal("REJECT", (await api.GetProxiesAsync())["MAIN-VPN"].Now);
                denied = false;
                var renewed = await app.RefreshSubscriptionAsync();
                Assert.Equal(id, Assert.Single(renewed.Servers).Id);
                Assert.Equal(id, (await api.GetProxiesAsync())["MAIN-VPN"].Now);
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { dir.Delete(true); }
    }
}
