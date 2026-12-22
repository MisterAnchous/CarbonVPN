extern alias guard;
using System.Net;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class SmartRuleTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-Lists-").FullName;
    public void Dispose() => Directory.Delete(_root, recursive: true);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RemoteListNeverRetriesAroundAnActivePortEvenWhenConnectionFails(bool useSystemProxy)
    {
        Assert.Throws<InvalidDataException>(() => CoreHttp.CreateHandler(0, useSystemProxy));
        Assert.Throws<InvalidDataException>(() => CoreHttp.CreateHandler(65536, useSystemProxy));
        using var offline = CoreHttp.CreateHandler(null, useSystemProxy);
        Assert.Equal(useSystemProxy, offline.UseProxy);
        Assert.Null(offline.Proxy);

        var attempts = new List<DnsEndPoint>();
        var handler = CoreHttp.CreateHandler(12345, useSystemProxy);
        handler.ConnectCallback = (request, _) =>
        {
            attempts.Add(request.DnsEndPoint);
            throw new IOException("local route failed");
        };
        using var http = new HttpClient(handler);
        var source = new SmartRuleSource(_root, false);
        await Assert.ThrowsAsync<HttpRequestException>(() => source.DownloadAsync(default, http));
        Assert.NotEmpty(attempts);
        Assert.All(attempts, endpoint =>
        {
            Assert.Equal("127.0.0.1", endpoint.Host);
            Assert.Equal(12345, endpoint.Port);
        });
    }

    private sealed class Handler(Func<HttpRequestMessage, Task<string>> answer) : HttpMessageHandler
    {
        internal int Calls;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return new(HttpStatusCode.OK) { Content = new StringContent(await answer(request)) };
        }
    }

    private static string Body(bool ru) => (ru ? "+.ru\n+.xn--p1ai" : "+.doubleclick.net\nads.example.ru") +
        "\n" + string.Join('\n', Enumerable.Range(0, 110).Select(i => $"site{i}.example.org"));

    [Fact]
    public async Task EnablingCachedBlocksStopsAStaleStreamOnlyOnTheNewlyBlockedHost()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(24));
        var ct = limit.Token;
        using var server = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        server.Start();
        var store = new ConfigStore(_root);
        var cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.AutoPingEnabled = cfg.AdBlockEnabled = false;
        store.Save(cfg);
        var source = new SmartRuleSource(_root, false);
        using var http = new HttpClient(new Handler(_ => Task.FromResult(Body(false))));
        source.Save(await source.DownloadAsync(ct, http));
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, ForeignVpnForTests = new(), TestUnmetered = () => true, SmartRuleClient = http
        };
        await app.InitializeAsync(ct);
        var added = await app.ManageSubscriptionAsync(new("add", Source: $$"""
            proxies:
              - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{server.Port}}, udp: true}
            """), ct);
        await app.SelectMainCountryAsync("DE", Assert.Single(added.Servers).Id, ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var blocked = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "site17.example.org", 443);
            using var voice = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "voice.example.org", 443);
            Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(blocked));
            Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(voice));
            await app.SetSmartRuleAsync("adBlock", true, ct);
            Assert.True(store.Load().AdBlockEnabled);
            Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(voice));
            await LoopbackExit.AssertClientClosedAsync(blocked);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Fact]
    public async Task ValidatedCacheSurvivesOfflineAndRejectsDamage()
    {
        var source = new SmartRuleSource(_root, true);
        var cfg = new AppConfig();
        Assert.Null(source.Load());
        Assert.False(source.Due(cfg));
        cfg.RuDirectEnabled = true;
        Assert.True(source.Due(cfg));
        using var client = new HttpClient(new Handler(req =>
        {
            Assert.Equal("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ru.list", req.RequestUri!.AbsoluteUri);
            return Task.FromResult(Body(true) + "\n+.ru");
        }));
        var list = await source.DownloadAsync(default, client);
        Assert.Equal(112, list.Domains.Length);
        source.Save(list);
        source.Set(cfg, source.Load());
        Assert.False(source.Due(cfg));
        Assert.Equal(list.Domains, source.Get(cfg)!.Domains);
        source.Save(list with { UpdatedAt = DateTimeOffset.UtcNow.AddDays(-2) });
        source.Set(cfg, source.Load());
        Assert.True(source.Due(cfg));
        using var offline = new HttpClient(new Handler(_ => throw new HttpRequestException()));
        await Assert.ThrowsAsync<HttpRequestException>(() => source.DownloadAsync(default, offline));
        Assert.Equal(list.Domains, source.Load()!.Domains);
        var path = Assert.Single(Directory.GetFiles(Path.Combine(_root, "rules")));
        File.AppendAllText(path, "\nchanged.invalid");
        Assert.Null(source.Load());
    }

    [Theory]
    [InlineData("<html>error</html>")]
    [InlineData("+.com")]
    [InlineData("+.*")]
    [InlineData("example.org,DIRECT")]
    [InlineData("127.0.0.1")]
    [InlineData("site.invalid\n  path: file")]
    [InlineData(" ")]
    [InlineData("")]
    public async Task InvalidResponseCannotBecomeProvider(string extra)
    {
        var source = new SmartRuleSource(_root, true);
        using var http = new HttpClient(new Handler(_ => Task.FromResult(extra == "" ? "+.ru" : Body(true) + "\n" + extra)));
        await Assert.ThrowsAsync<InvalidDataException>(() => source.DownloadAsync(default, http));
        Assert.Null(source.Load());
    }

    [Fact]
    public async Task LimitsAndCategoryAreEnforced()
    {
        var source = new SmartRuleSource(_root, false);
        foreach (string body in new[] { Body(true), Body(false) + new string('\n', SmartRuleSource.MaxBytes) })
        {
            using var http = new HttpClient(new Handler(_ => Task.FromResult(body)));
            await Assert.ThrowsAsync<InvalidDataException>(() => source.DownloadAsync(default, http));
        }
    }

    [Fact]
    public async Task BackgroundRulesSkipAPlayingSessionAndResumeAfterExit()
    {
        bool playing = false, unmetered = false;
        var handler = new Handler(_ => Task.FromResult(Body(false)));
        using var http = new HttpClient(handler);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, TestUnmetered = () => Volatile.Read(ref unmetered), SmartRuleClient = http,
            TestProcess = name => name == "cs2" && Volatile.Read(ref playing),
            SmartRuleRetryDelayOverride = TimeSpan.FromMilliseconds(50)
        };
        await app.InitializeAsync();
        await app.SetSmartRuleAsync("adBlock", true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (app.BackgroundMaintenanceWakeCountForTests < 2) await Task.Delay(20, timeout.Token);
        Assert.Equal(0, handler.Calls);
        Volatile.Write(ref playing, true);
        Volatile.Write(ref unmetered, true);
        long start = app.BackgroundMaintenanceWakeCountForTests;
        while (app.BackgroundMaintenanceWakeCountForTests < start + 2) await Task.Delay(20, timeout.Token);
        Assert.Equal(0, handler.Calls);
        Volatile.Write(ref playing, false);
        while (app.GetSnapshot().AdBlock.UpdatedAt == null) await Task.Delay(20, timeout.Token);
        Assert.Equal(1, handler.Calls);
    }

    [Fact]
    public async Task FailedRefreshKeepsPreviousDateAndDomains()
    {
        var source = new SmartRuleSource(_root, true);
        using var success = new HttpClient(new Handler(_ => Task.FromResult(Body(true))));
        var old = (await source.DownloadAsync(default, success)) with { UpdatedAt = DateTimeOffset.UtcNow.AddDays(-4) };
        source.Save(old);
        using var failed = new HttpClient(new Handler(_ => Task.FromResult("<html>outage</html>")));
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, TestUnmetered = () => true, SmartRuleClient = failed };
        await app.InitializeAsync();
        await app.SetSmartRuleAsync("ruDirect", true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (!app.GetSnapshot().RuDirect.UpdateFailed) await Task.Delay(20, timeout.Token);
        Assert.Equal(old.UpdatedAt, app.GetSnapshot().RuDirect.UpdatedAt);
        Assert.Equal(old.Domains, source.Load()!.Domains);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task UnapprovedListCannotExpandDirectAccessOrRemoveBlocks(bool direct)
    {
        var source = new SmartRuleSource(_root, direct);
        using var success = new HttpClient(new Handler(_ => Task.FromResult(Body(direct))));
        var old = (await source.DownloadAsync(default, success)) with { UpdatedAt = DateTimeOffset.UtcNow.AddDays(-4) };
        source.Save(old);
        string body = Body(direct).Replace("site17.example.org", "different.example.org");
        var handler = new Handler(_ => Task.FromResult(body));
        using var http = new HttpClient(handler);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, TestUnmetered = () => true, SmartRuleClient = http };
        await app.InitializeAsync();
        string key = direct ? "ruDirect" : "adBlock";
        SmartRuleStatus Status() => direct ? app.GetSnapshot().RuDirect : app.GetSnapshot().AdBlock;
        await app.SetSmartRuleAsync(key, true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (Volatile.Read(ref handler.Calls) == 0 || Status().Updating) await Task.Delay(20, timeout.Token);
        Assert.Equal(old.Domains, source.Load()!.Domains);
        Assert.Equal(old.UpdatedAt, Status().UpdatedAt);
        Assert.Equal(1, Status().PendingCount);
        var review = await app.ReviewSmartRuleAsync(key);
        Assert.Equal(direct ? "different.example.org" : "site17.example.org", Assert.Single(review.Domains));
        Assert.DoesNotContain("different.example.org", JsonSerializer.Serialize(app.GetSnapshot()));
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.ApproveSmartRuleAsync(key, Guid.NewGuid()));
        Assert.Equal(old.Domains, source.Load()!.Domains);
        await app.ApproveSmartRuleAsync(key, review.Token);
        Assert.Equal(0, Status().PendingCount);
        Assert.Contains("different.example.org", source.Load()!.Domains);
        Assert.DoesNotContain("site17.example.org", source.Load()!.Domains);
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.ApproveSmartRuleAsync(key, review.Token));
    }

    [Fact]
    public void SuffixConsentCoversDescendantsButNeverASiblingOrParent()
    {
        Assert.Empty(SmartRuleSource.Wider(["a.example.org", "+.b.example.org", "example.org"], ["+.example.org"]));
        Assert.Equal(["+.org", "other-example.org", "+.example.org"],
            SmartRuleSource.Wider(["+.org", "other-example.org", "+.example.org"], ["example.org", "+.a.example.org"]));
    }

    [Fact]
    public async Task FirstDirectListWaitsForApprovalAndDisablingCancelsReview()
    {
        using var http = new HttpClient(new Handler(_ => Task.FromResult(Body(true))));
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, TestUnmetered = () => true, SmartRuleClient = http };
        await app.InitializeAsync();
        await app.SetSmartRuleAsync("ruDirect", true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (app.GetSnapshot().RuDirect.PendingCount == 0) await Task.Delay(20, timeout.Token);
        var review = await app.ReviewSmartRuleAsync("ruDirect");
        Assert.Equal(112, review.Domains.Length);
        Assert.Null(new SmartRuleSource(_root, true).Load());
        await app.SetSmartRuleAsync("ruDirect", false);
        await Assert.ThrowsAsync<InvalidOperationException>(() => app.ApproveSmartRuleAsync("ruDirect", review.Token));
        Assert.Equal(0, app.GetSnapshot().RuDirect.PendingCount);
    }

    [Fact]
    public async Task MissingListDoesNotBlockOrOverwriteAnotherRule()
    {
        var pending = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new Handler(req => req.RequestUri!.AbsolutePath.Contains("ads")
            ? pending.Task : throw new HttpRequestException());
        using var http = new HttpClient(handler);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, TestUnmetered = () => true, SmartRuleClient = http };
        await app.InitializeAsync();
        Assert.Equal(0, handler.Calls);
        await Assert.ThrowsAsync<ArgumentException>(() => app.SetSmartRuleAsync("unknown", true));
        await app.SetSmartRuleAsync("adBlock", true);
        await app.SetSmartRuleAsync("ruDirect", true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (!app.GetSnapshot().RuDirect.UpdateFailed || !app.GetSnapshot().AdBlock.Updating)
            await Task.Delay(20, timeout.Token);
        Assert.Null(app.GetSnapshot().RuDirect.UpdatedAt);
        await app.SetSmartRuleAsync("adBlock", false);
        pending.SetResult(Body(false));
        await app.SetSmartRuleAsync("adBlock", true);
        while (app.GetSnapshot().AdBlock.UpdatedAt == null || app.GetSnapshot().AdBlock.Updating)
            await Task.Delay(20, timeout.Token);
        var cfg = new ConfigStore(_root).Load();
        Assert.True(cfg.AdBlockEnabled && cfg.RuDirectEnabled);
        var backup = SettingsBackup.Capture(cfg, "amethyst");
        string path = Path.Combine(_root, "copy.carbonbackup");
        backup.Write(path);
        var restored = new AppConfig();
        SettingsBackup.Read(path).Apply(restored, []);
        Assert.True(restored.AdBlockEnabled && restored.RuDirectEnabled);
        Assert.DoesNotContain("doubleclick", File.ReadAllText(path) + JsonSerializer.Serialize(app.GetSnapshot()));
    }
}
