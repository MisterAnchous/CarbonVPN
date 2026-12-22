using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using Xunit.Abstractions;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class SubscriptionRefreshTests(ITestOutputHelper log)
{
    [Fact]
    public async Task UnchangedCatalogStillFetchesUsageAndHonorsRevocation()
    {
        const int count = 665;
        var body = Encoding.UTF8.GetBytes(string.Join('\n', Enumerable.Range(1, count).Select(i =>
            $"vless://11111111-1111-1111-1111-111111111111@127.0.0.2:{9000+i}?security=tls#Germany%20{i}")));
        int calls = 0;
        bool disabled = false;
        string? routing = null;
        using var panel = new LocalHttpServer((_, _) =>
        {
            int n = Interlocked.Increment(ref calls);
            if (disabled) return (403, "Forbidden", [], "Subscription disabled"u8.ToArray());
            Dictionary<string, string> headers = new() { ["Subscription-Userinfo"] = $"upload={n}; download=200; total=1000000" };
            if (routing != null) headers["routing"] = routing;
            return (200, "OK", headers, body);
        });
        var root = Directory.CreateTempSubdirectory("CatalogRefresh-");
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var ct = deadline.Token;
        try
        {
            using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync(ct);
            var first = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin), ct);
            Assert.Equal(count, first.Servers.Count);
            var provider = first.Subscriptions.Single();
            var samples = new List<long>();
            for (int i = 0; i < 5; i++)
            {
                var elapsed = Stopwatch.StartNew();
                var snapshot = await app.ManageSubscriptionAsync(new("refresh", provider.Id), ct);
                samples.Add(elapsed.ElapsedMilliseconds);
                Assert.Equal(first.Servers[0].Id, snapshot.Servers[0].Id);
                Assert.Equal(i + 2, calls);
                Assert.Equal(i + 2, snapshot.Subscriptions.Single().Meta.UploadBytes);
            }
            log.WriteLine($"665 nodes, unchanged refresh (ms) {string.Join(", ", samples)}");
            routing = "happ://routing/add/" + Convert.ToBase64String(
                """{"Name":"New rules","ProxySites":["domain:example.org"]}"""u8);
            var changedRules = await app.ManageSubscriptionAsync(new("refresh", provider.Id), ct);
            var offer = changedRules.Subscriptions.Single().Meta.RoutingOffer;
            Assert.NotNull(offer);
            Assert.Equal("New rules", offer.Name);
            Assert.False(offer.Approved);
            body = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(body).Replace(":9001?", ":8001?"));
            var replaced = await app.ManageSubscriptionAsync(new("refresh", provider.Id), ct);
            Assert.Equal(count, replaced.Servers.Count);
            Assert.Contains(replaced.Servers, s => s.Port == 8001);
            Assert.DoesNotContain(replaced.Servers, s => s.Port == 9001);
            disabled = true;
            var denied = await app.ManageSubscriptionAsync(new("refresh", provider.Id), ct);
            Assert.Equal("SUBSCRIPTION_INACTIVE", denied.Subscriptions.Single().Meta.AccessIssue);
            Assert.Empty(denied.Servers);
            disabled = false;
            var restored = await app.ManageSubscriptionAsync(new("refresh", provider.Id), ct);
            Assert.Equal(count, restored.Servers.Count);
            Assert.Null(restored.Subscriptions.Single().Meta.LastError);
            Assert.Equal(10, calls);
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(403)]
    [InlineData(429)]
    public async Task ServerRefusalIsNotASignalToRetryFromAnotherAddress(int status)
    {
        int requests = 0, dials = 0;
        using var panel = new LocalHttpServer((_, _) =>
        {
            Interlocked.Increment(ref requests);
            return (status, "Denied", [], "Access denied"u8.ToArray());
        });
        var fetch = new SubscriptionFetcher(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>([IPAddress.Loopback]),
            onConnectAttempt: _ => Interlocked.Increment(ref dials));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var error = await Record.ExceptionAsync(() =>
            fetch.FetchAsync($"http://localhost:{panel.Port}/sub", null, null, null, deadline.Token));
        Assert.True(error is SubscriptionAccessException or InvalidOperationException);
        Assert.Equal(1, requests);
        Assert.Equal(1, dials);
    }

    [Fact]
    public async Task HangingFirstAddressDoesNotUseTheEntireRouteBudget()
    {
        int requests = 0, dials = 0;
        var blocked = IPAddress.Parse("127.0.0.99");
        Socket? abandoned = null;
        using var panel = new LocalHttpServer((_, _) =>
        {
            Interlocked.Increment(ref requests);
            return (200, "OK", [], "vless://11111111-1111-1111-1111-111111111111@127.0.0.2:1443#Germany"u8.ToArray());
        });
        var fetch = new SubscriptionFetcher(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>([blocked, IPAddress.Loopback]),
            onConnectAttempt: _ => Interlocked.Increment(ref dials),
            connectAsync: async (socket, address, port, ct) =>
            {
                if (address.Equals(blocked))
                {
                    abandoned = socket;
                    await Task.Delay(-1, ct);
                }
                else await socket.ConnectAsync(address, port, ct);
            });
        // Well below one 5 s address timeout, with plenty of scheduling margin for the second dial.
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var elapsed = Stopwatch.StartNew();
        var response = await fetch.FetchAsync($"http://localhost:{panel.Port}/sub", null, null, null, deadline.Token);
        log.WriteLine($"Stalled first TCP address (ms) {elapsed.ElapsedMilliseconds}");
        Assert.Single(response.Normalized.Nodes);
        Assert.Equal(1, requests);
        Assert.Equal(2, dials);
        Assert.NotNull(abandoned);
        Assert.True(abandoned.SafeHandle.IsClosed);
    }

    [Fact]
    public async Task CancellingDialsReleasesBothSocketsAndNeverStartsAThird()
    {
        List<Socket> attempts = [];
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var fetch = new SubscriptionFetcher(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>(
                [IPAddress.Loopback, IPAddress.Parse("127.0.0.2"), IPAddress.Parse("127.0.0.3")]),
            connectAsync: async (socket, _, _, token) =>
            {
                attempts.Add(socket);
                if (attempts.Count == 2) limit.Cancel();
                await Task.Delay(-1, token);
            });
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            fetch.ConnectWithFallbackAsync("localhost", 443, limit.Token));
        Assert.Equal(2, attempts.Count);
        Assert.All(attempts, socket => Assert.True(socket.SafeHandle.IsClosed));
    }

    [Fact]
    public async Task RefreshKeepsSessionsAndNextPinnedSwitchOnlyMovesItsOwnTunnel()
    {
        using var echo = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var alternate = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        echo.Start();
        alternate.Start();
        int requests = 0;
        int Port(int i) => i switch { 0 => echo.Port, 1 => alternate.Port, _ => 9000 + i };
        var body = Encoding.UTF8.GetBytes("proxies:\n" + string.Join('\n', Enumerable.Range(0, 665).Select(i =>
            $"  - {{name: Germany {i}, type: socks5, server: 127.0.0.2, port: {Port(i)}, udp: true}}")));
        using var panel = new LocalHttpServer((_, _) =>
        {
            int n = Interlocked.Increment(ref requests);
            return (200, "OK", new() { ["Subscription-Userinfo"] = $"upload={n}; total=1000000" }, body);
        });
        var root = Directory.CreateTempSubdirectory("CatalogTraffic-");
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        var ct = limit.Token;
        try
        {
            var store = new ConfigStore(root.FullName);
            var cfg = store.Load();
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.MainVpnEnabled = true;
            cfg.AutoPingEnabled = cfg.GeminiCalibrationEnabled = false;
            store.Save(cfg);
            using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true, ForeignVpnForTests = new() };
            await app.InitializeAsync(ct);
            var added = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin, AutoUpdate: false), ct);
            Assert.Equal(665, added.Servers.Count);
            var pinned = added.Servers.Single(s => s.Port == echo.Port);
            await app.SelectMainCountryAsync("DE", pinned.Id, ct);
            await app.SaveTunnelAsync(new TunnelRule
            {
                Id = "browser", Name = "Browser", RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = pinned.Id, Domains = ["app.invalid"], KillSwitch = true
            }, ct, confirmDirect: false);
            var started = await app.StartCoreAsync(ct: ct);
            Assert.True(started.IsSelfTestMode && started.CoreRunning);
            try
            {
                using var first = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "app.invalid", 443);
                using var second = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "other.invalid", 443);
                using var udp = new LoopbackExit.TaggedUdp();
                await udp.OpenAsync(started.MixedPort, ct);
                async Task CheckTraffic()
                {
                    var tcp = Task.WhenAll(LoopbackExit.TaggedEchoAsync(first), LoopbackExit.TaggedEchoAsync(second));
                    Assert.Equal("A", await udp.EchoAsync(77, ct));
                    Assert.All(await tcp, answer => Assert.Equal("A:PING", answer));
                }
                await CheckTraffic();
                var elapsed = Stopwatch.StartNew();
                var refresh = app.RefreshSubscriptionAsync(ct: ct);
                await CheckTraffic();
                var updated = await refresh;
                log.WriteLine($"665 SOCKS nodes during two TCP sessions and UDP (ms) {elapsed.ElapsedMilliseconds}");
                Assert.Equal(2, requests);
                Assert.Equal(2, updated.Subscriptions.Single().Meta.UploadBytes);
                Assert.Equal(pinned.Id, updated.MainPinnedServer);
                await CheckTraffic();

                // The inline picker sends just one save with a catalog key.
                // No editor or follow-up command should be needed to activate it.
                var rule = updated.Tunnels.Single(r => r.Id == "browser");
                rule.TargetKey = updated.Servers.Single(s => s.Port == alternate.Port).Id;
                var pid = app.CoreProcessId;
                elapsed.Restart();
                var switched = await app.SaveTunnelAsync(rule, ct, confirmDirect: false);
                log.WriteLine($"Apply pinned exit after refresh (ms) {elapsed.ElapsedMilliseconds}");
                Assert.Equal(pid, app.CoreProcessId);
                Assert.Equal(pinned.Id, switched.MainPinnedServer);
                Assert.Equal(rule.TargetKey, switched.Tunnels.Single(r => r.Id == rule.Id).TargetKey);
                await LoopbackExit.AssertClientClosedAsync(first);
                using var fresh = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "app.invalid", 443);
                Assert.Equal("B:PING", await LoopbackExit.TaggedEchoAsync(fresh));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(second));
                Assert.Equal("A", await udp.EchoAsync(77, ct));
                Assert.Equal(2, requests);
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task ResponsiveSystemRouteDoesNotWaitForUplinkTestsOrSendTwoRequests()
    {
        int calls = 0, dials = 0;
        using var server = new LocalHttpServer((_, _) =>
        {
            Interlocked.Increment(ref calls);
            return (200, "OK", [], Encoding.UTF8.GetBytes(
                "vless://11111111-1111-1111-1111-111111111111@127.0.0.2:1443#Germany"));
        });
        var fetch = new SubscriptionFetcher(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>([IPAddress.Loopback]),
            onConnectAttempt: _ => Interlocked.Increment(ref dials));
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        var elapsed = Stopwatch.StartNew();
        var response = await fetch.FetchAsync($"http://localhost:{server.Port}/sub", null, null, null, deadline.Token);
        log.WriteLine($"Responsive system path (ms) {elapsed.ElapsedMilliseconds}");
        Assert.Single(response.Normalized.Nodes);
        Assert.Equal(1, calls);
        Assert.Equal(1, dials);
    }
}
