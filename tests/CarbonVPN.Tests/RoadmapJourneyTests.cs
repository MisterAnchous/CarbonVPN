using System.Diagnostics;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using Xunit.Abstractions;
using static CarbonVPN.Tests.LoopbackExit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class RoadmapJourneyTests(ITestOutputHelper output) : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("roadmap-loopback-");
    public void Dispose() => _root.Delete(true);

    private ConfigStore Configure()
    {
        var store = new ConfigStore(_root.FullName);
        var config = store.Load();
        config.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        config.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        config.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        store.Save(config);
        return store;
    }

    private static MihomoApiClient Api(VpnController app) => new(app.ActiveApiPort!.Value, app.ActiveApiSecret!);

    [Fact]
    public async Task OneLinkSecondExitOfflineMorningThenAnotherFailureKeepsTheSameCall()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = limit.Token;
        using TaggedFakeSocks5Proxy first = new("A") { Fail = true }, second = new("B"), other = new("X");
        first.Start();
        second.Start();
        other.Start();
        byte[] yaml = Encoding.UTF8.GetBytes($$"""
            proxies:
              - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{first.Port}}, udp: true}
              - {name: "Germany B", type: socks5, server: 127.0.0.2, port: {{second.Port}}, udp: true}
            """);
        int hits = 0, checks = 0;
        bool online = true;
        using var panel = new LocalHttpServer((_, _) =>
        {
            Interlocked.Increment(ref hits);
            return (200, "OK", [], yaml);
        });
        var store = Configure();
        var stopwatch = Stopwatch.StartNew();
        VpnController Create()
        {
            var app = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true, UplinkForTests = () => Volatile.Read(ref online), ForeignVpnForTests = new()
            };
            app.RecoveryProbeForTests = async (target, token) =>
            {
                Interlocked.Increment(ref checks);
                using var api = Api(app);
                return await api.CheckRouteAsync(target,
                    ["http://127.0.0.1:1/first", "http://127.0.0.1:1/second"], token);
            };
            return app;
        }
        async Task Confirm(VpnController app, string id, string tag)
        {
            using var api = Api(app);
            while (!app.GetTrayState().MainConfirmed || await api.SelectorAsync("MAIN-VPN", ct) != id)
                await Task.Delay(20, ct);
            var view = app.GetSnapshot();
            Assert.True(view.MainConfirmed);
            Assert.Contains(view.RouteHealth, h => h.Group == "MAIN-VPN" && h.State == "verified");
            Assert.Null(view.MainPinnedServer);
            using var task = await OpenHttpConnectTunnelAsync(view.MixedPort, "work.invalid", 443);
            Assert.Equal(tag + ":PING", await TaggedEchoAsync(task));
        }

        string a, b;
        using (var app = Create())
        {
            await app.InitializeAsync(ct);
            Assert.True(app.GetSnapshot().SimpleMode && app.GetSnapshot().InitialSetupPending);
            var link = panel.Origin + "/subscription";
            var inspected = SubscriptionCatalog.InspectDirectSource(link);
            Assert.DoesNotContain("/subscription", inspected.Description);
            Assert.Equal(0, hits);
            var review = await app.ReviewImportAsync(new("add", Source: link), ct);
            Assert.Empty(app.GetSnapshot().Subscriptions);
            Assert.Equal(2, review.Count);
            var saved = await app.AcceptFirstConnectionAsync(review, new(true, true), ct);
            Assert.True(Assert.Single(saved.Subscriptions).AutoUpdate);
            Assert.False(saved.InitialSetupPending || saved.ProviderRulesEnabled || saved.GuardEnabled);
            Assert.True(saved.MainRecovery.Enabled);
            a = saved.Servers[0].Id;
            b = saved.Servers[1].Id;
            await app.StartCoreAsync(ct: ct);
            await Confirm(app, b, "B");
            Assert.True(first.Accepted > 0);
            Assert.Equal(b, store.Load().LastVerifiedAutoServer);
            output.WriteLine("Local import to second working exit: {0} ms", stopwatch.ElapsedMilliseconds);
            await app.StopCoreAsync(ct);

            // The identical label in an unrelated provider must not grant access.
            var withOther = await app.ManageSubscriptionAsync(new("add", Source: $$"""
                proxies:
                  - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{other.Port}}, udp: true}
                """), ct);
            Assert.Equal(3, withOther.Servers.Count);
            Assert.NotNull(withOther.MainRecovery.ProfileIds);
            Assert.Equal([saved.Servers[0].ProviderId], withOther.MainRecovery.ProfileIds);
            await app.SaveTunnelAsync(new()
            {
                Id = "voice", Name = "Voice", Domains = ["voice.invalid"], IpCidrs = ["192.0.2.2/32"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = b, KillSwitch = true, AlwaysOn = true
            }, ct);
        }

        int before = Volatile.Read(ref checks);
        Volatile.Write(ref online, false);
        using var morning = Create();
        await morning.InitializeAsync(ct);
        var logon = morning.StartAtLogonAsync(ct);
        try
        {
            while (!morning.GetTrayState().WaitingForNetwork) await Task.Delay(10, ct);
            Assert.False(morning.GetTrayState().CoreRunning);
            Assert.Equal(before, Volatile.Read(ref checks));
            int failedCalls = first.Accepted;
            stopwatch.Restart();
            Volatile.Write(ref online, true);
            morning.NetworkResumed();
            await logon.WaitAsync(ct);
            await Confirm(morning, b, "B");
            Assert.Equal(failedCalls, first.Accepted);
            output.WriteLine("Local network appeared to confirmed usable exit: {0} ms", stopwatch.ElapsedMilliseconds);
            using var api = Api(morning);
            var main = (await api.GetProxiesAsync(ct))["MAIN-VPN"];
            Assert.Equal([b, a], main.All);
            int? pid = morning.CoreProcessId;
            using var call = await OpenHttpConnectTunnelAsync(morning.GetSnapshot().MixedPort, "voice.invalid", 443);
            Assert.Equal("B:PING", await TaggedEchoAsync(call));
            using var mainUdp = new TaggedUdp();
            using var voiceUdp = new TaggedUdp();
            await mainUdp.OpenAsync(morning.GetSnapshot().MixedPort, ct);
            await voiceUdp.OpenAsync(morning.GetSnapshot().MixedPort, ct);
            Assert.Equal("B", await mainUdp.EchoAsync(1, ct));
            Assert.Equal("B", await voiceUdp.EchoAsync(2, ct));
            var previousUdp = Assert.Single((await api.GetConnectionsAsync(ct)).Connections,
                c => c.Chains.Contains("TUNNEL_voice") && c.Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase)).Id;
            first.Fail = false;
            second.Fail = true; // New connections fail, existing conversations can still exchange packets.
            stopwatch.Restart();
            using var failed = await OpenHttpConnectTunnelAsync(morning.GetSnapshot().MixedPort, "work.invalid", 443);
            await failed.GetStream().WriteAsync("PING"u8.ToArray(), ct);
            while (Volatile.Read(ref checks) == before + 1)
            {
                Assert.Equal("B:PING", await TaggedEchoAsync(call));
                Assert.Equal("B", await voiceUdp.EchoAsync(2, ct));
                await Task.Delay(25, ct);
            }
            long detection = stopwatch.ElapsedMilliseconds;
            var recovered = Confirm(morning, a, "A");
            while (!recovered.IsCompleted)
            {
                Assert.Equal("B:PING", await TaggedEchoAsync(call));
                Assert.Equal("B", await voiceUdp.EchoAsync(2, ct));
                await Task.Delay(25, ct);
            }
            await recovered;
            long confirmed = stopwatch.ElapsedMilliseconds;
            Assert.Equal("B:PING", await TaggedEchoAsync(call));
            Assert.Equal("A", await mainUdp.EchoAsync(1, ct));
            Assert.Equal("B", await voiceUdp.EchoAsync(2, ct));
            Assert.Contains((await api.GetConnectionsAsync(ct)).Connections, c => c.Id == previousUdp);
            Assert.Equal(pid, morning.CoreProcessId);
            Assert.Equal(b, await api.SelectorAsync("TUNNEL_voice", ct));
            Assert.Equal(a, store.Load().LastVerifiedAutoServer);
            Assert.Equal(1, hits);
            Assert.Equal(0, other.Accepted);
            output.WriteLine("Local fault to detecting probe: {0} ms, to application reply: {1} ms. No neighbour reconnect.",
                detection, confirmed);
        }
        finally { await morning.StopCoreAsync(); }
    }

    [Fact]
    public async Task FirstVerifiedAutomaticExitSurvivesReorderingWithoutTurningIntoAPin()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy first = new("A"), next = new("B");
        first.Start();
        next.Start();
        string a = $"  - {{name: Germany A, type: socks5, server: 127.0.0.2, port: {first.Port}, udp: true}}";
        string b = $"  - {{name: Germany B, type: socks5, server: 127.0.0.2, port: {next.Port}, udp: true}}";
        var store = Configure();
        VpnController Create()
        {
            var app = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true, ForeignVpnForTests = new() };
            app.RecoveryProbeForTests = async (target, token) =>
            {
                using var api = Api(app);
                return await api.CheckRouteAsync(target, ["http://127.0.0.1:1/first"], token);
            };
            return app;
        }
        string expected;
        using (var app = Create())
        {
            await app.InitializeAsync(ct);
            var review = await app.ReviewImportAsync(new("add", Source: $"proxies:\n{a}\n{b}"), ct);
            var installed = await app.AcceptFirstConnectionAsync(review, new(true, false), ct);
            expected = installed.Servers[0].Id;
            Assert.Null(store.Load().LastVerifiedAutoServer);
            await app.StartCoreAsync(ct: ct);
            try
            {
                while (!app.GetTrayState().MainConfirmed) await Task.Delay(20, ct);
                Assert.Equal(expected, store.Load().LastVerifiedAutoServer);
                var updated = await app.ManageSubscriptionAsync(new("replace", installed.Subscriptions[0].Id,
                    Source: $"proxies:\n{b}\n{a}"), ct);
                Assert.NotEqual(expected, updated.Servers[0].Id);
                using var api = Api(app);
                Assert.Equal(expected, await api.SelectorAsync("MAIN-VPN", ct));
            }
            finally { await app.StopCoreAsync(); }
        }
        using var reboot = Create();
        await reboot.InitializeAsync(ct);
        var started = await reboot.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(reboot);
            Assert.Equal(expected, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Null(started.MainPinnedServer);
            Assert.True(started.MainRecovery.Enabled);
            Assert.Equal(0, next.Accepted);
        }
        finally { await reboot.StopCoreAsync(); }
    }

    private VpnController CreateIsolated() => new(_root.FullName, TestPaths.ResolveRuntimeDir())
    {
        IsSelfTestMode = true, ForeignVpnForTests = new()
    };

    private async Task<(ConfigStore Store, string A, string X)> ConfigureIndependentRoutesAsync(
        TaggedFakeSocks5Proxy primary, TaggedFakeSocks5Proxy transient, bool recovery, CancellationToken ct)
    {
        var store = Configure();
        string a, x;
        using (var setup = CreateIsolated())
        {
            await setup.InitializeAsync(ct);
            var pair = await setup.ManageSubscriptionAsync(new("add", Source: $$"""
                proxies:
                  - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{primary.Port}}, udp: true}
                  - {name: "Germany X", type: socks5, server: 127.0.0.2, port: {{transient.Port}}, udp: true}
                """), ct);
            a = pair.Servers[0].Id;
            x = pair.Servers[1].Id;
            await setup.SaveTunnelAsync(new()
            {
                Id = "voice", Name = "Voice", Domains = ["voice.invalid"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = x, KillSwitch = true, AlwaysOn = true
            }, ct);
        }

        var cfg = store.Load();
        cfg.MainVpnEnabled = true;
        cfg.AutoPingEnabled = false;
        cfg.MainSelectionMode = "PinnedServer";
        cfg.MainPinnedServer = a;
        cfg.MainRecovery = new() { Enabled = recovery };
        store.Save(cfg);
        return (store, a, x);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FailedAutomaticSwitchClosesOnlyTheTemporaryPath(bool networkChanged)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy primary = new("A"), transient = new("X");
        primary.Start();
        transient.Start();
        var (store, a, x) = await ConfigureIndependentRoutesAsync(primary, transient, true, ct);
        using var app = CreateIsolated();
        await app.InitializeAsync(ct);
        var verifying = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var decline = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int checks = 0;
        app.RecoveryProbeForTests = async (target, token) =>
        {
            if (target != "MAIN-VPN") return target == x;
            int attempt = Interlocked.Increment(ref checks);
            if (attempt != 2) return attempt > 2;
            verifying.TrySetResult();
            await decline.Task.WaitAsync(token);
            return false;
        };

        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            await verifying.Task.WaitAsync(ct);
            Assert.Equal(x, await api.SelectorAsync("MAIN-VPN", ct));
            using var voice = await OpenHttpConnectTunnelAsync(started.MixedPort, "voice.invalid", 443);
            using var main = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            using var packets = new TaggedUdp();
            await packets.OpenAsync(started.MixedPort, ct);
            Assert.Equal("X:PING", await TaggedEchoAsync(voice));
            Assert.Equal("X:PING", await TaggedEchoAsync(main));
            Assert.Equal("X", await packets.EchoAsync(1, ct));
            if (networkChanged) app.NetworkResumed();
            else decline.TrySetResult();
            while (!app.GetSnapshot().RouteHealth.Any(h => h.Group == "MAIN-VPN" && h.State is "failed" or "verified"))
                await Task.Delay(20, ct);
            Assert.Equal(a, store.Load().MainPinnedServer);
            Assert.Equal(a, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Equal("X:PING", await TaggedEchoAsync(voice));
            Assert.Equal("A", await packets.EchoAsync(1, ct));
            await AssertClientClosedAsync(main);
        }
        finally
        {
            decline.TrySetResult();
            await app.StopCoreAsync();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SelectorAndRollbackRejectStreamsThatOutliveAnUnconfirmedSwitch(bool conflict)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy primary = new("A"), transient = new("X");
        primary.Start();
        transient.Start();
        var (store, a, x) = await ConfigureIndependentRoutesAsync(primary, transient, false, ct);
        using var app = CreateIsolated();
        await app.InitializeAsync(ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            using var call = await OpenHttpConnectTunnelAsync(started.MixedPort, "voice.invalid", 443);
            Assert.Equal("X:PING", await TaggedEchoAsync(call));
            Assert.Equal(a, await api.SelectorAsync("MAIN-VPN", ct));
            // Simulate sockets opened between an acknowledged selector change and a failed save.
            await api.SelectProxyAsync("MAIN-VPN", x, ct);
            using var main = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            using var packets = new TaggedUdp();
            await packets.OpenAsync(started.MixedPort, ct);
            Assert.Equal("X:PING", await TaggedEchoAsync(main));
            Assert.Equal("X", await packets.EchoAsync(1, ct));
            if (conflict)
            {
                var otherWriter = store.Load();
                otherWriter.SimpleMode = !otherWriter.SimpleMode;
                store.SaveProfileJson(otherWriter);
                await Assert.ThrowsAsync<ConfigConflictException>(() => app.SelectMainCountryAsync("DE", x, ct));
            }
            else
                await app.SetChromeCompatibilityAsync(!store.Load().ChromeCompatibilityEnabled, ct);

            Assert.Equal(a, store.Load().MainPinnedServer);
            Assert.Equal(a, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Equal("X:PING", await TaggedEchoAsync(call));
            Assert.Equal("A", await packets.EchoAsync(1, ct));
            await AssertClientClosedAsync(main);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task FailedSaveNeverSwitchesAWorkingStreamAndRetryPreservesTheOtherWriter(bool conflict)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy primary = new("A"), other = new("X");
        primary.Start();
        other.Start();
        var (store, a, x) = await ConfigureIndependentRoutesAsync(primary, other, false, ct);
        using var app = CreateIsolated();
        await app.InitializeAsync(ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            using var main = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            using var packets = new TaggedUdp();
            await packets.OpenAsync(started.MixedPort, ct);
            Assert.Equal("A:PING", await TaggedEchoAsync(main));
            Assert.Equal("A", await packets.EchoAsync(1, ct));
            var external = store.Load();
            if (conflict)
            {
                external.SimpleMode = !external.SimpleMode;
                store.SaveProfileJson(external);
                await Assert.ThrowsAsync<ConfigConflictException>(() => app.SelectMainCountryAsync("DE", x, ct));
            }
            else
            {
                using var locked = File.Open(store.ConfigPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                var error = await Record.ExceptionAsync(() => app.SelectMainCountryAsync("DE", x, ct));
                Assert.True(error is IOException or UnauthorizedAccessException);
            }
            Assert.Equal(a, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Equal("A:PING", await TaggedEchoAsync(main));
            Assert.Equal("A", await packets.EchoAsync(1, ct));
            await app.SelectMainCountryAsync("DE", x, ct);
            Assert.Equal(x, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Equal(external.SimpleMode, store.Load().SimpleMode);
            Assert.Equal("X", await packets.EchoAsync(1, ct));
            await AssertClientClosedAsync(main);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Fact]
    public async Task CancellationAtProfileReplacementReturnsTheCommittedSelectionAndKeepsUnrelatedCalls()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy primary = new("A"), other = new("X");
        primary.Start();
        other.Start();
        var (store, a, x) = await ConfigureIndependentRoutesAsync(primary, other, false, ct);
        using var app = CreateIsolated();
        await app.InitializeAsync(ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            using var voice = await OpenHttpConnectTunnelAsync(started.MixedPort, "voice.invalid", 443);
            using var packets = new TaggedUdp();
            await packets.OpenAsync(started.MixedPort, ct);
            Assert.Equal("X:PING", await TaggedEchoAsync(voice));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                app.SelectMainCountryAsync("DE", x, new CancellationToken(canceled: true)));
            Assert.Equal(a, store.Load().MainPinnedServer);
            Assert.Equal(a, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Equal("A", await packets.EchoAsync(1, ct));

            using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
            using var watcher = new FileSystemWatcher(_root.FullName, Path.GetFileName(store.ConfigPath))
            {
                NotifyFilter = NotifyFilters.FileName
            };
            watcher.Renamed += (_, _) => cancel.Cancel();
            watcher.Created += (_, _) => cancel.Cancel();
            watcher.EnableRaisingEvents = true;
            var result = await app.SelectMainCountryAsync("DE", x, cancel.Token);
            Assert.True(cancel.IsCancellationRequested, "Profile replacement was not observed during the switch.");
            watcher.EnableRaisingEvents = false;
            Assert.Equal(x, result.MainPinnedServer);
            Assert.Equal(x, store.Load().MainPinnedServer);
            Assert.Equal(x, await api.SelectorAsync("MAIN-VPN", ct));
            Assert.Equal("X", await packets.EchoAsync(1, ct));
            using var fresh = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            Assert.Equal("X:PING", await TaggedEchoAsync(fresh));
            Assert.Equal("X:PING", await TaggedEchoAsync(voice));
        }
        finally { await app.StopCoreAsync(); }
    }

    [Fact]
    public async Task TcpOnlyPinRejectsUdpInsteadOfUsingTheNeighbouringExit()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy primary = new("A"), tcp = new("B");
        primary.Start();
        tcp.Start();
        var store = Configure();
        VpnController Create() => new(_root.FullName, TestPaths.ResolveRuntimeDir())
            { IsSelfTestMode = true, ForeignVpnForTests = new() };
        string first, second;
        using (var setup = Create())
        {
            await setup.InitializeAsync(ct);
            var pair = await setup.ManageSubscriptionAsync(new("add", Source: $$"""
                proxies:
                  - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{primary.Port}}, udp: true}
                  - {name: "Germany B", type: socks5, server: 127.0.0.2, port: {{tcp.Port}}, udp: false}
                """), ct);
            first = pair.Servers[0].Id;
            second = pair.Servers[1].Id;
            Assert.False(pair.Servers[1].CarriesUdp);
            await setup.SaveTunnelAsync(new()
            {
                Id = "work", Name = "Work", Domains = ["work.invalid"], IpCidrs = ["192.0.2.3/32"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = second, KillSwitch = true, AlwaysOn = true
            }, ct);
        }

        var cfg = store.Load();
        cfg.MainVpnEnabled = true;
        cfg.AutoPingEnabled = false;
        cfg.MainSelectionMode = "PinnedServer";
        cfg.MainPinnedServer = first;
        cfg.MainRecovery = new();
        store.Save(cfg);
        using var app = Create();
        await app.InitializeAsync(ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var work = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            Assert.Equal("B:PING", await TaggedEchoAsync(work));
            using var packets = new TaggedUdp();
            await packets.OpenAsync(started.MixedPort, ct);
            Assert.Equal("A", await packets.EchoAsync(1, ct));
            int accepted = primary.Accepted;
            using var deadline = new CancellationTokenSource(TimeSpan.FromMilliseconds(500));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => packets.EchoAsync(3, deadline.Token));
            Assert.Equal(accepted, primary.Accepted);
            Assert.Equal("A", await packets.EchoAsync(1, ct));
            Assert.Equal("B:PING", await TaggedEchoAsync(work));
            Assert.Equal(second, (await app.AnalyzeRouteAsync(new(Host: "work.invalid", Network: "tcp"))).Prediction!.Target);
            var prediction = (await app.AnalyzeRouteAsync(new(DestinationIp: "192.0.2.3", Network: "udp"))).Prediction!;
            Assert.Equal("REJECT", prediction.Target);
            Assert.Equal("udpUnsupported", prediction.Reason);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Fact]
    public async Task MissingProviderHopBlocksItsOwnTunnelAfterReloadEvenWithMainOff()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy first = new("A"), last = new("B");
        first.Start();
        last.Start();
        string single = $"proxies:\n  - {{name: Germany A, type: socks5, server: 127.0.0.2, port: {first.Port}, udp: true}}";
        string via = single + $"\n  - {{name: Germany B, type: socks5, server: 127.0.0.2, port: {last.Port}, udp: true, dialer-proxy: Germany A}}";
        var store = Configure();
        var cfg = store.Load();
        cfg.MainVpnEnabled = false;
        cfg.AutoPingEnabled = false;
        store.Save(cfg);
        using var app = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
            { IsSelfTestMode = true, ForeignVpnForTests = new() };
        await app.InitializeAsync(ct);
        var initial = await app.ManageSubscriptionAsync(new("add", Source: via), ct);
        var exit = Assert.Single(initial.Servers, n => n.RequiresHop);
        await app.SaveTunnelAsync(new() { Id = "via", Name = "Via", RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = exit.Id, AlwaysOn = false, Domains = ["via.invalid"] }, ct);
        var running = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            Assert.False(running.MainVpnEnabled);
            Assert.Equal(exit.Id, await api.SelectorAsync("TUNNEL_via", ct));
            var changed = await app.ManageSubscriptionAsync(new("replace", exit.ProviderId, Source: single), ct);
            Assert.Equal("REJECT", await api.SelectorAsync("TUNNEL_via", ct));
            Assert.True(changed.TunnelStatuses["via"].IsBlockedKillSwitch);
            Assert.Equal("REJECT", (await app.AnalyzeRouteAsync(new(Host: "via.invalid", Network: "udp"))).Prediction!.Target);
            Assert.Equal(0, last.Accepted);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Fact]
    public async Task ReplacingEndpointWithinTheSameProfileAndAutoGroupDrainsEvenQuietConnections()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy first = new("A"), next = new("Y"), independent = new("X");
        first.Start();
        next.Start();
        independent.Start();
        string Source(int port) => $$"""
            proxies:
              - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{port}}, udp: true}
              - {name: "Sweden X", type: socks5, server: 127.0.0.2, port: {{independent.Port}}, udp: true}
            """;
        var store = Configure();
        string provider, id;
        using (var setup = CreateIsolated())
        {
            await setup.InitializeAsync(ct);
            var pair = await setup.ManageSubscriptionAsync(new("add", Source: Source(first.Port)), ct);
            provider = pair.Servers[0].ProviderId;
            id = pair.Servers[0].Id;
            await setup.SaveTunnelAsync(new()
            {
                Id = "voice", Name = "Voice", Domains = ["voice.invalid"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = pair.Servers[1].Id,
                KillSwitch = true, AlwaysOn = true
            }, ct);
        }

        var cfg = store.Load();
        cfg.MainVpnEnabled = true;
        cfg.AutoPingEnabled = cfg.GeminiCalibrationEnabled = false;
        cfg.MainCountryCode = "DE";
        cfg.MainSelectionMode = "CountryAuto";
        cfg.MainPinnedServer = null;
        cfg.MainRecovery = new() { ProfileIds = [provider] };
        store.Save(cfg);
        using var app = CreateIsolated();
        await app.InitializeAsync(ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            using var neighbor = await OpenHttpConnectTunnelAsync(started.MixedPort, "voice.invalid", 443);
            using var main = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            using var udp = new TaggedUdp();
            await udp.OpenAsync(started.MixedPort, ct);
            Assert.Equal("X:PING", await TaggedEchoAsync(neighbor));
            Assert.Equal("A:PING", await TaggedEchoAsync(main));
            Assert.Equal("A", await udp.EchoAsync(1, ct));
            Assert.Equal("COUNTRY_DE", await api.SelectorAsync("MAIN-VPN", ct));
            int delivered = first.Datagrams;
            var changed = await app.ManageSubscriptionAsync(new("replace", provider, Source: Source(next.Port)), ct);
            Assert.Contains(changed.Servers, s => s.ProviderId == provider && s.Id == id);
            Assert.Equal("COUNTRY_DE", await api.SelectorAsync("MAIN-VPN", ct));
            await AssertClientClosedAsync(main);
            Assert.Equal("Y", await udp.EchoAsync(1, ct));
            Assert.Equal(delivered, first.Datagrams);
            Assert.Equal("X:PING", await TaggedEchoAsync(neighbor));
            using var fresh = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            Assert.Equal("Y:PING", await TaggedEchoAsync(fresh));
        }
        finally { await app.StopCoreAsync(); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReplacingAllowedSourceDrainsOnlyTheMatchingStreamsEvenWhenGroupNameDoesNotChange(bool preset)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(35));
        var ct = limit.Token;
        using TaggedFakeSocks5Proxy first = new("A"), old = new("X");
        first.Start();
        old.Start();
        var store = Configure();
        VpnController Create() => new(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, ForeignVpnForTests = new()
        };
        static string Source(int port) => $$"""
            proxies:
              - {name: "Germany A", type: socks5, server: 127.0.0.2, port: {{port}}, udp: true}
            """;
        string a, x, node;
        using (var setup = Create())
        {
            await setup.InitializeAsync(ct);
            var firstAdded = await setup.ManageSubscriptionAsync(new("add", Source: Source(first.Port)), ct);
            a = Assert.Single(firstAdded.Servers).ProviderId;
            var both = await setup.ManageSubscriptionAsync(new("add", Source: Source(old.Port)), ct);
            var previous = Assert.Single(both.Servers, server => server.ProviderId != a);
            x = previous.ProviderId;
            node = previous.Id;
            await setup.SaveTunnelAsync(new()
            {
                Id = "voice", Name = "Voice", Domains = ["voice.invalid"], IpCidrs = ["192.0.2.2/32"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = node, KillSwitch = true, AlwaysOn = true
            }, ct);
        }

        var cfg = store.Load();
        cfg.MainVpnEnabled = true;
        cfg.AutoPingEnabled = false;
        cfg.MainCountryCode = "DE";
        cfg.MainSelectionMode = "CountryAuto";
        cfg.MainPinnedServer = null;
        cfg.MainRecovery = new() { ProfileIds = [x] };
        cfg.GeminiCalibrationEnabled = preset;
        cfg.GeminiCalibrationActiveNode = preset ? node : null;
        store.Save(cfg);
        using var app = Create();
        await app.InitializeAsync(ct);
        var started = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            using var voice = await OpenHttpConnectTunnelAsync(started.MixedPort, "voice.invalid", 443);
            using var main = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            using var service = preset ? await OpenHttpConnectTunnelAsync(started.MixedPort, "gemini.google.com", 443) : null;
            Assert.Equal("X:PING", await TaggedEchoAsync(voice));
            Assert.Equal("X:PING", await TaggedEchoAsync(main));
            using var datagrams = new TaggedUdp();
            using var call = new TaggedUdp();
            await datagrams.OpenAsync(started.MixedPort, ct);
            await call.OpenAsync(started.MixedPort, ct);
            Assert.Equal("X", await datagrams.EchoAsync(1, ct));
            Assert.Equal("X", await call.EchoAsync(2, ct));
            var live = (await api.GetConnectionsAsync(ct)).Connections;
            var voiceSession = Assert.Single(live, c => c.Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase) &&
                c.Chains.Contains("TUNNEL_voice")).Id;
            Assert.Equal("AUTO_MAIN_DE", await api.SelectorAsync("MAIN-VPN", ct));
            if (service != null)
            {
                Assert.Equal("X:PING", await TaggedEchoAsync(service));
                Assert.Equal(node, await api.SelectorAsync(MihomoConfigGenerator.SmartGoogleAiGroupName, ct));
            }

            var changed = await app.SetMainRecoveryAsync(new() { ProfileIds = [a] }, ct);
            var saved = store.Load().MainRecovery.ProfileIds;
            Assert.NotNull(saved);
            Assert.Equal([a], saved);
            Assert.Equal("AUTO_MAIN_DE", await api.SelectorAsync("MAIN-VPN", ct));
            if (service != null)
            {
                Assert.Null(changed.GeminiCalibration.ActiveNode);
                Assert.Equal("REJECT", await api.SelectorAsync(MihomoConfigGenerator.SmartGoogleAiGroupName, ct));
                await AssertClientClosedAsync(service);
            }
            Assert.Equal("X:PING", await TaggedEchoAsync(voice));
            using var replacement = await OpenHttpConnectTunnelAsync(started.MixedPort, "work.invalid", 443);
            Assert.Equal("A:PING", await TaggedEchoAsync(replacement));
            await AssertClientClosedAsync(main);
            Assert.Equal("A", await datagrams.EchoAsync(1, ct));
            Assert.Equal("X", await call.EchoAsync(2, ct));
            Assert.Contains((await api.GetConnectionsAsync(ct)).Connections, c => c.Id == voiceSession);
        }
        finally { await app.StopCoreAsync(); }
    }

    [Theory]
    [InlineData(50)]
    [InlineData(500)]
    public async Task ComparePlannedHealthCheckTrafficAtSameDelay(int count)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        CancellationToken ct = limit.Token;
        using TaggedFakeSocks5Proxy peer = new("A");
        peer.Start();
        var store = Configure();
        var cfg = store.Load();
        cfg.MainRecovery = new() { Enabled = true };
        cfg.AutoPingEnabled = false;
        store.Save(cfg);
        string seed = Path.Combine(_root.FullName, "test.yaml");
        string[] names = [.. Enumerable.Range(0, count).Select(i => $"Germany {i:D3}")];
        File.WriteAllText(seed, "proxies:\n" + string.Join('\n', names.Select(n =>
            $"  - {{name: \"{n}\", type: socks5, server: 127.0.0.2, port: {peer.Port}}}")));
        using var app = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir(), seed)
            { IsSelfTestMode = true, ForeignVpnForTests = new() };
        await app.InitializeAsync(ct);
        var running = await app.StartCoreAsync(ct: ct);
        try
        {
            using var api = Api(app);
            Assert.Equal(count, running.Servers.Count);
            var nodes = names.Select(n => new ServerNode { Name = n, CountryCode = "DE", Protocol = "socks5" }).ToList();
            var route = RecoveryRoute.Create(cfg, nodes)!;
            async Task<int> MeasureAsync(bool rotate)
            {
                List<int> firstStandby = [], complete = [];
                int bytes = peer.HttpBytes;
                int accepted = peer.Accepted;
                int assigned = 0;
                for (uint cycle = 0; cycle < 3; cycle++)
                {
                    List<ServerNode> targets = rotate
                        ? PingOrchestrator.SelectAutoPingTargets([route], nodes[0], [], cycle)
                        : [.. nodes.Take(count <= 60 ? count : 40)];
                    assigned += targets.Count;
                    int firstReply = 0;
                    var watch = Stopwatch.StartNew();
                    var results = await BackgroundChecks.MeasureAsync(targets, () => false, async (name, token) =>
                    {
                        var response = await api.MeasureDelayDetailedAsync(name,
                            "http://127.0.0.1:8081/generate_204", 3500, "204", token);
                        if (name != names[0] && response.DelayMs.HasValue)
                            Interlocked.CompareExchange(ref firstReply, (int)watch.ElapsedMilliseconds, 0);
                        return response.DelayMs;
                    }, ct);
                    Assert.All(results!, ms => Assert.True(ms > 0));
                    Assert.True(firstReply > 0);
                    firstStandby.Add(firstReply);
                    complete.Add((int)watch.ElapsedMilliseconds);
                }
                int delta = peer.HttpBytes - bytes;
                Assert.Equal(assigned, peer.Accepted - accepted);
                Assert.True(delta > 0);
                output.WriteLine("size={0}, rotate={1}, checks={2}, HTTP bytes={3}, first standby median={4}ms, batch median={5}ms",
                    count, rotate, assigned, delta, firstStandby.Order().ElementAt(1), complete.Order().ElementAt(1));
                return delta;
            }
            int oldBytes = await MeasureAsync(false);
            int nextBytes = await MeasureAsync(true);
            Assert.Equal(oldBytes * 9, nextBytes * (count == 50 ? 150 : 120));
        }
        finally { await app.StopCoreAsync(); }
    }
}
