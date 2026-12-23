using System.Diagnostics;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using Xunit.Abstractions;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class RecoveryLifecycleTests(ITestOutputHelper output) : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("RecoveryLife-");
    public void Dispose() => _root.Delete(true);

    private VpnController Create(Func<string, CancellationToken, Task<bool>> probe, Func<bool>? uplink = null,
        bool separate = false, bool conflict = false,
        Func<string?, CancellationToken, Task<List<AdapterCandidate>>>? adapters = null,
        Func<CancellationToken, Task<string[]>>? hints = null, int mainPort = 34567, bool automatic = true,
        bool autoPing = false)
    {
        string seed = Path.Combine(_root.FullName, "test.yaml");
        File.WriteAllText(seed, $$"""
            proxies:
              - {name: "Germany", type: socks5, server: 127.0.0.2, port: {{mainPort}}, udp: true}
              - {name: "France", type: socks5, server: 127.0.0.2, port: 34568}
            """);
        var store = new ConfigStore(_root.FullName);
        var cfg = store.Load();
        cfg.MainSelectionMode = "PinnedServer";
        cfg.MainPinnedServer = "Germany";
        cfg.MainRecovery = new() { Enabled = automatic, Restricted = true, Countries = ["DE"] };
        cfg.AutoPingEnabled = autoPing;
        cfg.SimpleMode = false;
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        if (separate) cfg.Tunnels = [new()
        {
            Id = "voice", Name = "Voice", Domains = ["voice.invalid"],
            RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "France",
            Recovery = new() { Enabled = true, Restricted = true, Countries = ["FR"] }
        }];
        store.Save(cfg);
        return new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir(), seed)
        {
            IsSelfTestMode = true, RecoveryProbeForTests = probe, UplinkForTests = uplink, HealthHintsForTests = hints,
            TestUnmetered = () => autoPing,
            ProbeAdaptersAsync = adapters ?? ((_, _) => Task.FromResult(new List<AdapterCandidate>())),
            ForeignVpnForTests = new() { HasConflict = conflict, Summary = conflict ? "conflict" : "" }
        };
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task EditingSiblingTunnelKeepsVerifiedMainOnSameCore(bool automatic)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var exit = new LoopbackExit.TaggedFakeSocks5Proxy("DE");
        exit.Start();
        using var client = Create((_, _) => Task.FromResult(true), mainPort: exit.Port, automatic: automatic);
        await client.InitializeAsync();
        await client.StartCoreAsync(true, limit.Token);
        try
        {
            while (!client.GetTrayState().MainConfirmed) await Task.Delay(10, limit.Token);
            int pid = Assert.IsType<int>(client.CoreProcessId);
            var main = client.GetSnapshot().ActiveMainNode;
            int port = client.GetSnapshot().MixedPort;
            using var stream = await LoopbackExit.OpenHttpConnectTunnelAsync(port, "work.invalid", 443);
            Assert.Equal("DE:PING", await LoopbackExit.TaggedEchoAsync(stream));
            using var udp = new LoopbackExit.TaggedUdp();
            await udp.OpenAsync(port, limit.Token);
            Assert.Equal("DE", await udp.EchoAsync(7, limit.Token));
            foreach (bool enabled in new[] { true, false, true })
            {
                var state = await client.SaveTunnelAsync(new TunnelRule
                {
                    Id = "steam", Name = "Steam", Domains = ["steam.invalid"],
                    Enabled = enabled, RouteMode = TunnelRouteMode.Direct
                }, limit.Token, confirmDirect: true);
                Assert.Equal(pid, client.CoreProcessId);
                Assert.Equal(main, state.ActiveMainNode);
                Assert.Equal("DE:PING", await LoopbackExit.TaggedEchoAsync(stream));
                Assert.Equal("DE", await udp.EchoAsync(7, limit.Token));
                Assert.True(state.CoreRunning && state.MainVpnEnabled && state.MainConfirmed);
                Assert.True(client.GetTrayState().MainConfirmed);
                Assert.Contains(state.RouteHealth, h => h.Group == "MAIN-VPN" && h.State == "verified");
            }
        }
        finally { await client.StopCoreAsync(); }
    }

    [Fact]
    public async Task IsolatedCoreWithoutExitChecksCannotClaimAWorkingRoute()
    {
        using var client = Create((_, _) => throw new InvalidOperationException());
        client.RecoveryProbeForTests = null;
        await client.InitializeAsync();
        var state = await client.StartCoreAsync(true);
        try
        {
            Assert.True(state.CoreRunning && !state.MainBlocked && !state.MainDirect);
            Assert.False(state.MainConfirmed);
            Assert.False(client.GetTrayState().MainConfirmed);
        }
        finally { await client.StopCoreAsync(); }
    }

    [Fact]
    public void OneHourOutageHasNoGrowingDelayOrCatchUp()
    {
        var route = new RouteRecovery(new("MAIN-VPN", new(), "", null, [], "leaf"));
        long time = 0;
        for (int i = 0; i < 1800; ++i)
        {
            long end = time + i % 17;
            route.Complete("retrying", end);
            Assert.Equal(2000, route.WaitMilliseconds(end, 5000));
            Assert.False(route.Due(end + 1999, false));
            time = end + 2000;
            Assert.True(route.Due(time, false));
        }
        route.Complete("verified", time);
        Assert.False(route.Due(time + 3_600_000, false));
    }

    [Fact]
    public async Task ConcurrentOutageRemainsBoundedAndRecoversWithoutAnAdapterEvent()
    {
        // Use the same path for a short CI check and the full wall-clock soak.
        bool soak = Environment.GetEnvironmentVariable("CARBONVPN_TEST_RECOVERY_SOAK") == "1";
        var length = soak ? TimeSpan.FromHours(1) : TimeSpan.FromSeconds(6.1);
        using var limit = new CancellationTokenSource(length + TimeSpan.FromSeconds(25));
        var samples = new Dictionary<string, List<long>>
        {
            ["MAIN-VPN"] = new(), ["TUNNEL_voice"] = new()
        };
        bool connected = false;
        int workers = 0, peak = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var client = Create(async (name, token) =>
        {
            lock (samples)
            {
                samples[name].Add(Environment.TickCount64);
                peak = Math.Max(peak, ++workers);
                started.TrySetResult();
            }
            try
            {
                await Task.Delay(10, token);
                return Volatile.Read(ref connected);
            }
            finally { lock (samples) --workers; }
        }, separate: true);
        await client.InitializeAsync(limit.Token);
        await client.StartCoreAsync(ct: limit.Token);
        try
        {
            var pid = Assert.IsType<int>(client.CoreProcessId);
            await started.Task.WaitAsync(limit.Token);
            var timer = Stopwatch.StartNew();
            using var core = Process.GetProcessById(pid);
            await Task.Delay(TimeSpan.FromSeconds(3), limit.Token);
            long startHeap = GC.GetTotalMemory(forceFullCollection: true);
            long startCore = core.PrivateMemorySize64;
            while (timer.Elapsed < length)
            {
                var remaining = length - timer.Elapsed;
                if (remaining <= TimeSpan.Zero) break;
                await Task.Delay(remaining > TimeSpan.FromMinutes(5) ? TimeSpan.FromMinutes(5) : remaining, limit.Token);
                Assert.False(client.GetTrayState().MainConfirmed);
                Assert.Equal(pid, client.CoreProcessId);
                Assert.Equal(2, client.GetSnapshot().RouteHealth.Length);
            }
            core.Refresh();
            long heapDelta = GC.GetTotalMemory(forceFullCollection: true) - startHeap;
            long coreDelta = core.PrivateMemorySize64 - startCore;
            long restored = Environment.TickCount64;
            Volatile.Write(ref connected, true);
            while (!client.GetTrayState().MainConfirmed || client.GetSnapshot().RouteHealth.Any(h => h.State != "verified"))
                await Task.Delay(10, limit.Token);

            long resumeMs = Environment.TickCount64 - restored;
            output.WriteLine("Outage {0:F1}s, peak checks {1}, resume {2}ms, retained heap delta {3} KiB, core private delta {4} KiB",
                length.TotalSeconds, peak, resumeMs, heapDelta / 1024, coreDelta / 1024);
            Assert.InRange(resumeMs, 0, 2350);
            Assert.InRange(peak, 1, 2);
            lock (samples)
            {
                foreach (var values in samples.Values)
                {
                    Assert.True(values.Count >= (int)(length.TotalSeconds / 2.35) + 1);
                    var gaps = values.Skip(1).Zip(values, (current, previous) => current - previous).Order().ToArray();
                    long p95 = gaps[(int)Math.Ceiling(gaps.Length * .95) - 1];
                    output.WriteLine("{0} attempts, intervals in ms min {1}, median {2}, p95 {3}, max {4}",
                        values.Count, gaps[0], gaps[gaps.Length / 2], p95, gaps[^1]);
                    Assert.True(gaps[0] >= 2000);
                    Assert.InRange(p95, 2000, 2350);
                }
            }
            Assert.True(heapDelta < 16 * 1024 * 1024, $"Retained heap grew by {heapDelta} bytes");
            Assert.True(coreDelta < 32 * 1024 * 1024, $"Core private memory grew by {coreDelta} bytes");
        }
        finally { await client.StopCoreAsync(); }
    }

    [Fact]
    public async Task SlowNeighbourCannotDelayAnotherRetryOrMarkAnOutageAsNoCandidates()
    {
        var other = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var second = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        long firstEnd = 0;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var client = Create(async (name, token) =>
        {
            if (name == "TUNNEL_voice")
            {
                other.TrySetResult();
                await Task.Delay(Timeout.Infinite, token);
            }
            if (Interlocked.Increment(ref calls) == 1)
            {
                firstEnd = Environment.TickCount64;
                return false;
            }
            second.TrySetResult(Environment.TickCount64);
            return true;
        }, separate: true);
        await client.InitializeAsync();
        await client.StartCoreAsync(true, limit.Token);
        try
        {
            await other.Task.WaitAsync(limit.Token);
            while (!client.GetSnapshot().RouteHealth.Any(h => h is { Group: "MAIN-VPN", State: "retrying" }))
                await Task.Delay(10, limit.Token);
            long interval = await second.Task.WaitAsync(limit.Token) - firstEnd;
            output.WriteLine($"Windows retry interval {interval} ms");
            // Do not allow an early retry. Reserve 350 ms for the local API,
            // Windows scheduling and a loaded runner, well below a polling tick.
            Assert.InRange(interval, 2000, 2350);
        }
        finally { await client.StopCoreAsync(); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task DelayedOrMissingHealthHintsDoNotResetTheRecoveryClock(bool stalled)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(7));
        int attempts = 0, polls = 0;
        long first = 0;
        var observed = new TaskCompletionSource<long>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var client = Create((_, _) =>
        {
            if (Interlocked.Increment(ref attempts) == 1) first = Environment.TickCount64;
            else observed.TrySetResult(Environment.TickCount64);
            return Task.FromResult(false);
        }, hints: async token =>
        {
            Interlocked.Increment(ref polls);
            if (stalled) await Task.Delay(Timeout.Infinite, token);
            throw new HttpRequestException();
        });
        await client.InitializeAsync(limit.Token);
        await client.StartCoreAsync(ct: limit.Token);
        try
        {
            var gap = await observed.Task.WaitAsync(limit.Token) - first;
            Assert.InRange(gap, 2000, 2350);
            Assert.InRange(polls, 1, stalled ? 1 : 3);
            Assert.False(client.GetTrayState().MainConfirmed);
        }
        finally { await client.StopCoreAsync(); }
    }

    [Fact]
    public async Task ResumeInvalidatesSuccessAndLateOldNetworkAnswers()
    {
        int calls = 0;
        var late = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var latest = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        using var client = Create((_, _) => Interlocked.Increment(ref calls) switch
        {
            1 => Task.FromResult(true), 2 => late.Task, _ => latest.Task
        });
        await client.InitializeAsync();
        await client.StartCoreAsync(true);
        try
        {
            while (!client.GetTrayState().MainConfirmed) await Task.Delay(10, limit.Token);
            client.NetworkResumed();
            Assert.False(client.GetSnapshot().MainConfirmed);
            while (Volatile.Read(ref calls) < 2) await Task.Delay(10, limit.Token);
            client.NetworkResumed();
            late.SetResult(true);
            while (Volatile.Read(ref calls) < 3) await Task.Delay(10, limit.Token);
            Assert.False(client.GetTrayState().MainConfirmed);
            latest.SetResult(true);
            while (!client.GetTrayState().MainConfirmed) await Task.Delay(10, limit.Token);
        }
        finally
        {
            late.TrySetCanceled();
            latest.TrySetCanceled();
            await client.StopCoreAsync();
        }
    }

    [Fact]
    public async Task ExistingForeignVpnStillBlocksLogon()
    {
        using var client = Create((_, _) => throw new InvalidOperationException(), () => true, conflict: true);
        await client.InitializeAsync();
        await client.StartAtLogonAsync(default);
        Assert.False(client.GetTrayState().CoreRunning);
        Assert.Equal("conflict", client.GetTrayState().LastError);
        var issue = client.GetSnapshot().RecentIssue;
        Assert.True(issue is { Kind: "conflict", Active: true });
        await client.StartAtLogonAsync(default);
        Assert.Equal(issue, client.GetSnapshot().RecentIssue);
    }

    [Fact]
    public async Task OfflineUpdateVerifiesLocallyThenChecksRulesAtTheFirstRealStart()
    {
        bool online = false;
        int waiting = 0;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var client = Create((_, _) => Task.FromResult(true), () => Volatile.Read(ref online), separate: true);
        await client.InitializeAfterUpdateAsync(0, limit.Token);
        var pending = client.StartAtLogonAsync(limit.Token, () => Interlocked.Increment(ref waiting));
        try
        {
            while (Volatile.Read(ref waiting) == 0) await Task.Delay(10, limit.Token);
            Assert.True(client.GetTrayState().WaitingForNetwork);
            var issue = Assert.IsType<ConnectionIssue>(client.GetSnapshot().RecentIssue);
            Assert.True(issue is { Kind: "offline", Active: true });
            Assert.False(client.GetTrayState().CoreRunning);
            Volatile.Write(ref online, true);
            client.NetworkResumed();
            await pending.WaitAsync(limit.Token);
            Assert.True(client.GetTrayState().CoreRunning);
            Assert.False(client.GetTrayState().WaitingForNetwork);
            Assert.Equal(1, waiting);
            Assert.Equal(issue with { Active = false }, client.GetSnapshot().RecentIssue);
        }
        finally { await client.StopCoreAsync(); }
    }

    [Fact]
    public async Task TrayLogonPingsPinnedServerAsSoonAsNetworkReturns()
    {
        bool online = false;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var exit = new LoopbackExit.TaggedFakeSocks5Proxy("DE");
        exit.Start();
        using var client = Create((_, _) => Task.FromResult(true), () => Volatile.Read(ref online),
            mainPort: exit.Port, automatic: false, autoPing: true);
        await client.InitializeAsync(limit.Token);
        var pending = client.StartAtLogonAsync(limit.Token);
        try
        {
            while (!client.GetTrayState().WaitingForNetwork) await Task.Delay(10, limit.Token);
            Assert.Null(client.GetSnapshot().LastAutoPingAt);
            Volatile.Write(ref online, true);
            client.NetworkResumed();
            await pending.WaitAsync(limit.Token);
            while (client.GetSnapshot().LastAutoPingAt == null) await Task.Delay(50, limit.Token);
            Assert.True(client.GetTrayState().CoreRunning);
            Assert.Equal(1, client.GetSnapshot().LastAutoPingCount);
        }
        finally { await client.StopCoreAsync(); }
    }

    [Fact]
    public async Task AdvancedLogonWaitsWithoutProbesAndRespectsManualStop()
    {
        int probes = 0;
        bool online = false;
        using var client = Create((_, _) => { Interlocked.Increment(ref probes); return Task.FromResult(true); },
            () => Volatile.Read(ref online));
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        await client.InitializeAsync();
        var pending = client.StartAtLogonAsync(limit.Token);
        while (!client.GetTrayState().WaitingForNetwork) await Task.Delay(10, limit.Token);
        Assert.False(client.GetTrayState().CoreRunning);
        Assert.Equal(0, Volatile.Read(ref probes));
        await client.StopCoreAsync();
        Volatile.Write(ref online, true);
        client.NetworkResumed();
        await pending.WaitAsync(limit.Token);
        Assert.False(client.GetTrayState().CoreRunning);
        Assert.Equal(0, Volatile.Read(ref probes));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RouteStageCancellationDoesNotSignalReadyOrLeaveAProcess(bool stop)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        using var request = new CancellationTokenSource();
        using var app = Create((_, _) => Task.FromResult(true));
        await app.InitializeAsync(limit.Token);
        var stages = new List<ConnectionStage>();
        Task? stopping = null;
        app.ConnectionProgress += (stage, _, _) =>
        {
            stages.Add(stage);
            if (stage != ConnectionStage.Route) return;
            if (stop) stopping = app.StopCoreAsync(limit.Token);
            else request.Cancel();
        };
        var startup = app.StartCoreAsync(ct: request.Token).WaitAsync(limit.Token);
        if (!stop) await Assert.ThrowsAnyAsync<OperationCanceledException>(() => startup);
        else
        {
            var result = await startup;
            await Assert.IsAssignableFrom<Task>(stopping).WaitAsync(limit.Token);
            Assert.False(result.CoreRunning || result.Starting);
        }
        Assert.Contains(ConnectionStage.Route, stages);
        Assert.DoesNotContain(ConnectionStage.Ready, stages);
        Assert.DoesNotContain(ConnectionStage.StartFailed, stages);
        Assert.False(app.GetTrayState().CoreRunning || app.GetSnapshot().Starting);
        Assert.Null(app.CoreProcessId);
        Assert.Null(app.GetTrayState().LastError);
    }

    [Fact]
    public async Task StopCancelsPendingStartupWithoutAFalseFailureOrLateRestart()
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int reads = 0;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var app = Create((_, _) => Task.FromResult(true), adapters: async (_, token) =>
        {
            if (Interlocked.Increment(ref reads) == 2)
            {
                entered.TrySetResult();
                await Task.Delay(Timeout.Infinite, token);
            }
            return [];
        });
        await app.InitializeAsync(limit.Token);
        var start = app.StartCoreAsync(ct: limit.Token);
        await entered.Task.WaitAsync(limit.Token);
        Assert.True(app.GetTrayState().Starting);
        Assert.True(app.GetSnapshot().Starting);
        await app.StopCoreAsync(limit.Token).WaitAsync(limit.Token);
        await start.WaitAsync(limit.Token);
        app.NetworkResumed();
        Assert.Null(app.GetTrayState().LastError);
        Assert.False(app.GetSnapshot().Starting || app.GetTrayState().CoreRunning);
        Assert.Equal(2, reads);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SingleCoreRepairRespectsManualStopAndPreventsRepeatedRestarts(bool cancel)
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(18));
        int starts = 0;
        using var app = Create((_, _) => Task.FromResult(true));
        app.ConnectionProgress += (stage, _, _) =>
        {
            if (stage == ConnectionStage.Start) Interlocked.Increment(ref starts);
        };
        await app.InitializeAsync(limit.Token);
        await app.StartCoreAsync(ct: limit.Token);
        var initial = app.GetSnapshot();
        var original = Assert.IsType<int>(app.CoreProcessId);
        await app.SimulateIsolatedCoreLossForTestsAsync();
        while (!app.GetTrayState().Starting) await Task.Delay(10, limit.Token);
        Assert.False(app.GetTrayState().CoreRunning);
        if (cancel)
        {
            await app.StopCoreAsync();
            app.NetworkResumed();
        }
        await app.WaitForPendingUnexpectedExitForTestsAsync().WaitAsync(limit.Token);
        Assert.False(app.GetTrayState().Starting);
        if (cancel)
        {
            Assert.False(app.GetTrayState().CoreRunning);
            Assert.Null(app.GetTrayState().RecoveryIssue);
            Assert.Equal(1, starts);
            return;
        }
        while (!app.GetTrayState().MainConfirmed) await Task.Delay(10, limit.Token);
        Assert.NotEqual(original, Assert.IsType<int>(app.CoreProcessId));
        Assert.Equal(initial.MainPinnedServer, app.GetSnapshot().MainPinnedServer);
        Assert.Equal(initial.ActiveConnectionMode, app.GetSnapshot().ActiveConnectionMode);
        await app.SimulateIsolatedCoreLossForTestsAsync();
        await app.WaitForPendingUnexpectedExitForTestsAsync().WaitAsync(limit.Token);
        Assert.Equal(2, starts);
        Assert.False(app.GetTrayState().CoreRunning || app.GetTrayState().Starting);
        Assert.Equal("core", app.GetTrayState().RecoveryIssue);
        await app.StopCoreAsync();
        Assert.Null(app.GetTrayState().RecoveryIssue);
    }

    [Fact]
    public void TrayTimerDoesNotOverflowIfTheClockMovesBack()
    {
        var episode = new CarbonVPN.App.TrayOutage();
        Assert.Equal(60000, episode.Update("offline", 5_000_000_000).RemainingMs);
        Assert.Equal(60000, episode.Update("retrying", 0).RemainingMs);
        Assert.Equal(1, episode.Update("retrying", 59999).RemainingMs);
        Assert.Equal(("recovery.retrying", 0), episode.Update("retrying", 60000));
    }

    [Fact]
    public void OneWarningPerOutageAndImmediateActionForAnEmptyScope()
    {
        var episode = new CarbonVPN.App.TrayOutage();
        Assert.Equal(60000, episode.Update("offline", 1).RemainingMs);
        Assert.Null(episode.Update(null, 500).MessageKey);
        Assert.Equal(60000, episode.Update("failed", 1000).RemainingMs);
        Assert.Equal(1, episode.Update("retrying", 60999).RemainingMs);
        Assert.Equal("recovery.unconfirmed", episode.Update("failed", 61000).MessageKey);
        Assert.Null(episode.Update("retrying", 3600000).MessageKey);
        Assert.Null(episode.Update("empty", 3600001).MessageKey);
        Assert.Null(episode.Update("empty", 3600002).MessageKey);
        Assert.Null(episode.Update("access", 3600002).MessageKey);
        Assert.Null(episode.Update("access", 3600003).MessageKey);
        Assert.Null(episode.Update(null, 3600003).MessageKey);
        Assert.Equal("recovery.checkRoute", episode.Update("empty", 3600004).MessageKey);
        for (int i = 0; i < 10; i++)
            Assert.Null(episode.Update(i % 2 == 0 ? "access" : "empty", 3600005 + i).MessageKey);
        episode.Update(null, 3700000);
        Assert.Equal("recovery.checkSubscription", episode.Update("access", 3700001).MessageKey);
        episode.Update(null, 3800000);
        Assert.Equal(60000, episode.Update("offline", 3800001).RemainingMs);
        Assert.Equal(1, episode.Update("retrying", 3860000).RemainingMs);
        Assert.Equal("app.tray.status.offline", episode.Update("offline", 3860001).MessageKey);
        Assert.Null(episode.Update("retrying", 4000001).MessageKey);
    }
}
