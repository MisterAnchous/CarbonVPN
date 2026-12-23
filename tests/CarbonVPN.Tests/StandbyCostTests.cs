using System.Collections.Concurrent;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class StandbyCostTests
{
    [Fact]
    public async Task FirstPlannedPingRunsAtLaunchEvenIfStartupStillOwnsTheLock()
    {
        int requests = 0;
        using LocalHttpServer core = new((_, _) =>
        {
            Interlocked.Increment(ref requests);
            return (200, "OK", [], """{"delay":23}"""u8.ToArray());
        });
        using MihomoApiClient api = new(core.Port, "synthetic");
        List<ServerNode> nodes = [new() { Name = "selected" }, new() { Name = "other" }];
        AppConfig config = new() { MainVpnEnabled = true, AutoPingEnabled = true };
        RecoveryRoute[] routes = [];
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int attempts = 0;
        using var ping = new PingOrchestrator(new()
        {
            IsDisposed = () => false, ThrowIfDisposed = () => { },
            IsPreviewMode = () => false, IsSelfTestMode = () => false,
            IsCoreRunning = () => true, GetLiveApiClient = () => api,
            GetMihomoExePath = () => throw new InvalidOperationException(),
            GetProbeWorkDir = () => throw new InvalidOperationException(),
            GetConfig = () => config, GetNodes = () => nodes, GetCountries = () => [],
            GetActiveMainNode = () => nodes[0].Name, GetRecoveryRoutes = () => routes,
            NetworkEpoch = () => 0, AllowPlannedChecks = () => true,
            IsPreferredHotspotInterfaceUp = () => true, UpdateAdapters = _ => { },
            TryAcquireOpLockZeroAsync = _ => Task.FromResult(Interlocked.Increment(ref attempts) > 1),
            ReleaseOpLock = () => { }, OnPingsCommitted = _ => done.TrySetResult(), GetSnapshot = () => new()
        });
        ping.StartAutoPingLoop();
        await done.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.Equal(23, nodes[0].PingMs);
        Assert.Null(nodes[1].PingMs);
        Assert.Equal(1, ping.LastAutoPingCount);
        Assert.Equal(1, requests);
    }

    [Fact]
    public async Task StandaloneLaunchUsesOneNoTunProbeAndHonorsOptOutAndGuard()
    {
        var folder = Directory.CreateTempSubdirectory("ping-launch-");
        try
        {
            using LocalHttpServer proxy = new((_, _) => (502, "Unavailable", [], []));
            List<ServerNode> nodes = [new()
            {
                Name = "selected", CountryCode = "DE", Protocol = "http", Server = "127.0.0.1", Port = proxy.Port,
                RawProxy = new() { ["type"] = "http", ["name"] = "selected", ["server"] = "127.0.0.1", ["port"] = proxy.Port }
            }];
            var config = new AppConfig { MainVpnEnabled = true, MainSelectionMode = "PinnedServer",
                MainPinnedServer = "selected", AutoPingEnabled = false };
            RecoveryRoute[] routes = [];
            var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            int commits = 0;
            using var ping = new PingOrchestrator(new()
            {
                IsDisposed = () => false, ThrowIfDisposed = () => { },
                IsPreviewMode = () => false, IsSelfTestMode = () => false,
                IsCoreRunning = () => false, GetLiveApiClient = () => null,
                GetMihomoExePath = () => Path.Combine(TestPaths.ResolveRuntimeDir(), "mihomo.exe"),
                GetProbeWorkDir = () => folder.FullName,
                GetConfig = () => config, GetNodes = () => nodes, GetCountries = () => [],
                GetActiveMainNode = () => nodes[0].Name, GetRecoveryRoutes = () => routes,
                NetworkEpoch = () => 0, AllowPlannedChecks = () => true,
                IsPreferredHotspotInterfaceUp = () => true, UpdateAdapters = _ => { },
                TryAcquireOpLockZeroAsync = _ => Task.FromResult(true), ReleaseOpLock = () => { },
                OnPingsCommitted = _ => { Interlocked.Increment(ref commits); done.TrySetResult(); },
                GetSnapshot = () => new()
            }) { AutoPingInterval = TimeSpan.FromMilliseconds(20) };
            ping.StartAutoPingLoop(standalone: true);
            config.GuardEnabled = config.AutoPingEnabled = true;
            ping.StartAutoPingLoop(standalone: true);
            await Task.Delay(150);
            Assert.Null(ping.ProbeProcessId);
            Assert.Null(ping.LastAutoPingAt);
            config.GuardEnabled = false;
            ping.StartAutoPingLoop(standalone: true);
            await done.Task.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.NotNull(ping.ProbeProcessId);
            Assert.Equal(1, ping.LastAutoPingCount);
            Assert.Null(nodes[0].PingMs);
            ping.StartAutoPingLoop(standalone: true);
            await Task.Delay(150);
            Assert.Equal(1, Volatile.Read(ref commits));
            await ping.StopProbeSupervisorAsync();
            Assert.Null(ping.ProbeProcessId);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public void OnlyAnExplicitUnrestrictedCostPermitsBackgroundDownloads()
    {
        Assert.True(WindowsNetworkCost.IsUnrestricted(() => 1));
        foreach (var value in new uint?[] { null, 0, 2, 4, 0x10001, 0x40001 })
            Assert.False(WindowsNetworkCost.IsUnrestricted(() => value));
        Assert.False(WindowsNetworkCost.IsUnrestricted(() => throw new System.Runtime.InteropServices.COMException()));
        Assert.False(WindowsNetworkCost.IsUnrestricted(() => throw new System.Runtime.InteropServices.InvalidComObjectException()));
        Assert.False(WindowsNetworkCost.IsUnrestricted(() => throw new PlatformNotSupportedException()));
    }

    [Theory]
    [InlineData(50)]
    [InlineData(500)]
    public async Task ThreeCyclesVisitCurrentAndSixDifferentStandbys(int count)
    {
        ConcurrentQueue<string> requests = new();
        using LocalHttpServer core = new((url, _) =>
        {
            requests.Enqueue(url.Split('/')[2]);
            return (200, "OK", [], """{"delay":23}"""u8.ToArray());
        });
        using MihomoApiClient api = new(core.Port, "synthetic");
        var nodes = Enumerable.Range(0, count).Select(i => new ServerNode
            { Name = $"Node{i:D3}", CountryCode = "DE", Protocol = "vless" }).ToList();
        AppConfig config = new() { MainCountryCode = "DE", MainRecovery = new() { Enabled = true } };
        RecoveryRoute[] routes = [RecoveryRoute.Create(config, nodes)!];
        using SemaphoreSlim gate = new(1, 1);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int commits = 0;
        using var ping = new PingOrchestrator(new()
        {
            IsDisposed = () => false,
            ThrowIfDisposed = () => { },
            IsPreviewMode = () => false,
            IsSelfTestMode = () => true,
            IsCoreRunning = () => Volatile.Read(ref commits) < 3,
            GetLiveApiClient = () => api,
            GetMihomoExePath = () => throw new InvalidOperationException(),
            GetProbeWorkDir = () => throw new InvalidOperationException(),
            GetConfig = () => config,
            GetNodes = () => nodes,
            GetCountries = () => [],
            GetActiveMainNode = () => nodes[0].Name,
            GetRecoveryRoutes = () => routes,
            NetworkEpoch = () => 0,
            AllowPlannedChecks = () => true,
            IsPreferredHotspotInterfaceUp = () => true,
            UpdateAdapters = _ => { },
            TryAcquireOpLockZeroAsync = ct => gate.WaitAsync(0, ct),
            ReleaseOpLock = () => gate.Release(),
            OnPingsCommitted = _ => { if (Interlocked.Increment(ref commits) == 3) done.TrySetResult(); },
            GetSnapshot = () => new()
        }) { AutoPingInterval = TimeSpan.FromMilliseconds(20) };
        ping.StartAutoPingLoop();
        await done.Task.WaitAsync(TimeSpan.FromSeconds(10));
        ping.StopAutoPingLoop();
        Assert.Equal(9, requests.Count);
        Assert.Equal(3, ping.LastAutoPingCount);
        Assert.Equal(3, requests.Count(n => n == "Node000"));
        Assert.Equal(7, requests.Distinct().Count());
        Assert.Equal(7, nodes.Count(n => n.PingMs == 23));
        Assert.Null(config.MainRecovery.Current);
    }

    [Theory]
    [InlineData(true, false, false, true, true)]
    [InlineData(false, false, false, true, false)]
    [InlineData(null, false, false, true, false)]
    [InlineData(true, true, false, true, false)]
    [InlineData(true, false, true, true, false)]
    [InlineData(true, false, false, false, false)]
    public async Task CostHotspotGameAndOfflineIndependentlyGatePlannedMeasurements(
        bool? unrestricted, bool hotspot, bool cs2, bool online, bool expected)
    {
        var dir = Directory.CreateTempSubdirectory("standby-cost-");
        try
        {
            new ConfigStore(dir.FullName).Save(new() { HotspotLteMode = hotspot });
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true, TestProcess = name => name == "cs2" && cs2,
                TestUnmetered = unrestricted == null ? null : () => unrestricted.Value,
                UplinkForTests = () => online
            };
            await app.InitializeAsync();
            Assert.Equal(expected, app.AllowPlannedChecks());
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ScheduledCatalogChangeWaitsForGameToExitUnlessAccessIsWithdrawn(bool withdraw)
    {
        bool inGame = true;
        int contacts = 0;
        using LocalHttpServer panel = new((_, _) =>
        {
            int n = Interlocked.Increment(ref contacts);
            if (n == 2)
            {
                Volatile.Write(ref inGame, true); // Race with a download already in flight.
                if (withdraw) return (403, "Forbidden", [], "Subscription disabled"u8.ToArray());
            }
            return (200, "OK", [], Encoding.UTF8.GetBytes(
                $"proxies:\n  - {{name: Berlin{n}, type: http, server: 127.0.0.2, port: 18080}}"));
        });
        var dir = Directory.CreateTempSubdirectory("game-catalog-");
        try
        {
            using (var seed = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await seed.InitializeAsync();
                await seed.ManageSubscriptionAsync(new("add", Source: panel.Origin, AutoUpdate: true));
            }
            var store = new ConfigStore(dir.FullName);
            var cfg = store.Load();
            var profile = Assert.Single(cfg.Profiles!);
            cfg.Profiles = [profile with { Meta = profile.Meta with { UpdatedAt = DateTimeOffset.UtcNow.AddDays(-10) } }];
            store.Save(cfg);
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir())
                { IsSelfTestMode = true, TestUnmetered = () => true, TestProcess = name => name == "cs2" && Volatile.Read(ref inGame) };
            await app.InitializeAsync();
            var prior = Assert.Single(app.GetSnapshot().Servers).Id;
            int initial = contacts;
            var during = await app.ManageSubscriptionAsync(new("scheduled"));
            Assert.Equal(initial, contacts);
            Assert.Equal(prior, Assert.Single(during.Servers).Id);
            Volatile.Write(ref inGame, false);
            var race = await app.ManageSubscriptionAsync(new("scheduled"));
            Assert.True(Volatile.Read(ref inGame));
            if (withdraw)
            {
                Assert.Empty(race.Servers);
                Assert.True(Assert.Single(store.Load().Profiles!).AccessWithdrawn);
                return;
            }
            Assert.Equal(prior, Assert.Single(race.Servers).Id);
            Volatile.Write(ref inGame, false);
            var after = await app.ManageSubscriptionAsync(new("scheduled"));
            Assert.True(contacts > initial);
            Assert.NotEqual(prior, Assert.Single(after.Servers).Id);
        }
        finally { dir.Delete(true); }
    }
}
