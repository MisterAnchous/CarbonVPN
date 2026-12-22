using System.Net;
using System.Net.Sockets;
using CarbonVPN.App;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class AppMaintenanceTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("maintenance-");
    public void Dispose() => _root.Delete(true);

    [Fact]
    public void FreshDefaultsDoNotOptAnUpgradeOrUnknownValueIn()
    {
        var store = new ConfigStore(_root.FullName);
        var cfg = store.Load();
        Assert.Equal("prepare", cfg.AppMaintenance);
        Assert.True(cfg.InitialSetupPending);
        Assert.False(cfg.OfferAppMaintenance);
        store.Save(new AppConfig());
        cfg = store.Load();
        Assert.Equal("manual", cfg.AppMaintenance);
        Assert.False(cfg.OfferAppMaintenance);
        cfg.AppMaintenance = "unexpected";
        store.Save(cfg);
        Assert.Equal("manual", store.Load().AppMaintenance);
        Assert.False(store.Load().OfferAppMaintenance);
    }

    [Theory]
    [InlineData("manual")]
    [InlineData("check")]
    [InlineData("prepare")]
    public async Task UpgradeOffersAnExplicitChoiceAndRemembersItAcrossStarts(string selection)
    {
        await File.WriteAllTextAsync(Path.Combine(_root.FullName, "config.json"),
            """{"profiles":[],"autoPingEnabled":false}""");
        int requests = 0;
        VpnController Create() => new(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true,
            TestUnmetered = () => false,
            TestAppMaintenance = (_, _) => { requests++; return Task.CompletedTask; }
        };
        using (var first = Create())
        {
            await first.InitializeAsync();
            var state = first.GetSnapshot();
            Assert.Equal("manual", state.AppMaintenance);
            Assert.True(state.OfferAppMaintenance);
            Assert.False(first.IsBackgroundMaintenanceRunningForTests);
        }
        using (var second = Create())
        {
            await second.InitializeAsync();
            Assert.True(second.GetSnapshot().OfferAppMaintenance);
            var saved = await second.SetAppMaintenanceAsync(selection);
            Assert.False(saved.OfferAppMaintenance);
            Assert.Equal(selection, saved.AppMaintenance);
        }
        using var last = Create();
        await last.InitializeAsync();
        Assert.False(last.GetSnapshot().OfferAppMaintenance);
        Assert.Equal(selection, last.GetSnapshot().AppMaintenance);
        Assert.Equal(0, requests);
    }

    [Theory]
    [InlineData("error", false, 2)]
    [InlineData("ready", true, 2)]
    [InlineData("ready", false, 24)]
    [InlineData("up_to_date", false, 24)]
    public void FailedTransfersAreRetriedEarlierThanSuccess(string status, bool unavailable, int hours)
    {
        Assert.Equal(TimeSpan.FromHours(hours), VpnController.AppMaintenanceRetry(
            new AppUpdateInfo { Status = status, CheckUnavailable = unavailable }));
    }

    [Fact]
    public async Task LeavingMeteredNetworkRechecksWithoutAnotherSettingsChange()
    {
        new ConfigStore(_root.FullName).Save(new AppConfig { AppMaintenance = "manual", AutoPingEnabled = false });
        bool unmetered = false;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true,
            TestUnmetered = () => Volatile.Read(ref unmetered),
            TestAppMaintenance = (_, _) => { started.TrySetResult(); return Task.CompletedTask; }
        };
        await controller.InitializeAsync();
        await controller.SetAppMaintenanceAsync("check");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (controller.GetSnapshot().AppMaintenancePaused != "cost")
            await Task.Delay(20, timeout.Token);
        Assert.False(started.Task.IsCompleted);
        Volatile.Write(ref unmetered, true);
        controller.NetworkResumed();
        Assert.Null(controller.GetSnapshot().AppMaintenancePaused);
        await started.Task.WaitAsync(timeout.Token);
        Assert.Equal("check", controller.GetSnapshot().AppMaintenance);
    }

    [Fact]
    public async Task DisabledOrMeteredMakesNoRequestsAndDisablingCancelsInFlight()
    {
        var store = new ConfigStore(_root.FullName);
        store.Save(new AppConfig { AutoPingEnabled = false, AppMaintenance = "manual" });
        var started = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int calls = 0;
        bool unrestricted = false;
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true,
            TestUnmetered = () => Volatile.Read(ref unrestricted),
            TestAppMaintenance = async (mode, ct) =>
            {
                Interlocked.Increment(ref calls);
                started.TrySetResult(mode);
                try { await Task.Delay(-1, ct); }
                finally { cancelled.TrySetResult(); }
            }
        };
        await controller.InitializeAsync();
        Assert.False(controller.IsBackgroundMaintenanceRunningForTests);
        await Assert.ThrowsAsync<ArgumentException>(() => controller.SetAppMaintenanceAsync("nightly"));
        await controller.SetAppMaintenanceAsync("check");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (controller.GetSnapshot().AppMaintenancePaused != "cost")
            await Task.Delay(20, timeout.Token);
        Assert.Equal(0, calls);
        Volatile.Write(ref unrestricted, true);
        await controller.SetAppMaintenanceAsync("prepare");
        Assert.Equal("prepare", await started.Task.WaitAsync(timeout.Token));
        await controller.SetAppMaintenanceAsync("manual");
        await cancelled.Task.WaitAsync(timeout.Token);
        Assert.False(controller.IsBackgroundMaintenanceRunningForTests);
        Assert.Equal(1, calls);
        Assert.Equal("manual", store.Load().AppMaintenance);
    }

    [Fact]
    public async Task AnAutomaticRequestCannotOpenAnyDirectTransport()
    {
        int direct = 0, proxy = 0;
        using var service = new AppUpdateService(handlerFactory: via =>
        {
            if (via == null) direct++; else proxy++;
            return new Reject();
        }) { CheckTimeout = TimeSpan.FromSeconds(1) };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CheckForUpdatesAsync("2.1.6", _root.FullName, null, proxyOnly: true));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CheckForUpdatesAsync("2.1.6", _root.FullName, 12345, proxyOnly: true));
        Assert.Equal(1, proxy);
        Assert.Equal(0, direct);
    }

    [Fact]
    public async Task ManualReleaseDiscoveryAndPackageRetriesStayOnTheActiveProxy()
    {
        int direct = 0, proxy = 0, requests = 0;
        using var service = new AppUpdateService(handlerFactory: via =>
        {
            if (via == null) direct++;
            else
            {
                proxy++;
                Assert.Equal(12345, via.GetProxy(new Uri("https://example.invalid"))!.Port);
            }
            return new Reject(() => Interlocked.Increment(ref requests));
        });
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CheckForUpdatesAsync("2.1.6", _root.FullName, 12345));
        int discovery = requests;
        Assert.True(discovery > 1);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.DownloadFileWithFallbackAsync(
                "https://github.com/MisterAnchous/CarbonVPN/releases/download/v2.1.7/CarbonVPN-v2.1.7-win-x64.zip",
                Path.Combine(_root.FullName, "update.zip"), "2.1.6", 123, 12345, null, default, 123));
        Assert.Equal(4, requests - discovery);
        Assert.Equal(0, direct);
        Assert.Equal(2, proxy);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CheckForUpdatesAsync("2.1.6", _root.FullName, 0));
        Assert.Equal(0, direct);
        Assert.Equal(2, proxy);
    }

    [Fact]
    public async Task OldPrivateSubscriptionsWaitForConsentBeforeAnyRemoteRequest()
    {
        var store = new ConfigStore(_root.FullName);
        var cfg = store.Load();
        cfg.SubscriptionRequestsPaused = true;
        store.Save(cfg);
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await controller.InitializeAsync();
        Assert.True(controller.GetSnapshot().SubscriptionRequestsPaused);
        foreach (var url in new[] { "https://panel.invalid/update", "http://panel.invalid/update" })
        {
            var ex = await Assert.ThrowsAsync<SubscriptionAccessException>(() =>
                controller.ReviewImportAsync(new("add", Source: url)));
            Assert.Equal(SubscriptionIssue.SUBSCRIPTION_PAUSED, ex.Issue);
        }
        await controller.ManageSubscriptionAsync(new("add", Source: """
            proxies:
              - {name: "Germany", type: socks5, server: 127.0.0.2, port: 31231}
            """));
        Assert.True(store.Load().SubscriptionRequestsPaused);
        Assert.False((await controller.ResumeSubscriptionRequestsAsync()).SubscriptionRequestsPaused);
        Assert.False(store.Load().SubscriptionRequestsPaused);
    }

    [Fact]
    public async Task ReportListenerPinsConfirmedExitAndHonorsExplicitBlock()
    {
        var store = new ConfigStore(_root.FullName);
        var cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort();
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort();
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort();
        cfg.AutoPingEnabled = false;
        cfg.Tunnels = [new() { Id = "ban", RouteMode = TunnelRouteMode.Block, Domains = ["blocked.invalid"] }];
        store.Save(cfg);
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await controller.InitializeAsync();
        controller.SetReportTransportEnabled(true);
        await controller.ManageSubscriptionAsync(new("add", Source: """
            proxies:
              - {name: "Germany", type: socks5, server: 127.0.0.2, port: 31231}
            """));
        var checkedExit = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.RecoveryProbeForTests = (_, token) => checkedExit.Task.WaitAsync(token);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var started = await controller.StartCoreAsync(true, limit.Token);
        Assert.True(started.CoreRunning);
        Assert.False(started.MainConfirmed);
        try
        {
            int index = MihomoConfigGenerator.DefaultProbeSlotCount;
            int port = controller.ActiveProbePorts[index];
            string group = MihomoConfigGenerator.GetProbeSelectGroupName(index);
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            Assert.Equal("REJECT", await api.SelectorAsync(group, default));
            Assert.False(await controller.VerifyReportRouteAsync(new("https://panel.invalid/"), port, limit.Token));
            checkedExit.SetResult(true);
            while (!controller.GetTrayState().MainConfirmed) await Task.Delay(20, limit.Token);
            Assert.False(await controller.VerifyReportRouteAsync(new("https://blocked.invalid/"), port, default));
            Assert.Equal("REJECT", await api.SelectorAsync(group, default));
            Assert.True(await controller.VerifyReportRouteAsync(new("https://panel.invalid/"), port, default));
            Assert.Equal(Assert.Single(started.Servers).Id, await api.SelectorAsync(group, default));
            controller.SetReportTransportEnabled(false);
            Assert.False(await controller.VerifyReportRouteAsync(new("https://panel.invalid/"), port, default));
        }
        finally { await controller.StopCoreAsync(); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ReportPortTakenAfterAllocationNeverBecomesAnActiveRoute(bool blockAgain)
    {
        using var exit = new LoopbackExit.TaggedFakeSocks5Proxy("allowed");
        exit.Start();
        var nodes = SubscriptionService.ParseSubscriptionYaml(
            $"proxies:\n  - {{name: Berlin, type: socks5, server: 127.0.0.2, port: {exit.Port}}}").Nodes;
        var cfg = new AppConfig
        {
            AutoPingEnabled = false, MainSelectionMode = "PinnedServer", MainPinnedServer = nodes.Single().Name
        };
        using var core = new CoreSessionService(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, ReportsEnabled = true
        };
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var ct = limit.Token;
        int starts = 0;
        List<TcpListener> occupied = [];
        const int slot = MihomoConfigGenerator.DefaultProbeSlotCount;
        void OccupyAfterSelection(GeneratedMihomoConfig generated)
        {
            if (++starts > 1 && !blockAgain) return;
            var listener = new TcpListener(IPAddress.Loopback, generated.EffectiveProbePorts![slot])
                { ExclusiveAddressUse = true };
            occupied.Add(listener);
            listener.Start();
        }
        try
        {
            var start = core.StartCoreProcessAsync(cfg, nodes, true, OccupyAfterSelection, ct);
            if (blockAgain)
            {
                var error = await Assert.ThrowsAsync<SocketException>(() => start);
                Assert.Equal(SocketError.AddressAlreadyInUse, error.SocketErrorCode);
                Assert.False(core.IsRunning);
                Assert.Empty(core.ActiveProbePorts);
            }
            else
            {
                await start;
                int actual = core.ActiveProbePorts[slot];
                Assert.NotEqual(((IPEndPoint)occupied.Single().LocalEndpoint).Port, actual);
                await core.SwitchSelectorAsync(MihomoConfigGenerator.GetProbeSelectGroupName(slot), nodes.Single().Name, ct);
                using var stream = await LoopbackExit.OpenHttpConnectTunnelAsync(actual, "reports.invalid", 443);
                Assert.Equal("allowed:PING", await LoopbackExit.TaggedEchoAsync(stream));
            }
            Assert.Equal(2, starts);
            Assert.All(occupied, listener => Assert.False(listener.Pending()));
        }
        finally
        {
            foreach (var listener in occupied) listener.Dispose();
            await core.StopCoreProcessAsync();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IncompleteReloadIsRejectedAndTheOldListenersCanBeRestored(bool mixedUdpConflict)
    {
        using var exit = new LoopbackExit.TaggedFakeSocks5Proxy("restored");
        exit.Start();
        var nodes = SubscriptionService.ParseSubscriptionYaml(
            $"proxies:\n  - {{name: Berlin, type: socks5, server: 127.0.0.2, port: {exit.Port}, udp: true}}").Nodes;
        var cfg = new AppConfig
        {
            AutoPingEnabled = false, MainSelectionMode = "PinnedServer", MainPinnedServer = nodes.Single().Name
        };
        using var occupied = new TcpListener(IPAddress.Loopback, 0) { ExclusiveAddressUse = true };
        occupied.Start();
        using var udp = new UdpClient(AddressFamily.InterNetwork) { ExclusiveAddressUse = true };
        udp.Client.Bind(new IPEndPoint(IPAddress.Loopback, CoreSessionService.GetFreeLoopbackPort(requireUdp: true)));
        int takenTcp = ((IPEndPoint)occupied.LocalEndpoint).Port;
        int takenUdp = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
        var (apiPort, mixedPort) = CoreSessionService.ResolveAvailableCorePorts(cfg);
        int probePort = CoreSessionService.ResolveAvailableProbePorts(cfg, mixedPort, apiPort)[0];
        string secret = CoreSessionService.GenerateEphemeralApiSecret();
        string Rules(int mixed, int probe) => MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false,
            overrideMixedPort: mixed, overrideApiPort: apiPort, overrideProbePorts: [probe], overrideApiSecret: secret).Yaml;
        string original = Rules(mixedPort, probePort);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = limit.Token;
        using var core = new MihomoProcessSupervisor();
        await core.StartAsync(original, _root.FullName, TestPaths.ResolveMihomoExe(), apiPort, secret, ct);
        var api = core.ApiClient!;
        Assert.True((await api.ReadStartupAsync(ct)).ListenersReady);
        string conflict = mixedUdpConflict ? Rules(takenUdp, probePort) : Rules(mixedPort, takenTcp);
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() => core.HotReloadAsync(conflict, true, ct));
        Assert.Contains("(409)", error.Message, StringComparison.Ordinal);
        Assert.False((await api.ReadStartupAsync(ct)).ListenersReady);
        await core.HotReloadAsync(original, true, ct);
        Assert.True((await api.ReadStartupAsync(ct)).ListenersReady);
        await api.SelectProxyAsync(MihomoConfigGenerator.GetProbeSelectGroupName(0), nodes.Single().Name, ct);
        foreach (int port in new[] { mixedPort, probePort })
        {
            using var stream = await LoopbackExit.OpenHttpConnectTunnelAsync(port, "reports.invalid", 443);
            Assert.Equal("restored:PING", await LoopbackExit.TaggedEchoAsync(stream));
        }
        Assert.False(occupied.Pending());
        await core.StopAsync();
    }

    [Fact]
    public async Task OptedInReportsCannotUseTheMixedPortOrOverrideTheUsersRules()
    {
        var store = new ConfigStore(_root.FullName);
        var cfg = store.Load();
        cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort();
        cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort();
        cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort();
        cfg.AutoPingEnabled = false;
        cfg.Tunnels =
        [
            new() { Id = "ban", RouteMode = TunnelRouteMode.Block, Domains = ["blocked.invalid"] },
            new() { Id = "local", RouteMode = TunnelRouteMode.Direct, Domains = ["direct.invalid"] }
        ];
        store.Save(cfg);
        using var controller = new VpnController(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, RecoveryProbeForTests = (_, _) => Task.FromResult(true)
        };
        await controller.InitializeAsync();
        using var exit = new LoopbackExit.TaggedFakeSocks5Proxy("allowed");
        exit.Start();
        await controller.ManageSubscriptionAsync(new("add", Source: $$"""
            proxies:
              - {name: "Germany", type: socks5, server: 127.0.0.2, port: {{exit.Port}}}
            """));
        var reports = new DiagnosticReports(controller, _root.FullName, preview: false);
        await reports.SetAsync(true);
        try
        {
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            var state = await controller.StartCoreAsync(true, limit.Token);
            while (!controller.GetTrayState().MainConfirmed) await Task.Delay(20, limit.Token);
            Assert.Null(controller.GetReportProxyPort()); // self-tests never deliver events
            int slot = MihomoConfigGenerator.DefaultProbeSlotCount;
            Assert.Equal(slot + 1, controller.ActiveProbePorts.Count);
            Assert.False(store.Load().SubscriptionRequestsPaused);
            int port = controller.ActiveProbePorts[slot];
            var endpoint = new Uri(ReportStore.Endpoint);
            string group = MihomoConfigGenerator.GetProbeSelectGroupName(slot);
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            Assert.False(await controller.VerifyReportRouteAsync(endpoint, cfg.MixedPort, limit.Token));
            Assert.False(await controller.VerifyReportRouteAsync(new("https://blocked.invalid/"), port, limit.Token));
            Assert.False(await controller.VerifyReportRouteAsync(new("https://direct.invalid/"), port, limit.Token));
            Assert.Equal("REJECT", await api.SelectorAsync(group, limit.Token));
            Assert.True(await controller.VerifyReportRouteAsync(endpoint, port, limit.Token));
            Assert.Equal(Assert.Single(state.Servers).Id, await api.SelectorAsync(group, limit.Token));
            using (var stream = await LoopbackExit.OpenHttpConnectTunnelAsync(port, "reports.invalid", 443))
                Assert.Equal("allowed:PING", await LoopbackExit.TaggedEchoAsync(stream));
            await reports.SetAsync(false);
            Assert.False(await controller.VerifyReportRouteAsync(endpoint, port, limit.Token));
        }
        finally
        {
            await reports.CloseAsync();
            await controller.StopCoreAsync();
        }
    }

    private sealed class Reject(Action? attempted = null) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            attempted?.Invoke();
            return Task.FromException<HttpResponseMessage>(new HttpRequestException());
        }
    }
}
