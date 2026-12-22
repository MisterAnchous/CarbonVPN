using System.ComponentModel;
using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

/// <summary>
/// Isolated boundary unit tests for the services decomposed out of VpnController.
/// Never touches live VPN/TUN, Windows services, WFP, elevation, or external network.
/// </summary>
public sealed class ControllerDecompositionTests
{
    private sealed class FakeGuardBackend : IGuardBackend
    {
        public bool IsInstalled { get; set; }
        public Func<bool, Task>? OnConfigure { get; set; }
        public Func<GuardRequest, CancellationToken, Task<long>>? OnSend { get; set; }
        public List<bool> ConfigureCalls { get; } = [];
        public List<GuardRequest> SentRequests { get; } = [];

        public bool Installed() => IsInstalled;

        public Task ConfigureAsync(bool enabled)
        {
            ConfigureCalls.Add(enabled);
            if (OnConfigure is not null)
            {
                return OnConfigure(enabled);
            }

            IsInstalled = enabled;
            return Task.CompletedTask;
        }

        public Task<long> SendAsync(GuardRequest request, CancellationToken ct)
        {
            SentRequests.Add(request);
            return OnSend is not null ? OnSend(request, ct) : Task.FromResult(1L);
        }
    }

    private sealed class GuardHarness
    {
        public AppConfig Config { get; } = new();
        public List<ServerNode> Nodes { get; } =
        [
            new ServerNode { Name = "cvpn-de-1", OriginalName = "Germany #1", CountryCode = "DE", Server = "198.51.100.1", Port = 443, Protocol = "vless" }
        ];
        public FakeGuardBackend Backend { get; } = new();
        public SemaphoreSlim OpLock { get; } = new(1, 1);

        public bool PreviewMode { get; set; }
        public bool SelfTestMode { get; set; }
        public bool HasAvailableNodes { get; set; } = true;
        public bool CoreRunning { get; set; }
        public bool CoreServiceManaged { get; set; }
        public int? CoreProcessId { get; set; }
        public bool ProcessElevated { get; set; }

        public int StopSupervisorOnlyCalls { get; private set; }
        public int RestartCoreCalls { get; private set; }
        public int HotReloadCalls { get; private set; }
        public int EmitStateCalls { get; private set; }
        public Func<CancellationToken, Task>? OnHotReload { get; set; }

        public GuardCoordinator Create() => new(new GuardCoordinatorHost
        {
            IsPreviewMode = () => PreviewMode,
            IsSelfTestMode = () => SelfTestMode,
            GetConfig = () => Config,
            IsSystemProxyMode = () => CoreSessionService.IsSystemProxyMode(Config),
            HasAvailableNodes = () => HasAvailableNodes,
            GetNodes = () => Nodes,
            IsCoreRunning = () => CoreRunning,
            IsCoreServiceManaged = () => CoreServiceManaged,
            GetCoreProcessId = () => CoreProcessId,
            GetLiveApiClient = () => null,
            IsProcessElevated = () => ProcessElevated,
            AcquireOpLockAsync = ct => OpLock.WaitAsync(ct),
            ReleaseOpLock = () => OpLock.Release(),
            StopCoreSupervisorOnlyAsync = () =>
            {
                StopSupervisorOnlyCalls++;
                return Task.CompletedTask;
            },
            RestartCoreAfterGuardChangeAsync = () =>
            {
                RestartCoreCalls++;
                return Task.CompletedTask;
            },
            HotReloadCoreAsync = ct =>
            {
                HotReloadCalls++;
                return OnHotReload is not null ? OnHotReload(ct) : Task.CompletedTask;
            },
            GetSnapshot = () => new AppStateSnapshot { GuardEnabled = Config.GuardEnabled },
            EmitState = () =>
            {
                EmitStateCalls++;
                return new AppStateSnapshot { GuardEnabled = Config.GuardEnabled };
            }
        }, Backend);
    }

    // GuardCoordinator

    [Fact]
    public void GuardCoordinator_ReadState_SyncsConfigAndStateUnlessPreviewOrSelfTest()
    {
        var harness = new GuardHarness();
        harness.Backend.IsInstalled = true;
        var guard = harness.Create();

        harness.PreviewMode = true;
        guard.ReadState();
        Assert.False(harness.Config.GuardEnabled);
        Assert.Equal("off", guard.State);

        harness.PreviewMode = false;
        harness.SelfTestMode = true;
        guard.ReadState();
        Assert.False(harness.Config.GuardEnabled);
        Assert.Equal("off", guard.State);

        harness.SelfTestMode = false;
        guard.ReadState();
        Assert.True(harness.Config.GuardEnabled);
        Assert.Equal("locked", guard.State);

        harness.Backend.IsInstalled = false;
        guard.ReadState();
        Assert.False(harness.Config.GuardEnabled);
        Assert.Equal("off", guard.State);
    }

    [Fact]
    public async Task GuardCoordinator_SetGuard_RejectsInvalidPreconditions()
    {
        var harness = new GuardHarness { PreviewMode = true };
        var guard = harness.Create();
        await Assert.ThrowsAsync<InvalidOperationException>(() => guard.SetGuardAsync(true));

        harness.PreviewMode = false;
        harness.Config.ConnectionMode = ConnectionModes.SystemProxy;
        await Assert.ThrowsAsync<InvalidOperationException>(() => guard.SetGuardAsync(true));

        harness.Config.ConnectionMode = ConnectionModes.Tun;
        harness.HasAvailableNodes = false;
        await Assert.ThrowsAsync<InvalidOperationException>(() => guard.SetGuardAsync(true));
        Assert.Empty(harness.Backend.ConfigureCalls);
    }

    [Fact]
    public async Task GuardCoordinator_SetGuard_RestartsServiceCoreWhenConfigureFails()
    {
        var harness = new GuardHarness
        {
            CoreRunning = true,
            CoreServiceManaged = true
        };
        harness.Backend.OnConfigure = _ => throw new Win32Exception(1223, "UAC cancelled");
        var guard = harness.Create();

        await Assert.ThrowsAsync<Win32Exception>(() => guard.SetGuardAsync(true));

        Assert.Equal(1, harness.StopSupervisorOnlyCalls);
        Assert.Equal(1, harness.RestartCoreCalls);
        Assert.False(harness.Config.GuardEnabled);
        Assert.Equal("off", guard.State);
    }

    [Fact]
    public async Task GuardCoordinator_SetGuard_MarksErrorStateWhenHotReloadFails()
    {
        var harness = new GuardHarness
        {
            CoreRunning = true,
            CoreServiceManaged = false,
            OnHotReload = _ => throw new InvalidOperationException("hot-reload failed")
        };
        var guard = harness.Create();

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => guard.SetGuardAsync(true));

        Assert.Equal(AppLocalization.T("guard.dnsReloadFailedOnEnable"), ex.Message);
        Assert.True(harness.Config.GuardEnabled);
        Assert.Equal("error", guard.State);
        Assert.Equal(1, harness.HotReloadCalls);
        Assert.True(harness.EmitStateCalls >= 1);
    }

    [Fact]
    public async Task GuardCoordinator_StopAsync_MarksErrorAndThrowsWhenRequiredBackendFails()
    {
        var harness = new GuardHarness
        {
            CoreRunning = true,
            CoreServiceManaged = true
        };
        harness.Config.GuardEnabled = true;
        harness.Backend.OnSend = (_, _) => throw new IOException("pipe unavailable");
        var guard = harness.Create();

        await Assert.ThrowsAsync<InvalidOperationException>(() => guard.StopAsync(revoke: true, required: true));
        Assert.Equal("error", guard.State);
        Assert.Single(harness.Backend.SentRequests);

        Assert.Equal(1, harness.EmitStateCalls);
        // Best effort must still warn the UI about a failed revocation.
        await guard.StopAsync(revoke: true, required: false);
        Assert.Equal("error", guard.State);
        Assert.Equal(2, harness.Backend.SentRequests.Count);
        Assert.Equal(2, harness.EmitStateCalls);

        // Even after CoreRunning and CoreServiceManaged flip false (e.g. lost remote monitor),
        // StopAsync(revoke: true) must still revoke the Guard lease when Guard is installed.
        harness.CoreRunning = false;
        harness.CoreServiceManaged = false;
        harness.Backend.IsInstalled = true;
        harness.Backend.OnSend = null;
        await guard.StopAsync(revoke: true, required: false);
        Assert.Equal("locked", guard.State);
        Assert.Equal(3, harness.Backend.SentRequests.Count);
    }

    [Fact]
    public void GuardCoordinator_HandleUnexpectedCoreExit_LocksWhenGuardEnabled()
    {
        var harness = new GuardHarness();
        harness.Config.GuardEnabled = true;
        var guard = harness.Create();

        guard.HandleUnexpectedCoreExit();

        Assert.Equal("locked", guard.State);
    }

    // CoreSessionService

    [Fact]
    public void MixedPort_RejectsTcpCandidateAlreadyInUseByUdp()
    {
        using var api = new TcpListener(IPAddress.Loopback, 0);
        api.Start();
        int apiPort = ((IPEndPoint)api.LocalEndpoint).Port;
        int candidate = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        using var occupied = new UdpClient(AddressFamily.InterNetwork) { ExclusiveAddressUse = true };
        occupied.Client.Bind(new IPEndPoint(IPAddress.Loopback, candidate));
        Assert.True(CoreSessionService.IsLoopbackPortAvailable(candidate));
        Assert.False(CoreSessionService.IsLoopbackPortAvailable(candidate, requireUdp: true));

        int mixedPort = CoreSessionService.ResolveMixedPort(apiPort, candidate);

        Assert.NotEqual(candidate, mixedPort);
        Assert.NotEqual(apiPort, mixedPort);
        Assert.True(CoreSessionService.IsLoopbackPortAvailable(mixedPort, requireUdp: true));
    }

    [Fact]
    public void CoreSessionService_ResolveAvailableCorePorts_AvoidsBusyLoopbackPorts()
    {
        using var occupiedApi = new TcpListener(IPAddress.Loopback, 0);
        occupiedApi.Start();
        int busyApiPort = ((IPEndPoint)occupiedApi.LocalEndpoint).Port;

        using var occupiedMixed = new TcpListener(IPAddress.Loopback, 0);
        occupiedMixed.Start();
        int busyMixedPort = ((IPEndPoint)occupiedMixed.LocalEndpoint).Port;

        var config = new AppConfig
        {
            ApiPort = busyApiPort,
            MixedPort = busyMixedPort
        };

        (int apiPort, int mixedPort) = CoreSessionService.ResolveAvailableCorePorts(config);

        Assert.NotEqual(busyApiPort, apiPort);
        Assert.NotEqual(busyMixedPort, mixedPort);
        Assert.NotEqual(apiPort, mixedPort);
        Assert.InRange(apiPort, 1, 65535);
        Assert.InRange(mixedPort, 1, 65535);
    }

    [Fact]
    public void CoreSessionService_ResolveAvailableProbePorts_ReturnsDistinctPortsAvoidingCorePorts()
    {
        int apiPort = CoreSessionService.GetFreeLoopbackPort();
        int mixedPort = CoreSessionService.GetFreeLoopbackPort();
        var config = new AppConfig
        {
            ApiPort = apiPort,
            MixedPort = mixedPort,
            ProbePort = apiPort
        };

        List<int> probePorts = CoreSessionService.ResolveAvailableProbePorts(config, mixedPort, apiPort);

        Assert.Equal(MihomoConfigGenerator.DefaultProbeSlotCount, probePorts.Count);
        Assert.Equal(probePorts.Count, probePorts.Distinct().Count());
        Assert.DoesNotContain(apiPort, probePorts);
        Assert.DoesNotContain(mixedPort, probePorts);
    }

    [Fact]
    public void AdjacentPrimaryProbesDoNotClaimEachOthersPortsBeforeTheCoresStart()
    {
        // Both plans are prepared before either core can bind. Only the first
        // port of each plan is configured. The rest are private HTTP listeners.
        int port = Enumerable.Range(20000, 256).First(p =>
            CoreSessionService.IsLoopbackPortAvailable(p) && CoreSessionService.IsLoopbackPortAvailable(p + 1));
        var first = CoreSessionService.ResolveAvailableProbePorts(new AppConfig { ProbePort = port }, reportsEnabled: true);
        var second = CoreSessionService.ResolveAvailableProbePorts(new AppConfig { ProbePort = port + 1 }, reportsEnabled: true);
        Assert.Equal(port, first[0]);
        Assert.Equal(port + 1, second[0]);
        Assert.Equal(MihomoConfigGenerator.DefaultProbeSlotCount + 1, first.Count);
        Assert.Equal(first.Count, second.Count);
        Assert.Empty(first.Intersect(second));
    }

    [Fact]
    public void CoreSessionService_PreviewLifecycle_StartsSwitchesModeAndStopsCleanly()
    {
        string tempDir = CreateTempDir();
        try
        {
            using var core = new CoreSessionService(tempDir) { IsPreviewMode = true };
            var config = new AppConfig { ConnectionMode = ConnectionModes.Tun, MainVpnEnabled = true };

            Assert.False(core.IsEffectivelyRunning);
            core.StartPreview(config);
            Assert.True(core.IsEffectivelyRunning);
            Assert.Equal(ConnectionModes.Tun, core.ActiveConnectionMode);
            Assert.NotNull(core.ConnectedSinceUtc);

            core.ApplyPreviewConnectionMode(config, ConnectionModes.SystemProxy, startCore: false);
            Assert.Equal(ConnectionModes.SystemProxy, config.ConnectionMode);
            Assert.Equal(ConnectionModes.SystemProxy, core.ActiveConnectionMode);

            core.StopPreview();
            Assert.False(core.IsEffectivelyRunning);
            Assert.Null(core.ActiveConnectionMode);
            Assert.Null(core.ConnectedSinceUtc);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public void CoreSessionService_RecordStartFailure_SuggestsFallbackOnlyForTunElevationWithoutGuard()
    {
        string tempDir = CreateTempDir();
        try
        {
            using var core = new CoreSessionService(tempDir);
            var config = new AppConfig { ConnectionMode = ConnectionModes.Tun, GuardEnabled = false };

            core.RecordStartFailure(config, new InvalidOperationException("generic error"));
            Assert.False(core.SuggestSystemProxyFallback);

            core.RecordStartFailure(config, new CoreElevationRequiredException("uac"));
            Assert.True(core.SuggestSystemProxyFallback);

            core.ClearFallbackSuggestion();
            Assert.False(core.SuggestSystemProxyFallback);

            config.GuardEnabled = true;
            core.RecordStartFailure(config, new CoreElevationRequiredException("uac"));
            Assert.False(core.SuggestSystemProxyFallback);

            config.GuardEnabled = false;
            config.ConnectionMode = ConnectionModes.SystemProxy;
            core.RecordStartFailure(config, new Win32Exception(1223));
            Assert.False(core.SuggestSystemProxyFallback);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    // RoutingEngine

    [Fact]
    public void RoutingEngine_ApplySaveTunnel_DetectsVisualFavoriteOnlyFastPath()
    {
        var routing = new RoutingEngine();
        var config = new AppConfig
        {
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "youtube",
                    Name = "YouTube",
                    IsBuiltInPreset = true,
                    IsFavorite = false,
                    RouteMode = TunnelRouteMode.CountryAuto,
                    TargetKey = "DE",
                    Domains = ["youtube.com"]
                }
            ]
        };

        var favOnly = config.Tunnels[0].Clone();
        favOnly.IsFavorite = true;
        favOnly.IsBuiltInPreset = false; // should preserve existing IsBuiltInPreset

        SaveTunnelMutation fastMutation = routing.ApplySaveTunnel(config, favOnly, k => k);
        Assert.True(fastMutation.VisualFavoriteOnly);
        Assert.True(fastMutation.SavedRule.IsBuiltInPreset);
        Assert.True(config.Tunnels[0].IsFavorite);

        var routeEdit = config.Tunnels[0].Clone();
        routeEdit.TargetKey = "NL";
        SaveTunnelMutation routeMutation = routing.ApplySaveTunnel(config, routeEdit, k => k);
        Assert.False(routeMutation.VisualFavoriteOnly);
        Assert.Equal("NL", config.Tunnels[0].TargetKey);
    }

    [Fact]
    public void RoutingEngine_ApplyReorderKeepsRestoredRulesDisabled()
    {
        var config = new AppConfig
        {
            Tunnels =
            [
                new TunnelRule { Id = "a", Name = "A", Enabled = true },
                new TunnelRule { Id = "b", Name = "B", Enabled = true },
                new TunnelRule { Id = "c", Name = "C", Enabled = false }
            ]
        };

        Assert.True(RoutingEngine.ApplyReorderTunnels(config, ["c", "a", "b"]));
        Assert.Equal(["c", "a", "b"], config.Tunnels.Select(t => t.Id).ToArray());

        TunnelRule old = config.Tunnels[1];
        old.IsHidden = true;
        Assert.True(old.RestoreLegacyRule());
        Assert.False(old.IsHidden);
        Assert.False(old.Enabled);
        Assert.False(old.RestoreLegacyRule());
        Assert.True(config.Tunnels[2].Enabled);
    }

    [Fact]
    public void RoutingEngine_ApplyReassignRadarItem_ExcludesBrowserProcessAndDeduplicates()
    {
        var routing = new RoutingEngine();
        var config = new AppConfig
        {
            Tunnels =
            [
                new TunnelRule
                {
                    Id = "old",
                    Name = "Old",
                    Domains = ["example.com"],
                    Processes = ["game.exe"],
                    IpCidrs = ["203.0.113.5/32"]
                },
                new TunnelRule { Id = "target", Name = "Target" }
            ]
        };

        // Browser + domain: must NOT hijack chrome.exe, only move domain.
        routing.ApplyReassignRadarItem(config, "chrome.exe", "example.com", "target", null, null, null);
        Assert.DoesNotContain("example.com", config.Tunnels[0].Domains, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("example.com", config.Tunnels[1].Domains, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("chrome.exe", config.Tunnels[1].Processes, StringComparer.OrdinalIgnoreCase);

        // Non-browser process + IP: moves both process and normalized /32 CIDR.
        routing.ApplyReassignRadarItem(config, "game.exe", "203.0.113.5", "target", TunnelRouteMode.Direct, "", null);
        Assert.DoesNotContain("game.exe", config.Tunnels[0].Processes, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain("203.0.113.5/32", config.Tunnels[0].IpCidrs, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("game.exe", config.Tunnels[1].Processes, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("203.0.113.5/32", config.Tunnels[1].IpCidrs, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(TunnelRouteMode.Direct, config.Tunnels[1].RouteMode);
    }

    [Fact]
    public void RoutingEngine_PrepareDnsSettingsChange_ValidatesAndRevertsCleanly()
    {
        var config = new AppConfig();

        Assert.Throws<InvalidOperationException>(() =>
            RoutingEngine.PrepareDnsSettingsChange(config, "nonexistent_preset", null, null));
        Assert.Throws<InvalidOperationException>(() =>
            RoutingEngine.PrepareDnsSettingsChange(config, DnsPresetsCatalog.CustomProfileId, [], null));
        Assert.Throws<InvalidOperationException>(() =>
            RoutingEngine.PrepareDnsSettingsChange(config, null, null, "bad_regional_preset"));

        DnsSettingsMutation mutation = RoutingEngine.PrepareDnsSettingsChange(
            config,
            DnsPresetsCatalog.CustomProfileId,
            ["https://1.1.1.1/dns-query"],
            null);

        Assert.True(mutation.Changed);
        string originalPreset = config.DnsPreset;
        mutation.Apply(config);
        Assert.Equal(DnsPresetsCatalog.CustomProfileId, config.DnsPreset);
        Assert.Equal(["https://1.1.1.1/dns-query"], config.CustomDnsServers);

        mutation.Revert(config);
        Assert.Equal(originalPreset, config.DnsPreset);
        Assert.Empty(config.CustomDnsServers);
    }

    [Fact]
    public void RoutingEngine_ResolveLiveSelector_FollowsChainsAndBreaksCycles()
    {
        var selectors = new Dictionary<string, MihomoProxyInfo>(StringComparer.Ordinal)
        {
            ["TUNNEL_yt"] = new() { Name = "TUNNEL_yt", Now = "MAIN-VPN" },
            ["MAIN-VPN"] = new() { Name = "MAIN-VPN", Now = "COUNTRY_DE" },
            ["COUNTRY_DE"] = new() { Name = "COUNTRY_DE", Now = "cvpn-de-1" },
            ["CYCLE_A"] = new() { Name = "CYCLE_A", Now = "CYCLE_B" },
            ["CYCLE_B"] = new() { Name = "CYCLE_B", Now = "CYCLE_A" }
        };

        Assert.Equal("cvpn-de-1", RoutingEngine.ResolveLiveSelector("TUNNEL_yt", selectors));
        string cycleResult = RoutingEngine.ResolveLiveSelector("CYCLE_A", selectors);
        Assert.True(cycleResult is "CYCLE_A" or "CYCLE_B");
    }

    // RadarService

    [Fact]
    public async Task RadarService_AggregateConnections_FiltersProbesAndComputesSpeedsAndCounts()
    {
        var config = new AppConfig();
        var nodes = new List<ServerNode>
        {
            new() { Name = "cvpn-nl-1", OriginalName = "Netherlands #1" }
        };
        IReadOnlyDictionary<string, int>? lastTunnelCounts = null;
        bool previewMode = false;
        bool previewRunning = false;

        using var radar = new RadarService(new RadarServiceHost
        {
            IsPreviewMode = () => previewMode,
            IsPreviewSimulatedRunning = () => previewRunning,
            IsCoreRunning = () => false,
            GetLiveApiClient = () => null,
            GetConfig = () => config,
            GetNodes = () => nodes,
            HumanizeTargetName = s => s ?? "Автовыбор",
            UpdateTunnelConnectionCounts = counts => lastTunnelCounts = counts,
            CollectTrafficTickAsync = _ => Task.CompletedTask,
            IsMainConfirmed = () => true,
            TryAcquireOpLockZeroAsync = _ => Task.FromResult(false),
            ReleaseOpLock = () => { },
            RefreshActiveNodeTickAsync = _ => Task.FromResult(false),
            EmitState = () => { },
            BuildTelemetryPayload = (_, _, _, _, _) => new { }
        });

        DateTimeOffset t0 = new(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var snap1 = new MihomoConnectionsSnapshot
        {
            UploadTotal = 1_000,
            DownloadTotal = 10_000,
            Connections =
            [
                new MihomoConnectionItem
                {
                    Id = "probe",
                    Upload = 50,
                    Download = 50,
                    Chains = ["cvpn-nl-1", MihomoConfigGenerator.ProbeSelectGroupName + "-1"],
                    Metadata = new MihomoConnectionMetadata { Process = "probe.exe", Host = "gstatic.com" }
                },
                new MihomoConnectionItem
                {
                    Id = "c1",
                    Upload = 200,
                    Download = 4_000,
                    Chains = ["cvpn-nl-1", "TUNNEL_youtube"],
                    Rule = "DOMAIN-SUFFIX",
                    RulePayload = "youtube.com",
                    Metadata = new MihomoConnectionMetadata { Process = "chrome.exe", Host = "youtube.com", DestinationIP = "142.250.1.1" }
                },
                new MihomoConnectionItem
                {
                    Id = "c2",
                    Upload = 300,
                    Download = 6_000,
                    Chains = ["cvpn-nl-1", "TUNNEL_youtube"],
                    Rule = "DOMAIN-SUFFIX",
                    RulePayload = "youtube.com",
                    Metadata = new MihomoConnectionMetadata { Process = "chrome.exe", Host = "youtube.com", DestinationIP = "142.250.1.1" }
                }
            ]
        };

        List<RadarItem> first = radar.AggregateConnections(snap1, t0);
        Assert.Single(first);
        Assert.Equal("chrome.exe", first[0].ProcessName);
        Assert.Equal("youtube.com", first[0].Host);
        Assert.Equal(2, first[0].ConnectionCount);
        Assert.Equal(10_000, first[0].DownloadBytes);
        Assert.Equal("TUNNEL_youtube -> Netherlands #1", first[0].CurrentChain);
        Assert.Equal("youtube", first[0].MatchedTunnelId);
        Assert.NotNull(lastTunnelCounts);
        Assert.Equal(2, lastTunnelCounts!["youtube"]);

        var snap2 = new MihomoConnectionsSnapshot
        {
            UploadTotal = 3_000,
            DownloadTotal = 20_000,
            Connections =
            [
                new MihomoConnectionItem
                {
                    Id = "c1",
                    Upload = 2_000,
                    Download = 20_000,
                    Chains = ["cvpn-nl-1", "TUNNEL_youtube"],
                    Rule = "DOMAIN-SUFFIX",
                    RulePayload = "youtube.com",
                    Metadata = new MihomoConnectionMetadata { Process = "chrome.exe", Host = "youtube.com", DestinationIP = "142.250.1.1" }
                }
            ]
        };

        List<RadarItem> second = radar.AggregateConnections(snap2, t0.AddSeconds(2));
        Assert.Single(second);
        Assert.Equal(1_000, radar.UploadSpeedBps);
        Assert.Equal(5_000, radar.DownloadSpeedBps);
        Assert.Equal(5_000, second[0].DownloadSpeedBps);

        var other = snap1.Connections.Last();
        other.Chains = ["other", "MAIN-VPN"];
        Assert.Equal(2, radar.AggregateConnections(snap1, t0.AddSeconds(3)).Count);
        other.Chains = snap1.Connections[1].Chains;
        other.RulePayload = "com";
        Assert.Equal(2, radar.AggregateConnections(snap1, t0.AddSeconds(4)).Count);
        other.RulePayload = "youtube.com";
        other.Metadata.ProcessPath = @"C:\Other\chrome.exe";
        Assert.Equal(2, radar.AggregateConnections(snap1, t0.AddSeconds(5)).Count);

        // Preview-mode behavior: empty when stopped, populated when simulated running.
        previewMode = true;
        Assert.Empty(await radar.GetRadarAsync());
        previewRunning = true;
        Assert.NotEmpty(await radar.GetRadarAsync());
    }

    // TrafficInsightsService

    [Fact]
    public async Task TrafficInsightsService_HandlesStoppedCoreAndTempHistoryStore()
    {
        string tempDir = CreateTempDir();
        try
        {
            var insights = new TrafficInsightsService(
                tempDir,
                isPreviewMode: () => false,
                isCoreRunning: () => false,
                getApiClient: () => null);

            await Assert.ThrowsAsync<InvalidOperationException>(() => insights.StartDnsAsync());
            Assert.Null(await insights.GetDnsAsync(Guid.NewGuid(), 0));
            await insights.StopDnsAsync(Guid.NewGuid());

            TrafficReport report = await insights.GetTrafficAsync(year: false);
            Assert.NotNull(report);
            Assert.NotNull(report.Rows);

            await insights.ClearTrafficAsync();
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    // AppUpdateCoordinator

    [Fact]
    public async Task AppUpdateCoordinator_RejectsPreviewAndMissingUpdateAndTracksFailure()
    {
        bool preview = true;
        int emitted = 0;

        using var updates = new AppUpdateCoordinator(
            isPreviewMode: () => preview,
            isSelfTestMode: () => false,
            isCoreRunning: () => false,
            getRunningMixedPort: () => null,
            emitState: () =>
            {
                emitted++;
                return new AppStateSnapshot();
            });

        PreparedAppUpdate? inPreview = await updates.PrepareAppUpdateAsync();
        Assert.Null(inPreview);
        Assert.Equal("error", updates.GetSnapshot().Status);
        Assert.Equal(1, emitted);

        preview = false;
        await Assert.ThrowsAsync<InvalidOperationException>(() => updates.PrepareAppUpdateAsync());

        updates.MarkUpdateFailed("custom update error");
        AppUpdateInfo snap = updates.GetSnapshot();
        Assert.Equal("error", snap.Status);
        Assert.Equal("custom update error", snap.Error);
    }

    // SubscriptionCoordinator & SettingsBackupCoordinator

    [Fact]
    public async Task SubscriptionAndBackupCoordinators_EnforceBoundsTitlesKeysAndBackupExtension()
    {
        Assert.Equal(SubscriptionCoordinator.DefaultAutoUpdateIntervalHours, SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(0));
        Assert.Equal(SubscriptionCoordinator.MaxAutoUpdateIntervalHours, SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(500));
        Assert.Equal(24, SubscriptionCoordinator.NormalizeAutoUpdateIntervalHours(24));

        string tempDir = CreateTempDir();
        try
        {
            var config = new AppConfig();
            var opLock = new SemaphoreSlim(1, 1);

            int reloadCommittedCalls = 0;
            using var subs = new SubscriptionCoordinator(tempDir, seedSubscriptionFile: null, new SubscriptionCoordinatorHost
            {
                IsPreviewMode = () => false,
                IsSelfTestMode = () => true,
                IsDisposed = () => false,
                IsCoreRunning = () => false,
                GetRunningMixedPort = () => null,
                GetMihomoExePath = () => string.Empty,
                GetConfig = () => config,
                SetConfig = c => config = c,
                SaveConfig = _ => { },
                AcquireOpLockAsync = ct => opLock.WaitAsync(ct),
                ReleaseOpLock = () => opLock.Release(),
                OnBeforeReloadAsync = _ => Task.CompletedTask,
                OnReloadCommittedAsync = (_, _, _, _, _) =>
                {
                    reloadCommittedCalls++;
                    return Task.CompletedTask;
                },
                OnRollbackReloadAsync = () => Task.CompletedTask,
                GetLastError = () => null,
                SetLastError = _ => { },
                GetSnapshot = () => new AppStateSnapshot(),
                EmitState = () => new AppStateSnapshot()
            });

            var p1 = new SubscriptionProfile { Alias = "Provider", Enabled = true };
            var p2 = new SubscriptionProfile { Alias = "Provider", Enabled = true };
            const string firstBody = """
                proxies:
                  - {name: Germany, type: socks5, server: 127.0.0.2, port: 11001}
                """;
            const string secondBody = """
                proxies:
                  - {name: Germany, type: socks5, server: 127.0.0.2, port: 11002}
                  - {name: Netherlands, type: socks5, server: 127.0.0.2, port: 11003}
                """;
            var first = SubscriptionCatalog.Create(p1, new SourcePayload("https://example.invalid/1", firstBody),
                SubscriptionService.ParseSubscriptionYaml(firstBody).Nodes, new());
            var second = SubscriptionCatalog.Create(p2, new SourcePayload("https://example.invalid/2", secondBody),
                SubscriptionService.ParseSubscriptionYaml(secondBody).Nodes, new());
            Assert.Single(first.Nodes);
            Assert.Equal(2, second.Nodes.Count);
            var catalog = new SubscriptionCatalog(tempDir);
            Assert.Throws<InvalidDataException>(() => catalog.Stage(first with
            {
                Source = new SourcePayload("https://example.invalid/1", "proxies: []")
            }));
            await subs.CommitCatalogAsync([first, second],
                reload: true,
                CancellationToken.None);

            Assert.Equal(1, reloadCommittedCalls);

            Dictionary<string, string> titles = subs.ProviderTitles();
            Assert.Equal("Provider", titles[p1.Id]);
            Assert.Equal("Provider · 2", titles[p2.Id]);
            Assert.Equal(SubscriptionCatalog.Key(p2.Id, "Netherlands"), subs.ResolveServerKey("Netherlands"));
            Assert.Throws<InvalidOperationException>(() => subs.ResolveServerKey("Germany"));

            var backup = new SettingsBackupCoordinator(tempDir, subs, new SettingsBackupCoordinatorHost
            {
                GetConfig = () => config,
                IsCoreEffectivelyRunning = () => false,
                AcquireOpLockAsync = ct => opLock.WaitAsync(ct),
                ReleaseOpLock = () => opLock.Release(),
                CloneRawTunnelStatuses = () => [],
                CloneRawTunnelStatus = _ => null,
                CloseTunnelConnectionsAsync = (_, _, _, _, _) => Task.CompletedTask,
                OnPostRestoreSync = () => { },
                EmitState = () => new AppStateSnapshot()
            });

            Assert.False(backup.CanUndoRestore);
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                backup.ExportBackupAsync(Path.Combine(tempDir, "wrong.json")));

            string backupPath = Path.Combine(tempDir, "state.carbonbackup");
            await backup.ExportBackupAsync(backupPath);
            Assert.True(File.Exists(backupPath));

            var (parsed, summary) = backup.InspectBackup(backupPath);
            Assert.NotNull(parsed);
            Assert.False(summary.Undo);
            Assert.Equal(config.Tunnels.Count, summary.Tunnels);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    // PingOrchestrator & GeminiCalibrationCoordinator

    [Fact]
    public void PingOrchestrator_PrioritizesCurrentAndEligibleFavoritesThenRotates()
    {
        List<ServerNode> nodes = Enumerable.Range(1, 80)
            .Select(i => new ServerNode
            {
                Name = $"cvpn-node-{i:D2}",
                OriginalName = $"Node {i:D2}",
                CountryCode = "DE",
                PingMs = i <= 50 ? i * 10 : null
            })
            .ToList();

        var route = new RecoveryRoute("MAIN-VPN", new() { Enabled = true, Current = "cvpn-node-77" },
            "DE", "cvpn-node-78", [nodes[77], .. nodes.Where(n => n.Name != "cvpn-node-78")]);
        var first = PingOrchestrator.SelectAutoPingTargets([route], null, ["cvpn-node-79"], 0);
        Assert.Equal(["cvpn-node-77", "cvpn-node-79", "cvpn-node-78"], first.Select(n => n.Name));
        var second = PingOrchestrator.SelectAutoPingTargets([route], null, ["cvpn-node-79"], 1);
        Assert.Equal(["cvpn-node-77", "cvpn-node-01", "cvpn-node-02"], second.Select(n => n.Name));
    }

    [Fact]
    public void GeminiCalibrationCoordinator_RestoresOrClearsPersistedActiveNodeOnStartup()
    {
        string tempDir = CreateTempDir();
        try
        {
            var store = new ConfigStore(tempDir);
            var config = new AppConfig { GeminiCalibrationActiveNode = "cvpn-us-1" };
            var nodes = new List<ServerNode>
            {
                new() { Name = "cvpn-us-1", OriginalName = "US #1", PingMs = 120 }
            };

            using var gemini = new GeminiCalibrationCoordinator(new GeminiCalibrationCoordinatorHost
            {
                IsDisposed = () => false,
                IsPreviewMode = () => false,
                IsSelfTestMode = () => true,
                GetConfig = () => config,
                SaveConfig = () => store.Save(config),
                GetNodes = () => nodes,
                NodeLabel = id => id ?? string.Empty,
                IsCoreRunning = () => false,
                GetLiveApiClient = () => null,
                GetActiveProbePorts = () => [],
                GetActivePrimaryProbePort = () => 0,
                AcquireOpLockAsync = _ => Task.CompletedTask,
                ReleaseOpLock = () => { },
                GenerateConfigForCurrentRuntime = () => throw new NotSupportedException(),
                UpdatePreviewStatus = () => { },
                RegenerateAndHotReloadAsync = (_, _) => throw new NotSupportedException(),
                SwitchSmartGoogleAiSelectorAsync = (_, _) => Task.CompletedTask,
                FailClosedAsync = () => throw new InvalidOperationException("Unexpected rollback failure"),
                UpdateGeneratedAndRefreshActiveAsync = (_, _) => Task.CompletedTask,
                CloseSmartGoogleAiConnectionsAsync = (_, _) => Task.CompletedTask,
                EmitState = () => new AppStateSnapshot(),
                EmitToast = (_, _) => { }
            });

            gemini.RestorePersistedActiveNodeOnStartup(config, nodes, store);
            Assert.Equal("cvpn-us-1", gemini.BuildStatusSnapshot(enabled: true).ActiveNode);

            // Missing persisted node is cleared and saved.
            config.GeminiCalibrationActiveNode = "cvpn-deleted";
            gemini.RestorePersistedActiveNodeOnStartup(config, nodes, store);
            Assert.Null(config.GeminiCalibrationActiveNode);
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    private static string CreateTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_decomp_test_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupTempDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir))
            {
                Directory.Delete(dir, recursive: true);
            }
        }
        catch
        {
            // Ignore transient file lock cleanup errors in temp directory.
        }
    }
}
