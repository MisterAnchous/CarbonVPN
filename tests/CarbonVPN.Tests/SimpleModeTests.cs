using CarbonVPN.App;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class SimpleModeTests
{
    [Fact]
    public void ExpressPreservesSafetyAndSchedulesOnlyEnabledRemoteSources()
    {
        var cfg = new AppConfig
        {
            GuardEnabled = true, RuDirectEnabled = true,
            MainRecovery = new() { Restricted = true, Countries = ["DE"] },
            Tunnels = [new() { Id = "blocked", Enabled = true, RouteMode = TunnelRouteMode.Block }]
        };
        CatalogEntry[] entries =
        [
            new(new() { IntervalHours = 7 }, new("https://provider.invalid", ""), [new()]),
            new(new(), new("", ""), [new()]),
            new(new() { Enabled = false }, new("https://other.invalid", ""), [new()])
        ];
        var next = VpnController.ConfigureSimpleMode(cfg, entries, new(true, Express: true, RuDirect: false));
        Assert.True(cfg.GuardEnabled && cfg.RuDirectEnabled && cfg.SimpleMode && cfg.MainRecovery.Enabled);
        Assert.True(cfg.MainRecovery.Restricted);
        Assert.Equal(["DE"], cfg.MainRecovery.Countries);
        Assert.Equal(TunnelRouteMode.Block, cfg.Tunnels.Single().RouteMode);
        Assert.True(next[0].Scheduled);
        Assert.Equal(7, next[0].Profile.IntervalHours);
        Assert.False(next[1].Profile.AutoUpdate);
        Assert.False(next[2].Profile.AutoUpdate);
        Assert.False(entries[0].Profile.AutoUpdate);
        var manual = VpnController.ConfigureSimpleMode(cfg, next, new(true, AutoUpdate: false, Recovery: new(), RuDirect: false));
        Assert.False(manual[0].Scheduled);
        Assert.True(cfg.RuDirectEnabled);
        Assert.False(cfg.MainRecovery.Enabled);
    }

    [Fact]
    public void StartAtLogonEnablesMainVpnOnlyWhenChosenInTheWizard()
    {
        CatalogEntry[] entries = [new(new(), null, [new()])];
        foreach (var request in new SimpleModeSettings[]
        {
            new(true, Express: true), new(true, Autostart: true), new(true, Autostart: false), new(false)
        })
        {
            var cfg = new AppConfig
            {
                MainVpnEnabled = false,
                MainRecovery = new() { Enabled = false, Restricted = true, Countries = ["DE"] }
            };
            VpnController.ConfigureSimpleMode(cfg, entries, request);
            Assert.Equal(request.Express || request.Autostart == true, cfg.MainVpnEnabled);
            Assert.True(cfg.MainRecovery.Restricted);
            Assert.Equal(["DE"], cfg.MainRecovery.Countries);
        }
    }

    [Fact]
    public void OnlyEssentialTrayActionsAreShown()
    {
        var menu = TrayMenu.BuildEntries(new(true, true, SimpleMode: true));
        Assert.Equal([TrayMenu.OpenWindow, TrayMenu.DisconnectVpn, TrayMenu.Exit],
            menu.Where(e => e.Command != 0).Select(e => e.Command));
        Assert.DoesNotContain(menu, entry => entry.SubMenu != null);
    }

    [Fact]
    public async Task AutostartFailureLeavesFullControlsAndLocalPreferencesUntouched()
    {
        var folder = Directory.CreateTempSubdirectory("SimpleCarbon-");
        try
        {
            // Exercise rollback from an explicitly chosen advanced view.
            new ConfigStore(folder.FullName).SaveProfileJson(new AppConfig { SimpleMode = false });
            var seed = Path.Combine(folder.FullName, "test.yaml");
            File.WriteAllText(seed, "proxies:\n  - {name: Germany, type: socks5, server: 127.0.0.2, port: 34567}");
            using var client = new VpnController(folder.FullName, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true,
                TestStartupRegistration = (_, _) => throw new InvalidOperationException("test failure")
            };
            await client.InitializeAsync();
            await client.ManageSubscriptionAsync(new("add", Source: File.ReadAllText(seed)));
            Assert.NotEmpty(client.GetSnapshot().Servers);
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                client.SetSimpleModeAsync(new(true, Express: true)));
            Assert.Equal("test failure", error.Message);
            Assert.False(client.GetSnapshot().SimpleMode);
            Assert.False(new ConfigStore(folder.FullName).Load().MainRecovery.Enabled);

            var settings = new SimpleModeSettings(true, Autostart: false, Recovery:
                new() { Enabled = true, Restricted = true, Countries = ["DE"] });
            var simple = await client.SetSimpleModeAsync(settings);
            Assert.True(simple.SimpleMode);
            Assert.True(client.GetTrayState().SimpleMode);
            Assert.True(new ConfigStore(folder.FullName).Load().SimpleMode);
            var advanced = await client.SetSimpleModeAsync(new(false));
            Assert.False(advanced.SimpleMode);
            Assert.Equal(["DE"], advanced.MainRecovery.Countries);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TrayCanCancelBusyStartupExactlyOnce(bool simple)
    {
        var menu = new TrayMenuState(false, true, Busy: true, SimpleMode: simple, WaitingForNetwork: true);
        Assert.False(Assert.Single(TrayMenu.BuildEntries(menu), e => e.Command == TrayMenu.DisconnectVpn).Disabled);
        Assert.True(Assert.Single(TrayMenu.BuildEntries(menu with { Stopping = true }),
            e => e.Command == TrayMenu.DisconnectVpn).Disabled);
    }

    [Fact]
    public async Task OfflineLogonExposesRetryAndCancelInTheWindowAndTray()
    {
        var folder = Directory.CreateTempSubdirectory("SimpleWait-");
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        int checks = 0;
        try
        {
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.SimpleMode = true;
            store.Save(cfg);
            using var client = new VpnController(folder.FullName, TestPaths.ResolveRuntimeDir(), null)
            {
                IsSelfTestMode = true,
                UplinkForTests = () => { Interlocked.Increment(ref checks); return false; }
            };
            await client.InitializeAsync();
            var pending = client.RetryOfflineStartupAsync(timeout.Token);
            while (Volatile.Read(ref checks) < 2) await Task.Delay(10, timeout.Token);
            Assert.True(client.GetSnapshot().WaitingForNetwork);
            var tray = client.GetTrayState();
            Assert.True(tray.WaitingForNetwork);
            Assert.False(tray.CoreRunning);
            Assert.NotEqual(TrayController.ComputeVisualState(tray with { WaitingForNetwork = false }).StatusText,
                TrayController.ComputeVisualState(tray).StatusText);
            var menu = TrayMenu.BuildEntries(new(tray.CoreRunning, tray.MainVpnEnabled,
                SimpleMode: tray.SimpleMode, WaitingForNetwork: tray.WaitingForNetwork));
            Assert.Equal([TrayMenu.OpenWindow, TrayMenu.DisconnectVpn, TrayMenu.Exit],
                menu.Where(e => e.Command != 0).Select(e => e.Command));
            int before = Volatile.Read(ref checks);
            client.RetryRoutes();
            using var prompt = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            while (Volatile.Read(ref checks) == before) await Task.Delay(10, prompt.Token);
            var stopped = await client.StopCoreForTrayAsync(timeout.Token);
            Assert.False(stopped.WaitingForNetwork);
            await pending.WaitAsync(timeout.Token);
            Assert.False(client.GetSnapshot().WaitingForNetwork);
            Assert.False(client.GetSnapshot().CoreRunning);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public async Task ManualStopDuringOfflineStartupCancelsThePendingConnection()
    {
        var folder = Directory.CreateTempSubdirectory("SimpleStop-");
        using var release = new ManualResetEventSlim();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int checks = 0;
        try
        {
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.SimpleMode = true;
            store.Save(cfg);
            using var client = new VpnController(folder.FullName, TestPaths.ResolveRuntimeDir(), null)
            {
                IsSelfTestMode = true,
                UplinkForTests = () =>
                {
                    if (Interlocked.Increment(ref checks) > 1) return true;
                    entered.TrySetResult();
                    release.Wait(timeout.Token);
                    return false;
                }
            };
            await client.InitializeAsync();
            var retry = client.RetryOfflineStartupAsync(timeout.Token);
            await entered.Task.WaitAsync(timeout.Token);
            try { await client.StopCoreAsync(timeout.Token); }
            finally { release.Set(); }
            await retry.WaitAsync(timeout.Token);
            Assert.Equal(1, checks);
            Assert.False(client.GetSnapshot().WaitingForNetwork);
            Assert.False(client.GetSnapshot().CoreRunning);
        }
        finally { release.Set(); folder.Delete(true); }
    }

    [Fact]
    public async Task CountrySelectionInManualSetupMustConfirmRealLeafBeforeShowingConnected()
    {
        var folder = Directory.CreateTempSubdirectory("SimpleCountry-");
        var hold = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var probing = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            string seed = Path.Combine(folder.FullName, "test.yaml");
            File.WriteAllText(seed, "proxies:\n  - {name: \"🇩🇪 Германия #1\", type: socks5, server: 127.0.0.2, port: 34567}");
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.MainSelectionMode = "CountryAuto";
            cfg.MainCountryCode = "DE";
            cfg.SimpleMode = true;
            cfg.AutoPingEnabled = false;
            cfg.MixedPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ApiPort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            cfg.ProbePort = CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
            store.Save(cfg);
            using var client = new VpnController(folder.FullName, TestPaths.ResolveRuntimeDir(), seed)
            {
                IsSelfTestMode = true,
                RecoveryProbeForTests = async (group, ct) =>
                {
                    probing.TrySetResult(group);
                    return await hold.Task.WaitAsync(ct);
                }
            };
            await client.InitializeAsync();
            await client.StartCoreAsync(true);
            try
            {
                using var expiry = new CancellationTokenSource(TimeSpan.FromSeconds(8));
                Assert.Equal("MAIN-VPN", await probing.Task.WaitAsync(expiry.Token));
                Assert.False(client.GetSnapshot().MainConfirmed);
                Assert.False(client.GetTrayState().MainConfirmed);
                Assert.False(client.GetSnapshot().MainRecovery.Enabled);
                hold.SetResult(true);
                while (!client.GetTrayState().MainConfirmed) await Task.Delay(50, expiry.Token);
                var confirmed = client.GetSnapshot();
                Assert.True(confirmed.MainConfirmed);
                Assert.Equal("verified", Assert.Single(confirmed.RouteHealth).State);
                Assert.Equal("🇩🇪 Германия #1", confirmed.ActiveMainNode);
            }
            finally { await client.StopCoreAsync(); }
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public async Task CancelledSetupNeverAppliesPreferences()
    {
        var folder = Directory.CreateTempSubdirectory("SimpleCancel-");
        try
        {
            using var client = new VpnController(folder.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await client.InitializeAsync();
            await client.SetSimpleModeAsync(new(false));
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                client.SetSimpleModeAsync(new(true, Express: true), new CancellationToken(true)));
            Assert.False(client.GetSnapshot().SimpleMode);
        }
        finally { folder.Delete(true); }
    }
}
