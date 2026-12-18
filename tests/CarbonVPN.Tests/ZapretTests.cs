using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class ZapretTests
{
    private sealed class Fake : IZapretBackend
    {
        public int Mode;
        public bool Installed = true, Failed, Wait;
        public int Starts, FailStartMode;
        public TaskCompletionSource Testing = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<(bool, int)> CommandAsync(CoreCommand command, int mode, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            switch (command)
            {
                case CoreCommand.ZapretStart when Installed && ZapretBundle.ValidMode(mode):
                    if (mode == FailStartMode) throw new IOException();
                    Mode = mode;
                    Starts++;
                    break;
                case CoreCommand.ZapretStop: Mode = 0; break;
                case CoreCommand.ZapretRemove: Mode = 0; Installed = false; break;
                case CoreCommand.ZapretStatus: break;
                default: throw new InvalidOperationException();
            }
            return Task.FromResult((Installed, Mode));
        }

        public Task InstallAsync(CancellationToken ct)
        {
            Installed = true;
            return Task.CompletedTask;
        }

        public async Task<(bool?, bool?)> TestAsync(int mode, CancellationToken ct)
        {
            Testing.TrySetResult();
            if (Wait) await Task.Delay(-1, ct);
            bool success = !Failed && (mode & 4) != 0;
            return ((mode & 1) != 0 ? success : null, (mode & 2) != 0 ? success : null);
        }
    }

    [Fact]
    public void ServiceAcceptsOnlyKnownFileDigestsAndFixedModes()
    {
        var request = new CoreIpcRequest(CoreProtocol.Version, CoreCommand.ZapretStart, ZapretMode: 3);
        Assert.True(ZapretBundle.ValidRequest(request));
        Assert.False(ZapretBundle.ValidRequest(request with { Yaml = "arbitrary" }));
        Assert.False(ZapretBundle.ValidRequest(request with { Component = -1 }));
        Assert.False(ZapretBundle.ValidRequest(request with { ZapretMode = 8 }));
        Assert.False(ZapretBundle.ValidRequest(request with { ZapretMode = 11 }));
        Assert.False(ZapretBundle.ValidRequest(request with { Command = CoreCommand.ZapretFile,
            ZapretMode = 0, FileBytes = new byte[30] }));
        Assert.False(ZapretBundle.Matches(-1, [1]));
        Assert.False(ZapretBundle.Matches(999, [1]));
        Assert.Throws<ArgumentOutOfRangeException>(() => ZapretBundle.Arguments(3, []));
        var args = string.Join(" ", ZapretBundle.Arguments(1, [5]));
        Assert.DoesNotContain("discord", args, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ifIdx == 5", args);
        Assert.DoesNotContain("youtube", string.Join(" ", ZapretBundle.Arguments(2, [1])));
    }

    [Fact]
    public void SignedListNarrowsScopeRejectsInvalidUpdatesAndPreventsReplayAfterRollback()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var trust = ReleaseTrustStore.FromKeys([new("unit-primary", "primary", key.ExportSubjectPublicKeyInfoPem())]);
        string Sign(int revision, string host = "youtu.be", string version = ZapretBundle.Version)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(
                new ZapretCatalog.Preset("CarbonVPN-zapret/1", revision, version, [host], true));
            return JsonSerializer.Serialize(new { KeyId = "unit-primary", Payload = Convert.ToBase64String(bytes),
                Signature = Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256)) });
        }
        var first = Sign(1);
        Assert.Throws<InvalidDataException>(() => ZapretCatalog.BuiltIn.Import(first));
        var catalog = ZapretCatalog.BuiltIn.Import(first, trust).Import(Sign(2), trust);
        int mode = ZapretCatalog.Verify(first, trust).Select(3, true);
        Assert.True(ZapretBundle.ValidMode(mode));
        Assert.Equal(7, mode & 7);
        Assert.DoesNotContain("youtu.be", ZapretBundle.Hosts(mode));
        Assert.Throws<InvalidDataException>(() => catalog.Import(Sign(3, "unrelated.invalid"), trust));
        Assert.Throws<InvalidDataException>(() => catalog.Import(Sign(3, "youtube.com"), trust));
        Assert.Throws<InvalidDataException>(() => catalog.Import(Sign(3, version: "future"), trust));
        var obsolete = new ZapretCatalog(Sign(2, version: "earlier"), null, 2, false);
        Assert.Throws<InvalidDataException>(() => obsolete.Import(Sign(2), trust));
        var updated = obsolete.Import(Sign(3), trust);
        Assert.Equal(3, updated.HighestRevision);
        Assert.Null(updated.Previous);
        Assert.Null(updated.Rollback(trust).Current);
        var damaged = new ZapretCatalog("{}", null, 4, false);
        Assert.Throws<InvalidDataException>(() => damaged.Import(Sign(4), trust));
        Assert.Null(damaged.Import(Sign(5), trust).Previous);
        var old = catalog.Rollback(trust);
        Assert.Equal(first, old.Current);
        Assert.Throws<InvalidDataException>(() => old.Import(Sign(2), trust));
        Assert.Throws<InvalidOperationException>(() => old.Rollback(trust));
    }

    [Fact]
    public async Task BrokenListOnStartupNeverActivatesADirectException()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretList-");
        try
        {
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.ZapretPreference = 1;
            cfg.ZapretCatalog = new ZapretCatalog("not valid", null, 2, true);
            store.Save(cfg);
            var backend = new Fake();
            using var client = Create(folder, backend);
            await client.InitializeAsync();
            var status = client.GetSnapshot().Zapret;
            Assert.NotNull(status);
            Assert.Equal("catalogFailed", status.State);
            Assert.Equal(0, status.Running);
            Assert.Equal(0, backend.Mode);
            Assert.Equal(0, (await client.ChangeZapretAsync(new("disable"))).Zapret!.Preference);
            var restored = await client.ChangeZapretAsync(new("rollback"));
            Assert.NotNull(restored.Zapret);
            Assert.Equal("updated", restored.Zapret.State);
            Assert.Equal(0, restored.Zapret.Running);
            Assert.Equal(2, store.Load().ZapretCatalog!.HighestRevision);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public void GuardAndTunnelRulesTakePrecedenceWithoutTouchingOtherServices()
    {
        var node = new ServerNode
        {
            CountryCode = "DE", Name = "vpn", Protocol = "socks5", Server = "127.0.0.1", Port = 7890,
            RawProxy = new() { ["type"] = "socks5", ["name"] = "vpn", ["server"] = "127.0.0.1", ["port"] = 7890 }
        };
        var cfg = new AppConfig
        {
            RunningZapret = 3, MainPinnedServer = "vpn", MainSelectionMode = "PinnedServer",
            Tunnels = [new() { Id = "chat", Domains = ["chatgpt.com"], RouteMode = TunnelRouteMode.MainVpn }]
        };
        RouteAnalyzer Routes() => new(MihomoConfigGenerator.Generate(cfg, [node], enableTun: false).Plan);
        var routes = Routes();
        Assert.Equal("Zapret", routes.Predict(new(Host: "video.googlevideo.com")).Source);
        Assert.Equal("DIRECT", routes.Predict(new(ProcessName: "Discord.exe")).Target);
        Assert.Equal("chat", routes.Predict(new(Host: "chatgpt.com")).TunnelId);
        Assert.NotEqual("DIRECT", routes.Predict(new(Host: "other.example")).Target);
        cfg.Tunnels.Add(new() { Id = "private", Processes = ["discord.exe"], Domains = ["voice.discord.media"],
            RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "missing", KillSwitch = true });
        Assert.Equal(1, ZapretAccess.EffectiveMode(cfg, 3));
        Assert.Equal("REJECT", Routes().Predict(new(ProcessName: "Discord.exe")).Target);
        Assert.NotEqual("DIRECT", Routes().Predict(new(Host: "discord.com")).Target);
        cfg.GuardEnabled = true;
        Assert.Equal(0, ZapretAccess.EffectiveMode(cfg, 3));
        Assert.DoesNotContain(MihomoConfigGenerator.Generate(cfg, [node], enableTun: false).Plan.Rules,
            r => r.Feature == RouteChange.Zapret);
        Assert.DoesNotContain("zapret", System.Text.Encoding.UTF8.GetString(
            SettingsBackup.Capture(new AppConfig { RunningZapret = 3, ZapretPreference = 3,
                ZapretCatalog = ZapretCatalog.BuiltIn }, "carbon").SerializeToUtf8Bytes()), StringComparison.OrdinalIgnoreCase);
    }

    private static VpnController Create(DirectoryInfo folder, Fake fake, string? seed = null) =>
        new(folder.FullName, TestPaths.ResolveRuntimeDir(), seed) { IsSelfTestMode = true, TestZapret = fake };

    [Fact]
    public async Task NoSubscriptionRequiredAutomaticChoiceRestoresLastGoodAndHonorsCancellation()
    {
        var folder = Directory.CreateTempSubdirectory("Zapret-");
        try
        {
            var fake = new Fake { Installed = false };
            using (var client = Create(folder, fake))
            {
                await client.InitializeAsync();
                Assert.Empty(client.GetSnapshot().Servers);
                await Assert.ThrowsAsync<ArgumentException>(() => client.ChangeZapretAsync(new("enable", 3)));
                Assert.True((await client.ChangeZapretAsync(new("install"))).Zapret!.Installed);
                var result = (await client.ChangeZapretAsync(new("auto", 3, true))).Zapret!;
                Assert.Equal(7, result.Running);
                Assert.Equal(2, fake.Starts);
                Assert.True(result.VideoReachable);
                fake.Failed = true;
                var restored = (await client.ChangeZapretAsync(new("auto", 1, true))).Zapret!;
                Assert.Equal("noMatch", restored.State);
                Assert.Equal(7, restored.Running);
                Assert.Equal(7, restored.Preference);
                fake.Wait = true;
                fake.Testing = new(TaskCreationOptions.RunContinuationsAsynchronously);
                var running = client.ChangeZapretAsync(new("auto", 2, true));
                await fake.Testing.Task.WaitAsync(TimeSpan.FromSeconds(3));
                await client.ChangeZapretAsync(new("cancel"));
                Assert.Equal("cancelled", (await running).Zapret!.State);
                Assert.Equal(7, fake.Mode);
                Assert.False(client.GetSnapshot().CoreRunning);
            }
            var restart = new Fake();
            using var next = Create(folder, restart);
            await next.InitializeAsync();
            Assert.Equal(7, restart.Mode);
            Assert.Equal(0, (await next.ChangeZapretAsync(new("disable"))).Zapret!.Preference);
            Assert.False((await next.ChangeZapretAsync(new("remove"))).Zapret!.Installed);
            Assert.Equal(0, restart.Mode);
            Assert.Equal(0, new ConfigStore(folder.FullName).Load().ZapretPreference);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public async Task ProcessExitRevokesOnlyItsExceptionsInRunningLoopbackCore()
    {
        static int Port()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        var folder = Directory.CreateTempSubdirectory("ZapretCore-");
        try
        {
            string seed = Path.Combine(folder.FullName, "seed.yaml");
            File.WriteAllText(seed, "proxies:\n  - {name: Germany, type: socks5, server: 127.0.0.2, port: 34567}");
            ConfigStore store = new(folder.FullName);
            var cfg = store.Load();
            cfg.AutoPingEnabled = false;
            cfg.MixedPort = Port();
            cfg.ApiPort = Port();
            cfg.ProbePort = Port();
            cfg.MainPinnedServer = "Germany";
            cfg.MainSelectionMode = "PinnedServer";
            store.Save(cfg);
            var service = new Fake();
            using var controller = Create(folder, service, seed);
            await controller.InitializeAsync();
            await controller.StartCoreAsync(true);
            try
            {
                using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
                var before = await api.GetRulesAsync(CancellationToken.None);
                var main = await api.SelectorAsync("MAIN-VPN", CancellationToken.None);
                var changed = await controller.ChangeZapretAsync(new("enable", 3, true));
                Assert.Equal("running", changed.Zapret!.State);
                Assert.Contains(await api.GetRulesAsync(CancellationToken.None), r => r.Payload == "youtube.com" && r.Proxy == "DIRECT");
                service.Mode = 0;
                var after = await controller.ChangeZapretAsync(new("status"));
                Assert.Equal("stopped", after.Zapret!.State);
                Assert.True(after.CoreRunning);
                Assert.Equal(main, await api.SelectorAsync("MAIN-VPN", CancellationToken.None));
                Assert.Equal(before, await api.GetRulesAsync(CancellationToken.None));

                await controller.ChangeZapretAsync(new("enable", 1, true));
                service.Failed = true;
                service.FailStartMode = 1;
                var failed = await controller.ChangeZapretAsync(new("auto", 2, true));
                Assert.Equal("rollbackFailed", failed.Zapret!.State);
                Assert.Equal(0, failed.Zapret.Running);
                Assert.Equal(0, service.Mode);
                Assert.Equal(1, failed.Zapret.Preference);
                Assert.True(failed.CoreRunning);
                Assert.Equal(main, await api.SelectorAsync("MAIN-VPN", CancellationToken.None));
                Assert.Equal(before, await api.GetRulesAsync(CancellationToken.None));
            }
            finally { await controller.StopCoreAsync(); }
        }
        finally { folder.Delete(true); }
    }
}
