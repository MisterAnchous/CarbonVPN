using System.Net;
using System.Net.Sockets;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class RecoveryAndTimeoutTests
{
    [Fact]
    public void TransferSpeedLimitsAndKeepLocalValuesWhenReadingAnOldBackup()
    {
        AppSpeedLimit[] rules = [new("example.exe", 42, 3)];
        var backup = SettingsBackup.Capture(new AppConfig { SpeedLimits = rules }, "carbon");
        var copy = SettingsBackup.ReadBytes(backup.SerializeToUtf8Bytes());
        var profile = new SubscriptionProfile { Revision = Guid.NewGuid().ToString("N") };
        var missing = new CatalogEntry(profile, null, [], "missing");
        var target = new AppConfig();
        copy.Apply(target, []);
        Assert.Equal(rules, target.SpeedLimits);
        var legacy = SettingsBackup.ReadBytes("""{"version":1,"createdAt":"2026-01-02T00:00:00Z","accent":"carbon","selectionMode":"CountryAuto","country":"DE","favorites":[],"tunnels":[],"profiles":[]}"""u8);
        legacy.Apply(target, []);
        Assert.Equal(rules, target.SpeedLimits);
        var slots = SettingsBackup.Capture(new AppConfig { Profiles = [profile] }, "carbon");
        Assert.Equal("missing", Assert.Single(slots.Apply(target, [missing])).StorageStatus);
    }

    [Fact]
    public async Task FailedRestoreDoesNotConsumeUndoOrResetPlacement()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var prefs = new UiPreferencesStore(dir.FullName);
            var position = new WindowPlacementPreferences(0, 0, 1024, 720);
            prefs.Save(new("carbon", position, ["a", "b"]));
            var restore = SettingsBackup.Capture(new AppConfig { Language = "en" }, "glacier");
            await app.RestoreBackupAsync(restore);
            var undo = Path.Combine(dir.FullName, "previous.carbonbackup");
            var bytes = File.ReadAllBytes(undo);
            using (File.Open(Path.Combine(dir.FullName, "config.json"), FileMode.Open, FileAccess.Read, FileShare.Read))
                await Assert.ThrowsAnyAsync<Exception>(() => app.RestoreBackupAsync(restore with { Accent = "honey" }));
            Assert.Equal(bytes, File.ReadAllBytes(undo));
            Assert.Equal("glacier", prefs.Read().Accent);
            Assert.Equal(position, prefs.Read().Window);
            Assert.Equal(new[] { "a", "b" }, prefs.Read().TunnelOrder);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData("subscription", 200)]
    [InlineData("subscription", 503)]
    [InlineData("webdav", 200)]
    [InlineData("core", 200)]
    public async Task DeadlineIncludesStalledResponseBody(string service, int status)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var origin = $"http://127.0.0.1:{port}/";
        var deadline = TimeSpan.FromSeconds(1);
        using var watchdog = new CancellationTokenSource(TimeSpan.FromSeconds(service == "core" ? 14 : 4));
        using var api = new MihomoApiClient(port, "test");
        var dav = new WebDavClient(timeout: deadline);
        var fetch = new SubscriptionFetcher(requestTimeout: deadline);
        Task request = service switch
        {
            "webdav" => dav.DownloadAsync(WebDavClient.ValidateEndpoint(origin, "", allowTestLoopback: true), new("test", "test"), null, watchdog.Token),
            "core" => api.GetSelectorTargetsAsync(watchdog.Token),
            _ => fetch.FetchAsync(origin, null, null, null, watchdog.Token)
        };
        using var socket = await listener.AcceptTcpClientAsync(watchdog.Token);
        var stream = socket.GetStream();
        using var reader = new StreamReader(stream, leaveOpen: true);
        while (await reader.ReadLineAsync(watchdog.Token) is { Length: > 0 }) { }
        await stream.WriteAsync(System.Text.Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {status} Test\r\nContent-Length: 500\r\nConnection: close\r\n\r\n["), watchdog.Token);
        if (service == "webdav")
        {
            var failure = await Assert.ThrowsAsync<InvalidOperationException>(() => request);
            Assert.Equal(AppLocalization.T("webdav.timeout"), failure.Message);
        }
        else await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
        Assert.False(watchdog.IsCancellationRequested, "Only external cancellation interrupted the response.");
    }
}
