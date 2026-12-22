using System.Text.Json;
using CarbonVPN.App;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class FirstRunAndDiagnosticsTests
{
    [Fact]
    public async Task TurningOffTheMainVpnRequiresTheConfirmedGuardState()
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-main-off-");
        try
        {
            await StabilityAndAppTests.RunOnStaDispatcherAsync(async _ =>
            {
                using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await app.InitializeAsync();
                var window = new MainWindow(app, _ => throw new InvalidOperationException(),
                    _ => throw new InvalidOperationException(), null, preferencesDataDir: root.FullName)
                    { SkipWebViewInitForTests = true, AllowClose = true };
                try
                {
                    Task<object?> Toggle(object request) =>
                        window.DispatchIpcActionAsync("toggleMainVpn", JsonSerializer.SerializeToElement(request));
                    Assert.False(app.GetSnapshot().GuardEnabled);
                    Assert.True(app.GetSnapshot().MainVpnEnabled);
                    await Assert.ThrowsAsync<ArgumentException>(() => Toggle(new { enabled = false }));
                    await Assert.ThrowsAsync<ArgumentException>(() => Toggle(new { enabled = false, expectedGuard = "false" }));
                    await Assert.ThrowsAsync<InvalidOperationException>(() => Toggle(new { enabled = false, expectedGuard = true }));
                    Assert.True(app.GetSnapshot().MainVpnEnabled);
                    await Toggle(new { enabled = false, expectedGuard = false });
                    Assert.False(app.GetSnapshot().MainVpnEnabled);
                    await Toggle(new { enabled = true });
                    Assert.True(app.GetSnapshot().MainVpnEnabled);
                }
                finally { window.Close(); }
            });
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task ManualInstallCommandRequiresAnExplicitPackage()
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-update-choice-");
        try
        {
            await StabilityAndAppTests.RunOnStaDispatcherAsync(async _ =>
            {
                using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await app.InitializeAsync();
                UpdatePackage? request = null;
                var window = new MainWindow(app, _ => throw new InvalidOperationException(),
                    package => { request = package; return Task.FromResult(app.GetSnapshot()); }, null, preferencesDataDir: root.FullName)
                    { SkipWebViewInitForTests = true, AllowClose = true };
                try
                {
                    Task<object?> Install(object request) =>
                        window.DispatchIpcActionAsync("installAppUpdate", JsonSerializer.SerializeToElement(request));
                    await Assert.ThrowsAsync<ArgumentException>(() => Install(new { }));
                    await Assert.ThrowsAsync<ArgumentException>(() => Install(new { version = "2.0.0", sha256 = false }));
                    string digest = new('a', 64);
                    await Assert.ThrowsAsync<ArgumentException>(() => Install(new { version = "2.0.0", sha256 = "abc" }));
                    await Assert.ThrowsAsync<ArgumentException>(() => Install(new { version = "2.0.0", sha256 = new string('z', 64) }));
                    await Assert.ThrowsAsync<ArgumentException>(() => Install(new { version = "2.0", sha256 = digest }));
                    Assert.Null(request);
                    await Install(new { version = "2.0.0", sha256 = digest });
                    Assert.Equal(new UpdatePackage("2.0.0", digest), request);
                }
                finally { window.Close(); }
            });
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task PaidOnlyFirstConnectionNeedsSeparateConsentForOneExit()
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-first-paid-");
        try
        {
            await StabilityAndAppTests.RunOnStaDispatcherAsync(async _ =>
            {
                using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await app.InitializeAsync();
                var window = new MainWindow(app, _ => throw new InvalidOperationException(),
                    _ => throw new InvalidOperationException(), null, preferencesDataDir: root.FullName)
                    { SkipWebViewInitForTests = true, AllowClose = true };
                try
                {
                    Task<object?> Call(string action, object data) =>
                        window.DispatchIpcActionAsync(action, JsonSerializer.SerializeToElement(data));
                    async Task<ReviewedImport> Review()
                    {
                        const string source = """
                            proxies:
                              - {name: Germany LTE A, type: http, server: 127.0.0.2, port: 18080}
                              - {name: Germany LTE B, type: http, server: 127.0.0.3, port: 18081}
                            """;
                        var preview = Assert.IsType<ImportPreview>(await Call("inspectSource", new { source }));
                        return Assert.IsType<ReviewedImport>(await Call("reviewImport",
                            new { action = "add", importToken = preview.Token }));
                    }
                    var reviewed = await Review();
                    await Assert.ThrowsAsync<InvalidOperationException>(() => Call("acceptImport",
                        new { token = reviewed.Token, setup = new { recovery = true, autoUpdate = false } }));
                    Assert.Empty(app.GetSnapshot().Servers);
                    Assert.True(app.GetSnapshot().InitialSetupPending);
                    reviewed = await Review();
                    Assert.Equal("metered", reviewed.FirstRoute);
                    await Assert.ThrowsAsync<ArgumentException>(() => Call("acceptImport",
                        new { token = reviewed.Token, setup = new { recovery = false, autoUpdate = false, allowMetered = "true" } }));
                    reviewed = await Review();
                    var saved = Assert.IsType<AppStateSnapshot>(await Call("acceptImport",
                        new { token = reviewed.Token, setup = new { recovery = false, autoUpdate = false, allowMetered = true } }));
                    Assert.Equal(saved.Servers[0].Id, saved.MainPinnedServer);
                    Assert.False(saved.MainRecovery.Enabled || saved.HotspotLteMode || saved.InitialSetupPending);
                    Assert.False(saved.CoreRunning);
                }
                finally { window.Close(); }
            });
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task DesktopBridgeBindsReviewedResponseToCurrentSource()
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-16-");
        try
        {
            await StabilityAndAppTests.RunOnStaDispatcherAsync(async _ =>
            {
                using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
                await app.InitializeAsync();
                var window = new MainWindow(app, _ => throw new InvalidOperationException(),
                    _ => throw new InvalidOperationException(), null, preferencesDataDir: root.FullName)
                    { SkipWebViewInitForTests = true, AllowClose = true };
                try
                {
                    Task<object?> Call(string action, object data) =>
                        window.DispatchIpcActionAsync(action, JsonSerializer.SerializeToElement(data));
                    async Task<ReviewedImport> Review(string name)
                    {
                        var source = "proxies:\n  - {name: " + name + ", type: http, server: 127.0.0.2, port: 18080}";
                        var preview = Assert.IsType<ImportPreview>(await Call("inspectSource", new { source }));
                        return Assert.IsType<ReviewedImport>(await Call("reviewImport",
                            new { action = "add", importToken = preview.Token }));
                    }
                    var reviewed = await Review("Berlin");
                    await Call("inspectSource", new { source = "https://provider.invalid/sample" });
                    await Assert.ThrowsAsync<InvalidOperationException>(() => Call("acceptImport", new { token = reviewed.Token }));
                    Assert.Empty(app.GetSnapshot().Servers);
                    reviewed = await Review("Vienna");
                    var saved = Assert.IsType<AppStateSnapshot>(await Call("acceptImport", new { token = reviewed.Token }));
                    Assert.Equal("Vienna", Assert.Single(saved.Servers).Name);
                    var report = Assert.IsType<string>(await Call("previewDiagnostics", new { }));
                    Assert.Equal(SafeDiagnostics.Render(saved), report);
                    Assert.DoesNotContain("Vienna", report);

                    // Subsequent links follow their own final confirmation. No second
                    // download, and no refresh permission on files or replacements.
                    int hits = 0;
                    using LocalHttpServer panel = new((_, _) =>
                    {
                        Interlocked.Increment(ref hits);
                        return (200, "OK", new() { ["Profile-Update-Interval"] = "9" },
                            "proxies:\n  - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}"u8.ToArray());
                    });
                    async Task<string> ReviewLink(string path, string? id = null)
                    {
                        var preview = Assert.IsType<ImportPreview>(await Call("inspectSource", new { source = panel.Origin + path }));
                        return Assert.IsType<ReviewedImport>(await Call("reviewImport",
                            new { action = id == null ? "add" : "replace", id, importToken = preview.Token })).Token;
                    }
                    var first = await ReviewLink("/first");
                    Assert.Single(app.GetSnapshot().Subscriptions);
                    var on = Assert.IsType<AppStateSnapshot>(await Call("acceptImport", new { token = first, autoUpdate = true }));
                    Assert.True(on.Subscriptions[1].AutoUpdate);
                    Assert.Equal(9, on.Subscriptions[1].IntervalHours);
                    var second = await ReviewLink("/second");
                    var off = Assert.IsType<AppStateSnapshot>(await Call("acceptImport", new { token = second, autoUpdate = false }));
                    Assert.Equal([false, true, false], off.Subscriptions.Select(s => s.AutoUpdate));
                    Assert.Equal(2, hits);
                    var bad = await ReviewLink("/invalid");
                    await Assert.ThrowsAsync<ArgumentException>(() => Call("acceptImport", new { token = bad, autoUpdate = "true" }));
                    var file = await Review("Madrid");
                    await Assert.ThrowsAsync<InvalidOperationException>(() => Call("acceptImport", new { token = file.Token, autoUpdate = true }));
                    var replace = await ReviewLink("/alternate", off.Subscriptions[2].Id);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => Call("acceptImport", new { token = replace, autoUpdate = true }));
                    var normal = await ReviewLink("/alternate", off.Subscriptions[1].Id);
                    var updated = Assert.IsType<AppStateSnapshot>(await Call("acceptImport", new { token = normal }));
                    Assert.Equal([false, true, false], updated.Subscriptions.Select(s => s.AutoUpdate));
                    Assert.Equal(5, hits);
                }
                finally { window.Close(); }
            });
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(false, true, true, true, false, 0)]
    [InlineData(true, false, true, true, false, 1)]
    [InlineData(true, true, false, false, false, 2)]
    [InlineData(true, true, true, false, true, 1)]
    [InlineData(true, true, false, true, true, 2)]
    public async Task ConfirmationRequiresStableRouteAndSuccessfulExit(bool before, bool after,
        bool primary, bool fallback, bool expected, int probes)
    {
        int checks = 0, requests = 0;
        bool ok = await VpnController.CheckExitAsync(
            () => Task.FromResult(checks++ == 0 ? before : after),
            url =>
            {
                Assert.StartsWith("https://", url);
                return Task.FromResult(requests++ == 0 ? primary : fallback);
            });
        Assert.Equal(expected, ok);
        Assert.Equal(probes, requests);
    }

    [Fact]
    public void DiagnosticSchemaDoesNotCopyUntrustedText()
    {
        const string privateText = @"https://example.invalid/sub?token=test C:\Users\Private\profile password=redacted x-hwid=abc private-key=test";
        var original = new AppStateSnapshot();
        var state = new AppStateSnapshot
        {
            Language = privateText, MainPinnedServer = privateText, LastError = privateText,
            PreferredHotspotInterface = privateText, ActiveMainNode = privateText,
            CustomDnsServers = [privateText], EchConfig = privateText,
            GuardState = privateText, ConnectionMode = privateText,
            AutostartPreviousPath = privateText, AutostartCurrentPath = privateText,
            AutostartPreviousVersion = privateText, AutostartStatus = privateText,
            Subscriptions = [new(privateText, privateText, true, false, 12, false, false,
                new SubscriptionMeta { Title = privateText, SupportUrl = privateText }, HwidOrigin: privateText)]
        };
        var report = SafeDiagnostics.Render(state);
        using var doc = JsonDocument.Parse(report);
        Assert.Equal("unknown", doc.RootElement.GetProperty("guard").GetString());
        Assert.Equal("unknown", doc.RootElement.GetProperty("mode").GetString());
        Assert.True(doc.RootElement.GetProperty("hasError").GetBoolean());
        Assert.Equal(1, doc.RootElement.GetProperty("profiles").GetInt32());
        original.AutostartStatus = "invalid";
        original.GuardState = "invalid";
        original.ConnectionMode = "invalid";
        original.LastError = "other";
        original.Subscriptions.Add(new("id", "safe", true, false, 12, false, false, new()));
        Assert.Equal(SafeDiagnostics.Render(original), report);
    }

    [Fact]
    public void SourcePreviewOnlyDisclosesOrigin()
    {
        var staging = new QrImport();
        var source = "https://provider.invalid:443/secret?token=private";
        var preview = staging.StageSource(source);
        Assert.Contains("provider.invalid", preview.Description);
        Assert.DoesNotContain("secret", JsonSerializer.Serialize(preview));
        Assert.DoesNotContain("private", JsonSerializer.Serialize(preview));
        Assert.Equal(source, staging.Resolve(preview.Token));
        var second = staging.StageSource("https://other.invalid/new");
        Assert.False(staging.Forget(preview.Token));
        Assert.Throws<InvalidOperationException>(() => staging.Resolve(preview.Token));
        Assert.Equal("https://other.invalid/new", staging.Resolve(second.Token));
        Assert.True(staging.Forget(second.Token));
        Assert.Throws<InvalidOperationException>(() => staging.Resolve(second.Token));
    }

    [Fact]
    public async Task ReviewIsLocalUntilConfirmedAndCannotOverwriteNewerImport()
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-16-");
        try
        {
            using var app = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            const string yaml = "proxies:\n  - {name: Berlin, type: http, server: 127.0.0.2, port: 18080}";
            var review = await app.ReviewImportAsync(new("add", Source: yaml));
            var stale = await app.ReviewImportAsync(new("add", Source: yaml.Replace("Berlin", "Tokyo")));
            Assert.Equal(1, review.Count);
            Assert.Empty(app.GetSnapshot().Subscriptions);
            Assert.DoesNotContain("Berlin", JsonSerializer.Serialize(review));
            var saved = await app.AcceptImportAsync(review);
            Assert.Equal("Berlin", Assert.Single(saved.Servers).Name);
            Assert.False(saved.GuardEnabled);
            Assert.False(saved.CoreRunning);
            Assert.False(await app.VerifyFirstConnectionAsync(saved.Servers[0].Id));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.AcceptImportAsync(stale));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.AcceptImportAsync(review));
            Assert.Equal("Berlin", Assert.Single(app.GetSnapshot().Servers).Name);
        }
        finally { root.Delete(true); }
    }
}
