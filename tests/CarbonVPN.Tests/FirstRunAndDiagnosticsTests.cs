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
                    () => throw new InvalidOperationException(), null, preferencesDataDir: root.FullName)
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
        staging.Forget();
        Assert.Throws<InvalidOperationException>(() => staging.Resolve(preview.Token));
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
