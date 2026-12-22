using System.Net;
using System.Text.Json;
using CarbonVPN.App;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class ReportTests
{
    private const string Client = "23456789ABCD";

    [Fact]
    public void ExpiredOrDamagedRecordsDoNotBlockTheQueue()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var store = new ReportStore(root.FullName);
            store.SaveChoice(Client);
            store.Append(Client, new { seq = 1 });
            File.SetLastWriteTimeUtc(Assert.Single(store.Pending()), DateTime.UtcNow.AddDays(-8));
            store.Append(Client, new { seq = 2 });
            File.WriteAllText(Assert.Single(store.Pending()), "corrupt");
            store.Append(Client, new { seq = 3 });
            Assert.Equal(3, Assert.Single(store.Batch(Client)).Event.GetProperty("seq").GetInt32());
            Assert.Single(store.Pending());
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void FailedRevocationWriteInvalidatesTheOldConsent()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var store = new ReportStore(root.FullName);
            store.SaveChoice(Client);
            Directory.CreateDirectory(Path.Combine(root.FullName, "reports", "consent.bin.tmp"));
            Assert.Throws<UnauthorizedAccessException>(() => store.SaveChoice("off"));
            Assert.Null(store.ReadChoice());
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task ConsentPersistsAndRevocationDeletesOutbox()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            using var controller = new VpnController(root.FullName, TestPaths.ResolveRuntimeDir());
            var reports = new DiagnosticReports(controller, root.FullName, false);
            reports.Initialize();
            Assert.False(reports.Choice.Decided);
            var declined = await reports.SetAsync(false);
            Assert.True(declined.Decided);
            Assert.Null(declined.ClientId);
            var choice = await reports.SetAsync(true);
            Assert.True(choice.Decided);
            Assert.Equal(12, choice.ClientId!.Length);
            var store = new ReportStore(root.FullName);
            Assert.Equal(choice.ClientId, store.ReadChoice());
            store.Append(choice.ClientId, new { kind = "test" });
            await reports.SetAsync(false);
            Assert.Equal("off", store.ReadChoice());
            Assert.Empty(store.Pending());
            await reports.CloseAsync();
            var restarted = new DiagnosticReports(controller, root.FullName, false);
            restarted.Initialize();
            Assert.True(restarted.Choice.Decided);
            Assert.Null(restarted.Choice.ClientId);
            await restarted.CloseAsync();
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task QueueSurvivesFailureAndRestartUntilMatchingAcknowledgement()
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var store = new ReportStore(root.FullName);
            store.SaveChoice(Client);
            store.Append(Client, new { kind = "test" });
            var failed = new ReportSession(store, Client, () => new AppStateSnapshot(), () => 1234,
                (_, _, _) => Task.FromResult(true), _ => new ReplyHandler(false));
            await Assert.ThrowsAsync<HttpRequestException>(() => failed.SendBatchAsync(1234, CancellationToken.None));
            await failed.StopAsync();
            Assert.Single(store.Pending());
            store.SaveChoice("off");
            var denied = new ReportSession(store, Client, () => new AppStateSnapshot(), () => 1234,
                (_, _, _) => Task.FromResult(true), _ => new ReplyHandler(true));
            Assert.False(await denied.SendBatchAsync(1234, CancellationToken.None));
            await denied.StopAsync();
            Assert.Single(store.Pending());
            store.SaveChoice(Client);
            var unconfirmed = new ReportSession(store, Client, () => new AppStateSnapshot(), () => 1234,
                (_, _, _) => Task.FromResult(true), _ => new ReplyHandler(true, false));
            await Assert.ThrowsAsync<HttpRequestException>(() => unconfirmed.SendBatchAsync(1234, CancellationToken.None));
            await unconfirmed.StopAsync();
            Assert.Single(store.Pending());
            var restarted = new ReportSession(new ReportStore(root.FullName), Client, () => new AppStateSnapshot(), () => 1234,
                (_, _, _) => Task.FromResult(true), _ => new ReplyHandler(true));
            Assert.True(await restarted.SendBatchAsync(1234, CancellationToken.None));
            await restarted.StopAsync();
            Assert.Empty(store.Pending());
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task DeniedRouteOrConsentOrPortChangeDuringVerificationKeepsBatchLocal(bool revoke, bool reconnect)
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var store = new ReportStore(root.FullName);
            store.SaveChoice(Client);
            store.Append(Client, new { kind = "test" });
            int activePort = 1234;
            int verified = 0;
            var session = new ReportSession(store, Client, () => new AppStateSnapshot(), () => activePort,
                (destination, port, _) =>
                {
                    Assert.Equal(ReportStore.Endpoint, destination.AbsoluteUri);
                    Assert.Equal(1234, port);
                    verified++;
                    if (revoke) store.SaveChoice("off");
                    if (reconnect) activePort++;
                    return Task.FromResult(revoke || reconnect);
                }, _ => throw new InvalidOperationException("Request reached the transport."));
            try { Assert.False(await session.SendBatchAsync(activePort, default)); }
            finally { await session.StopAsync(); }
            Assert.Equal(1, verified);
            Assert.Single(store.Pending());
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public void ProjectionContainsOnlyExplicitFields()
    {
        var route = new RouteSample(false, false, false, false, false, false, false, "unknown", "unknown");
        var report = new ReportEvent(ReportKind.Launch, ReportArea.None, Failure.None, 0, 1, 0, route, 0, "secret");
        using var doc = JsonDocument.Parse(JsonSerializer.Serialize(report.Project(new AppStateSnapshot(), Guid.NewGuid(), 1)));
        var names = doc.RootElement.EnumerateObject().Select(p => p.Name).ToHashSet();
        string[] allowed = ["schema", "id", "session", "seq", "minute", "elapsedMs", "kind", "area", "failure", "value",
            "screen", "version", "windows", "arch", "dotnet", "webview", "memoryMb", "threads", "elevated", "service",
            "customFolder", "bundled", "mode", "running", "proxy", "enabled", "confirmed", "direct", "blocked", "error",
            "guardEnabled", "guard", "foreignVpn", "adapters", "online", "wifi", "ethernet", "fakeIp", "ipv6", "hotspot",
            "fragment", "ech", "mux", "providerRules", "profiles", "unreadable", "servers", "tunnels", "killSwitches", "warnings"];
        Assert.True(names.SetEquals(allowed));
        Assert.Equal("none", doc.RootElement.GetProperty("screen").GetString());
        Assert.DoesNotContain("secret", doc.RootElement.GetRawText());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConsentOrRouteLossDuringPostInvalidatesItsAcknowledgement(bool revoke)
    {
        var root = Directory.CreateTempSubdirectory();
        try
        {
            var store = new ReportStore(root.FullName);
            store.SaveChoice(Client);
            store.Append(Client, new { kind = "test" });
            int sent = 0, port = 1234;
            var session = new ReportSession(store, Client, () => new(), () => port, (_, _, _) => Task.FromResult(true),
                _ => new ReplyHandler(true, beforeAck: () =>
                {
                    sent++;
                    if (revoke) store.SaveChoice("off");
                    else port++;
                }));
            try
            {
                Assert.False(await session.SendBatchAsync(1234, default));
                Assert.Equal(1, sent);
                Assert.Single(store.Pending());
                Assert.False(await session.SendBatchAsync(1234, default));
                Assert.Equal(1, sent);
            }
            finally { await session.StopAsync(); }
        }
        finally { root.Delete(true); }
    }

    private sealed class ReplyHandler(bool acknowledge, bool validAck = true, Action? beforeAck = null) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            if (!acknowledge) return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            using var doc = JsonDocument.Parse(await request.Content!.ReadAsStringAsync(ct));
            beforeAck?.Invoke();
            var response = new HttpResponseMessage(HttpStatusCode.NoContent);
            response.Headers.Add("x-carbon-batch", validAck ? doc.RootElement.GetProperty("batch").GetString() : "wrong");
            return response;
        }
    }
}
