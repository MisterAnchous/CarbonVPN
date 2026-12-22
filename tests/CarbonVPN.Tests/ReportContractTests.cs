using System.Net;
using CarbonVPN.App;
using CarbonVPN.Core.Models;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class ReportContractTests
{
    // Opt in explicitly: the resulting file contains synthetic data only.
    [Fact]
    public async Task ExportSyntheticRequestWhenRequested()
    {
        string? path = Environment.GetEnvironmentVariable("CARBONVPN_REPORT_CONTRACT_OUTPUT");
        var root = Directory.CreateTempSubdirectory();
        if (string.IsNullOrEmpty(path)) path = Path.Combine(root.FullName, "request.json");
        try
        {
            const string client = "23456789ABCD";
            var store = new ReportStore(root.FullName);
            store.SaveChoice(client);
            var route = new RouteSample(false, false, false, false, false, false, false, "unknown", "unknown");
            var report = new ReportEvent(ReportKind.Launch, ReportArea.None, Failure.None, 0, 1, 0, route, 0, "none");
            store.Append(client, report.Project(new AppStateSnapshot(), Guid.NewGuid(), 1));
            var session = new ReportSession(store, client, () => new AppStateSnapshot(), () => 1234,
                (_, _, _) => Task.FromResult(true), _ => new CaptureHandler(path));
            try { Assert.True(await session.SendBatchAsync(1234, CancellationToken.None)); }
            finally { await session.StopAsync(); }
        }
        finally { root.Delete(true); }
    }

    private sealed class CaptureHandler(string path) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            string json = await request.Content!.ReadAsStringAsync(ct);
            await File.WriteAllTextAsync(path, json, ct);
            using var doc = System.Text.Json.JsonDocument.Parse(json);
            var response = new HttpResponseMessage(HttpStatusCode.NoContent);
            response.Headers.Add("x-carbon-batch", doc.RootElement.GetProperty("batch").GetString());
            return response;
        }
    }
}
