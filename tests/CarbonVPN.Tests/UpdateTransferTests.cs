using System.Net;
using System.Net.Http.Headers;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class UpdateTransferTests
{
    private const string Releases = "https://github.com/MisterAnchous/CarbonVPN/releases";
    private const string Zip = "CarbonVPN-v1.1.1-win-x64.zip";
    private const string Setup = "CarbonVPN-Setup-1.1.1-win-x64.exe";

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var response = respond(request);
            response.RequestMessage ??= request;
            return Task.FromResult(response);
        }
    }

    private static string Asset(string name, char hash) => $"""
        <a href="/MisterAnchous/CarbonVPN/releases/download/v1.1.1/{name}"></a>
        <clipboard-copy aria-label="Copy to clipboard digest for {name}" value="sha256:{new string(hash, 64)}"></clipboard-copy>
        """;

    private static HttpResponseMessage Page(HttpRequestMessage req, string assets) =>
        req.RequestUri!.AbsoluteUri switch
        {
            Releases + "/latest" => new(HttpStatusCode.OK)
                { RequestMessage = new HttpRequestMessage(HttpMethod.Get, Releases + "/tag/v1.1.1") },
            Releases + "/expanded_assets/v1.1.1" => new(HttpStatusCode.OK) { Content = new StringContent(assets) },
            _ => throw new Exception("Unexpected URL")
        };

    [Theory]
    [InlineData(403, true)]
    [InlineData(429, false)]
    public async Task LimitedApi_FindsExactAssetAndDigest(int status, bool installed)
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            if (installed) File.WriteAllText(Path.Combine(dir.FullName, "unins000.exe"), "");
            int calls = 0;
            var service = new AppUpdateService(_ => new Stub(req =>
            {
                calls++;
                return req.RequestUri!.AbsoluteUri == AppUpdateService.LatestReleaseApiUrl
                    ? new((HttpStatusCode)status) : Page(req, Asset(Setup, 'a') + Asset(Zip, 'b'));
            }));
            var info = await service.CheckForUpdatesAsync("1.1.0", dir.FullName, 12345);
            Assert.True(info.UpdateAvailable);
            Assert.Equal(installed ? Setup : Zip, info.AssetName);
            Assert.Equal(new string(installed ? 'a' : 'b', 64), info.ExpectedSha256);
            Assert.Equal(3, calls);
            var same = await service.CheckForUpdatesAsync("1.1.1", dir.FullName, null);
            Assert.False(same.UpdateAvailable);
            Assert.Equal("up_to_date", same.Status);
            Assert.Equal(5, calls);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RejectsMissingOrAmbiguousDigest(bool duplicate)
    {
        var html = Asset(Setup, 'a') + (duplicate ? Asset(Zip, 'b') + Asset(Zip, 'c') : "");
        using var client = new HttpClient(new Stub(req => Page(req, html)));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            AppUpdateService.CheckReleasePageAsync(client, "1.1.0", "portable", default));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task TruncatedTransfer_UsesRangeOrRestartsIfIgnored(bool resume)
    {
        string path = Path.GetTempFileName();
        try
        {
            int calls = 0;
            var service = new AppUpdateService(_ => new Stub(req =>
            {
                if (++calls == 1)
                {
                    Assert.Null(req.Headers.Range);
                    var shortBody = new ByteArrayContent([1, 2, 3]);
                    shortBody.Headers.ContentLength = 6;
                    return new(HttpStatusCode.OK) { Content = shortBody };
                }
                Assert.Equal("bytes=3-", req.Headers.Range?.ToString());
                if (!resume) return new(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3, 4, 5, 6]) };
                var rest = new ByteArrayContent([4, 5, 6]);
                rest.Headers.ContentRange = new ContentRangeHeaderValue(3, 5, 6);
                return new(HttpStatusCode.PartialContent) { Content = rest };
            }));
            await service.DownloadFileWithFallbackAsync(Releases, path, "1.1.0", 0, null, null, default);
            Assert.Equal(2, calls);
            Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6 }, File.ReadAllBytes(path));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task CheckDoesNotFollowAnUnrelatedReleasePage()
    {
        using var client = new HttpClient(new Stub(_ => new(HttpStatusCode.OK)
            { RequestMessage = new HttpRequestMessage(HttpMethod.Get, "https://example.org/releases/tag/v9.9.9") }));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            AppUpdateService.CheckReleasePageAsync(client, "1.1.0", "portable", default));
    }
}
