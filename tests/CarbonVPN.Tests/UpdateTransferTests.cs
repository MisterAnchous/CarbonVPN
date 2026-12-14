using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using CarbonVPN.Core.Models;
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
            await service.DownloadFileWithFallbackAsync($"{Releases}/download/v1.1.1/{Zip}", path, "1.1.0", 0, null, null, default);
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

    [Fact]
    public void SelectBestAsset_IgnoresCoreSourceArchiveAndChecksums()
    {
        GitHubReleaseAsset[] assets =
        [
            new("SHA256SUMS.txt", "https://example.invalid/SHA256SUMS.txt", 256, null),
            new("mihomo-carbon-source.zip", "https://example.invalid/mihomo-carbon-source.zip", 22_000_000, null),
            new(Setup, "https://example.invalid/" + Setup, 50_000_000, "sha256:" + new string('a', 64)),
            new(Zip, "https://example.invalid/" + Zip, 25_000_000, "sha256:" + new string('b', 64))
        ];

        Assert.Equal(Setup, AppUpdateService.SelectBestAsset(assets, "installer")?.Name);
        Assert.Equal(Zip, AppUpdateService.SelectBestAsset(assets, "portable")?.Name);

        // Even if the portable x64 zip is absent, never treat mihomo-carbon-source.zip as a portable client update.
        GitHubReleaseAsset[] sourceOnly =
        [
            new("mihomo-carbon-source.zip", "https://example.invalid/mihomo-carbon-source.zip", 22_000_000, null)
        ];
        Assert.Null(AppUpdateService.SelectBestAsset(sourceOnly, "portable"));
    }

    [Theory]
    [InlineData("http://github.com/MisterAnchous/CarbonVPN/releases/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe")]
    [InlineData("https://evil.example/CarbonVPN-Setup-2.0.0-win-x64.exe")]
    [InlineData("https://github.com.evil.example/MisterAnchous/CarbonVPN/releases/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe")]
    [InlineData("https://github.com/OtherOwner/CarbonVPN/releases/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe")]
    [InlineData("https://github.com/MisterAnchous/CarbonVPN/releases/download/v2.0.0/../../evil.exe")]
    [InlineData("https://github.com:8443/MisterAnchous/CarbonVPN/releases/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe")]
    [InlineData("https://user:pass@github.com/MisterAnchous/CarbonVPN/releases/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe")]
    public async Task RejectsUntrustedOrHttpDownloadUrls(string badUrl)
    {
        Assert.False(AppUpdateService.IsTrustedDownloadUrl(badUrl));

        // ParseReleaseJson must ignore assets pointing to untrusted/HTTP URLs.
        string releaseJson = $$"""
            {
              "tag_name": "v2.0.0",
              "html_url": "https://evil.example/releases/v2.0.0",
              "assets": [
                {
                  "name": "CarbonVPN-Setup-2.0.0-win-x64.exe",
                  "browser_download_url": "{{badUrl}}",
                  "size": 50000000,
                  "digest": "sha256:{{new string('a', 64)}}"
                }
              ]
            }
            """;
        AppUpdateInfo parsed = AppUpdateService.ParseReleaseJson(releaseJson, "1.2.0", "installer");
        Assert.False(parsed.UpdateAvailable);
        Assert.Null(parsed.DownloadUrl);
        Assert.Null(parsed.ReleaseUrl);

        // DownloadFileWithFallbackAsync must reject before issuing any HTTP request.
        int networkCalls = 0;
        var service = new AppUpdateService(_ => new Stub(_ =>
        {
            networkCalls++;
            return new(HttpStatusCode.OK);
        }));
        string temp = Path.GetTempFileName();
        try
        {
            await Assert.ThrowsAsync<InvalidDataException>(() =>
                service.DownloadFileWithFallbackAsync(badUrl, temp, "1.2.0", 0, null, null, default));
            Assert.Equal(0, networkCalls);
        }
        finally { File.Delete(temp); }
    }

    [Theory]
    [InlineData("http://objects.githubusercontent.com/github-production-release-asset-1/file.zip", false)]
    [InlineData("http://release-assets.githubusercontent.com/github-production-release-asset-1/file.zip", false)]
    [InlineData("https://evil.example/file.zip", false)]
    [InlineData("https://raw.githubusercontent.com/attacker/repo/main/file.zip", false)]
    [InlineData("https://objects.githubusercontent.com/github-production-release-asset-1/file.zip", true)]
    [InlineData("https://release-assets.githubusercontent.com/github-production-release-asset-1/file.zip", true)]
    [InlineData("https://github-releases.githubusercontent.com/12345/file.zip", true)]
    public async Task RedirectHandler_BlocksHttpDowngradeAndOffDomainButAllowsGitHubAssetCdn(
        string redirectTarget,
        bool shouldSucceed)
    {
        string initialUrl = $"{Releases}/download/v2.0.0/{Zip}";
        int calls = 0;
        var service = new AppUpdateService(_ => new Stub(req =>
        {
            calls++;
            if (req.RequestUri!.AbsoluteUri == initialUrl)
            {
                var redirect = new HttpResponseMessage(HttpStatusCode.Found);
                redirect.Headers.Location = new Uri(redirectTarget);
                return redirect;
            }
            return new(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3, 4]) };
        }));

        string temp = Path.GetTempFileName();
        try
        {
            if (shouldSucceed)
            {
                await service.DownloadFileWithFallbackAsync(initialUrl, temp, "1.2.0", 4, null, null, default);
                Assert.Equal(2, calls);
                Assert.Equal(new byte[] { 1, 2, 3, 4 }, File.ReadAllBytes(temp));
            }
            else
            {
                await Assert.ThrowsAsync<InvalidDataException>(() =>
                    service.DownloadFileWithFallbackAsync(initialUrl, temp, "1.2.0", 4, null, null, default));
                // Failed immediately on first attempt without following the forbidden redirect or retrying.
                Assert.Equal(1, calls);
            }
        }
        finally { File.Delete(temp); }
    }

    [Fact]
    public async Task ElevatedUpdateBoundary_RefusesUntrustedInstallDirAndDetectsTamperedStagedCopy()
    {
        string root = Path.Combine(Path.GetTempPath(), $"cvpn_upd_sec_{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        try
        {
            // 1. User-writable install dir cannot trigger elevated self-update (no TOCTOU .ps1 in %LOCALAPPDATA%).
            string fakeExe = Path.Combine(root, "CarbonVPN.exe");
            File.WriteAllBytes(fakeExe, [0x4D, 0x5A]);
            var svc = new AppUpdateService(_ => new Stub(_ => new(HttpStatusCode.OK)));
            var update = new AppUpdateInfo
            {
                CurrentVersion = "1.2.0",
                LatestVersion = "2.0.0",
                UpdateAvailable = true,
                AssetKind = "installer",
                AssetName = "CarbonVPN-Setup-2.0.0-win-x64.exe",
                DownloadUrl = $"{Releases}/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe",
                ExpectedSha256 = new string('a', 64),
                TotalBytes = 2 * 1024 * 1024
            };
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                svc.DownloadAndPrepareUpdateAsync(update, root, false, Environment.ProcessId, null, null, default));

            // 2. TryCopyAndVerifyStagedAssetAsync hashes the protected copy and rejects tampered bytes.
            byte[] validPayload = new byte[1024 * 1024 + 64];
            RandomNumberGenerator.Fill(validPayload);
            string expectedHash = Convert.ToHexString(SHA256.HashData(validPayload)).ToLowerInvariant();
            string candidate = Path.Combine(root, "candidate.exe");
            string protectedDst = Path.Combine(root, "protected.exe");
            await File.WriteAllBytesAsync(candidate, validPayload);

            Assert.True(await AppUpdateService.TryCopyAndVerifyStagedAssetAsync(
                candidate, protectedDst, validPayload.Length, expectedHash, default));
            Assert.True(File.Exists(protectedDst));

            // Tamper 1 byte -> rejected and destination removed.
            validPayload[0] ^= 0xFF;
            await File.WriteAllBytesAsync(candidate, validPayload);
            Assert.False(await AppUpdateService.TryCopyAndVerifyStagedAssetAsync(
                candidate, protectedDst, validPayload.Length, expectedHash, default));
            Assert.False(File.Exists(protectedDst));

            // 3. ExtractZipSafely blocks Zip Slip path traversal.
            string badZip = Path.Combine(root, "slip.zip");
            using (var archive = ZipFile.Open(badZip, ZipArchiveMode.Create))
            {
                var entry = archive.CreateEntry(@"..\..\escaped.dll");
                using var w = new StreamWriter(entry.Open());
                w.Write("evil");
            }
            string extractDir = Path.Combine(root, "out");
            Assert.Throws<InvalidDataException>(() => AppUpdateService.ExtractZipSafely(badZip, extractDir));
            Assert.False(File.Exists(Path.Combine(root, "escaped.dll")));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }
}
