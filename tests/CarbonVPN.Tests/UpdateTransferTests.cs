using System.IO.Compression;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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

    private static string SignedAssetLinks(string tag = "v1.1.1") => $"""
        <a href="/MisterAnchous/CarbonVPN/releases/download/{tag}/release.json"></a>
        <a href="/MisterAnchous/CarbonVPN/releases/download/{tag}/release.json.sig"></a>
        """;

    private static (ReleaseTrustStore Store, byte[] ManifestBytes, byte[] SigBytes) CreateSignedV111Fixture(
        char setupHashChar,
        char zipHashChar,
        long setupSize = 2_000_000,
        long zipSize = 1_500_000)
    {
        using ECDsa primary = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using ECDsa backup = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var store = ReleaseTrustStore.FromKeys(
        [
            new TrustedReleaseKey("test-primary-2026", "primary", primary.ExportSubjectPublicKeyInfoPem()),
            new TrustedReleaseKey("test-backup-2026", "backup", backup.ExportSubjectPublicKeyInfoPem())
        ]);

        string manifestJson = JsonSerializer.Serialize(new
        {
            schemaVersion = 1,
            project = "MisterAnchous/CarbonVPN",
            version = "1.1.1",
            tag = "v1.1.1",
            architecture = "win-x64",
            issuedAtUtc = "2026-12-01T00:00:00Z",
            expiresAtUtc = "2027-06-01T00:00:00Z",
            files = new object[]
            {
                new { name = Setup, kind = "installer", size = setupSize, sha256 = new string(setupHashChar, 64) },
                new { name = Zip, kind = "portable", size = zipSize, sha256 = new string(zipHashChar, 64) },
                new { name = "SHA256SUMS.txt", kind = "checksums", size = 256L, sha256 = new string('d', 64) },
                new { name = "mihomo-carbon-source.zip", kind = "core-source", size = 2_000_000L, sha256 = new string('c', 64) }
            }
        });
        byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestJson + "\n");
        byte[] sigBytes = TestManifestSigner.Sign(manifestBytes, primary, "test-primary-2026");
        return (store, manifestBytes, sigBytes);
    }

    private static HttpResponseMessage Page(
        HttpRequestMessage req,
        string assets,
        byte[]? manifestBytes = null,
        byte[]? sigBytes = null) =>
        req.RequestUri!.AbsoluteUri switch
        {
            Releases + "/latest" => new(HttpStatusCode.OK)
                { RequestMessage = new HttpRequestMessage(HttpMethod.Get, Releases + "/tag/v1.1.1") },
            Releases + "/expanded_assets/v1.1.1" => new(HttpStatusCode.OK) { Content = new StringContent(assets) },
            Releases + "/download/v1.1.1/release.json" when manifestBytes is not null =>
                new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifestBytes) },
            Releases + "/download/v1.1.1/release.json.sig" when sigBytes is not null =>
                new(HttpStatusCode.OK) { Content = new ByteArrayContent(sigBytes) },
            _ => throw new Exception($"Unexpected URL: {req.RequestUri!.AbsoluteUri}")
        };

    private const string AssetApi = "https://api.github.com/repos/MisterAnchous/CarbonVPN/releases/assets/";

    private static string ReleaseWithAssetIds() => JsonSerializer.Serialize(new
    {
        tag_name = "v1.1.1",
        assets = new[] { Zip, "release.json", "release.json.sig" }.Select((name, index) => new
        {
            name, id = index + 1,
            browser_download_url = $"{Releases}/download/v1.1.1/{name}"
        })
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Check_ReusesSessionAndFallsBackOnlyForAssetRequests(bool quotaExhausted)
    {
        var (store, manifest, signature) = CreateSignedV111Fixture('a', 'b');
        int connections = 0, lookups = 0, assetCalls = 0;
        using var service = new AppUpdateService(_ =>
        {
            connections++;
            return new Stub(req =>
            {
                string url = req.RequestUri!.AbsoluteUri;
                if (url == AppUpdateService.LatestReleaseApiUrl)
                {
                    lookups++;
                    return new(HttpStatusCode.OK) { Content = new StringContent(ReleaseWithAssetIds()) };
                }
                if (url.StartsWith(AssetApi, StringComparison.Ordinal))
                {
                    assetCalls++;
                    Assert.Equal("application/octet-stream", req.Headers.Accept.Single().MediaType);
                    if (quotaExhausted) return new(HttpStatusCode.TooManyRequests);
                    Assert.True(url == AssetApi + "2" || url == AssetApi + "3");
                    return new(HttpStatusCode.OK) { Content = new ByteArrayContent(url.EndsWith('2') ? manifest : signature) };
                }
                if (quotaExhausted) return Page(req, "", manifest, signature);
                throw new HttpRequestException("github.com unavailable");
            });
        }, store, () => DateTimeOffset.Parse("2026-12-14T12:00:00Z"));

        var info = await service.CheckForUpdatesAsync("1.1.0", "", null);
        Assert.Equal("test-primary-2026", info.VerifiedKeyId);
        Assert.Equal(1, lookups);
        Assert.Equal(1, connections);
        Assert.Equal(quotaExhausted ? 1 : 2, assetCalls);
    }

    private sealed class HangingHandler : HttpMessageHandler
    {
        public int Calls { get; private set; }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Calls++;
            await Task.Delay(Timeout.Infinite, ct);
            throw new InvalidOperationException();
        }
    }

    [Fact]
    public async Task CancelDuringDownload_StopsWithoutFallback()
    {
        var handler = new HangingHandler();
        using var service = new AppUpdateService(_ => handler);
        using var cancel = new CancellationTokenSource();
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var pending = service.DownloadFileWithFallbackAsync($"{Releases}/download/v1.1.1/{Zip}",
                Path.Combine(dir.FullName, Zip), "1.1.0", 10, null, null, cancel.Token);
            cancel.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending.WaitAsync(TimeSpan.FromSeconds(3)));
            Assert.Equal(1, handler.Calls);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task MissedCheckDoesNotClaimSuccessOrHidePackageErrors()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var response = HttpStatusCode.ServiceUnavailable;
            var service = new AppUpdateService(_ => new Stub(_ => new(response)
            {
                Content = new StringContent("""{"tag_name":"v0.0.1"}""")
            }));
            using var updates = new AppUpdateCoordinator(() => false, () => false, () => false,
                () => null, () => new(), dir.FullName, service);
            await updates.CheckForUpdatesAsync();
            var missed = updates.GetSnapshot();
            Assert.True(missed.CheckUnavailable);
            Assert.Null(missed.CheckedAt);
            Assert.Null(missed.Error);

            response = HttpStatusCode.OK;
            await updates.CheckForUpdatesAsync();
            var success = updates.GetSnapshot();
            Assert.Equal("up_to_date", success.Status);
            Assert.False(success.CheckUnavailable);
            Assert.NotNull(success.CheckedAt);

            response = HttpStatusCode.ServiceUnavailable;
            await updates.CheckForUpdatesAsync();
            Assert.Equal(success.CheckedAt, updates.GetSnapshot().CheckedAt);
            updates.MarkUpdateFailed("Invalid signature");
            Assert.False(updates.GetSnapshot().CheckUnavailable);
            Assert.Equal("Invalid signature", updates.GetSnapshot().Error);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task Check_StopsAtSharedDeadlineAndPreservesCallerCancellation()
    {
        var handler = new HangingHandler();
        using var service = new AppUpdateService(_ => handler) { CheckTimeout = TimeSpan.FromMilliseconds(200) };
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.CheckForUpdatesAsync("1.1.0", "", null).WaitAsync(TimeSpan.FromSeconds(3)));
        Assert.Equal(1, handler.Calls);

        using var cancel = new CancellationTokenSource();
        using var second = new AppUpdateService(_ => new HangingHandler());
        var pending = second.CheckForUpdatesAsync("1.1.0", "", null, cancel.Token);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(12345)]
    public async Task Package_UsesVerifiedSessionOnlyWhilePortIsUnchanged(int? newPort)
    {
        var (store, manifest, signature) = CreateSignedV111Fixture('a', 'b');
        int opened = 0;
        using var service = new AppUpdateService(proxy =>
        {
            opened++;
            return new Stub(req =>
            {
                if (req.RequestUri!.AbsoluteUri == AssetApi + "1")
                {
                    Assert.Equal(newPort.HasValue, proxy is not null);
                    return new(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) };
                }
                return req.RequestUri.AbsoluteUri switch
                {
                    AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(ReleaseWithAssetIds()) },
                    AssetApi + "2" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifest) },
                    AssetApi + "3" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(signature) },
                    _ => throw new InvalidOperationException()
                };
            });
        }, store, () => DateTimeOffset.Parse("2026-12-14T12:00:00Z"));

        var info = (await service.CheckForUpdatesAsync("1.1.0", "", null)).Clone();
        string path = Path.GetTempFileName();
        try
        {
            await service.DownloadFileWithFallbackAsync(info.DownloadUrl!, path, "1.1.0", 3, newPort, null, default, info.PackageAssetId);
            // The new route opens just its proxy. No unrequested direct fallback.
            Assert.Equal(newPort.HasValue ? 2 : 1, opened);
            Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
        }
        finally { File.Delete(path); }
    }

    private sealed class SlowStart(byte[] data) : MemoryStream(data)
    {
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default)
        {
            if (Position == 0) await Task.Delay(1550, ct);
            return await base.ReadAsync(buffer, ct);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SlowTransfer_SplitsExactRangesAndResumesOnlyContiguousBytes(bool invalidRange)
    {
        byte[] payload = new byte[9 * 1024 * 1024 + 17];
        new Random(123).NextBytes(payload);
        int parts = 0, resumes = 0;
        long prefix = -1;
        using var service = new AppUpdateService(_ => new Stub(req =>
        {
            var range = req.Headers.Range?.Ranges.Single();
            if (range == null)
            {
                var response = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StreamContent(new SlowStart(payload)) };
                response.Headers.AcceptRanges.Add("bytes");
                return response;
            }

            long start = range.From!.Value;
            long last = range.To ?? payload.Length - 1;
            if (range.To.HasValue)
            {
                Interlocked.Increment(ref parts);
                if (start < payload.Length / 4) prefix = start;
            }
            else
            {
                resumes++;
                Assert.Equal(prefix, start);
            }

            var body = new ByteArrayContent(payload, (int)start, (int)(last - start + 1));
            bool corruptLast = invalidRange && range.To == payload.Length - 1;
            body.Headers.ContentRange = new ContentRangeHeaderValue(corruptLast ? start - 1 : start, last, payload.Length);
            return new(HttpStatusCode.PartialContent) { Content = body };
        }));

        string path = Path.GetTempFileName();
        try
        {
            await service.DownloadFileWithFallbackAsync($"{Releases}/download/v1.1.1/{Zip}", path,
                "1.1.0", payload.Length, null, null, default);
            Assert.Equal(4, parts);
            Assert.Equal(invalidRange ? 1 : 0, resumes);
            Assert.True(payload.AsSpan().SequenceEqual(File.ReadAllBytes(path)));
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData(403, true)]
    [InlineData(429, false)]
    public async Task LimitedApi_FindsExactAssetAndVerifiesDetachedSignature(int status, bool installed)
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            if (installed) File.WriteAllText(Path.Combine(dir.FullName, "unins000.exe"), "");
            var (store, manifestBytes, sigBytes) = CreateSignedV111Fixture('a', 'b');
            int calls = 0;
            var service = new AppUpdateService(
                _ => new Stub(req =>
                {
                    calls++;
                    return req.RequestUri!.AbsoluteUri == AppUpdateService.LatestReleaseApiUrl
                        ? new((HttpStatusCode)status)
                        : Page(req, Asset(Setup, 'a') + Asset(Zip, 'b') + SignedAssetLinks(), manifestBytes, sigBytes);
                }),
                trustStore: store,
                utcNowProvider: () => new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero));
            var info = await service.CheckForUpdatesAsync("1.1.0", dir.FullName, 12345);
            Assert.True(info.UpdateAvailable);
            Assert.Equal(installed ? Setup : Zip, info.AssetName);
            Assert.Equal(new string(installed ? 'a' : 'b', 64), info.ExpectedSha256);
            Assert.Equal("test-primary-2026", info.VerifiedKeyId);
            Assert.Equal(5, calls);
            var same = await service.CheckForUpdatesAsync("1.1.1", dir.FullName, null);
            Assert.False(same.UpdateAvailable);
            Assert.Equal("up_to_date", same.Status);
            Assert.Equal(7, calls);
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RejectsMissingOrAmbiguousDigest(bool duplicate)
    {
        var html = Asset(Setup, 'a') + (duplicate ? Asset(Zip, 'b') + Asset(Zip, 'c') : "") + SignedAssetLinks();
        using var client = new HttpClient(new Stub(req => Page(req, html)));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            AppUpdateService.CheckReleasePageAsync(client, "1.1.0", "portable", default));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [InlineData(null)]
    public async Task TruncatedTransfer_UsesRangeOrRestartsIfIgnored(bool? resume)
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
                if (calls == 2) Assert.Equal("bytes=3-", req.Headers.Range?.ToString());
                else Assert.Null(req.Headers.Range);
                if (resume == null && calls == 2) return new(HttpStatusCode.RequestedRangeNotSatisfiable);
                if (resume != true) return new(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3, 4, 5, 6]) };
                var rest = new ByteArrayContent([4, 5, 6]);
                rest.Headers.ContentRange = new ContentRangeHeaderValue(3, 5, 6);
                return new(HttpStatusCode.PartialContent) { Content = rest };
            }));
            await service.DownloadFileWithFallbackAsync($"{Releases}/download/v1.1.1/{Zip}", path, "1.1.0", 0, null, null, default);
            Assert.Equal(resume == null ? 3 : 2, calls);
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
            // 1. User-writable install dir cannot trigger elevated self-update (no TOCTOU .ps1 in %LOCALAPPDATA%),
            //    even when the release manifest and signature are cryptographically valid.
            string fakeExe = Path.Combine(root, "CarbonVPN.exe");
            File.WriteAllBytes(fakeExe, [0x4D, 0x5A]);
            using ECDsa primary = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa backup = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var trustStore = ReleaseTrustStore.FromKeys(
            [
                new TrustedReleaseKey("test-primary-2026", "primary", primary.ExportSubjectPublicKeyInfoPem()),
                new TrustedReleaseKey("test-backup-2026", "backup", backup.ExportSubjectPublicKeyInfoPem())
            ]);
            string manifestJson = JsonSerializer.Serialize(new
            {
                schemaVersion = 1,
                project = "MisterAnchous/CarbonVPN",
                version = "2.0.0",
                tag = "v2.0.0",
                architecture = "win-x64",
                issuedAtUtc = "2026-12-01T00:00:00Z",
                expiresAtUtc = "2027-06-01T00:00:00Z",
                files = new object[]
                {
                    new { name = "CarbonVPN-Setup-2.0.0-win-x64.exe", kind = "installer", size = 2L * 1024 * 1024, sha256 = new string('a', 64) },
                    new { name = "CarbonVPN-v2.0.0-win-x64.zip", kind = "portable", size = 2L * 1024 * 1024, sha256 = new string('b', 64) },
                    new { name = "SHA256SUMS.txt", kind = "checksums", size = 256L, sha256 = new string('c', 64) },
                    new { name = "mihomo-carbon-source.zip", kind = "core-source", size = 2L * 1024 * 1024, sha256 = new string('d', 64) }
                }
            });
            byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestJson + "\n");
            byte[] sigBytes = TestManifestSigner.Sign(manifestBytes, primary, "test-primary-2026");

            var svc = new AppUpdateService(
                _ => new Stub(_ => new(HttpStatusCode.OK)),
                trustStore: trustStore,
                utcNowProvider: () => new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero));
            var update = new AppUpdateInfo
            {
                CurrentVersion = "1.2.0",
                LatestVersion = "2.0.0",
                UpdateAvailable = true,
                AssetKind = "installer",
                AssetName = "CarbonVPN-Setup-2.0.0-win-x64.exe",
                DownloadUrl = $"{Releases}/download/v2.0.0/CarbonVPN-Setup-2.0.0-win-x64.exe",
                ExpectedSha256 = new string('a', 64),
                TotalBytes = 2 * 1024 * 1024,
                ManifestBytes = manifestBytes,
                SignatureBytes = sigBytes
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

    [Fact]
    public async Task CancelDownloadResetsProgressAndBackgroundNetworkFailureKeepsAvailable()
    {
        var dir = Directory.CreateTempSubdirectory("update-cancel-");
        try
        {
            using var primary = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var backup = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var trustStore = ReleaseTrustStore.FromKeys(
            [
                new TrustedReleaseKey("test-primary-2026", "primary", primary.ExportSubjectPublicKeyInfoPem()),
                new TrustedReleaseKey("test-backup-2026", "backup", backup.ExportSubjectPublicKeyInfoPem())
            ]);
            const string version = "99.0.0";
            const string zipName = $"CarbonVPN-v{version}-win-x64.zip";
            string manifestJson = JsonSerializer.Serialize(new
            {
                schemaVersion = 1,
                project = "MisterAnchous/CarbonVPN",
                version,
                tag = $"v{version}",
                architecture = "win-x64",
                issuedAtUtc = "2026-12-01T00:00:00Z",
                expiresAtUtc = "2027-06-01T00:00:00Z",
                files = new object[]
                {
                    new { name = $"CarbonVPN-Setup-{version}-win-x64.exe", kind = "installer", size = 2L * 1024 * 1024, sha256 = new string('a', 64) },
                    new { name = zipName, kind = "portable", size = 2L * 1024 * 1024, sha256 = new string('b', 64) },
                    new { name = "SHA256SUMS.txt", kind = "checksums", size = 256L, sha256 = new string('c', 64) },
                    new { name = "mihomo-carbon-source.zip", kind = "core-source", size = 2L * 1024 * 1024, sha256 = new string('d', 64) }
                }
            });
            byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestJson + "\n");
            byte[] sigBytes = TestManifestSigner.Sign(manifestBytes, primary, "test-primary-2026");

            bool hangDownload = true;
            var downloadStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var handler = new AsyncStub(async (req, token) =>
            {
                string path = req.RequestUri!.AbsolutePath;
                if (path.EndsWith("/latest", StringComparison.Ordinal))
                {
                    string json = JsonSerializer.Serialize(new
                    {
                        tag_name = $"v{version}",
                        html_url = $"{Releases}/tag/v{version}",
                        assets = new[]
                        {
                            new { name = "release.json", browser_download_url = $"{Releases}/download/v{version}/release.json" },
                            new { name = "release.json.sig", browser_download_url = $"{Releases}/download/v{version}/release.json.sig" },
                            new { name = zipName, browser_download_url = $"{Releases}/download/v{version}/{zipName}" }
                        }
                    });
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json) };
                }
                if (path.EndsWith("/release.json", StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(manifestBytes) };
                if (path.EndsWith("/release.json.sig", StringComparison.Ordinal))
                    return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(sigBytes) };
                downloadStarted.TrySetResult();
                if (hangDownload)
                {
                    await Task.Delay(Timeout.InfiniteTimeSpan, token);
                }
                throw new HttpRequestException("temporary background outage");
            });

            var service = new AppUpdateService(
                _ => handler,
                trustStore: trustStore,
                utcNowProvider: () => new DateTimeOffset(2026, 12, 14, 12, 0, 0, TimeSpan.Zero));
            using var updates = new AppUpdateCoordinator(
                () => false, () => false, () => false, () => 10808, () => new AppStateSnapshot(), dir.FullName, service);

            await updates.CheckForUpdatesAsync();
            Assert.Equal("available", updates.GetSnapshot().Status);

            // Cancel active download -> returns to available with zeroed progress/bytes.
            var dlTask = updates.DownloadAsync(CancellationToken.None, background: false);
            await downloadStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            updates.CancelDownload();
            await dlTask.WaitAsync(TimeSpan.FromSeconds(5));
            var afterCancel = updates.GetSnapshot();
            Assert.Equal("available", afterCancel.Status);
            Assert.Equal(0, afterCancel.DownloadedBytes);
            Assert.Null(afterCancel.DownloadProgress);

            // Background network failure -> keeps Status="available" + CheckUnavailable=true (no scary error state).
            hangDownload = false;
            await updates.DownloadAsync(CancellationToken.None, background: true);
            var afterBgFail = updates.GetSnapshot();
            Assert.Equal("available", afterBgFail.Status);
            Assert.True(afterBgFail.CheckUnavailable);
            Assert.Null(afterBgFail.Error);
        }
        finally { dir.Delete(true); }
    }

    private sealed class AsyncStub(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => respond(request, ct);
    }
}
