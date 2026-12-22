extern alias guard;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;
using G = guard::CarbonVPN.Protection;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class SubscriptionPipelineTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void UnsupportedYamlNodesShowIncompatibilityInsteadOfUnknownSource(bool encoded)
    {
        string source = "proxies:\n  - {name: Future, type: future, server: node.invalid, port: 443}";
        if (encoded) source = Convert.ToBase64String(Encoding.UTF8.GetBytes(source));
        var error = Assert.Throws<InvalidDataException>(() => SubscriptionCatalog.Inspect(source));
        Assert.Equal(CarbonVPN.Core.Localization.AppLocalization.F("sub.allNodesIncompatible", 1), error.Message);
    }

    private const string AuditNode = "vless://11111111-1111-1111-1111-111111111111@node.example:443?";

    [Theory]
    [InlineData("security=reality")]
    [InlineData("security=reality&pbk=NOTBASE64&sid=abc")]
    [InlineData("security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=zzz")]
    [InlineData("security=tls&type=ws&flow=xtls-rprx-vision")]
    [InlineData("type=quic")]
    [InlineData("type=kcp")]
    public void UriNeverSilentlyDropsRequiredTransport(string query)
    {
        var parsed = SubscriptionPipeline.Default.Parse(AuditNode + "security=tls#Valid\n" + AuditNode + query + "#Broken");
        Assert.Equal("Valid", Assert.Single(parsed.Nodes).Name);
        var report = parsed.ToSafeReport();
        Assert.Equal(1, report.SkippedNodes);
        Assert.NotEmpty(report.Issues);
    }

    [Fact]
    public void EncodedCredentialsAndFragmentAreReadOnceAndUnknownPluginsAreRejected()
    {
        const string method = "aes-256-gcm:sample1";
        string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(method));
        Assert.EndsWith("=", encoded);
        string ss = $"ss://{Uri.EscapeDataString(encoded)}@node.example:1234";
        string uri = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(
            """{"add":"server.example","id":"11111111-1111-1111-1111-111111111111","port":443}""")) + "#From%20fragment";
        var parsed = SubscriptionPipeline.Default.Parse(string.Join('\n', uri, ss + "#Good",
            ss + "?plugin=custom-obfs-x%3Bmode%3Dfoo#Wrong", ss + "?plugin=unknown#Unsupported",
            ss + "?plugin=obfs-local%3Bobfs%3Dtls#WithPlugin"));
        Assert.Equal(new[] { "From fragment", "Good", "WithPlugin" }, parsed.Nodes.Select(n => n.Name));
        Assert.Equal("obfs", parsed.Nodes.Last().RawProxy["plugin"]);
        Assert.Equal(2, parsed.ToSafeReport().SkippedNodes);
    }

    [Fact]
    public void YamlMergesAreBoundedAndReportInvalidOrAmbiguousEntries()
    {
        const string document = """
            shared: &base {type: socks5, server: one.example, port: 1080}
            more: &extra {server: two.example, port: 1081}
            proxies:
              - {name: Germany, <<: [*base, *extra], port: 1082}
              - {name: France, server: three.example, <<: *base}
            """;
        var merged = SubscriptionPipeline.Default.Parse(document);
        Assert.Equal(2, merged.Nodes.Count);
        Assert.Equal("one.example", merged.Nodes[0].Server);
        Assert.Equal(1082, merged.Nodes[0].Port);
        Assert.Equal("three.example", merged.Nodes[1].Server);
        Assert.Equal(1080, merged.Nodes[1].Port);
        var ambiguous = SubscriptionPipeline.Default.Parse(document.Replace("name: Germany", "name: A, name: B"));
        Assert.Empty(ambiguous.Nodes);
        Assert.NotEmpty(ambiguous.ToSafeReport().Issues);

        var limited = SubscriptionPipeline.Default.Parse(document, new(MaxYamlNodeBudget: 12));
        Assert.Empty(limited.Nodes);
        Assert.NotEmpty(limited.ToSafeReport().Issues);
        var rejected = SubscriptionPipeline.Default.Parse("""
            proxies:
              - {name: "bad\0name", type: socks5, server: a.example, port: 1080}
              - {name: "💎 VIP Frankfurt", type: socks5, server: b.example, port: 1080}
            """);
        Assert.Equal(2, rejected.Nodes.Count + rejected.ToSafeReport().SkippedNodes);
        Assert.DoesNotContain(rejected.Nodes, n => n.Name.Contains('\0'));
    }

    [Fact]
    public void DecodedLengthIncludesOnlyPayloadAndLeadingCommentsDoNotHideJson()
    {
        foreach (int length in new[] { 10, 11, 12 })
        {
            string body = new('a', length);
            string encoded = Convert.ToBase64String(Encoding.UTF8.GetBytes(body));
            Assert.True(FormatDetector.TryDecodeBase64Text(encoded, length, out var decoded));
            Assert.Equal(body, decoded);
            Assert.Throws<SubscriptionSizeLimitException>(() => FormatDetector.TryDecodeBase64Text(encoded, length - 1, out _));
        }
        const string config = """
            // comment
            /* comment */
            {"outbounds":[{"type":"socks","tag":"Local","server":"node.example","server_port":1080}]}
            """;
        Assert.Single(SubscriptionPipeline.Default.Parse(config).Nodes);
        Assert.Single(SubscriptionPipeline.Default.Parse(Convert.ToBase64String(Encoding.UTF8.GetBytes(config))).Nodes);
    }

    [Fact]
    public void JsonCapabilityRejectionCountsAsOneSkippedNodeAndOneIssue()
    {
        var result = SubscriptionPipeline.Default.Parse("""
            {"outbounds":[
              {"type":"vless","tag":"bad","uuid":"11111111-1111-1111-1111-111111111111","server":"bad.example","server_port":443,
               "transport":{"type":"grpc","service_name":"grpc"},"multiplex":{"enabled":true,"protocol":"smux"}},
              {"type":"vless","tag":"ok","uuid":"11111111-1111-1111-1111-111111111111","server":"good.example","server_port":443}
            ]}
            """);
        Assert.Equal("good.example", Assert.Single(result.Nodes).Server);
        var report = result.ToSafeReport();
        Assert.Equal(1, report.IncompatibleNodes);
        Assert.Equal(1, report.SkippedNodes);
        Assert.Single(report.Issues);
    }

    [Theory]
    [InlineData("gzip", "Subscription disabled", SubscriptionIssue.SUBSCRIPTION_INACTIVE)]
    [InlineData("br", "Device limit reached", SubscriptionIssue.DEVICE_LIMIT)]
    [InlineData("deflate", "HWID required", SubscriptionIssue.HWID_CONSENT_REQUIRED)]
    [InlineData("identity", "Subscription expired", SubscriptionIssue.SUBSCRIPTION_INACTIVE)]
    public async Task DenialsCanFollowLongDiagnosticsInCompressedResponses(string encoding, string message, SubscriptionIssue expected)
    {
        byte[] raw = JsonSerializer.SerializeToUtf8Bytes(new { diagnostic = new string('x', 5000), message });
        using var buffer = new MemoryStream();
        using (Stream encoder = encoding switch
        {
            "gzip" => new GZipStream(buffer, CompressionMode.Compress, true),
            "br" => new BrotliStream(buffer, CompressionMode.Compress, true),
            "deflate" => new DeflateStream(buffer, CompressionMode.Compress, true),
            _ => buffer
        }) encoder.Write(raw);
        using var panel = new LocalHttpServer((_, _) =>
            (403, "Denied", new() { ["Content-Encoding"] = encoding }, buffer.ToArray()));
        var error = await Assert.ThrowsAnyAsync<SubscriptionAccessException>(() =>
            new SubscriptionFetcher().FetchAsync(panel.Origin, null, null, null, default));
        Assert.Equal(expected, error.Issue);
    }

    [Theory]
    [InlineData("")]
    [InlineData("<html>sign in</html>")]
    [InlineData("<html>Open in Clash Verge</html>")]
    public async Task CaptivePortalCannotCauseRepeatedDeviceIdentityRequests(string body)
    {
        int requests = 0, ids = 0;
        using var panel = new LocalHttpServer((_, headers) =>
        {
            Interlocked.Increment(ref requests);
            if (headers.ContainsKey("x-hwid")) Interlocked.Increment(ref ids);
            return (200, "OK", [], Encoding.UTF8.GetBytes(body));
        });
        var headers = new Dictionary<string, string> { ["x-hwid"] = "synthetic" };
        var err = await Assert.ThrowsAsync<SubscriptionAccessException>(() =>
            new SubscriptionFetcher().FetchAsync(panel.Origin, null, headers, null, default));
        Assert.Equal(SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR, err.Issue);
        Assert.Equal(1, requests);
        Assert.Equal(1, ids);
    }

    [Fact]
    public async Task RateLimitRetainsTheServersRequestedDelayForTheScheduler()
    {
        using var panel = new LocalHttpServer((_, _) => (429, "Too Many Requests", new() { ["Retry-After"] = "120" }, []));
        var start = DateTimeOffset.UtcNow;
        var error = await Assert.ThrowsAsync<SubscriptionAccessException>(() =>
            new SubscriptionFetcher().FetchAsync(panel.Origin, null, null, null, default));
        Assert.Equal(SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT, error.Issue);
        Assert.InRange(error.RetryAfter!.Value, start.AddMinutes(2), DateTimeOffset.UtcNow.AddMinutes(2));
    }

    [Fact]
    public async Task CrossOriginDeviceRefusalCannotReplacePaymentOrSupportLinks()
    {
        using var pay = new LocalHttpServer((_, _) => (403, "Denied", new()
        {
            ["Profile-Web-Page-Url"] = "https://payment.example.invalid/",
            ["Support-Url"] = "https://support.example.invalid/",
            ["x-device-limit-exceeded"] = "true"
        }, []));
        using var feed = new LocalHttpServer((_, _) => (302, "Found", new() { ["Location"] = pay.Origin }, []));
        var error = await Assert.ThrowsAsync<SubscriptionDeviceLimitException>(() =>
            new SubscriptionFetcher().FetchAsync(feed.Origin, null, null, null, default));
        Assert.True(error.PartialMeta.DeviceLimitReached);
        Assert.Null(error.PartialMeta.ProviderWebPageUrl);
        Assert.Null(error.PartialMeta.SupportUrl);
    }

    [Fact]
    public void MetadataUsesOnlyNonnegativeCountersAndMergesUserInfo()
    {
        var meta = new SubscriptionMeta();
        SubscriptionMetadataExtractor.ApplyResponseHeaders([
            new("Subscription-Userinfo", ["upload=-50; download=123; total=-100"]),
            new("subscription-userinfo", ["expire=1790000000000"])], meta);
        Assert.Equal(0, meta.UploadBytes);
        Assert.Equal(123, meta.DownloadBytes);
        Assert.Equal(0, meta.TotalBytes);
        Assert.Equal(1790000000, meta.ExpireUnix);
        SubscriptionMetadataExtractor.ParseUserInfoHeader($"upload={long.MaxValue};download=10", meta);
        Assert.True(checked(meta.UploadBytes + meta.DownloadBytes) >= 0);
    }

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_s11_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch { }
    }

    [Fact]
    public async Task DownloadAsync_ParsesYamlOnce_AndPreservesAllMetadataFromBase64Yaml()
    {
        const string yaml = """
            profile-title: "base64:QmFzZTY0IFByb3ZpZGVy"
            announce: "Base64 notice"
            profile-web-page-url: "https://billing.example.org/renew"
            support-url: "https://t.me/base64_support"
            device-limit: 4
            active-devices: 2
            profile-update-interval: 6
            proxies:
              - name: "🇩🇪 Germany Base64"
                type: vless
                server: 198.51.100.10
                port: 443
                uuid: "11111111-1111-1111-1111-111111111111"
                tls: true
                servername: de.example.org
            """;

        byte[] encodedBody = Encoding.UTF8.GetBytes(Convert.ToBase64String(Encoding.UTF8.GetBytes(yaml)));
        using LocalHttpServer server = new((_, _) => (200, "OK", [], encodedBody));

        long parsesBefore = ClashYamlSubscriptionParser.TotalYamlParses;
        var (_, result) = await SubscriptionService.DownloadAsync(
            $"http://127.0.0.1:{server.Port}/sub",
            localProxyPort: null,
            existingMeta: null,
            ct: CancellationToken.None,
            sendDeviceIdentity: false);
        long parsesAfter = ClashYamlSubscriptionParser.TotalYamlParses;

        // Single YAML parse pass — no double parsing!
        Assert.Equal(1, parsesAfter - parsesBefore);
        Assert.Single(result.Nodes);
        Assert.Equal("Base64 Provider", result.Meta.Title);
        Assert.Equal("Base64 notice", result.Meta.AnnounceText);
        Assert.Equal("https://billing.example.org/renew", result.Meta.ProviderWebPageUrl);
        Assert.Equal("https://t.me/base64_support", result.Meta.SupportUrl);
        Assert.Equal(4, result.Meta.DeviceLimit);
        Assert.Equal(2, result.Meta.ActiveDevices);
        Assert.Equal(6, result.Meta.SuggestedUpdateIntervalHours);
        Assert.NotNull(result.Meta.ImportReport);
        Assert.Equal("base64-yaml", result.Meta.ImportReport!.Format);
        Assert.Equal(1, result.Meta.ImportReport.ImportedNodes);
        Assert.Equal(0, result.Meta.ImportReport.SkippedNodes);
    }

    [Fact]
    public async Task Pipeline_BrokenNodesDoNotDestroyValidNodes_AndValidationReportHasZeroSecrets()
    {
        const string mixedYaml = """
            proxies:
              - "not-a-mapping-entry"
              - name: "🇩🇪 Valid Node"
                type: vless
                server: 198.51.100.11
                port: 443
                uuid: "11111111-1111-1111-1111-111111111111"
                tls: true
                servername: valid.example.org
                x-tier-badge: "premium-tier"
              - name: "🇩🇪 Valid Node"
                type: vless
                server: 198.51.100.12
                port: 443
                uuid: "11111111-1111-1111-1111-111111111112"
              - name: "Unsupported Proto"
                type: future-proto-v9
                server: 198.51.100.13
                port: 443
                password: "super-secret-password-99999"
              - name: "Sensitive Key Rejected"
                type: trojan
                server: 198.51.100.14
                port: 443
                password: "another-secret-password-88888"
                custom-cert-path: "/etc/secret/key.pem"
              - name: "Broken Port"
                type: trojan
                server: 198.51.100.15
                port: 99999
                password: "broken-port-secret-77777"
            """;

        NormalizedSubscription yamlNorm = SubscriptionPipeline.Default.Parse(mixedYaml);
        Assert.Single(yamlNorm.Nodes);
        Assert.Equal("🇩🇪 Valid Node", yamlNorm.Nodes[0].Name);

        SubscriptionImportReport yamlReport = yamlNorm.ToSafeReport();
        Assert.Equal("clash-yaml", yamlReport.Format);
        Assert.Equal(1, yamlReport.ImportedNodes);
        Assert.Equal(1, yamlReport.UnsupportedNodes);
        Assert.Equal(1, yamlReport.DuplicateNodes);
        Assert.Equal(3, yamlReport.InvalidNodes); // non-mapping + schema-rejected + invalid port
        Assert.Equal(5, yamlReport.SkippedNodes);
        Assert.Equal(1, yamlReport.SkippedParameters); // x-provider-badge
        Assert.Contains(yamlReport.Issues, i => i.Code == "unsupported_protocol" && i.Detail == "future-proto-v9");

        string serializedYamlReport = JsonSerializer.Serialize(yamlReport);
        Assert.DoesNotContain("super-secret-password", serializedYamlReport, StringComparison.Ordinal);
        Assert.DoesNotContain("another-secret-password", serializedYamlReport, StringComparison.Ordinal);
        Assert.DoesNotContain("broken-port-secret", serializedYamlReport, StringComparison.Ordinal);
        Assert.DoesNotContain("/etc/secret/key.pem", serializedYamlReport, StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100.", serializedYamlReport, StringComparison.Ordinal);

        // Same resilience for URI lists: malformed URI + unsupported scheme do not break valid sibling URIs.
        const string mixedUris = """
            # Provider comment
            vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=tls&sni=a.example.org#DE%20Good
            vless://broken-secret-token-12345@198.51.100.21:notaport#Broken
            juicity://secret-juicity-key-55555@198.51.100.22:443#UnsupportedScheme
            trojan://trojan-pass@198.51.100.23:443?sni=b.example.org#NL%20Good
            """;

        NormalizedSubscription uriNorm = SubscriptionPipeline.Default.Parse(mixedUris);
        Assert.Equal(2, uriNorm.Nodes.Count);
        SubscriptionImportReport uriReport = uriNorm.ToSafeReport();
        Assert.Equal("uri-list", uriReport.Format);
        Assert.Equal(2, uriReport.ImportedNodes);
        Assert.Equal(1, uriReport.UnsupportedNodes);
        Assert.Equal(1, uriReport.InvalidNodes);
        Assert.Equal(2, uriReport.SkippedNodes);
        string serializedUriReport = JsonSerializer.Serialize(uriReport);
        Assert.DoesNotContain("broken-secret-token", serializedUriReport, StringComparison.Ordinal);
        Assert.DoesNotContain("secret-juicity-key", serializedUriReport, StringComparison.Ordinal);
        Assert.DoesNotContain("198.51.100.", serializedUriReport, StringComparison.Ordinal);

        // Surviving nodes pass real mihomo -t validation.
        string dir = CreateTempDir("valid-nodes");
        try
        {
            AppConfig cfg = new() { ApiSecret = Guid.NewGuid().ToString("N") };
            GeneratedMihomoConfig gen = MihomoConfigGenerator.Generate(cfg, uriNorm.Nodes, enableTun: false);
            Assert.True(CoreYamlValidator.Validate(gen.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? err), err);
            Assert.True(G.CoreYamlValidator.Validate(gen.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? gErr), gErr);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), gen.Yaml, dir);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task Pipeline_MissingIntermediateChainHop_NeverFallsBackToDirect_AndReportsBrokenChains()
    {
        const string yaml = """
            proxies:
              - name: "Standalone DE"
                type: vless
                server: 198.51.100.30
                port: 443
                uuid: "11111111-1111-1111-1111-111111111111"
                tls: true
              - name: "Broken Intermediate"
                type: vless
                server: 198.51.100.31
                port: 0
                uuid: "11111111-1111-1111-1111-111111111112"
              - name: "Chained Via Broken"
                type: vless
                server: 198.51.100.32
                port: 443
                uuid: "11111111-1111-1111-1111-111111111113"
                tls: true
                dialer-proxy: "Broken Intermediate"
              - name: "Chained Via Missing Group"
                type: vless
                server: 198.51.100.33
                port: 443
                uuid: "11111111-1111-1111-1111-111111111114"
                tls: true
                dialer-proxy: "HopGroup"
            proxy-groups:
              - name: "HopGroup"
                type: select
                proxies:
                  - "Broken Intermediate"
                  - "DIRECT"
            """;

        NormalizedSubscription norm = SubscriptionPipeline.Default.Parse(yaml);
        ServerNode surviving = Assert.Single(norm.Nodes);
        Assert.Equal("Standalone DE", surviving.Name);

        SubscriptionImportReport report = norm.ToSafeReport();
        Assert.Equal(2, report.BrokenChains);
        Assert.Equal(1, report.InvalidNodes);
        Assert.Contains(report.Issues, i => i.Code == "broken_chain" && i.Count == 2);

        // Verify neither broken chained node appears in generated Mihomo YAML (never stripped to direct).
        string dir = CreateTempDir("chain-safe");
        try
        {
            AppConfig cfg = new() { ApiSecret = Guid.NewGuid().ToString("N") };
            GeneratedMihomoConfig gen = MihomoConfigGenerator.Generate(cfg, norm.Nodes, enableTun: false);
            Assert.DoesNotContain("Chained Via Broken", gen.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("Chained Via Missing Group", gen.Yaml, StringComparison.Ordinal);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), gen.Yaml, dir);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task FetcherAndPipeline_EnforceDownloadDecompressionBase64DepthAndNodeLimits()
    {
        // 1. Download wire size limit
        byte[] oversizedWire = Encoding.UTF8.GetBytes(new string('A', 4096));
        using (LocalHttpServer wireServer = new((_, _) => (200, "OK", [], oversizedWire)))
        {
            SubscriptionFetcher fetcher = new(limits: new SubscriptionImportLimits(MaxDownloadBytes: 1024));
            var ex = await Assert.ThrowsAsync<SubscriptionSizeLimitException>(() =>
                fetcher.FetchAsync($"http://127.0.0.1:{wireServer.Port}/sub", null, null, null, CancellationToken.None));
            Assert.Equal("download", ex.LimitKind);
        }

        // 2. Decompression bomb limit (small gzip payload expanding far beyond MaxDecompressedBytes)
        byte[] hugePlain = Encoding.UTF8.GetBytes(new string('B', 256 * 1024));
        byte[] smallGzip;
        using (MemoryStream ms = new())
        {
            using (GZipStream gz = new(ms, CompressionLevel.Optimal, leaveOpen: true))
            {
                gz.Write(hugePlain);
            }
            smallGzip = ms.ToArray();
        }
        Assert.True(smallGzip.Length < 4096); // Tiny on the wire!

        using (LocalHttpServer bombServer = new((_, _) =>
            (200, "OK", new Dictionary<string, string> { ["Content-Encoding"] = "gzip" }, smallGzip)))
        {
            SubscriptionFetcher fetcher = new(limits: new SubscriptionImportLimits(
                MaxDownloadBytes: 1024 * 1024,
                MaxDecompressedBytes: 16 * 1024));
            var ex = await Assert.ThrowsAsync<SubscriptionSizeLimitException>(() =>
                fetcher.FetchAsync($"http://127.0.0.1:{bombServer.Port}/sub", null, null, null, CancellationToken.None));
            Assert.Equal("decompressed", ex.LimitKind);
        }

        // 3. Base64 decoded size limit
        string largeBase64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(new string('C', 32 * 1024)));
        var b64Ex = Assert.Throws<SubscriptionSizeLimitException>(() =>
            SubscriptionPipeline.Default.Parse(largeBase64, new SubscriptionImportLimits(
                MaxDecompressedBytes: 1024 * 1024,
                MaxBase64DecodedBytes: 8 * 1024)));
        Assert.Equal("base64", b64Ex.LimitKind);

        // 4. Deeply nested YAML bomb rejected without StackOverflow, AND single deep proxy isolated
        string yamlBomb = "proxies: " + new string('[', 120) + "1" + new string(']', 120);
        NormalizedSubscription bombResult = SubscriptionPipeline.Default.Parse(yamlBomb);
        Assert.Empty(bombResult.Nodes);

        string deepField = string.Concat(Enumerable.Repeat("a: { ", 36)) + "x: 1" + string.Concat(Enumerable.Repeat(" }", 36));
        string singleDeepProxyYaml = $$"""
            proxies:
              - name: "Deep Proxy"
                type: vless
                server: 198.51.100.40
                port: 443
                uuid: "11111111-1111-1111-1111-111111111111"
                extra: { {{deepField}} }
              - name: "Healthy Sibling"
                type: vless
                server: 198.51.100.41
                port: 443
                uuid: "11111111-1111-1111-1111-111111111112"
                tls: true
            """;
        NormalizedSubscription isolatedDepth = SubscriptionPipeline.Default.Parse(singleDeepProxyYaml);
        Assert.Single(isolatedDepth.Nodes);
        Assert.Equal("Healthy Sibling", isolatedDepth.Nodes[0].Name);
        Assert.Equal(1, isolatedDepth.ToSafeReport().InvalidNodes);

        // 5. Node count cap (MaxNodeCount)
        StringBuilder manyNodes = new("proxies:\n");
        for (int i = 0; i < 25; i++)
        {
            manyNodes.AppendLine($"  - {{ name: \"Node {i}\", type: vless, server: 198.51.100.{(i % 200) + 1}, port: 443, uuid: \"11111111-1111-1111-1111-{i:000000000000}\" }}");
        }
        NormalizedSubscription capped = SubscriptionPipeline.Default.Parse(
            manyNodes.ToString(),
            new SubscriptionImportLimits(MaxNodeCount: 10));
        Assert.Equal(10, capped.Nodes.Count);
        Assert.Equal(15, capped.ToSafeReport().TruncatedNodes);

        // 6. Deeply nested JSON inside vmess:// skipped safely without losing valid URI siblings
        string deepJson = new string('[', 48) + "1" + new string(']', 48);
        string vmessBomb = "vmess://" + Convert.ToBase64String(Encoding.UTF8.GetBytes(deepJson));
        string uriWithDeepVmess = vmessBomb + "\n" +
            "vless://22222222-2222-2222-2222-222222222222@198.51.100.45:443?security=tls&sni=ok.example.org#Survivor";
        NormalizedSubscription vmessIsolated = SubscriptionPipeline.Default.Parse(uriWithDeepVmess);
        Assert.Single(vmessIsolated.Nodes);
        Assert.Equal("Survivor", vmessIsolated.Nodes[0].Name);
        Assert.Equal(1, vmessIsolated.ToSafeReport().InvalidNodes);
    }

    [Fact]
    public async Task Fetcher_ManualRedirects_StripsIdentityHeadersCrossOrigin_AndBlocksUnsafeTargets()
    {
        const string validBody = "vless://22222222-2222-2222-2222-222222222222@198.51.100.50:443?security=tls&sni=redir.example.org#DE%20Redir";
        byte[] bodyBytes = Encoding.UTF8.GetBytes(validBody);

        Dictionary<string, string>? originAHeaders = null;
        Dictionary<string, string>? originBHeaders = null;
        Dictionary<string, string>? bounceFinalHeaders = null;

        int portB = 0;
        using LocalHttpServer serverB = new((path, headers) =>
        {
            if (path == "/target")
            {
                originBHeaders = new(headers, StringComparer.OrdinalIgnoreCase);
                return (200, "OK", [], bodyBytes);
            }

            if (path.StartsWith("/bounce-back?port=", StringComparison.Ordinal))
            {
                int returnPort = int.Parse(path["/bounce-back?port=".Length..]);
                return (302, "Found", new Dictionary<string, string> { ["Location"] = $"http://127.0.0.1:{returnPort}/after-bounce" }, []);
            }

            return (404, "Not Found", [], []);
        });
        portB = serverB.Port;

        int portA = 0;
        using LocalHttpServer serverA = new((path, headers) =>
        {
            return path switch
            {
                "/same-origin" => (302, "Found", new Dictionary<string, string> { ["Location"] = "/final-same" }, []),
                "/final-same" => CaptureAndOk(headers, h => originAHeaders = h),
                "/cross-origin" => (302, "Found", new Dictionary<string, string> { ["Location"] = $"http://127.0.0.1:{portB}/target" }, []),
                "/bounce-start" => (302, "Found", new Dictionary<string, string> { ["Location"] = $"http://127.0.0.1:{portB}/bounce-back?port={portA}" }, []),
                "/after-bounce" => CaptureAndOk(headers, h => bounceFinalHeaders = h),
                "/loop" => (302, "Found", new Dictionary<string, string> { ["Location"] = "/loop" }, []),
                "/bad-scheme" => (302, "Found", new Dictionary<string, string> { ["Location"] = "file:///C:/Windows/win.ini" }, []),
                "/userinfo" => (302, "Found", new Dictionary<string, string> { ["Location"] = $"http://user:pass@127.0.0.1:{portB}/target" }, []),
                _ => (404, "Not Found", [], [])
            };

            (int, string, Dictionary<string, string>, byte[]) CaptureAndOk(
                Dictionary<string, string> h,
                Action<Dictionary<string, string>> save)
            {
                save(new(h, StringComparer.OrdinalIgnoreCase));
                return (200, "OK", [], bodyBytes);
            }
        });
        portA = serverA.Port;

        Dictionary<string, string> idHeaders = new(StringComparer.OrdinalIgnoreCase)
        {
            ["x-hwid"] = "test-hwid-123456",
            ["x-device-os"] = "Windows",
            ["x-ver-os"] = "24H2",
            ["x-device-model"] = "TestPC"
        };

        SubscriptionFetcher fetcher = new();

        // A. Same-origin redirect keeps identity headers
        SubscriptionFetchResult sameRes = await fetcher.FetchAsync(
            $"http://127.0.0.1:{portA}/same-origin", null, idHeaders, null, CancellationToken.None);
        Assert.False(sameRes.RedirectedCrossOrigin);
        Assert.NotNull(originAHeaders);
        Assert.Equal("test-hwid-123456", originAHeaders!["x-hwid"]);
        Assert.Equal("Windows", originAHeaders["x-device-os"]);

        // B. Cross-origin redirect strips ALL identity headers while keeping User-Agent
        SubscriptionFetchResult crossRes = await fetcher.FetchAsync(
            $"http://127.0.0.1:{portA}/cross-origin", null, idHeaders, null, CancellationToken.None);
        Assert.True(crossRes.RedirectedCrossOrigin);
        Assert.NotNull(originBHeaders);
        Assert.False(originBHeaders!.ContainsKey("x-hwid"));
        Assert.False(originBHeaders.ContainsKey("x-device-os"));
        Assert.False(originBHeaders.ContainsKey("x-ver-os"));
        Assert.False(originBHeaders.ContainsKey("x-device-model"));
        Assert.True(originBHeaders.ContainsKey("User-Agent"));

        // C. Bounce redirect (origin A -> origin B -> origin A) does NOT re-attach identity headers
        SubscriptionFetchResult bounceRes = await fetcher.FetchAsync(
            $"http://127.0.0.1:{portA}/bounce-start", null, idHeaders, null, CancellationToken.None);
        Assert.True(bounceRes.RedirectedCrossOrigin);
        Assert.NotNull(bounceFinalHeaders);
        Assert.False(bounceFinalHeaders!.ContainsKey("x-hwid"));

        // D. Redirect loop & unsafe targets rejected
        await Assert.ThrowsAsync<SubscriptionRedirectException>(() =>
            fetcher.FetchAsync($"http://127.0.0.1:{portA}/loop", null, idHeaders, null, CancellationToken.None));
        await Assert.ThrowsAsync<SubscriptionRedirectException>(() =>
            fetcher.FetchAsync($"http://127.0.0.1:{portA}/bad-scheme", null, idHeaders, null, CancellationToken.None));
        await Assert.ThrowsAsync<SubscriptionRedirectException>(() =>
            fetcher.FetchAsync($"http://127.0.0.1:{portA}/userinfo", null, idHeaders, null, CancellationToken.None));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Fetcher_StalledProxyNeverFallsBackToTheSystemRoute(bool stallBody)
    {
        using var stalled = new TcpListener(IPAddress.Loopback, 0);
        stalled.Start();
        int port = ((IPEndPoint)stalled.LocalEndpoint).Port;
        int lookups = 0;
        var fetch = new SubscriptionFetcher(
            resolveAddressesAsync: (_, _) =>
            {
                Interlocked.Increment(ref lookups);
                return Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
            }, requestTimeout: TimeSpan.FromSeconds(1));
        using var watchdog = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var pending = fetch.FetchAsync("http://source.invalid/sub", port, null, null, watchdog.Token);
        using var socket = await stalled.AcceptTcpClientAsync(watchdog.Token);
        if (stallBody)
            await socket.GetStream().WriteAsync(Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n["), watchdog.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending);
        Assert.False(watchdog.IsCancellationRequested);
        Assert.Equal(0, lookups);
    }

    [Fact]
    public async Task Fetcher_UsesOnlyTheActiveProxyIncludingRedirectsAndRefusals()
    {
        int served = 0, lookups = 0;
        using var proxy = new LocalHttpServer((_, _) => Interlocked.Increment(ref served) switch
        {
            1 => (200, "OK", [], Encoding.UTF8.GetBytes("vless://22222222-2222-2222-2222-222222222222@198.51.100.60:443?security=tls#Test")),
            2 => (302, "Found", new() { ["Location"] = "http://127.0.0.1:99/blocked" }, []),
            _ => (403, "Denied", [], [])
        });
        var fetch = new SubscriptionFetcher(resolveAddressesAsync: (_, _) =>
        {
            Interlocked.Increment(ref lookups);
            return Task.FromResult<IPAddress[]>([IPAddress.Loopback]);
        });
        Task<SubscriptionFetchResult> Get() => fetch.FetchAsync("http://source.invalid/sub", proxy.Port, null, null, default);
        Assert.Single((await Get()).Normalized.Nodes);
        await Assert.ThrowsAsync<SubscriptionRedirectException>(Get);
        await Assert.ThrowsAnyAsync<SubscriptionAccessException>(Get);
        Assert.Equal(3, served);
        Assert.Equal(0, lookups);
    }

    [Theory]
    [InlineData("127.0.0.2")]
    [InlineData("::1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("0.0.0.0")]
    [InlineData("::")]
    [InlineData("169.254.1.1")]
    [InlineData("fe80::1")]
    [InlineData("224.0.0.1")]
    [InlineData("ff02::1")]
    public async Task ExternalPanelCannotRebindToALocalAddress(string ip)
    {
        int attempts = 0;
        var fetch = new SubscriptionFetcher(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>([IPAddress.Parse(ip)]),
            connectAsync: (_, _, _, _) => { attempts++; throw new IOException(); });
        await Assert.ThrowsAsync<SocketException>(() => fetch.ConnectWithFallbackAsync("source.invalid", 443, default));
        Assert.Equal(0, attempts);
    }

    [Fact]
    public async Task Fetcher_MultiIpAndIpv6Fallback_RecoversWhenFirstAddressFails()
    {
        const string validBody = "vless://22222222-2222-2222-2222-222222222222@198.51.100.60:443?security=tls&sni=multi.example.org#DE%20MultiIP";
        byte[] bodyBytes = Encoding.UTF8.GetBytes(validBody);

        // 1. Multi-IPv4 fallback: first IP refuses/fails, second IP (127.0.0.1) serves the subscription
        using LocalHttpServer ipv4Server = new((_, _) => (200, "OK", [], bodyBytes), IPAddress.Loopback);
        List<IPAddress> attemptedIpv4 = [];
        SubscriptionFetcher ipv4Fetcher = new(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>(
                [IPAddress.Parse("127.0.0.99"), IPAddress.Loopback]),
            perAddressConnectTimeout: TimeSpan.FromSeconds(1),
            onConnectAttempt: addr => attemptedIpv4.Add(addr));

        SubscriptionFetchResult ipv4Res = await ipv4Fetcher.FetchAsync(
            $"http://localhost:{ipv4Server.Port}/sub",
            localProxyPort: null,
            identityHeaders: null,
            regionalDnsPreset: null,
            ct: CancellationToken.None);
        Assert.Single(ipv4Res.Normalized.Nodes);
        Assert.Equal([IPAddress.Parse("127.0.0.99"), IPAddress.Loopback], attemptedIpv4);

        // 2. Unreachable IPv6 listed alongside reachable IPv4 -> never breaks IPv4 delivery
        List<IPAddress> attemptedDual = [];
        SubscriptionFetcher dualFetcher = new(
            resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>(
                [IPAddress.IPv6Loopback, IPAddress.Parse("127.0.0.99"), IPAddress.Loopback]),
            perAddressConnectTimeout: TimeSpan.FromSeconds(1),
            onConnectAttempt: addr => attemptedDual.Add(addr));

        SubscriptionFetchResult dualRes = await dualFetcher.FetchAsync(
            $"http://localhost:{ipv4Server.Port}/sub",
            localProxyPort: null,
            identityHeaders: null,
            regionalDnsPreset: null,
            ct: CancellationToken.None);
        Assert.Single(dualRes.Normalized.Nodes);
        Assert.Contains(IPAddress.Loopback, attemptedDual);

        // 3. IPv4 failure -> IPv6 ([::1]) fallback attempt (and full HTTP fetch if host firewall allows ::1)
        if (Socket.OSSupportsIPv6)
        {
            using LocalHttpServer ipv6Server = new((_, _) => (200, "OK", [], bodyBytes), IPAddress.IPv6Loopback);
            bool hostAllowsIpv6Loopback = await CanConnectIpv6LoopbackAsync(ipv6Server.Port);
            List<IPAddress> attemptedIpv6 = [];
            SubscriptionFetcher ipv6Fetcher = new(
                resolveAddressesAsync: (_, _) => Task.FromResult<IPAddress[]>(
                    [IPAddress.Loopback, IPAddress.IPv6Loopback]),
                perAddressConnectTimeout: TimeSpan.FromSeconds(1),
                onConnectAttempt: addr => attemptedIpv6.Add(addr));

            if (hostAllowsIpv6Loopback)
            {
                SubscriptionFetchResult ipv6Res = await ipv6Fetcher.FetchAsync(
                    $"http://localhost:{ipv6Server.Port}/sub",
                    localProxyPort: null,
                    identityHeaders: null,
                    regionalDnsPreset: null,
                    ct: CancellationToken.None);
                Assert.Single(ipv6Res.Normalized.Nodes);
                Assert.Equal("DE MultiIP", ipv6Res.Normalized.Nodes[0].Name);
            }
            else
            {
                await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    ipv6Fetcher.FetchAsync(
                        $"http://localhost:{ipv6Server.Port}/sub",
                        localProxyPort: null,
                        identityHeaders: null,
                        regionalDnsPreset: null,
                        ct: CancellationToken.None));
            }

            Assert.Contains(IPAddress.Loopback, attemptedIpv6);
            Assert.Contains(IPAddress.IPv6Loopback, attemptedIpv6);
        }
    }

    private static async Task<bool> CanConnectIpv6LoopbackAsync(int port)
    {
        try
        {
            using Socket probe = new(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            await probe.ConnectAsync(IPAddress.IPv6Loopback, port);
            return true;
        }
        catch
        {
            return false;
        }
    }

    [Fact]
    public async Task VpnController_RefreshErrorPreservesWorkingProfile_AndSuccessfulRefreshPreservesIdsAndBindings()
    {
        const string initialYaml = """
            profile-title: "StableNet"
            proxies:
              - name: "🇩🇪 Frankfurt Primary"
                type: vless
                server: 198.51.100.70
                port: 443
                uuid: "11111111-1111-1111-1111-111111111111"
                tls: true
              - name: "🇳🇱 Amsterdam Backup"
                type: trojan
                server: 198.51.100.71
                port: 443
                password: "pass-backup"
            """;

        const string updatedYaml = """
            profile-title: "StableNet"
            proxies:
              - name: "🇩🇪 Frankfurt Primary"
                type: vless
                server: 198.51.100.70
                port: 443
                uuid: "11111111-1111-1111-1111-111111111111"
                tls: true
              - name: "🇫🇮 Helsinki New"
                type: trojan
                server: 198.51.100.72
                port: 443
                password: "pass-new"
              - name: "Broken Chain Node"
                type: vless
                server: 198.51.100.73
                port: 443
                uuid: "11111111-1111-1111-1111-111111111114"
                tls: true
                dialer-proxy: "DeletedHop"
            """;

        string mode = "initial";
        using LocalHttpServer server = new((_, _) => mode switch
        {
            "initial" => (200, "OK", [], Encoding.UTF8.GetBytes(initialYaml)),
            "error" => (502, "Bad Gateway", [], Encoding.UTF8.GetBytes("upstream down")),
            "updated" => (200, "OK", [], Encoding.UTF8.GetBytes(updatedYaml)),
            _ => (404, "Not Found", [], [])
        });

        string dir = CreateTempDir("preserve-bindings");
        try
        {
            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();

            AppStateSnapshot added = await controller.ManageSubscriptionAsync(
                new("add", Source: $"http://127.0.0.1:{server.Port}/sub"));
            SubscriptionView initialProfile = Assert.Single(added.Subscriptions);
            ServerNodeDto frankfurt = Assert.Single(added.Servers, s => s.Name == "🇩🇪 Frankfurt Primary");
            string expectedProfileId = initialProfile.Id;
            string expectedNodeId = frankfurt.Id;
            Assert.Equal(SubscriptionCatalog.Key(expectedProfileId, "🇩🇪 Frankfurt Primary"), expectedNodeId);

            // Create user bindings (pinned main server, favorite, pinned tunnel).
            await controller.SelectMainCountryAsync("DE", expectedNodeId);
            await controller.SetFavoriteServersAsync([expectedNodeId]);
            await controller.SaveTunnelAsync(new TunnelRule
            {
                Id = "work_app",
                Name = "Work",
                Enabled = true,
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = expectedNodeId,
                Domains = ["work.example.org"]
            });

            // Trigger failing refresh -> working subscription, nodes, and bindings stay intact.
            mode = "error";
            AppStateSnapshot afterFail = await controller.RefreshSubscriptionAsync();
            SubscriptionView failedProfile = Assert.Single(afterFail.Subscriptions);
            Assert.Equal(expectedProfileId, failedProfile.Id);
            Assert.NotNull(failedProfile.Meta.LastError);
            Assert.Equal(2, afterFail.Servers.Count);
            Assert.Contains(afterFail.Servers, s => s.Id == expectedNodeId);
            Assert.Equal(expectedNodeId, afterFail.MainPinnedServer);

            // Recover and refresh -> same profile ID & server ID preserved, broken chain reported safely.
            mode = "updated";
            AppStateSnapshot afterRecover = await controller.RefreshSubscriptionAsync();
            SubscriptionView recoveredProfile = Assert.Single(afterRecover.Subscriptions);
            Assert.Equal(expectedProfileId, recoveredProfile.Id);
            Assert.Null(recoveredProfile.Meta.LastError);
            Assert.Equal(2, afterRecover.Servers.Count);
            Assert.Contains(afterRecover.Servers, s => s.Id == expectedNodeId);
            Assert.Equal(expectedNodeId, afterRecover.MainPinnedServer);
            Assert.Contains(expectedNodeId, afterRecover.FavoriteServers);
            Assert.Equal(expectedNodeId, afterRecover.Tunnels.Single(t => t.Id == "work_app").TargetKey);
            Assert.NotNull(recoveredProfile.Meta.ImportReport);
            Assert.Equal(1, recoveredProfile.Meta.ImportReport!.BrokenChains);

            // Reload from DPAPI storage in a fresh controller instance: IDs & report survive.
            using VpnController reloaded = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await reloaded.InitializeAsync();
            AppStateSnapshot reloadedSnap = reloaded.GetSnapshot();
            Assert.Equal(expectedProfileId, Assert.Single(reloadedSnap.Subscriptions).Id);
            Assert.Contains(reloadedSnap.Servers, s => s.Id == expectedNodeId);
            Assert.Equal(1, reloadedSnap.Subscriptions[0].Meta.ImportReport?.BrokenChains);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    private sealed class SyntheticJsonExtensionParser : ISubscriptionFormatParser
    {
        public string FormatId => "synthetic-json";

        public bool CanParse(DetectedSubscriptionFormat detected) =>
            detected.EffectiveText.TrimStart().StartsWith("{\"syntheticNodes\":", StringComparison.Ordinal);

        public NormalizedSubscription? Parse(DetectedSubscriptionFormat detected, SubscriptionImportLimits limits)
        {
            using JsonDocument doc = JsonDocument.Parse(detected.EffectiveText, new JsonDocumentOptions { MaxDepth = limits.MaxStructureDepth });
            List<Dictionary<string, object?>> rawProxies = [];
            foreach (JsonElement item in doc.RootElement.GetProperty("syntheticNodes").EnumerateArray())
            {
                rawProxies.Add(new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = item.GetProperty("name").GetString(),
                    ["type"] = "vless",
                    ["server"] = item.GetProperty("server").GetString(),
                    ["port"] = item.GetProperty("port").GetInt32(),
                    ["uuid"] = item.GetProperty("uuid").GetString(),
                    ["tls"] = true
                });
            }

            SubscriptionValidationReport report = new() { Format = FormatId };
            List<ServerNode> nodes = NodeCatalog.ParseNodes(rawProxies, "JSON", null, report, limits.MaxNodeCount);
            report.ImportedNodes = nodes.Count;
            return new NormalizedSubscription(
                nodes,
                null,
                new DocumentSubscriptionMeta { Title = "Synthetic JSON Provider" },
                detected with { FormatId = FormatId },
                report);
        }
    }

    [Fact]
    public async Task SubscriptionPipeline_ExtensibleParserPlugsIntoFetcherWithoutModifyingDownloader()
    {
        const string jsonBody = """{"syntheticNodes":[{"name":"🇩🇪 Custom JSON Node","server":"198.51.100.80","port":443,"uuid":"33333333-3333-3333-3333-333333333333"}]}""";
        using LocalHttpServer server = new((_, _) => (200, "OK", [], Encoding.UTF8.GetBytes(jsonBody)));

        SubscriptionPipeline extendedPipeline = new(
        [
            new SyntheticJsonExtensionParser(),
            new ClashYamlSubscriptionParser(),
            new UriListSubscriptionParser()
        ]);
        SubscriptionFetcher fetcher = new(pipeline: extendedPipeline);

        var (_, result) = await SubscriptionService.DownloadAsync(
            $"http://127.0.0.1:{server.Port}/json-sub",
            localProxyPort: null,
            existingMeta: null,
            fetcher: fetcher,
            ct: CancellationToken.None,
            sendDeviceIdentity: false);

        Assert.Single(result.Nodes);
        Assert.Equal("🇩🇪 Custom JSON Node", result.Nodes[0].Name);
        Assert.Equal("Synthetic JSON Provider", result.Meta.Title);
        Assert.Equal("synthetic-json", result.Meta.ImportReport?.Format);
    }

    [Theory]
    [InlineData("shadow-tls")]
    [InlineData("shadow-tls;version=3")]
    [InlineData("shadow-tls;host=only.example.com;version=3")]
    [InlineData("restls")]
    [InlineData("restls;host=only.example.com")]
    [InlineData("jls")]
    [InlineData("jls;host=only.example.com")]
    public void BareShadowsocksShadowTlsRestlsJlsPluginsAreRejected(string pluginSpec)
    {
        string userInfo = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:secret"));
        string uri = $"ss://{userInfo}@198.51.100.70:443/?plugin={Uri.EscapeDataString(pluginSpec)}#BarePlugin";
        var parsed = SubscriptionService.ParseSubscriptionYaml(uri);
        Assert.Empty(parsed.Nodes);
    }
}
