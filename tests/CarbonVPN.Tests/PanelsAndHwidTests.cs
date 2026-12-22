extern alias guard;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;
using G = guard::CarbonVPN.Protection;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class PanelsAndHwidTests
{
    private const string SyntheticVlessUri =
        "vless://11111111-2222-4333-8444-555555555555@198.51.100.11:443?encryption=none&security=tls&sni=edge.provider.example&type=tcp#DE-Edge-01";

    private const string SyntheticYaml = """
        proxies:
          - name: "DE Frankfurt 01"
            type: vless
            server: 198.51.100.11
            port: 443
            uuid: 11111111-2222-4333-8444-555555555555
            network: tcp
            tls: true
            udp: true
            servername: edge.provider.example
        """;

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_s12_{prefix}_{Guid.NewGuid():N}");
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

    private static string ResolveRepoRoot()
    {
        DirectoryInfo? dir = new(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "CarbonVPN.sln")))
            {
                return dir.FullName;
            }
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException("Could not locate CarbonVPN repository root.");
    }

    [Fact]
    public async Task OfficialUserAgent_SentFirst_AndControlledFallbackRecordsDiagnostics()
    {
        Assert.Matches(new Regex(@"^CarbonVPN/\d+\.\d+\.\d+ mihomo/\d+\.\d+\.\d+ Windows/x64$"), SubscriptionFetcher.PrimaryUserAgent);

        List<string> remnawaveUas = [];
        List<string> legacyClashUas = [];
        List<string> legacyV2rayUas = [];

        using LocalHttpServer server = new((path, headers) =>
        {
            string ua = headers.GetValueOrDefault("User-Agent", "");
            if (path == "/remnawave")
            {
                lock (remnawaveUas) remnawaveUas.Add(ua);
                if (ua.Contains("CarbonVPN", StringComparison.OrdinalIgnoreCase))
                {
                    return (200, "OK", new() { ["Content-Type"] = "text/yaml; charset=utf-8" }, Encoding.UTF8.GetBytes(SyntheticYaml));
                }
                return (403, "Forbidden", [], Encoding.UTF8.GetBytes("denied"));
            }

            if (path == "/legacy-clash")
            {
                lock (legacyClashUas) legacyClashUas.Add(ua);
                if (ua.Contains("clash-verge", StringComparison.OrdinalIgnoreCase))
                {
                    return (200, "OK", new() { ["Content-Type"] = "text/yaml; charset=utf-8" }, Encoding.UTF8.GetBytes(SyntheticYaml));
                }
                return (200, "OK", new() { ["Content-Type"] = "text/html" }, Encoding.UTF8.GetBytes("<html><body>Open in Clash Verge</body></html>"));
            }

            if (path == "/legacy-v2rayn")
            {
                lock (legacyV2rayUas) legacyV2rayUas.Add(ua);
                if (ua.Contains("v2rayN", StringComparison.OrdinalIgnoreCase))
                {
                    string b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(SyntheticVlessUri));
                    return (200, "OK", new() { ["Content-Type"] = "text/plain" }, Encoding.UTF8.GetBytes(b64));
                }
                return (403, "Forbidden", [], Encoding.UTF8.GetBytes("unsupported client"));
            }

            return (404, "Not Found", [], []);
        });

        // 1. Remnawave rule matching CarbonVPN succeeds on first attempt without fallback.
        var (_, _, rwResult) = await SubscriptionService.DownloadDetailedAsync(
            $"{server.Origin}/remnawave", null, null, null, identityHeaders: null, regionalDnsPreset: null, CancellationToken.None);
        Assert.Single(remnawaveUas);
        Assert.Equal(SubscriptionFetcher.PrimaryUserAgent, remnawaveUas[0]);
        Assert.NotNull(rwResult.Meta.ImportReport);
        Assert.False(rwResult.Meta.ImportReport!.UsedFallbackUserAgent);
        Assert.Null(rwResult.Meta.ImportReport.FallbackUserAgentId);

        // 2. Legacy panel returning HTML for CarbonVPN falls back to clash-verge and records diagnostics.
        var (_, _, clashResult) = await SubscriptionService.DownloadDetailedAsync(
            $"{server.Origin}/legacy-clash", null, null, null, identityHeaders: null, regionalDnsPreset: null, CancellationToken.None);
        Assert.Equal(2, legacyClashUas.Count);
        Assert.Equal(SubscriptionFetcher.PrimaryUserAgent, legacyClashUas[0]);
        Assert.Contains("clash-verge", legacyClashUas[1], StringComparison.OrdinalIgnoreCase);
        Assert.True(clashResult.Meta.ImportReport!.UsedFallbackUserAgent);
        Assert.Equal("clash-verge", clashResult.Meta.ImportReport.FallbackUserAgentId);
        Assert.Equal("html_response", clashResult.Meta.ImportReport.FallbackReason);

        // 3. Legacy v2rayN-only panel falls back cleanly through chain to v2rayn.
        var (_, _, v2Result) = await SubscriptionService.DownloadDetailedAsync(
            $"{server.Origin}/legacy-v2rayn", null, null, null, identityHeaders: null, regionalDnsPreset: null, CancellationToken.None);
        Assert.Equal(4, legacyV2rayUas.Count);
        Assert.True(v2Result.Meta.ImportReport!.UsedFallbackUserAgent);
        Assert.Equal("v2rayn", v2Result.Meta.ImportReport.FallbackUserAgentId);
        Assert.Equal("http_403", v2Result.Meta.ImportReport.FallbackReason);
    }

    [Fact]
    public async Task EcosystemHarnesses_RemnawaveMarzban3xUi_AndSyntheticDocsExamples_ValidateWithMihomo()
    {
        string repoRoot = ResolveRepoRoot();
        string examplesDir = Path.Combine(repoRoot, "docs", "providers", "examples");
        Assert.True(Directory.Exists(examplesDir), $"Missing provider examples directory: {examplesDir}");

        // Validate synthetic documentation artifacts exist and are valid JSON/HTML/YAML/Base64.
        string rwRuleJson = File.ReadAllText(Path.Combine(examplesDir, "remnawave-response-rule.json"), Encoding.UTF8);
        using (JsonDocument ruleDoc = JsonDocument.Parse(rwRuleJson))
        {
            Assert.Equal("MIHOMO", ruleDoc.RootElement.GetProperty("responseType").GetString());
        }

        string happJson = File.ReadAllText(Path.Combine(examplesDir, "happ-routing-profile.json"), Encoding.UTF8);
        ParsedHappRouting? parsedHappExample = HappRoutingParser.TryParse(happJson);
        Assert.NotNull(parsedHappExample);
        Assert.True(parsedHappExample!.IgnoredSystemSettings);
        Assert.Equal(3, parsedHappExample.DirectCount);
        Assert.Equal(3, parsedHappExample.ProxyCount);
        Assert.Equal(1, parsedHappExample.BlockCount);

        string htmlPage = File.ReadAllText(Path.Combine(examplesDir, "bot-import-page.html"), Encoding.UTF8);
        Assert.Contains("window.location.hash", htmlPage, StringComparison.Ordinal);
        Assert.Contains("carbonvpn://import?", htmlPage, StringComparison.Ordinal);

        string rwYaml = File.ReadAllText(Path.Combine(examplesDir, "remnawave-mihomo.yaml"), Encoding.UTF8);
        string marzbanYaml = File.ReadAllText(Path.Combine(examplesDir, "marzban-clash-meta.yaml"), Encoding.UTF8);
        string xuiYaml = File.ReadAllText(Path.Combine(examplesDir, "3x-ui-clash.yaml"), Encoding.UTF8);
        string base64Uri = File.ReadAllText(Path.Combine(examplesDir, "uri-base64.txt"), Encoding.UTF8);

        using LocalHttpServer server = new((path, headers) =>
        {
            string ua = headers.GetValueOrDefault("User-Agent", "");
            return path switch
            {
                "/remnawave/mihomo" when ua.Contains("CarbonVPN", StringComparison.OrdinalIgnoreCase) =>
                    (200, "OK", new() { ["Profile-Title"] = "Remnawave Demo", ["Profile-Update-Interval"] = "12" }, Encoding.UTF8.GetBytes(rwYaml)),
                "/remnawave/xray-b64" =>
                    (200, "OK", new() { ["Profile-Title"] = "Remnawave Fallback" }, Encoding.UTF8.GetBytes(base64Uri)),
                "/marzban/sub" when ua.Contains("mihomo", StringComparison.OrdinalIgnoreCase) =>
                    (200, "OK", new() { ["Subscription-Userinfo"] = "upload=100; download=200; total=10000; expire=1900000000" }, Encoding.UTF8.GetBytes(marzbanYaml)),
                "/3xui/clash/demo" =>
                    (200, "OK", new() { ["Profile-Title"] = "3x-ui Clash" }, Encoding.UTF8.GetBytes(xuiYaml)),
                "/3xui/sub/demo" =>
                    (200, "OK", new() { ["Profile-Title"] = "3x-ui Base64" }, Encoding.UTF8.GetBytes(base64Uri)),
                _ => (404, "Not Found", [], [])
            };
        });

        string mihomoExe = Path.Combine(TestPaths.ResolveRuntimeDir(), "mihomo.exe");
        Assert.True(File.Exists(mihomoExe), $"mihomo.exe missing at {mihomoExe}");

        string workDir = CreateTempDir("ecosystems");
        try
        {
            string[] paths = ["/remnawave/mihomo", "/remnawave/xray-b64", "/marzban/sub", "/3xui/clash/demo", "/3xui/sub/demo"];
            foreach (string endpoint in paths)
            {
                var (_, _, loadResult) = await SubscriptionService.DownloadDetailedAsync(
                    $"{server.Origin}{endpoint}", null, null, null, identityHeaders: null, regionalDnsPreset: null, CancellationToken.None);
                Assert.True(loadResult.Nodes.Count >= 2, $"Expected >= 2 nodes from {endpoint}");
                Assert.False(loadResult.Meta.ImportReport!.UsedFallbackUserAgent, $"Unexpected fallback UA for {endpoint}");

                AppConfig cfg = new()
                {
                    ApiSecret = Guid.NewGuid().ToString("N"),
                    ProviderRulesEnabled = true,
                    MainCountryCode = loadResult.Nodes[0].CountryCode
                };
                GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, loadResult.Nodes, enableTun: false);
                Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? coreErr), $"{endpoint}: {coreErr}");
                Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? guardErr), $"{endpoint}: {guardErr}");
                await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, generated.Yaml, workDir);
            }
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public async Task PrivateByDefaultHwid_OneTimeConsent_PerProviderPseudonyms_Revocation_AndSilentBackground()
    {
        List<Dictionary<string, string>> originAHits = [];
        List<Dictionary<string, string>> originBHits = [];
        bool originARequireHwid = true;

        using LocalHttpServer serverA = new((path, headers) =>
        {
            lock (originAHits) originAHits.Add(new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase));
            if (originARequireHwid && !headers.ContainsKey("x-hwid"))
            {
                return (403, "Forbidden", new()
                {
                    ["x-hwid-active"] = "true",
                    ["x-hwid-not-supported"] = "true",
                    ["x-hwid-limit"] = "3"
                }, Encoding.UTF8.GetBytes("HWID header required"));
            }

            return (200, "OK", new()
            {
                ["Profile-Title"] = "Provider A",
                ["x-hwid-active"] = "true",
                ["x-hwid-limit"] = "3"
            }, Encoding.UTF8.GetBytes(SyntheticYaml));
        });

        using LocalHttpServer serverB = new((path, headers) =>
        {
            lock (originBHits) originBHits.Add(new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase));
            if (!headers.ContainsKey("x-hwid"))
            {
                // Remnawave-style HTTP 200 empty response with x-hwid-not-supported: true
                return (200, "OK", new()
                {
                    ["x-hwid-active"] = "true",
                    ["x-hwid-not-supported"] = "true",
                    ["x-hwid-limit"] = "5"
                }, []);
            }

            return (200, "OK", new()
            {
                ["Profile-Title"] = "Provider B",
                ["x-hwid-active"] = "true",
                ["x-hwid-limit"] = "5"
            }, Encoding.UTF8.GetBytes(SyntheticVlessUri));
        });

        string dir = CreateTempDir("hwid-flow");
        try
        {
            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();

            // 1. Add origin A: first request MUST omit HWID and trigger one-time consent exception for exact origin.
            SubscriptionHwidConsentRequiredException consentA = await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(
                () => controller.ManageSubscriptionAsync(new("add", Source: $"{serverA.Origin}/sub-a")));
            Assert.Equal(serverA.Origin, consentA.Origin);
            Assert.Equal(3, consentA.PartialMeta.DeviceLimit);
            Assert.Single(originAHits);
            Assert.False(originAHits[0].ContainsKey("x-hwid"));

            // 2. Retry with user consent: sends 32-char lowercase hex per-provider pseudonym (no MachineName / MachineGuid).
            AppStateSnapshot snapA = await controller.ManageSubscriptionAsync(
                new("add", Source: $"{serverA.Origin}/sub-a", HwidConsent: true));
            SubscriptionView profA = Assert.Single(snapA.Subscriptions);
            Assert.Equal(SubscriptionHwidModes.Pseudonym, profA.HwidMode);
            Assert.Equal(serverA.Origin, profA.HwidOrigin);
            Assert.Equal(2, originAHits.Count);
            string hwidA1 = originAHits[1]["x-hwid"];
            Assert.Matches(new Regex("^[0-9a-f]{32}$"), hwidA1);
            Assert.DoesNotContain(Environment.MachineName, originAHits[1]["x-device-model"], StringComparison.OrdinalIgnoreCase);

            // 3. Subsequent refresh sends the exact same pseudonym for origin A without prompting.
            await controller.ManageSubscriptionAsync(new("refresh", Id: profA.Id));
            Assert.Equal(3, originAHits.Count);
            Assert.Equal(hwidA1, originAHits[2]["x-hwid"]);

            // 4. Add origin B (HTTP 200 empty + x-hwid-not-supported): prompts once, then sends a DIFFERENT pseudonym.
            SubscriptionHwidConsentRequiredException consentB = await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(
                () => controller.ManageSubscriptionAsync(new("add", Source: $"{serverB.Origin}/sub-b")));
            Assert.Equal(serverB.Origin, consentB.Origin);
            Assert.False(originBHits[0].ContainsKey("x-hwid"));

            AppStateSnapshot snapAB = await controller.ManageSubscriptionAsync(
                new("add", Source: $"{serverB.Origin}/sub-b", HwidConsent: true));
            SubscriptionView profB = snapAB.Subscriptions.Single(p => p.Id != profA.Id);
            string hwidB = originBHits[1]["x-hwid"];
            Assert.Matches(new Regex("^[0-9a-f]{32}$"), hwidB);
            Assert.NotEqual(hwidA1, hwidB);

            // 5. Changing source via "replace" resets HWID consent and requires a fresh decision.
            SubscriptionHwidConsentRequiredException replaceConsent = await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(
                () => controller.ManageSubscriptionAsync(new("replace", Id: profA.Id, Source: $"{serverB.Origin}/sub-a-moved")));
            Assert.Equal(serverB.Origin, replaceConsent.Origin);
            Assert.False(originBHits[^1].ContainsKey("x-hwid"));

            // 6. Revoke HWID in profile settings: clears HwidOrigin, stops sending x-hwid, and background refresh stays silent!
            AppStateSnapshot revoked = await controller.ManageSubscriptionAsync(
                new("edit", Id: profA.Id, HwidMode: SubscriptionHwidModes.Denied, AutoUpdate: true));
            SubscriptionView profARevoked = revoked.Subscriptions.Single(p => p.Id == profA.Id);
            Assert.Equal(SubscriptionHwidModes.Denied, profARevoked.HwidMode);
            Assert.Null(profARevoked.HwidOrigin);

            // Refresh all / scheduled auto-update must NEVER throw consent dialog and must preserve existing working nodes.
            AppStateSnapshot afterRefresh = await controller.ManageSubscriptionAsync(new("refresh", Id: profA.Id));
            SubscriptionView profAAfter = afterRefresh.Subscriptions.Single(p => p.Id == profA.Id);
            Assert.False(originAHits[^1].ContainsKey("x-hwid"));
            Assert.Equal(1, profAAfter.Meta.NodeCount); // Working nodes preserved!
            Assert.False(string.IsNullOrWhiteSpace(profAAfter.Meta.LastError));

            // 7. Reset deny -> private, turn off panel requirement, add cleanly in private mode, then re-enable requirement
            //    and verify background "scheduled" update NEVER throws a dialog and marks HwidConsentNeeded = true.
            originARequireHwid = false;
            await controller.ManageSubscriptionAsync(new("edit", Id: profA.Id, HwidMode: SubscriptionHwidModes.Private));
            await controller.ManageSubscriptionAsync(new("refresh", Id: profA.Id));
            originARequireHwid = true;

            // Force profile A to be due for scheduled update by saving an older UpdatedAt via direct refresh-all test:
            // "refresh" (id: null) is non-interactive like scheduled background updates and must not throw consent dialog.
            AppStateSnapshot refreshAllSnap = await controller.ManageSubscriptionAsync(new("refresh"));
            SubscriptionView profANeedsConsent = refreshAllSnap.Subscriptions.Single(p => p.Id == profA.Id);
            Assert.True(profANeedsConsent.Meta.HwidConsentNeeded);
            Assert.Equal(1, profANeedsConsent.Meta.NodeCount);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("damaged")]
    [InlineData("backup")]
    [InlineData("legacy")]
    [InlineData("locked")]
    public async Task PseudonymSurvivesRestartAndSingleFileFailure(string problem)
    {
        List<string?> sent = [];
        using LocalHttpServer panel = new((_, headers) =>
        {
            sent.Add(headers.GetValueOrDefault("x-hwid"));
            return (200, "OK", [], Encoding.UTF8.GetBytes(SyntheticYaml));
        });
        var dir = CreateTempDir("same-device");
        try
        {
            var seed = Path.Combine(dir, "hwid_seed.dat");
            using (var app = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                await app.ManageSubscriptionAsync(new("add", Source: panel.Origin, HwidConsent: true));
            }
            Assert.NotNull(Assert.Single(sent));
            var original = File.ReadAllBytes(seed);
            Assert.Equal(original, File.ReadAllBytes(seed + ".bak"));
            if (problem == "missing") File.Delete(seed);
            if (problem == "damaged") File.WriteAllBytes(seed, [0]);
            if (problem == "backup") File.WriteAllBytes(seed + ".bak", [0]);
            if (problem == "legacy")
            {
                File.Delete(seed + ".bak");
                var store = new ConfigStore(dir);
                var config = store.Load();
                config.Profiles![0] = config.Profiles[0] with { HwidBinding = null };
                store.Save(config);
            }

            using var reopened = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await reopened.InitializeAsync();
            if (problem == "locked")
            {
                using var locked = File.Open(seed, FileMode.Open, FileAccess.Read, FileShare.None);
                var failed = await reopened.ManageSubscriptionAsync(new("refresh"));
                Assert.Single(failed.Servers);
                Assert.Equal("HWID_UNAVAILABLE", Assert.Single(failed.Subscriptions).Meta.AccessIssue);
                Assert.Single(sent);
            }
            Assert.Equal(original, File.ReadAllBytes(seed));
            Assert.Equal(original, File.ReadAllBytes(seed + ".bak"));
            var result = await reopened.ManageSubscriptionAsync(new("refresh"));
            Assert.Null(Assert.Single(result.Subscriptions).Meta.LastError);
            Assert.Equal(2, sent.Count);
            Assert.True(sent[0] == sent[1]);
        }
        finally { CleanupDir(dir); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LostPseudonymNeedsNewPermissionForEachProfile(bool damaged)
    {
        int sent = 0;
        using LocalHttpServer panel = new((_, _) =>
        {
            Interlocked.Increment(ref sent);
            return (200, "OK", [], Encoding.UTF8.GetBytes(SyntheticYaml));
        });
        var dir = CreateTempDir("lost-id");
        try
        {
            using var app = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var a = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin + "/a", HwidConsent: true));
            var id = Assert.Single(a.Subscriptions).Id;
            var b = await app.ManageSubscriptionAsync(new("add", Source: panel.Origin + "/b", HwidConsent: true));
            var other = b.Subscriptions.Single(p => p.Id != id).Id;
            var path = Path.Combine(dir, "hwid_seed.dat");
            foreach (var file in new[] { path, path + ".bak" })
                if (damaged) File.WriteAllBytes(file, [1, 2, 3]); else File.Delete(file);

            var quiet = await app.ManageSubscriptionAsync(new("refresh"));
            Assert.All(quiet.Subscriptions, p => Assert.Equal("HWID_RENEW_REQUIRED", p.Meta.AccessIssue));
            Assert.Equal(2, quiet.Servers.Count);
            var prompt = await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(() =>
                app.ManageSubscriptionAsync(new("refresh", Id: id)));
            Assert.Equal(SubscriptionIssue.HWID_RENEW_REQUIRED, prompt.Issue);
            Assert.Equal(2, sent);
            if (damaged) Assert.Equal(new byte[] { 1, 2, 3 }, File.ReadAllBytes(path));
            else Assert.False(File.Exists(path));

            await app.ManageSubscriptionAsync(new("refresh", Id: id, HwidConsent: true, RenewHwid: true));
            Assert.Equal(3, sent);
            var next = await app.ManageSubscriptionAsync(new("refresh"));
            Assert.Null(next.Subscriptions.Single(p => p.Id == id).Meta.LastError);
            Assert.Equal("HWID_RENEW_REQUIRED", next.Subscriptions.Single(p => p.Id == other).Meta.AccessIssue);
            Assert.Equal(4, sent);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public async Task LegacyProfileMigration_PreservesLegacyHwidWithoutDuplicatingDevice()
    {
        List<Dictionary<string, string>> captured = [];
        using LocalHttpServer server = new((path, headers) =>
        {
            lock (captured) captured.Add(new Dictionary<string, string>(headers, StringComparer.OrdinalIgnoreCase));
            return (200, "OK", new() { ["Profile-Title"] = "Legacy Profile" }, Encoding.UTF8.GetBytes(SyntheticYaml));
        });

        string dir = CreateTempDir("legacy-hwid");
        try
        {
            string profileId = Guid.NewGuid().ToString("N");
            string revision = Guid.NewGuid().ToString("N");
            string profilesDir = Path.Combine(dir, "profiles");
            Directory.CreateDirectory(profilesDir);

            byte[] payloadJson = JsonSerializer.SerializeToUtf8Bytes(new { Url = $"{server.Origin}/legacy", Body = SyntheticYaml });
            byte[] protectedPayload = ProtectedData.Protect(payloadJson, null, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(Path.Combine(profilesDir, $"{revision}.dat"), protectedPayload);

            string legacyConfigJson = $$"""
                {
                  "hideDeviceHwid": false,
                  "profiles": [
                    {
                      "id": "{{profileId}}",
                      "revision": "{{revision}}",
                      "alias": "Old Subscription",
                      "enabled": true,
                      "autoUpdate": false,
                      "intervalHours": 12,
                      "meta": {
                        "title": "Old Subscription",
                        "hasSourceUrl": true,
                        "nodeCount": 1
                      }
                    }
                  ]
                }
                """;
            File.WriteAllText(Path.Combine(dir, "config.json"), legacyConfigJson, new UTF8Encoding(false));

            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            SubscriptionView migrated = Assert.Single(controller.GetSnapshot().Subscriptions);
            Assert.Equal(SubscriptionHwidModes.Legacy, migrated.HwidMode);

            // Refreshing the migrated profile sends the legacy 16-char machine HWID without prompting.
            await controller.ManageSubscriptionAsync(new("refresh", Id: profileId));
            Assert.Single(captured);
            string expectedLegacyHwid = SubscriptionService.GetLegacyDeviceIdentityHeaders()["x-hwid"];
            Assert.Equal(expectedLegacyHwid, captured[0]["x-hwid"]);
        }
        finally
        {
            CleanupDir(dir);
        }
    }

    [Fact]
    public async Task RemnawaveHwidSignals_DistinguishesMissingHwid_DeviceLimitReached_AndNumericQuota()
    {
        using LocalHttpServer server = new((path, headers) =>
        {
            return path switch
            {
                "/missing-403" => (403, "Forbidden", new() { ["x-hwid-not-supported"] = "true", ["x-hwid-limit"] = "4" }, Encoding.UTF8.GetBytes("missing")),
                "/missing-200-empty" => (200, "OK", new() { ["x-hwid-not-supported"] = "true" }, []),
                "/limit-403" => (403, "Forbidden", new() { ["x-hwid-max-devices-reached"] = "true", ["x-hwid-limit"] = "2" }, Encoding.UTF8.GetBytes("limit")),
                "/limit-200-empty" => (200, "OK", new() { ["x-hwid-max-devices-reached"] = "true", ["x-hwid-limit"] = "2" }, []),
                "/quota-ok" => (200, "OK", new() { ["x-hwid-active"] = "true", ["x-hwid-limit"] = "5" }, Encoding.UTF8.GetBytes(SyntheticYaml)),
                _ => (404, "Not Found", [], [])
            };
        });

        await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(() =>
            SubscriptionService.DownloadDetailedAsync($"{server.Origin}/missing-403", null, null, null, null, null, CancellationToken.None));

        await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(() =>
            SubscriptionService.DownloadDetailedAsync($"{server.Origin}/missing-200-empty", null, null, null, null, null, CancellationToken.None));

        SubscriptionDeviceLimitException lim403 = await Assert.ThrowsAsync<SubscriptionDeviceLimitException>(() =>
            SubscriptionService.DownloadDetailedAsync($"{server.Origin}/limit-403", null, null, null, null, null, CancellationToken.None));
        Assert.Equal(2, lim403.PartialMeta.DeviceLimit);
        Assert.True(lim403.PartialMeta.DeviceLimitReached);

        SubscriptionDeviceLimitException lim200 = await Assert.ThrowsAsync<SubscriptionDeviceLimitException>(() =>
            SubscriptionService.DownloadDetailedAsync($"{server.Origin}/limit-200-empty", null, null, null, null, null, CancellationToken.None));
        Assert.Equal(2, lim200.PartialMeta.DeviceLimit);
        Assert.True(lim200.PartialMeta.DeviceLimitReached);

        var (_, _, okRes) = await SubscriptionService.DownloadDetailedAsync(
            $"{server.Origin}/quota-ok", null, null, null, null, null, CancellationToken.None);
        Assert.True(okRes.Meta.HwidActive);
        Assert.Equal(5, okRes.Meta.DeviceLimit);
        Assert.False(okRes.Meta.DeviceLimitReached);
    }

    [Theory]
    [InlineData(200, true)]
    [InlineData(200, false)]
    [InlineData(403, false)]
    [InlineData(404, false)]
    public async Task CompatibilityLimitWithMissingIdRequiresConsentEvenWithParseableNodes(int status, bool hasNodes)
    {
        int hits = 0;
        using LocalHttpServer server = new((_, headers) =>
        {
            Interlocked.Increment(ref hits);
            if (headers.ContainsKey("x-hwid"))
                return (200, "OK", new() { ["x-hwid-active"] = "true", ["x-hwid-limit"] = "1" }, Encoding.UTF8.GetBytes(SyntheticYaml));
            return (status, "Test", new()
            {
                ["x-hwid-active"] = "true", ["x-hwid-limit"] = "true", ["x-hwid-not-supported"] = "true"
            }, hasNodes ? Encoding.UTF8.GetBytes(SyntheticVlessUri) : []);
        });
        var dir = CreateTempDir("compat");
        try
        {
            using var controller = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            var ask = await Assert.ThrowsAsync<SubscriptionHwidConsentRequiredException>(() =>
                controller.ManageSubscriptionAsync(new("add", Source: server.Origin)));
            Assert.False(ask.PartialMeta.DeviceLimitReached);
            Assert.True(ask.PartialMeta.HwidConsentNeeded);
            Assert.Empty(controller.GetSnapshot().Subscriptions);
            string diagnostics = SafeDiagnostics.Render(controller.GetSnapshot());
            Assert.DoesNotContain(server.Origin, diagnostics);
            using var report = JsonDocument.Parse(diagnostics);
            var outcome = report.RootElement.GetProperty("lastSubscriptionCheck");
            Assert.Equal("HWID_CONSENT_REQUIRED", outcome.GetProperty("result").GetString());
            Assert.True(outcome.GetProperty("deviceIdRequested").GetBoolean());
            Assert.False(outcome.GetProperty("deviceIdSent").GetBoolean());
            Assert.Equal(status, outcome.GetProperty("httpStatus").GetInt32());
            Assert.Equal(1, hits);

            var after = await controller.ManageSubscriptionAsync(new("add", Source: server.Origin, HwidConsent: true));
            var meta = Assert.Single(after.Subscriptions).Meta;
            using var accepted = JsonDocument.Parse(SafeDiagnostics.Render(after));
            var check = accepted.RootElement.GetProperty("lastSubscriptionCheck");
            Assert.Equal("Validated", check.GetProperty("result").GetString());
            Assert.True(check.GetProperty("deviceIdSent").GetBoolean());
            Assert.Equal(1, meta.DeviceLimit);
            Assert.False(meta.DeviceLimitReached);
            Assert.False(meta.HwidConsentNeeded);
            Assert.Equal(2, hits);
        }
        finally { CleanupDir(dir); }
    }

    [Theory]
    [InlineData(403, "X-HWID required for device limit verification", SubscriptionIssue.HWID_CONSENT_REQUIRED)]
    [InlineData(404, "HWID missing, device limit not reached", SubscriptionIssue.HWID_CONSENT_REQUIRED)]
    [InlineData(404, "HWID required", SubscriptionIssue.HWID_CONSENT_REQUIRED)]
    [InlineData(403, "Rate limit exceeded - HWID required", SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT)]
    [InlineData(429, "HWID required", SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT)]
    [InlineData(403, "Your subscription expired", SubscriptionIssue.SUBSCRIPTION_INACTIVE)]
    [InlineData(403, "HWID device limit exceeded", SubscriptionIssue.DEVICE_LIMIT)]
    [InlineData(403, "Превышен лимит устройств", SubscriptionIssue.DEVICE_LIMIT)]
    [InlineData(404, "Not found", null)]
    [InlineData(500, "HWID required", null)]
    public void QuotaAndStatusTextDoNotImplyCapacityDenial(int status, string message, SubscriptionIssue? expected)
    {
        using var response = new HttpResponseMessage((System.Net.HttpStatusCode)status);
        response.Headers.TryAddWithoutValidation("x-hwid-limit", "1");
        response.Headers.TryAddWithoutValidation("x-hwid-active", "true");
        Assert.Equal(expected, SubscriptionAccess.Classify(response.Headers, response.StatusCode, message));
    }

    [Theory]
    [InlineData("Rate limit exceeded - HWID required", SubscriptionIssue.SUBSCRIPTION_RATE_LIMIT)]
    [InlineData("Your subscription expired", SubscriptionIssue.SUBSCRIPTION_INACTIVE)]
    [InlineData("Device limit exceeded", SubscriptionIssue.HWID_CONFLICT)]
    [InlineData("X-HWID required for device limit verification", SubscriptionIssue.HWID_CONSENT_REQUIRED)]
    [InlineData("HWID missing, device limit not reached", SubscriptionIssue.HWID_CONSENT_REQUIRED)]
    public async Task DenialWithMissingHeaderDoesNotInviteUnnecessaryDeviceDisclosure(string message, SubscriptionIssue expected)
    {
        int hits = 0;
        using LocalHttpServer server = new((_, _) =>
        {
            Interlocked.Increment(ref hits);
            return (403, "Forbidden", new() { ["x-hwid-not-supported"] = "true", ["x-hwid-limit"] = "true" },
                Encoding.UTF8.GetBytes(message));
        });
        var error = await Assert.ThrowsAnyAsync<SubscriptionAccessException>(() =>
            SubscriptionService.DownloadDetailedAsync(server.Origin, null, null, null, null, null, CancellationToken.None));
        Assert.Equal(expected, error.Issue);
        Assert.Equal(1, hits);
    }

    [Theory]
    [InlineData(401, SubscriptionIssue.SUBSCRIPTION_UNAUTHORIZED)]
    [InlineData(403, SubscriptionIssue.SUBSCRIPTION_FORBIDDEN)]
    [InlineData(404, SubscriptionIssue.SUBSCRIPTION_NOT_FOUND)]
    [InlineData(500, SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR)]
    [InlineData(503, SubscriptionIssue.SUBSCRIPTION_PROVIDER_ERROR)]
    public async Task HttpFailurePersistsOnlyItsKnownCodeAndClearsAfterSuccessfulRefresh(int status, SubscriptionIssue expected)
    {
        bool fail = true;
        using LocalHttpServer panel = new((_, _) => fail
            ? (status, "PrivateReason", [], Encoding.UTF8.GetBytes("private message"))
            : (200, "OK", [], Encoding.UTF8.GetBytes(SyntheticYaml)));
        string dir = CreateTempDir("panel-status");
        try
        {
            using (var app = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                var error = await Assert.ThrowsAsync<SubscriptionAccessException>(() =>
                    app.ManageSubscriptionAsync(new("add", Source: panel.Origin)));
                Assert.Equal(expected, error.Issue);
                Assert.DoesNotContain("PrivateReason", error.Message);
                Assert.DoesNotContain("private message", error.Message);
                fail = false;
                await app.ManageSubscriptionAsync(new("add", Source: panel.Origin));
                fail = true;
                var state = await app.ManageSubscriptionAsync(new("refresh"));
                Assert.Single(state.Servers);
                Assert.Equal(expected.ToString(), Assert.Single(state.Subscriptions).Meta.AccessIssue);
            }
            using var next = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await next.InitializeAsync();
            var meta = Assert.Single(next.GetSnapshot().Subscriptions).Meta;
            Assert.Equal(expected.ToString(), meta.AccessIssue);
            Assert.Equal(SubscriptionAccessException.Describe(expected), meta.LastError);
            fail = false;
            var recovered = await next.ManageSubscriptionAsync(new("refresh"));
            Assert.Null(Assert.Single(recovered.Subscriptions).Meta.AccessIssue);
            Assert.Null(Assert.Single(recovered.Subscriptions).Meta.LastError);
        }
        finally { CleanupDir(dir); }
    }

    [Theory]
    [InlineData(true, false, 200, SubscriptionIssue.HWID_REJECTED)]
    [InlineData(true, true, 200, SubscriptionIssue.HWID_CONFLICT)]
    [InlineData(false, true, 200, SubscriptionIssue.DEVICE_LIMIT)]
    [InlineData(false, true, 401, SubscriptionIssue.DEVICE_LIMIT)]
    public async Task DeniedResponseNeverReplacesSavedNodes(bool missing, bool full, int status, SubscriptionIssue issue)
    {
        int hits = 0;
        using LocalHttpServer server = new((_, _) =>
        {
            if (Interlocked.Increment(ref hits) == 1) return (200, "OK", [], Encoding.UTF8.GetBytes(SyntheticYaml));
            return (status, "Test", new()
            {
                ["x-hwid-not-supported"] = missing.ToString(), ["x-hwid-max-devices-reached"] = full.ToString(),
                ["x-hwid-limit"] = "true"
            }, Encoding.UTF8.GetBytes(SyntheticVlessUri));
        });
        var dir = CreateTempDir("preserve");
        try
        {
            using (var app = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
            {
                await app.InitializeAsync();
                var initial = await app.ManageSubscriptionAsync(new("add", Source: server.Origin, HwidConsent: true));
                var profile = Assert.Single(initial.Subscriptions);
                var after = await app.ManageSubscriptionAsync(new("refresh", Id: profile.Id));
                Assert.Equal(Assert.Single(initial.Servers).Name, Assert.Single(after.Servers).Name);
                var meta = Assert.Single(after.Subscriptions).Meta;
                Assert.Equal(issue.ToString(), meta.AccessIssue);
                Assert.Equal(issue == SubscriptionIssue.DEVICE_LIMIT, meta.DeviceLimitReached);
                Assert.False(meta.HwidConsentNeeded);
                Assert.NotNull(meta.LastError);
            }
            using var reopened = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await reopened.InitializeAsync();
            Assert.NotNull(Assert.Single(reopened.GetSnapshot().Subscriptions).Meta.LastError);
            Assert.Equal(2, hits);
        }
        finally { CleanupDir(dir); }
    }

    [Fact]
    public async Task RedirectCannotRequestConsentForTheOriginalProvider()
    {
        using LocalHttpServer target = new((_, _) => (404, "No ID",
            new() { ["x-hwid-not-supported"] = "true" }, []));
        using LocalHttpServer server = new((_, _) => (302, "Redirect",
            new() { ["Location"] = target.Origin }, []));
        var error = await Assert.ThrowsAsync<SubscriptionAccessException>(() =>
            SubscriptionService.DownloadDetailedAsync(server.Origin, null, null, null, null, null, CancellationToken.None));
        Assert.Equal(SubscriptionIssue.HWID_REDIRECT, error.Issue);
    }

    [Fact]
    public void HappDeepLinks_OpenAddAccepted_CryptHintLocalized_ControlIgnored_LegacyPreserved()
    {
        // Open happ://add/ with HTTPS URL
        Assert.True(DeepLinkParser.TryParse("happ://add/https://sub.provider.example/demo-token", out ParsedDeepLink? happUrl, out _));
        Assert.NotNull(happUrl);
        Assert.Equal("happ", happUrl!.Scheme);
        Assert.Equal("https://sub.provider.example/demo-token", happUrl.Source);
        Assert.False(happUrl.IsLocal);

        // Open happ://add/ with single server URI
        Assert.True(DeepLinkParser.TryParse($"happ://add/{SyntheticVlessUri}", out ParsedDeepLink? happNode, out _));
        Assert.NotNull(happNode);
        Assert.True(happNode!.IsLocal);

        // Encrypted happ://crypt* gives clear localized guidance in RU, EN, ZH-CN
        foreach (string lang in new[] { AppLanguages.Ru, AppLanguages.En, AppLanguages.ZhCn })
        {
            using IDisposable scope = AppLocalization.PushScope(lang);
            Assert.False(DeepLinkParser.TryParse("happ://crypt4/YWJjZGVmMTIzNDU2", out _, out string? cryptErr));
            Assert.False(string.IsNullOrWhiteSpace(cryptErr));
            Assert.Contains("happ://crypt", cryptErr!, StringComparison.OrdinalIgnoreCase);

            Assert.False(DeepLinkParser.TryParse("happ://routing/off", out _, out string? ctrlErr));
            Assert.Contains("happ://routing/off", ctrlErr!, StringComparison.OrdinalIgnoreCase);
        }

        // Legacy & canonical schemes stay intact
        Assert.True(DeepLinkParser.TryParse("carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%2Ftok&name=MyVPN", out ParsedDeepLink? cvpn, out _));
        Assert.Equal("MyVPN", cvpn!.SuggestedTitle);
        Assert.True(DeepLinkParser.TryParse("carbonvpn://import?url=https%3A%2F%2Fsub.provider.example%2Ftok&name=Title%23A#outer", out var wrapped, out _));
        Assert.Equal("Title#A", wrapped!.SuggestedTitle);
        Assert.Equal("https://sub.provider.example/tok", wrapped.Source);
        Assert.True(DeepLinkParser.TryParse("carbonvpn://add/https://sub.provider.example/tok?a=b&name=panel", out var raw, out _));
        Assert.EndsWith("?a=b&name=panel", raw!.Source);
        Assert.Null(raw.SuggestedTitle);
        Assert.True(DeepLinkParser.TryParse("incy://add/https://sub.provider.example/tok", out _, out _));
        Assert.True(DeepLinkParser.TryParse("clash://install-config?url=https%3A%2F%2Fsub.provider.example%2Ftok", out _, out _));
        Assert.True(DeepLinkParser.TryParse("flclashx://install-config?url=https%3A%2F%2Fsub.provider.example%2Ftok", out _, out _));
    }

    [Theory]
    [InlineData("DirectIp", "DIRECT")]
    [InlineData("ProxyIp", "MAIN-VPN")]
    [InlineData("BlockIp", "REJECT")]
    public void HappOffersOnlyIpRulesThatTheCoreWillAccept(string field, string target)
    {
        ParsedHappRouting Parse(params string[] values) => Assert.IsType<ParsedHappRouting>(
            HappRoutingParser.TryParse(JsonSerializer.Serialize(new Dictionary<string, string[]> { [field] = values })));

        var mixed = Parse("192.0.2.0/24", "::ffff:192.0.2.1/128", "2001:db8:1::/48", "::ffff:c000:201");
        var expected = Parse("192.0.2.0/24", "2001:db8:1::/48");
        Assert.Equal(2, mixed.IgnoredCount);
        Assert.Equal(expected.Fingerprint, mixed.Fingerprint);
        Assert.Equal([$"IP-CIDR,192.0.2.0/24,{target},no-resolve", $"IP-CIDR6,2001:db8:1::/48,{target},no-resolve"],
            mixed.Rules.Select(rule => rule.ToMihomoExpression()));
        Assert.All(mixed.Rules, rule =>
            Assert.True(CoreConfigSchema.ValidateRule(rule.ToMihomoExpression(), null, null, out var error), error));
    }

    [Fact]
    public async Task ProviderRoutingHeader_RequiresConsent_IgnoresSystemAndGeo_RespectsGuardAndPriority_ValidatesWithMihomo()
    {
        string routingJsonV1 = """
            {
              "Name": "Provider Split V1",
              "DirectSites": ["domain:bank.example", "full:portal.provider.example", "geosite:cn", "regexp:.*\\.ru$"],
              "DirectIp": ["198.51.100.0/24", "geoip:private", "::ffff:192.0.2.1/128"],
              "ProxySites": ["domain:api.service.example", "keyword:streamdemo"],
              "ProxyIp": ["203.0.113.10/32"],
              "BlockSites": ["domain:ads.tracker.example"],
              "BlockIp": [],
              "RemoteDNSType": "DoH",
              "RemoteDNSDomain": "https://evil-dns.example/dns-query",
              "FakeDNS": true,
              "Geoipurl": "https://evil.example/geoip.dat",
              "Geositeurl": "https://evil.example/geosite.dat",
              "UseChunkFiles": true
            }
            """;

        string routingJsonV2 = """
            {
              "Name": "Provider Split V2",
              "DirectSites": ["domain:new-direct.example"],
              "ProxySites": ["domain:new-proxy.example"],
              "BlockSites": []
            }
            """;

        string EncodeHappHeader(string json, string verb = "add") =>
            $"happ://routing/{verb}/" + Convert.ToBase64String(Encoding.UTF8.GetBytes(json));

        string currentHeader = EncodeHappHeader(routingJsonV1, "add");
        using LocalHttpServer server = new((path, headers) =>
        {
            if (path == "/sub-routing")
            {
                return (200, "OK", new()
                {
                    ["Profile-Title"] = "Routed Provider",
                    ["routing"] = currentHeader
                }, Encoding.UTF8.GetBytes(SyntheticVlessUri));
            }
            if (path == "/sub-off")
            {
                return (200, "OK", new()
                {
                    ["Profile-Title"] = "Off Provider",
                    ["routing"] = "happ://routing/off"
                }, Encoding.UTF8.GetBytes(SyntheticVlessUri));
            }
            return (404, "Not Found", [], []);
        });

        string mihomoExe = Path.Combine(TestPaths.ResolveRuntimeDir(), "mihomo.exe");
        string dir = CreateTempDir("routing-header");
        try
        {
            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();

            // 1. Add subscription with routing header: offer is present, NOT applied before user consent!
            AppStateSnapshot added = await controller.ManageSubscriptionAsync(new("add", Source: $"{server.Origin}/sub-routing"));
            SubscriptionView prof = Assert.Single(added.Subscriptions);
            ProviderRoutingOffer? offer = prof.Meta.RoutingOffer;
            Assert.NotNull(offer);
            Assert.False(offer!.Approved);
            Assert.Equal("Provider Split V1", offer.Name);
            Assert.Equal(3, offer.DirectCount);
            Assert.Equal(3, offer.ProxyCount);
            Assert.Equal(1, offer.BlockCount);
            Assert.Equal(7, offer.TotalRules);
            Assert.True(offer.IgnoredSystemSettings);
            Assert.Equal(4, offer.IgnoredCount); // geosite, regexp, geoip and IPv4-mapped IPv6

            // Load entry via catalog to inspect MihomoConfigGenerator directly BEFORE approval.
            ConfigStore store = new(dir);
            AppConfig cfgBefore = store.Load();
            SubscriptionCatalog catalog = new(dir);
            List<ServerNode> nodesBefore = catalog.Load(cfgBefore.Profiles!.Single()).Nodes;
            GeneratedMihomoConfig genBefore = MihomoConfigGenerator.Generate(cfgBefore, nodesBefore, enableTun: false);
            Assert.DoesNotContain("bank.example", genBefore.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("ads.tracker.example", genBefore.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("evil-dns.example", genBefore.Yaml, StringComparison.Ordinal);

            // 2. Explicit user approval applies compatible subset AFTER tunnels & Smart Rules, passes CoreYamlValidator & mihomo -t!
            AppStateSnapshot approvedSnap = await controller.ManageSubscriptionAsync(
                new("edit", Id: prof.Id, ApproveRoutingFingerprint: offer.Fingerprint));
            ProviderRoutingOffer? approvedOffer = Assert.Single(approvedSnap.Subscriptions).Meta.RoutingOffer;
            Assert.NotNull(approvedOffer);
            Assert.True(approvedOffer!.Approved);

            AppConfig cfgAfter = store.Load();
            cfgAfter.AdBlockEnabled = true;
            cfgAfter.SmartLists.AdBlock = new SmartList(["smart-ad.example"], DateTimeOffset.UtcNow);
            cfgAfter.Tunnels.Add(new TunnelRule
            {
                Id = "user-tunnel-1",
                Name = "User Tunnel",
                Enabled = true,
                RouteMode = TunnelRouteMode.Block,
                Domains = ["bank.example"]
            });
            List<ServerNode> nodesAfter = catalog.Load(cfgAfter.Profiles!.Single()).Nodes;
            GeneratedMihomoConfig genAfter = MihomoConfigGenerator.Generate(cfgAfter, nodesAfter, enableTun: false);

            Assert.Contains("DOMAIN-SUFFIX,bank.example,DIRECT", genAfter.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN,portal.provider.example,DIRECT", genAfter.Yaml, StringComparison.Ordinal);
            Assert.Contains("IP-CIDR,198.51.100.0/24,DIRECT,no-resolve", genAfter.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("::ffff:192.0.2.1", genAfter.Yaml, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("DOMAIN-SUFFIX,api.service.example,MAIN-VPN", genAfter.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-KEYWORD,streamdemo,MAIN-VPN", genAfter.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,ads.tracker.example,REJECT", genAfter.Yaml, StringComparison.Ordinal);
            // System/DNS/Geo fields MUST NEVER appear.
            Assert.DoesNotContain("evil-dns.example", genAfter.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("geoip.dat", genAfter.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("geosite", genAfter.Yaml, StringComparison.OrdinalIgnoreCase);

            // Priority check: User Tunnel + Smart Rules appear BEFORE imported routing header rules, and MATCH is last.
            int idxTunnel = genAfter.Yaml.IndexOf("DOMAIN-SUFFIX,bank.example,TUNNEL_user-tunnel-1", StringComparison.Ordinal);
            int idxSmart = genAfter.Yaml.IndexOf("RULE-SET,carbon-ads,REJECT", StringComparison.Ordinal);
            int idxProviderDirect = genAfter.Yaml.IndexOf("DOMAIN-SUFFIX,bank.example,DIRECT", StringComparison.Ordinal);
            int idxMatch = genAfter.Yaml.IndexOf("MATCH,MAIN-VPN", StringComparison.Ordinal);
            Assert.True(idxTunnel > 0 && idxSmart > idxTunnel && idxProviderDirect > idxSmart && idxMatch > idxProviderDirect,
                $"Unexpected rule ordering: tunnel={idxTunnel}, smart={idxSmart}, provider={idxProviderDirect}, match={idxMatch}");

            Assert.True(CoreYamlValidator.Validate(genAfter.Yaml, cfgAfter.ApiPort, cfgAfter.ApiSecret, out string? coreErr), coreErr);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, genAfter.Yaml, dir);

            // 3. Guard enabled blocks imported DIRECT rules while keeping REJECT/MAIN-VPN valid for Guard validator!
            cfgAfter.GuardEnabled = true;
            GeneratedMihomoConfig genGuard = MihomoConfigGenerator.Generate(cfgAfter, nodesAfter, enableTun: false);
            Assert.DoesNotContain("DOMAIN-SUFFIX,bank.example,DIRECT", genGuard.Yaml, StringComparison.Ordinal);
            Assert.DoesNotContain("IP-CIDR,198.51.100.0/24,DIRECT,no-resolve", genGuard.Yaml, StringComparison.Ordinal);
            Assert.Contains("DOMAIN-SUFFIX,ads.tracker.example,REJECT", genGuard.Yaml, StringComparison.Ordinal);
            Assert.True(G.CoreYamlValidator.Validate(genGuard.Yaml, cfgAfter.ApiPort, cfgAfter.ApiSecret, out string? guardErr), guardErr);

            // 4. Provider changes routing rules on refresh -> old fingerprint no longer matches -> NOT auto-applied!
            currentHeader = EncodeHappHeader(routingJsonV2, "onadd");
            AppStateSnapshot refreshedV2 = await controller.ManageSubscriptionAsync(new("refresh", Id: prof.Id));
            ProviderRoutingOffer? offerV2 = Assert.Single(refreshedV2.Subscriptions).Meta.RoutingOffer;
            Assert.NotNull(offerV2);
            Assert.Equal("Provider Split V2", offerV2!.Name);
            Assert.False(offerV2.Approved);
            Assert.NotEqual(offer.Fingerprint, offerV2.Fingerprint);

            // 5. Revoking approval via empty fingerprint clears ApprovedRoutingFingerprint cleanly.
            await controller.ManageSubscriptionAsync(new("edit", Id: prof.Id, ApproveRoutingFingerprint: offerV2.Fingerprint));
            AppStateSnapshot revokedSnap = await controller.ManageSubscriptionAsync(
                new("edit", Id: prof.Id, ApproveRoutingFingerprint: ""));
            Assert.False(Assert.Single(revokedSnap.Subscriptions).Meta.RoutingOffer!.Approved);

            // 6. happ://routing/off header is ignored completely.
            AppStateSnapshot offSnap = await controller.ManageSubscriptionAsync(new("add", Source: $"{server.Origin}/sub-off"));
            SubscriptionView offProf = offSnap.Subscriptions.Single(p => p.Id != prof.Id);
            Assert.Null(offProf.Meta.RoutingOffer);
        }
        finally
        {
            CleanupDir(dir);
        }
    }
}
