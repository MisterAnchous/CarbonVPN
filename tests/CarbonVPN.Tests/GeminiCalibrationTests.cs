using System.Net;
using System.Net.Sockets;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class GeminiCalibrationTests(Xunit.Abstractions.ITestOutputHelper output)
{
    private static string RuntimeDir => TestPaths.ResolveRuntimeDir();
    private static string MihomoExe => TestPaths.ResolveMihomoExe();

    [Fact]
    public void ClassifyGeminiApiResponse_ExtractsGoogleGeoCountryFromMgUcDbAndB4pZbd()
    {
        Assert.Equal("https://www.google.com/", GeminiCalibrationService.ApiProbeUrl);
        Assert.Equal(512 * 1024, MihomoGeminiNodeProber.MaxApiBodyBytes);
        Assert.Equal(60, GeminiCalibrationService.MaxCandidatesPerRun);

        string[] blockedCodes = ["RU", "BY", "CN", "HK", "CU", "IR", "SY", "KP"];
        foreach (string code in blockedCodes)
        {
            GeminiProbeResult res1 = GeminiCalibrationService.ClassifyGeminiApiResponse(
                200,
                $"<script>var x={{\"MgUcDb\":\"{code}\",\"B4pZbd\":\"{code}\"}};</script>");
            Assert.Equal(GeminiProbeVerdict.GeoBlocked, res1.Verdict);
            Assert.Equal(code, res1.Detail);

            GeminiProbeResult res2 = GeminiCalibrationService.ClassifyGeminiApiResponse(
                200,
                $"<script>var x={{\"B4pZbd\": \"{code}\"}};</script>");
            Assert.Equal(GeminiProbeVerdict.GeoBlocked, res2.Verdict);
            Assert.Equal(code, res2.Detail);
        }

        GeminiProbeResult mixedBlocked = GeminiCalibrationService.ClassifyGeminiApiResponse(
            200,
            "<script>{\"MgUcDb\":\"US\",\"B4pZbd\":\"RU\"}</script>");
        Assert.Equal(GeminiProbeVerdict.GeoBlocked, mixedBlocked.Verdict);
        Assert.Equal("RU", mixedBlocked.Detail);

        string padding = new('x', 195 * 1024);
        string[] cleanCodes = ["NZ", "US", "CA", "AU", "JP", "SG", "GB", "DE", "NL", "CH", "IE", "SE", "NO", "FR"];
        foreach (string code in cleanCodes)
        {
            string html = code == "NZ"
                ? $"<html><body>{padding}<script>{{\"MgUcDb\":\"{code}\",\"B4pZbd\":\"{code}\"}}</script></body></html>"
                : $"<html><body><script>{{\"MgUcDb\":\"{code}\",\"B4pZbd\":\"{code}\"}}</script></body></html>";
            GeminiProbeResult res = GeminiCalibrationService.ClassifyGeminiApiResponse(200, html);
            Assert.Equal(GeminiProbeVerdict.Clean, res.Verdict);
            Assert.Equal(code, res.Detail);
        }

        Assert.Equal(GeminiProbeVerdict.NetworkError, GeminiCalibrationService.ClassifyGeminiApiResponse(200, "<html><body>Consent page without geo markers</body></html>").Verdict);
        Assert.Equal(GeminiProbeVerdict.NetworkError, GeminiCalibrationService.ClassifyGeminiApiResponse(200, string.Empty).Verdict);
        Assert.Equal(GeminiProbeVerdict.NetworkError, GeminiCalibrationService.ClassifyGeminiApiResponse(200, "{\"MgUcDb\":\"nz\"}").Verdict);
        Assert.Equal(GeminiProbeVerdict.NetworkError, GeminiCalibrationService.ClassifyGeminiApiResponse(403, "{\"MgUcDb\":\"US\"}").Verdict);
        Assert.Equal(GeminiProbeVerdict.NetworkError, GeminiCalibrationService.ClassifyGeminiApiResponse(429, "{\"MgUcDb\":\"US\"}").Verdict);
        Assert.Equal(GeminiProbeVerdict.NetworkError, GeminiCalibrationService.ClassifyGeminiApiResponse(502, "{\"MgUcDb\":\"US\"}").Verdict);

        Assert.Equal(
            GeminiProbeVerdict.GeoBlocked,
            GeminiCalibrationService.ClassifyGeminiWebResponse(
                200,
                "https://gemini.google.com/app",
                "<html><body>Gemini isn't currently supported in your country.</body></html>"));
        Assert.Equal(
            GeminiProbeVerdict.Clean,
            GeminiCalibrationService.ClassifyGeminiWebResponse(
                200,
                "https://gemini.google.com/app",
                "<html><head><title>Gemini</title></head><body>OK</body></html>"));
    }

    [Fact]
    public void SelectCandidates_ExcludesRuBridgesAndAutoAndInterleavesByRegionTierEuropeFirst()
    {
        List<ServerNode> nodes =
        [
            new() { Name = "🇷🇺 Россия, Москва #1", CountryCode = "RU", Protocol = "vless", PingMs = 20 },
            new() { Name = "Москва скрытый узел", CountryCode = "OTHER", Protocol = "vless", PingMs = 15 },
            new() { Name = "🇺🇸 США Мост #1", CountryCode = "US", Protocol = "vless", PingMs = 50, IsBridge = true },
            new() { Name = "🇩🇪 Germany Bridge #2", CountryCode = "DE", Protocol = "vless", PingMs = 30 },
            new() { Name = "🇺🇸 Авто США", CountryCode = "US", Protocol = "vless", PingMs = 45, IsAuto = true },
            new() { Name = "🇪🇺 Auto-Select Europe", CountryCode = "EU", Protocol = "vless", PingMs = 25 },
            new() { Name = "🇳🇱 Load-Balance NL", CountryCode = "NL", Protocol = "vless", PingMs = 31 },

            new() { Name = "🇳🇱 Нидерланды #1", CountryCode = "NL", Protocol = "vless", PingMs = 29 },
            new() { Name = "🇳🇱 Нидерланды #2", CountryCode = "NL", Protocol = "vless", PingMs = 35 },
            new() { Name = "🇳🇱 Нидерланды #3", CountryCode = "NL", Protocol = "vless", PingMs = 42 },
            new() { Name = "🇨🇭 Швейцария #1", CountryCode = "CH", Protocol = "vless", PingMs = 38 },
            new() { Name = "🇩🇪 Германия #1", CountryCode = "DE", Protocol = "vless", PingMs = 44 },

            new() { Name = "🇹🇷 Турция #1", CountryCode = "TR", Protocol = "vless", PingMs = 55 },
            new() { Name = "🇺🇸 США #1", CountryCode = "US", Protocol = "vless", PingMs = 100 },
            new() { Name = "🇨🇦 Канада #1", CountryCode = "CA", Protocol = "vless", PingMs = 105 },

            new() { Name = "🇸🇬 Сингапур #1", CountryCode = "SG", Protocol = "vless", PingMs = 120 },
            new() { Name = "🇦🇺 Австралия #1", CountryCode = "AU", Protocol = "vless", PingMs = 341 },

            new() { Name = "🇧🇷 Бразилия #1", CountryCode = "BR", Protocol = "vless", PingMs = 210 },

            new() { Name = "🇩🇪 Германия LTE #1", CountryCode = "DE", Protocol = "vless", PingMs = 40, IsLte = true }
        ];

        Assert.Equal(0, GeminiCalibrationService.GetRegionPriority("CH"));
        Assert.Equal(0, GeminiCalibrationService.GetRegionPriority("NL"));
        Assert.Equal(1, GeminiCalibrationService.GetRegionPriority("US"));
        Assert.Equal(1, GeminiCalibrationService.GetRegionPriority("TR"));
        Assert.Equal(1, GeminiCalibrationService.GetRegionPriority("KZ"));
        Assert.Equal(2, GeminiCalibrationService.GetRegionPriority("AU"));
        Assert.Equal(2, GeminiCalibrationService.GetRegionPriority("NZ"));
        Assert.Equal(3, GeminiCalibrationService.GetRegionPriority("BR"));

        List<ServerNode> selected = GeminiCalibrationService.SelectCandidates(nodes, hotspotLteMode: false);
        List<string> names = [.. selected.Select(n => n.Name)];

        Assert.DoesNotContain("🇷🇺 Россия, Москва #1", names);
        Assert.DoesNotContain("Москва скрытый узел", names);
        Assert.DoesNotContain("🇺🇸 США Мост #1", names);
        Assert.DoesNotContain("🇩🇪 Germany Bridge #2", names);
        Assert.DoesNotContain("🇺🇸 Авто США", names);
        Assert.DoesNotContain("🇪🇺 Auto-Select Europe", names);
        Assert.DoesNotContain("🇳🇱 Load-Balance NL", names);

        Assert.Equal(
            [
                "🇳🇱 Нидерланды #1",
                "🇳🇱 Нидерланды #2",
                "🇨🇭 Швейцария #1",
                "🇩🇪 Германия #1",
                "🇳🇱 Нидерланды #3",
                "🇹🇷 Турция #1",
                "🇺🇸 США #1",
                "🇨🇦 Канада #1",
                "🇸🇬 Сингапур #1",
                "🇦🇺 Австралия #1",
                "🇧🇷 Бразилия #1",
                "🇩🇪 Германия LTE #1"
            ],
            names);
    }

    [Fact]
    public async Task Generate_EmitsStandaloneSmartGoogleAiAboveManualTunnels_OmitsWhenDisabled_AndPassesRealMihomoValidation()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            Assert.Equal(MihomoConfigGenerator.DefaultProbePort, cfg.ProbePort);
            Assert.False(cfg.GeminiCalibrationEnabled);
            Assert.Null(cfg.GeminiCalibrationActiveNode);

            cfg.MixedPort = 29210;
            cfg.ApiPort = 29211;
            cfg.ProbePort = 29212;
            cfg.GeminiCalibrationEnabled = true;
            cfg.GeminiCalibrationActiveNode = "🇺🇸 США #1";

            TunnelRule manualGoogle = new()
            {
                Id = "manual_google",
                Name = "Manual Google",
                Enabled = true,
                AlwaysOn = true,
                KillSwitch = false,
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = "🇩🇪 Германия #1",
                Domains = ["gemini.google.com"]
            };
            cfg.Tunnels.Add(manualGoogle);

            List<ServerNode> nodes = CreateSampleStaticNodes();

            GeneratedMihomoConfig enabledCfg = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            // Hidden PROBE-SELECT group + loopback HTTP listener
            Assert.Contains("listeners:", enabledCfg.Yaml);
            Assert.Contains($"name: {MihomoConfigGenerator.ProbeListenerName}", enabledCfg.Yaml);
            Assert.Contains("listen: 127.0.0.1", enabledCfg.Yaml);
            Assert.Contains("port: 29212", enabledCfg.Yaml);
            Assert.Contains($"proxy: {MihomoConfigGenerator.ProbeSelectGroupName}", enabledCfg.Yaml);
            Assert.Contains($"name: {MihomoConfigGenerator.ProbeSelectGroupName}", enabledCfg.Yaml);
            Assert.Contains("hidden: true", enabledCfg.Yaml);

            // Built-in SMART_GOOGLE_AI group and active node
            Assert.Equal("🇺🇸 США #1", enabledCfg.ActiveSmartGoogleAiNode);
            Assert.Contains($"name: {MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);

            // All required processes (including Google Gemini desktop for Windows), domains, Kill-Switch REJECT fallbacks, and DNS nameserver-policy
            Assert.Contains("Gemini.exe", MihomoConfigGenerator.SmartGoogleAiProcesses);
            Assert.Contains("GeminiAppLauncher.exe", MihomoConfigGenerator.SmartGoogleAiProcesses);
            Assert.Contains("GeminiConnector.exe", MihomoConfigGenerator.SmartGoogleAiProcesses);

            foreach (string proc in MihomoConfigGenerator.SmartGoogleAiProcesses)
            {
                Assert.Contains($"PROCESS-NAME,{proc},{MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);
                Assert.DoesNotContain($"PROCESS-NAME,{proc},REJECT", enabledCfg.Yaml);
            }

            foreach (string domain in MihomoConfigGenerator.SmartGoogleAiDomains)
            {
                Assert.Contains($"DOMAIN-SUFFIX,{domain},{MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);
                Assert.DoesNotContain($"DOMAIN-SUFFIX,{domain},REJECT", enabledCfg.Yaml);
                Assert.Contains($"+.{domain}:", enabledCfg.Yaml);
            }

            Assert.Contains($"https://1.1.1.1/dns-query#{MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);

            // SMART_GOOGLE_AI rules MUST appear ABOVE user tunnels!
            int smartRuleIdx = enabledCfg.Yaml.IndexOf($"DOMAIN-SUFFIX,gemini.google.com,{MihomoConfigGenerator.SmartGoogleAiGroupName}", StringComparison.Ordinal);
            int manualRuleIdx = enabledCfg.Yaml.IndexOf("DOMAIN-SUFFIX,gemini.google.com,TUNNEL_manual_google", StringComparison.Ordinal);
            Assert.True(smartRuleIdx > 0);
            Assert.True(manualRuleIdx > smartRuleIdx, "SMART_GOOGLE_AI rules must precede manual tunnels.");

            foreach (string desktopProc in new[] { "Gemini.exe", "GeminiAppLauncher.exe", "GeminiConnector.exe" })
            {
                int procSmartIdx = enabledCfg.Yaml.IndexOf($"PROCESS-NAME,{desktopProc},{MihomoConfigGenerator.SmartGoogleAiGroupName}", StringComparison.Ordinal);
                Assert.True(procSmartIdx > 0);
                Assert.True(manualRuleIdx > procSmartIdx, $"{desktopProc} SMART_GOOGLE_AI rule must precede manual tunnels.");
            }

            // DNS policy for +.gemini.google.com must point to SMART_GOOGLE_AI, winning over manual_google!
            int dnsEntryIdx = enabledCfg.Yaml.IndexOf("+.gemini.google.com:", StringComparison.Ordinal);
            Assert.True(dnsEntryIdx > 0);
            string dnsSnippet = enabledCfg.Yaml.Substring(dnsEntryIdx, Math.Min(160, enabledCfg.Yaml.Length - dnsEntryIdx));
            Assert.Contains($"#{MihomoConfigGenerator.SmartGoogleAiGroupName}", dnsSnippet);

            // Manual tunnel rule MUST NOT be mutated!
            Assert.Equal(["gemini.google.com"], manualGoogle.Domains);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, enabledCfg.Yaml, workDir);

            // Disabling Smart Calibration completely removes SMART_GOOGLE_AI group, rules, and DNS overrides.
            cfg.GeminiCalibrationEnabled = false;
            GeneratedMihomoConfig disabledCfg = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            Assert.Null(disabledCfg.ActiveSmartGoogleAiNode);
            Assert.DoesNotContain(MihomoConfigGenerator.SmartGoogleAiGroupName, disabledCfg.Yaml);
            Assert.DoesNotContain("PROCESS-NAME,Antigravity.exe,", disabledCfg.Yaml);
            Assert.DoesNotContain("PROCESS-NAME,Gemini.exe,", disabledCfg.Yaml);
            Assert.DoesNotContain("PROCESS-NAME,GeminiAppLauncher.exe,", disabledCfg.Yaml);
            Assert.DoesNotContain("PROCESS-NAME,GeminiConnector.exe,", disabledCfg.Yaml);
            Assert.DoesNotContain("DOMAIN-SUFFIX,gstatic.com,", disabledCfg.Yaml);
            Assert.DoesNotContain("DOMAIN-SUFFIX,googleapis.com,", disabledCfg.Yaml);
            Assert.Contains("DOMAIN-SUFFIX,gemini.google.com,TUNNEL_manual_google", disabledCfg.Yaml);

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, disabledCfg.Yaml, workDir);
        }
        finally
        {
            if (Directory.Exists(workDir))
            {
                Directory.Delete(workDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task CalibrationService_BuildsHotReserveFailsOverInstantlyAndRefillsOnExhaustion()
    {
        List<ServerNode> nodes =
        [
            new() { Name = "🇩🇪 DE Blocked API", CountryCode = "DE", Protocol = "vless", PingMs = 30 },
            new() { Name = "🇩🇪 DE Blocked Web", CountryCode = "DE", Protocol = "vless", PingMs = 35 },
            new() { Name = "🇳🇱 NL Slow Probe", CountryCode = "NL", Protocol = "vless", PingMs = null },
            new() { Name = "🇨🇭 CH Fast Clean", CountryCode = "CH", Protocol = "vless", PingMs = 58 },
            new() { Name = "🇦🇹 AT Medium Clean", CountryCode = "AT", Protocol = "vless", PingMs = 74 },
            new() { Name = "🇺🇸 US Clean #4", CountryCode = "US", Protocol = "vless", PingMs = 125 },
            new() { Name = "🇸🇬 SG Clean #5", CountryCode = "SG", Protocol = "vless", PingMs = 175 },
            new() { Name = "🇦🇺 AU Clean #6", CountryCode = "AU", Protocol = "vless", PingMs = 341 }
        ];

        FakeGeminiProber prober = new()
        {
            ApiVerdicts =
            {
                ["🇩🇪 DE Blocked API"] = GeminiProbeVerdict.GeoBlocked,
                ["🇩🇪 DE Blocked Web"] = GeminiProbeVerdict.Clean,
                ["🇳🇱 NL Slow Probe"] = GeminiProbeVerdict.Clean,
                ["🇨🇭 CH Fast Clean"] = GeminiProbeVerdict.Clean,
                ["🇦🇹 AT Medium Clean"] = GeminiProbeVerdict.Clean,
                ["🇺🇸 US Clean #4"] = GeminiProbeVerdict.Clean,
                ["🇸🇬 SG Clean #5"] = GeminiProbeVerdict.Clean,
                ["🇦🇺 AU Clean #6"] = GeminiProbeVerdict.Clean
            },
            ProbeElapsedMs =
            {
                ["🇳🇱 NL Slow Probe"] = 620,
                ["🇨🇭 CH Fast Clean"] = 180,
                ["🇦🇹 AT Medium Clean"] = 240,
                ["🇺🇸 US Clean #4"] = 410,
                ["🇸🇬 SG Clean #5"] = 580,
                ["🇦🇺 AU Clean #6"] = 1200
            },
            WebVerdicts =
            {
                ["🇩🇪 DE Blocked Web"] = GeminiProbeVerdict.GeoBlocked,
                ["🇨🇭 CH Fast Clean"] = GeminiProbeVerdict.Clean
            }
        };

        List<string> appliedNodes = [];
        using GeminiCalibrationService service = new();

        bool ok = await service.CalibrateAsync(
            nodes,
            prober,
            (nodeName, _) =>
            {
                appliedNodes.Add(nodeName);
                return Task.CompletedTask;
            },
            confirmFirstCandidateOnWeb: true,
            targetCleanPoolSize: 4);

        Assert.True(ok);
        Assert.Equal(["🇨🇭 CH Fast Clean"], appliedNodes);

        GeminiCalibrationStatus status = service.BuildStatusSnapshot(true);
        Assert.Equal("ready", status.Status);
        Assert.Equal("🇨🇭 CH Fast Clean", status.ActiveNode);
        Assert.Equal(58, status.ActiveNodePingMs);
        Assert.Equal(3, status.ReserveCount);
        Assert.Equal(["🇦🇹 AT Medium Clean", "🇺🇸 US Clean #4", "🇳🇱 NL Slow Probe"], status.ReserveNodes);
        Assert.NotNull(status.LastCheckedAt);
        Assert.Null(status.LastError);

        int callsBefore = prober.ApiProbeLog.Count;
        GeminiWatchdogOutcome healthy = await service.CheckCurrentAndFailoverAsync(
            "🇨🇭 CH Fast Clean",
            nodes,
            prober,
            (n, _) => { appliedNodes.Add(n); return Task.CompletedTask; },
            targetCleanPoolSize: 4);
        Assert.Equal(GeminiWatchdogOutcome.Healthy, healthy);
        Assert.Equal(callsBefore + 1, prober.ApiProbeLog.Count);
        Assert.Single(appliedNodes);

        prober.ApiVerdicts["🇨🇭 CH Fast Clean"] = GeminiProbeVerdict.GeoBlocked;
        callsBefore = prober.ApiProbeLog.Count;
        GeminiWatchdogOutcome failover1 = await service.CheckCurrentAndFailoverAsync(
            "🇨🇭 CH Fast Clean",
            nodes,
            prober,
            (n, _) => { appliedNodes.Add(n); return Task.CompletedTask; },
            targetCleanPoolSize: 4);
        Assert.Equal(GeminiWatchdogOutcome.FailedOverFromReserve, failover1);
        Assert.Equal(callsBefore + 1, prober.ApiProbeLog.Count);
        Assert.Equal("🇦🇹 AT Medium Clean", appliedNodes[^1]);
        Assert.Equal(74, service.BuildStatusSnapshot(true).ActiveNodePingMs);
        Assert.Equal(2, service.BuildStatusSnapshot(true).ReserveCount);

        prober.ApiVerdicts["🇦🇹 AT Medium Clean"] = GeminiProbeVerdict.GeoBlocked;
        Assert.Equal(
            GeminiWatchdogOutcome.FailedOverFromReserve,
            await service.CheckCurrentAndFailoverAsync(
                "🇦🇹 AT Medium Clean", nodes, prober, (n, _) => { appliedNodes.Add(n); return Task.CompletedTask; }, targetCleanPoolSize: 4));
        Assert.Equal("🇺🇸 US Clean #4", appliedNodes[^1]);

        prober.ApiVerdicts["🇺🇸 US Clean #4"] = GeminiProbeVerdict.GeoBlocked;
        Assert.Equal(
            GeminiWatchdogOutcome.FailedOverFromReserve,
            await service.CheckCurrentAndFailoverAsync(
                "🇺🇸 US Clean #4", nodes, prober, (n, _) => { appliedNodes.Add(n); return Task.CompletedTask; }, targetCleanPoolSize: 4));
        Assert.Equal("🇳🇱 NL Slow Probe", appliedNodes[^1]);
        Assert.Equal(0, service.BuildStatusSnapshot(true).ReserveCount);

        prober.ApiVerdicts["🇳🇱 NL Slow Probe"] = GeminiProbeVerdict.GeoBlocked;
        GeminiWatchdogOutcome refilled = await service.CheckCurrentAndFailoverAsync(
            "🇳🇱 NL Slow Probe",
            nodes,
            prober,
            (n, _) => { appliedNodes.Add(n); return Task.CompletedTask; },
            targetCleanPoolSize: 4);
        Assert.Equal(GeminiWatchdogOutcome.RefilledPool, refilled);
        Assert.Equal("🇸🇬 SG Clean #5", appliedNodes[^1]);
        GeminiCalibrationStatus afterRefill = service.BuildStatusSnapshot(true);
        Assert.Equal("🇸🇬 SG Clean #5", afterRefill.ActiveNode);
        Assert.Equal(175, afterRefill.ActiveNodePingMs);
        Assert.Equal(["🇦🇺 AU Clean #6"], afterRefill.ReserveNodes);
    }

    [Fact]
    public async Task CalibrationService_WhenNoCleanNodesFound_SetsErrorAndDoesNotApplyAnyNode()
    {
        List<ServerNode> nodes =
        [
            new() { Name = "🇺🇸 US #1", CountryCode = "US", Protocol = "vless", PingMs = 100 },
            new() { Name = "🇩🇪 DE #1", CountryCode = "DE", Protocol = "vless", PingMs = 40 }
        ];
        FakeGeminiProber prober = new()
        {
            DefaultApiVerdict = GeminiProbeVerdict.GeoBlocked
        };

        List<string> applied = [];
        using GeminiCalibrationService service = new();
        bool ok = await service.CalibrateAsync(
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; });

        Assert.False(ok);
        Assert.Empty(applied);
        GeminiCalibrationStatus status = service.BuildStatusSnapshot(true);
        Assert.Equal("error", status.Status);
        Assert.Equal(0, status.ReserveCount);
        Assert.NotNull(status.LastError);
        Assert.Equal(AppLocalization.F("gemini.noCleanNodes", nodes.Count), status.LastError);
    }

    [Fact]
    public async Task ToggleSmartGoogleAi_NeverCreatesMutatesOrDeletesUserTunnels_AndRequiresSubscription()
    {
        string emptyDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_SmartNoSub_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(emptyDir);
        try
        {
            using VpnController noSubController = new(emptyDir, RuntimeDir) { IsSelfTestMode = true };
            await noSubController.InitializeAsync();
            InvalidOperationException ex = await Assert.ThrowsAsync<InvalidOperationException>(
                () => noSubController.SetGeminiCalibrationSettingsAsync(enabled: true));
            Assert.Equal(AppLocalization.T("gemini.addSubscriptionFirst", noSubController.GetSnapshot().Language), ex.Message);
            Assert.Empty(noSubController.GetSnapshot().Tunnels);
        }
        finally
        {
            if (Directory.Exists(emptyDir))
            {
                Directory.Delete(emptyDir, recursive: true);
            }
        }

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_SmartNoMut_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, """
            proxies:
              - name: "🇨🇭 Швейцария #1"
                type: vless
                server: 198.51.100.52
                port: 443
                uuid: "00000000-0000-0000-0000-000000000052"
            """);

        // 1. Clean config: enabling Smart Calibration must NOT create any tunnel in config.json!
        using (VpnController cleanController = new(tempDir, RuntimeDir, seedFile) { IsSelfTestMode = true })
        {
            await cleanController.InitializeAsync();
            Assert.Empty(cleanController.GetSnapshot().Tunnels);

            AppStateSnapshot enabled = await cleanController.SetGeminiCalibrationSettingsAsync(enabled: true);
            Assert.True(enabled.GeminiCalibration.Enabled);
            Assert.Empty(enabled.Tunnels);

            AppStateSnapshot disabled = await cleanController.SetGeminiCalibrationSettingsAsync(enabled: false);
            Assert.False(disabled.GeminiCalibration.Enabled);
            Assert.Empty(disabled.Tunnels);
        }

        // 2. Existing manual tunnel + legacy google_ai_auto: toggling must not create, edit, disable, or delete them.
        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "manual_ai",
            Name = "Gemini & Antigravity",
            Enabled = true,
            AlwaysOn = true,
            KillSwitch = true,
            RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "🇨🇭 Швейцария #1",
            Processes = ["Antigravity.exe"],
            Domains = ["gemini.google.com", "custom-ai.example"]
        });
        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "google_ai_auto",
            Name = "Google Gemini",
            Enabled = false,
            AlwaysOn = true,
            KillSwitch = true,
            RouteMode = TunnelRouteMode.PinnedServer,
            Domains = ["gemini.google.com"]
        });
        store.Save(cfg);

        using VpnController controller = new(tempDir, RuntimeDir, seedFile) { IsSelfTestMode = true };
        try
        {
            await controller.InitializeAsync();
            AppStateSnapshot on = await controller.SetGeminiCalibrationSettingsAsync(enabled: true);
            Assert.True(on.GeminiCalibration.Enabled);
            Assert.Equal(2, on.Tunnels.Count);
            TunnelRule manualOn = on.Tunnels.Single(t => t.Id == "manual_ai");
            Assert.True(manualOn.Enabled);
            Assert.Equal(["gemini.google.com", "custom-ai.example"], manualOn.Domains);
            Assert.False(on.Tunnels.Single(t => t.Id == "google_ai_auto").Enabled);

            AppStateSnapshot off = await controller.SetGeminiCalibrationSettingsAsync(enabled: false);
            Assert.False(off.GeminiCalibration.Enabled);
            Assert.Equal(2, off.Tunnels.Count);
            Assert.True(off.Tunnels.Single(t => t.Id == "manual_ai").Enabled);
            Assert.Equal(["gemini.google.com", "custom-ai.example"], off.Tunnels.Single(t => t.Id == "manual_ai").Domains);
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task VpnController_SelfTestMode_SmartGoogleAiOverridesManualTunnel_FailsOverAndHotReloadsCleanly(bool stalled)
    {
        Assert.True(File.Exists(MihomoExe), $"Expected mihomo.exe at '{MihomoExe}'.");

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_SmartE2E_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using TaggedFakeSocks5Proxy socksUs1 = new("US1");
        using TaggedFakeSocks5Proxy socksUs2 = new("US2");
        using TaggedFakeSocks5Proxy socksDe1 = new("DE1");
        using TaggedFakeSocks5Proxy socksKeep = new("KEEP");
        socksUs1.Start();
        socksUs2.Start();
        socksDe1.Start();
        socksKeep.Start();

        string seedYaml = $"""
            proxies:
              - name: "🇺🇸 США #1"
                type: socks5
                server: 127.0.0.2
                port: {socksUs1.Port}
              - name: "🇺🇸 США #2"
                type: socks5
                server: 127.0.0.2
                port: {socksUs2.Port}
              - name: "🇩🇪 Германия #1"
                type: socks5
                server: 127.0.0.2
                port: {socksDe1.Port}
              - name: "🇷🇺 Москва #1"
                type: socks5
                server: 127.0.0.2
                port: {socksKeep.Port}
            """;
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, seedYaml);

        int mixedPort = GetFreePort();
        int apiPort = GetFreePort();
        int probePort = GetFreePort();

        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.MainVpnEnabled = false;
        cfg.MixedPort = mixedPort;
        cfg.ApiPort = apiPort;
        cfg.ProbePort = probePort;
        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "manual_google",
            Name = "Manual Google",
            Enabled = true,
            AlwaysOn = true,
            RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "🇩🇪 Германия #1",
            Domains = ["gemini.google.com"]
        });
        cfg.Tunnels.Add(new TunnelRule
        {
            Id = "keep",
            Name = "Keep Tunnel",
            Enabled = true,
            AlwaysOn = true,
            RouteMode = TunnelRouteMode.PinnedServer,
            TargetKey = "🇷🇺 Москва #1",
            Domains = ["keep-target.invalid"]
        });
        store.Save(cfg);

        FakeGeminiProber fakeProber = new()
        {
            ApiVerdicts =
            {
                ["🇺🇸 США #1"] = GeminiProbeVerdict.Clean,
                ["🇺🇸 США #2"] = GeminiProbeVerdict.Clean,
                ["🇩🇪 Германия #1"] = GeminiProbeVerdict.GeoBlocked
            },
            ProbeElapsedMs =
            {
                ["🇺🇸 США #1"] = 160,
                ["🇺🇸 США #2"] = 280
            }
        };

        using VpnController controller = new(tempDir, RuntimeDir, seedFile)
        {
            IsSelfTestMode = true,
            GeminiProberFactory = (_, _) => fakeProber,
            GeminiWatchdogRetryDelay = stalled ? GeminiCalibrationService.DefaultWatchdogRetryDelay : TimeSpan.Zero,
            RecoveryProbeForTests = stalled ? (_, _) => throw new InvalidOperationException("No main route") : null
        };

        try
        {
            await controller.InitializeAsync();
            mixedPort = (await controller.StartCoreAsync(bypassForeignCheck: true)).MixedPort;

            // Before Smart Calibration is enabled: gemini.google.com routes through manual_google (DE1), keep via KEEP.
            using TcpClient keepClient = await OpenHttpConnectTunnelAsync(mixedPort, "keep-target.invalid", 443);
            Assert.Equal("KEEP:PING", await TaggedEchoAsync(keepClient));
            using (TcpClient manualBefore = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443))
            {
                Assert.Equal("DE1:PING", await TaggedEchoAsync(manualBefore));
            }

            // Enable Smart Calibration (no tunnels created/mutated) and verify isolated PROBE-SELECT listener.
            AppStateSnapshot enabled = await controller.SetGeminiCalibrationSettingsAsync(enabled: true);
            Assert.True(enabled.GeminiCalibration.Enabled);
            Assert.Equal(2, enabled.Tunnels.Count);
            Assert.Equal("KEEP:PING", await TaggedEchoAsync(keepClient));

            using (MihomoApiClient directApi = new(Assert.IsType<int>(controller.ActiveApiPort), Assert.IsType<string>(controller.ActiveApiSecret)))
            {
                await directApi.SelectProxyAsync(MihomoConfigGenerator.ProbeSelectGroupName, "🇺🇸 США #2");
            }
            using (TcpClient probeConn = await OpenHttpConnectTunnelAsync(probePort, "www.google.com", 443))
            {
                Assert.Equal("US2:PING", await TaggedEchoAsync(probeConn));
            }

            // Run calibration -> SMART_GOOGLE_AI selects US #1 (reserve: US #2) and overrides manual_google!
            AppStateSnapshot calibrated = await controller.RunGeminiCalibrationNowAsync();
            Assert.Equal("ready", calibrated.GeminiCalibration.Status);
            Assert.Equal("🇺🇸 США #1", calibrated.GeminiCalibration.ActiveNode);
            Assert.Equal(1, calibrated.GeminiCalibration.ReserveCount);
            Assert.Equal(["🇺🇸 США #2"], calibrated.GeminiCalibration.ReserveNodes);
            // Manual tunnel stays untouched on DE #1!
            Assert.Equal("🇩🇪 Германия #1", calibrated.Tunnels.Single(t => t.Id == "manual_google").TargetKey);

            using TcpClient geminiUs1 = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443);
            Assert.Equal("US1:PING", await TaggedEchoAsync(geminiUs1));
            using (TcpClient gstaticUs1 = await OpenHttpConnectTunnelAsync(mixedPort, "fonts.gstatic.com", 443))
            {
                Assert.Equal("US1:PING", await TaggedEchoAsync(gstaticUs1));
            }
            Assert.Equal("KEEP:PING", await TaggedEchoAsync(keepClient));

            var outage = new System.Diagnostics.Stopwatch();
            int previous = fakeProber.ApiProbeLog.Count;
            if (stalled)
            {
                // No UI streaming or manual watchdog call. Silence is harmless.
                // Continued output after a two-way exchange is a hint, and a
                // separately confirmed failure is what permits the switch.
                await Task.Delay(4200);
                Assert.Equal(previous, fakeProber.ApiProbeLog.Count);
                Assert.Equal("US1:PING", await TaggedEchoAsync(geminiUs1));
                fakeProber.ApiVerdicts["🇺🇸 США #1"] = GeminiProbeVerdict.NetworkError;
                outage.Start();
                socksUs1.Silent = true;
                using var expiry = new CancellationTokenSource(TimeSpan.FromSeconds(18));
                while (controller.GetSnapshot().GeminiCalibration.ActiveNode != "🇺🇸 США #2")
                {
                    try { await geminiUs1.GetStream().WriteAsync("VOICE"u8.ToArray(), expiry.Token); }
                    catch (IOException) { break; }
                    await Task.Delay(150, expiry.Token);
                }
                while (controller.GetSnapshot().GeminiCalibration.ActiveNode != "🇺🇸 США #2")
                    await Task.Delay(100, expiry.Token);
                Assert.Contains("🇺🇸 США #2", fakeProber.ApiProbeLog.Skip(previous));
                Assert.False(controller.GetSnapshot().MainVpnEnabled);
            }
            else
            {
                fakeProber.ApiVerdicts["🇺🇸 США #1"] = GeminiProbeVerdict.GeoBlocked;
                GeminiWatchdogOutcome outcome = await controller.RunGeminiWatchdogTickAsync();
                Assert.Equal(GeminiWatchdogOutcome.FailedOverFromReserve, outcome);
            }

            await AssertClientClosedAsync(geminiUs1);
            Assert.Equal("KEEP:PING", await TaggedEchoAsync(keepClient));

            using (TcpClient geminiUs2 = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443))
            {
                Assert.Equal("US2:PING", await TaggedEchoAsync(geminiUs2));
                if (stalled)
                    output.WriteLine("Gemini loopback: first reply {0} ms, idle probes 0, outage probes {1}.",
                        outage.ElapsedMilliseconds, fakeProber.ApiProbeLog.Count - previous);
            }

            // Disable Smart Calibration -> SMART_GOOGLE_AI disappears via hot-reload, gemini falls back to manual DE1,
            // keepClient stays alive, and hot reserve stays in memory!
            AppStateSnapshot disabled = await controller.SetGeminiCalibrationSettingsAsync(enabled: false);
            Assert.False(disabled.GeminiCalibration.Enabled);
            Assert.Equal("🇺🇸 США #2", disabled.GeminiCalibration.ActiveNode);
            Assert.Equal("KEEP:PING", await TaggedEchoAsync(keepClient));

            using (TcpClient manualAfterDisable = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443))
            {
                Assert.Equal("DE1:PING", await TaggedEchoAsync(manualAfterDisable));
            }

            // Re-enable -> instantly restores US #2 from in-memory state without rescanning!
            int probesBeforeReEnable = fakeProber.ApiProbeLog.Count;
            AppStateSnapshot reEnabled = await controller.SetGeminiCalibrationSettingsAsync(enabled: true);
            Assert.True(reEnabled.GeminiCalibration.Enabled);
            Assert.Equal("🇺🇸 США #2", reEnabled.GeminiCalibration.ActiveNode);
            Assert.Equal(probesBeforeReEnable, fakeProber.ApiProbeLog.Count);

            using (TcpClient geminiAgain = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443))
            {
                Assert.Equal("US2:PING", await TaggedEchoAsync(geminiAgain));
            }

            // Verify persistence across full restart (config.json retains enabled + US #2, manual tunnels untouched).
            AppConfig reloaded = new ConfigStore(tempDir).Load();
            Assert.True(reloaded.GeminiCalibrationEnabled);
            Assert.Equal("🇺🇸 США #2", reloaded.GeminiCalibrationActiveNode);
            TunnelRule persistedManual = reloaded.Tunnels.Single(t => t.Id == "manual_google");
            Assert.True(persistedManual.Enabled);
            Assert.Equal("🇩🇪 Германия #1", persistedManual.TargetKey);
            Assert.Equal(["gemini.google.com"], persistedManual.Domains);
        }
        finally
        {
            await controller.StopCoreAsync();
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    [Fact]
    public async Task Watchdog_RetriesOnceOnNetworkError_FailsOverWithShortCooldown_AndPreservesStateOnTotalOffline()
    {
        Assert.Equal(TimeSpan.FromMinutes(3), GeminiCalibrationService.DefaultWatchdogInterval);

        List<ServerNode> nodes =
        [
            new() { Name = "🇦🇹 Австрия #2", CountryCode = "AT", Protocol = "vless", PingMs = 60 },
            new() { Name = "🇨🇭 Швейцария #1", CountryCode = "CH", Protocol = "vless", PingMs = 70 },
            new() { Name = "🇩🇪 Германия #1", CountryCode = "DE", Protocol = "vless", PingMs = 80 }
        ];

        Queue<GeminiProbeVerdict> at2Queue = new([
            GeminiProbeVerdict.NetworkError,
            GeminiProbeVerdict.Clean,
            GeminiProbeVerdict.NetworkError,
            GeminiProbeVerdict.NetworkError
        ]);

        SequenceGeminiProber prober = new(nodeName =>
        {
            if (nodeName == "🇦🇹 Австрия #2" && at2Queue.Count > 0)
            {
                return new GeminiProbeResult(at2Queue.Dequeue(), 200, "AT", 150);
            }

            return new GeminiProbeResult(GeminiProbeVerdict.Clean, 200, "CH", 140);
        });

        List<string> applied = [];
        using GeminiCalibrationService service = new()
        {
            WatchdogRetryDelay = TimeSpan.Zero
        };

        // Initial calibration puts AT #2 active, CH #1 and DE #1 in reserve.
        Assert.True(await service.CalibrateAsync(
            nodes,
            new FakeGeminiProber(),
            (n, _) => { applied.Add(n); return Task.CompletedTask; },
            targetCleanPoolSize: 3));
        Assert.Equal("🇦🇹 Австрия #2", service.BuildStatusSnapshot(true).ActiveNode);
        Assert.Equal(2, service.BuildStatusSnapshot(true).ReserveCount);

        // 1. Single transient NetworkError followed by Clean retry -> stays on AT #2 (Healthy), no failover!
        applied.Clear();
        GeminiWatchdogOutcome recovered = await service.CheckCurrentAndFailoverAsync(
            "🇦🇹 Австрия #2",
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; });
        Assert.Equal(GeminiWatchdogOutcome.Healthy, recovered);
        Assert.Empty(applied);
        Assert.Equal(2, prober.ProbeLog.Count);
        Assert.False(service.IsNodeInNetworkCooldown("🇦🇹 Австрия #2"));

        // 2. Two consecutive NetworkErrors in same tick -> immediate failover from reserve + short network cooldown (NOT geo-block cooldown)!
        prober.ProbeLog.Clear();
        GeminiWatchdogOutcome failedOver = await service.CheckCurrentAndFailoverAsync(
            "🇦🇹 Австрия #2",
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; });
        Assert.Equal(GeminiWatchdogOutcome.FailedOverFromReserve, failedOver);
        Assert.Equal(["🇨🇭 Швейцария #1"], applied);
        Assert.True(service.IsNodeInNetworkCooldown("🇦🇹 Австрия #2"));
        Assert.False(service.IsNodeInBlockedCooldown("🇦🇹 Австрия #2"));

        // 3. Total local internet outage (reserve empty + every candidate returns NetworkError):
        // must NOT poison cooldown cache and must NOT erase ActiveNode!
        using GeminiCalibrationService offlineService = new()
        {
            WatchdogRetryDelay = TimeSpan.Zero
        };
        offlineService.RestorePersistedActiveNode("🇨🇭 Швейцария #1", 70);
        FakeGeminiProber allOfflineProber = new()
        {
            DefaultApiVerdict = GeminiProbeVerdict.NetworkError
        };

        List<string> offlineApplied = [];
        GeminiWatchdogOutcome offlineOutcome = await offlineService.CheckCurrentAndFailoverAsync(
            "🇨🇭 Швейцария #1",
            nodes,
            allOfflineProber,
            (n, _) => { offlineApplied.Add(n); return Task.CompletedTask; });

        Assert.Equal(GeminiWatchdogOutcome.TransientNetworkError, offlineOutcome);
        Assert.Empty(offlineApplied);
        GeminiCalibrationStatus offlineStatus = offlineService.BuildStatusSnapshot(true);
        Assert.Equal("🇨🇭 Швейцария #1", offlineStatus.ActiveNode);
        Assert.Equal("ready", offlineStatus.Status);
        Assert.False(offlineService.IsNodeInNetworkCooldown("🇨🇭 Швейцария #1"));
        Assert.False(offlineService.IsNodeInBlockedCooldown("🇨🇭 Швейцария #1"));
    }

    [Fact]
    public async Task Watchdog_UpdatesLivePingAndFailsOverOnConsistentLagWhenFasterReserveExists()
    {
        List<ServerNode> nodes =
        [
            new() { Name = "🇦🇹 Австрия #2", CountryCode = "AT", Protocol = "vless", PingMs = 447 },
            new() { Name = "🇨🇭 Швейцария #1", CountryCode = "CH", Protocol = "vless", PingMs = 460 }
        ];

        using GeminiCalibrationService service = new()
        {
            WatchdogRetryDelay = TimeSpan.Zero
        };
        FakeGeminiProber prober = new();
        List<string> applied = [];

        Assert.True(await service.CalibrateAsync(
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; },
            targetCleanPoolSize: 2));
        Assert.Equal("🇦🇹 Австрия #2", service.BuildStatusSnapshot(true).ActiveNode);

        // 1. Live delay measurement updates ActiveNodePingMs instead of staying stuck on stale subscription PingMs (447).
        GeminiWatchdogOutcome healthy = await service.CheckCurrentAndFailoverAsync(
            "🇦🇹 Австрия #2",
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; },
            measureDelayAsync: (name, _) => Task.FromResult<int?>(name == "🇦🇹 Австрия #2" ? 95 : 85));
        Assert.Equal(GeminiWatchdogOutcome.Healthy, healthy);
        Assert.Equal(95, service.BuildStatusSnapshot(true).ActiveNodePingMs);

        // 2. Active node consistently lags (>500ms) while reserve is faster (72ms) -> silent failover to reserve!
        applied.Clear();
        GeminiWatchdogOutcome lagFailover = await service.CheckCurrentAndFailoverAsync(
            "🇦🇹 Австрия #2",
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; },
            measureDelayAsync: (name, _) => Task.FromResult<int?>(name == "🇦🇹 Австрия #2" ? 640 : 72));
        Assert.Equal(GeminiWatchdogOutcome.FailedOverFromReserve, lagFailover);
        Assert.Equal(["🇨🇭 Швейцария #1"], applied);
        Assert.Equal("🇨🇭 Швейцария #1", service.BuildStatusSnapshot(true).ActiveNode);
        Assert.Equal(72, service.BuildStatusSnapshot(true).ActiveNodePingMs);
    }

    [Fact]
    public async Task Generate_EmitsFourParallelProbeListenersAndHiddenGroups_AndPassesRealMihomoValidation()
    {
        string workDir = CreateWorkDir();
        try
        {
            ConfigStore store = new(workDir);
            AppConfig cfg = store.Load();
            cfg.MixedPort = 29300;
            cfg.ApiPort = 29301;
            cfg.ProbePort = 29310;
            cfg.GeminiCalibrationEnabled = true;
            cfg.GeminiCalibrationActiveNode = "🇺🇸 США #1";

            List<ServerNode> nodes = CreateSampleStaticNodes();
            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);

            Assert.Equal(29310, generated.EffectiveProbePort);
            Assert.NotNull(generated.EffectiveProbePorts);
            Assert.Equal([29310, 29311, 29312, 29313], generated.EffectiveProbePorts);

            for (int slot = 0; slot < MihomoConfigGenerator.DefaultProbeSlotCount; slot++)
            {
                string groupName = MihomoConfigGenerator.GetProbeSelectGroupName(slot);
                string listenerName = MihomoConfigGenerator.GetProbeListenerName(slot);
                int port = 29310 + slot;

                Assert.True(MihomoConfigGenerator.IsProbeSelectGroup(groupName));
                Assert.Contains($"name: {groupName}", generated.Yaml);
                Assert.Contains($"name: {listenerName}", generated.Yaml);
                Assert.Contains($"port: {port}", generated.Yaml);
                Assert.Contains($"proxy: {groupName}", generated.Yaml);
            }

            Assert.Equal("PROBE-SELECT", MihomoConfigGenerator.GetProbeSelectGroupName(0));
            Assert.Equal("carbonvpn-probe-http", MihomoConfigGenerator.GetProbeListenerName(0));
            Assert.Equal("PROBE-SELECT-3", MihomoConfigGenerator.GetProbeSelectGroupName(3));
            Assert.Equal("carbonvpn-probe-http-3", MihomoConfigGenerator.GetProbeListenerName(3));
            Assert.False(MihomoConfigGenerator.IsProbeSelectGroup("MAIN-VPN"));
            Assert.False(MihomoConfigGenerator.IsProbeSelectGroup(MihomoConfigGenerator.SmartGoogleAiGroupName));

            await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, generated.Yaml, workDir);
        }
        finally
        {
            if (Directory.Exists(workDir))
            {
                Directory.Delete(workDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task ParallelCalibration_FastReturnsOnFastCleanNode_AndRefillReservePopulatesSilently()
    {
        List<ServerNode> nodes =
        [
            new() { Name = "🇨🇭 CH Fast #1", CountryCode = "CH", Protocol = "vless", PingMs = 55 },
            new() { Name = "🇩🇪 DE Hanging #1", CountryCode = "DE", Protocol = "vless", PingMs = 60 },
            new() { Name = "🇳🇱 NL Hanging #2", CountryCode = "NL", Protocol = "vless", PingMs = 65 },
            new() { Name = "🇦🇹 AT Hanging #3", CountryCode = "AT", Protocol = "vless", PingMs = 70 },
            new() { Name = "🇸🇪 SE Clean #2", CountryCode = "SE", Protocol = "vless", PingMs = 80 },
            new() { Name = "🇫🇷 FR Clean #3", CountryCode = "FR", Protocol = "vless", PingMs = 90 },
            new() { Name = "🇳🇴 NO Clean #4", CountryCode = "NO", Protocol = "vless", PingMs = 100 },
            new() { Name = "🇫🇮 FI Clean #5", CountryCode = "FI", Protocol = "vless", PingMs = 110 }
        ];

        int inFlight = 0;
        int maxInFlight = 0;

        ParallelTestProber prober = new(
            maxConcurrency: 4,
            async (nodeName, ct) =>
            {
                int current = Interlocked.Increment(ref inFlight);
                int prevMax;
                do
                {
                    prevMax = Volatile.Read(ref maxInFlight);
                    if (current <= prevMax) break;
                }
                while (Interlocked.CompareExchange(ref maxInFlight, current, prevMax) != prevMax);

                try
                {
                    if (nodeName.Contains("Hanging", StringComparison.Ordinal))
                    {
                        await Task.Delay(TimeSpan.FromSeconds(3), ct);
                        return new GeminiProbeResult(GeminiProbeVerdict.NetworkError, Detail: "Timeout");
                    }

                    await Task.Delay(30, ct);
                    return new GeminiProbeResult(GeminiProbeVerdict.Clean, 200, "CH", 45);
                }
                finally
                {
                    Interlocked.Decrement(ref inFlight);
                }
            });

        using GeminiCalibrationService service = new();
        List<string> applied = [];

        System.Diagnostics.Stopwatch sw = System.Diagnostics.Stopwatch.StartNew();
        bool ok = await service.CalibrateAsync(
            nodes,
            prober,
            (n, _) => { applied.Add(n); return Task.CompletedTask; },
            fastReturnOnFirstClean: true);
        sw.Stop();

        Assert.True(ok);
        Assert.Equal(["🇨🇭 CH Fast #1"], applied);
        Assert.Equal("ready", service.BuildStatusSnapshot(true).Status);
        Assert.True(maxInFlight >= 2, $"Expected parallel probing across slots, observed maxInFlight={maxInFlight}.");
        Assert.True(sw.ElapsedMilliseconds < 1500, $"Fast return should cancel hanging wave peers quickly, elapsed={sw.ElapsedMilliseconds}ms.");

        // Now silently refill reserve up to 4 without touching ActiveNode or calling applyNodeAsync!
        FakeGeminiProber refillProber = new()
        {
            ApiVerdicts =
            {
                ["🇩🇪 DE Hanging #1"] = GeminiProbeVerdict.NetworkError,
                ["🇳🇱 NL Hanging #2"] = GeminiProbeVerdict.NetworkError,
                ["🇦🇹 AT Hanging #3"] = GeminiProbeVerdict.NetworkError
            }
        };
        int added = await service.RefillReserveAsync("🇨🇭 CH Fast #1", nodes, refillProber);
        Assert.Equal(4, added);

        GeminiCalibrationStatus afterRefill = service.BuildStatusSnapshot(true);
        Assert.Equal("ready", afterRefill.Status);
        Assert.Equal("🇨🇭 CH Fast #1", afterRefill.ActiveNode);
        Assert.Equal(4, afterRefill.ReserveCount);
        Assert.Equal(["🇸🇪 SE Clean #2", "🇫🇷 FR Clean #3", "🇳🇴 NO Clean #4", "🇫🇮 FI Clean #5"], afterRefill.ReserveNodes);
    }

    [Fact]
    public async Task VpnController_SelfTestMode_StartupReserveRefillKeepsHealthyConnectionAlive_AndUsesFourProbePorts()
    {
        Assert.True(File.Exists(MihomoExe), $"Expected mihomo.exe at '{MihomoExe}'.");

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_SmartReserve_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using TaggedFakeSocks5Proxy socksCh1 = new("CH1");
        using TaggedFakeSocks5Proxy socksDe1 = new("DE1");
        using TaggedFakeSocks5Proxy socksNl1 = new("NL1");
        using TaggedFakeSocks5Proxy socksSe1 = new("SE1");
        socksCh1.Start();
        socksDe1.Start();
        socksNl1.Start();
        socksSe1.Start();

        string seedYaml = $"""
            proxies:
              - name: "🇨🇭 Швейцария #1"
                type: socks5
                server: 127.0.0.2
                port: {socksCh1.Port}
              - name: "🇩🇪 Германия #1"
                type: socks5
                server: 127.0.0.2
                port: {socksDe1.Port}
              - name: "🇳🇱 Нидерланды #1"
                type: socks5
                server: 127.0.0.2
                port: {socksNl1.Port}
              - name: "🇸🇪 Швеция #1"
                type: socks5
                server: 127.0.0.2
                port: {socksSe1.Port}
            """;
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, seedYaml);

        int mixedPort = GetFreePort();
        int apiPort = GetFreePort();
        int probePort = GetFreePort();

        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.MainVpnEnabled = false;
        cfg.MixedPort = mixedPort;
        cfg.ApiPort = apiPort;
        cfg.ProbePort = probePort;
        cfg.GeminiCalibrationEnabled = true;
        cfg.GeminiCalibrationActiveNode = "🇨🇭 Швейцария #1";
        store.Save(cfg);

        FakeGeminiProber fakeProber = new()
        {
            DefaultApiVerdict = GeminiProbeVerdict.Clean
        };

        using VpnController controller = new(tempDir, RuntimeDir, seedFile)
        {
            IsSelfTestMode = true,
            EnableStartupReserveCheckInSelfTest = true,
            GeminiStartupReserveDelay = TimeSpan.FromMilliseconds(80),
            GeminiWatchdogRetryDelay = TimeSpan.Zero,
            GeminiMultiPortProberFactory = (_, _) => fakeProber,
            GeminiDelayMeasurer = (name, _) => Task.FromResult<int?>(name switch
            {
                "🇨🇭 Швейцария #1" => 48,
                "🇩🇪 Германия #1" => 55,
                "🇳🇱 Нидерланды #1" => 62,
                "🇸🇪 Швеция #1" => 70,
                _ => null
            })
        };

        try
        {
            await controller.InitializeAsync();
            Assert.Equal("🇨🇭 Швейцария #1", controller.GetSnapshot().GeminiCalibration.ActiveNode);
            Assert.Equal(0, controller.GetSnapshot().GeminiCalibration.ReserveCount);

            mixedPort = (await controller.StartCoreAsync(bypassForeignCheck: true)).MixedPort;
            Assert.Equal(4, controller.ActiveProbePorts.Count);

            // Open an active connection via SMART_GOOGLE_AI (CH1) before startup reserve refill runs.
            using TcpClient liveGeminiConn = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443);
            Assert.Equal("CH1:PING", await TaggedEchoAsync(liveGeminiConn));

            // Wait for background startup check + reserve refill to populate reserve without interrupting CH1.
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline && controller.GetSnapshot().GeminiCalibration.ReserveCount < 3)
            {
                await Task.Delay(50);
            }

            GeminiCalibrationStatus status = controller.GetSnapshot().GeminiCalibration;
            Assert.Equal("ready", status.Status);
            Assert.Equal("🇨🇭 Швейцария #1", status.ActiveNode);
            Assert.Equal(48, status.ActiveNodePingMs);
            Assert.Equal(3, status.ReserveCount);

            // Live connection on healthy active node MUST remain untouched and alive!
            Assert.Equal("CH1:PING", await TaggedEchoAsync(liveGeminiConn));
        }
        finally
        {
            await controller.StopCoreAsync();
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    [Fact]
    public async Task VpnController_SelfTestMode_FastCalibrationPrefiltersDeadNodesAndRefillsReserveInBackground()
    {
        Assert.True(File.Exists(MihomoExe), $"Expected mihomo.exe at '{MihomoExe}'.");

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN_SmartFast_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        using TaggedFakeSocks5Proxy socksCh1 = new("CH1");
        using TaggedFakeSocks5Proxy socksDe1 = new("DE1");
        using TaggedFakeSocks5Proxy socksNl1 = new("NL1");
        using TaggedFakeSocks5Proxy socksSe1 = new("SE1");
        using TaggedFakeSocks5Proxy socksFr1 = new("FR1");
        using TaggedFakeSocks5Proxy socksDead = new("DEAD");
        socksCh1.Start();
        socksDe1.Start();
        socksNl1.Start();
        socksSe1.Start();
        socksFr1.Start();
        socksDead.Start();

        string seedYaml = $"""
            proxies:
              - name: "🇦🇹 Австрия Мёртвая"
                type: socks5
                server: 127.0.0.2
                port: {socksDead.Port}
              - name: "🇨🇭 Швейцария #1"
                type: socks5
                server: 127.0.0.2
                port: {socksCh1.Port}
              - name: "🇩🇪 Германия #1"
                type: socks5
                server: 127.0.0.2
                port: {socksDe1.Port}
              - name: "🇳🇱 Нидерланды #1"
                type: socks5
                server: 127.0.0.2
                port: {socksNl1.Port}
              - name: "🇸🇪 Швеция #1"
                type: socks5
                server: 127.0.0.2
                port: {socksSe1.Port}
              - name: "🇫🇷 Франция #1"
                type: socks5
                server: 127.0.0.2
                port: {socksFr1.Port}
            """;
        string seedFile = Path.Combine(tempDir, "seed.yaml");
        File.WriteAllText(seedFile, seedYaml);

        int mixedPort = GetFreePort();
        int apiPort = GetFreePort();
        int probePort = GetFreePort();

        ConfigStore store = new(tempDir);
        AppConfig cfg = store.Load();
        cfg.MainVpnEnabled = false;
        cfg.MixedPort = mixedPort;
        cfg.ApiPort = apiPort;
        cfg.ProbePort = probePort;
        cfg.GeminiCalibrationEnabled = true;
        store.Save(cfg);

        List<int> receivedProbePorts = [];
        ParallelTestProber parallelProber = new(
            maxConcurrency: 4,
            async (nodeName, ct) =>
            {
                // Make CH #1 finish fast, others slightly slower so fast-return triggers on CH #1.
                await Task.Delay(nodeName == "🇨🇭 Швейцария #1" ? 15 : 120, ct);
                return new GeminiProbeResult(GeminiProbeVerdict.Clean, 200, "CH", 45);
            });

        using VpnController controller = new(tempDir, RuntimeDir, seedFile)
        {
            IsSelfTestMode = true,
            EnableFastCalibrationReturnInSelfTest = true,
            GeminiMultiPortProberFactory = (_, ports) =>
            {
                receivedProbePorts = [.. ports];
                return parallelProber;
            },
            GeminiDelayMeasurer = (name, _) => Task.FromResult<int?>(name switch
            {
                "🇦🇹 Австрия Мёртвая" => null, // Dead node dropped by pre-filter!
                "🇨🇭 Швейцария #1" => 42,
                "🇩🇪 Германия #1" => 58,
                "🇳🇱 Нидерланды #1" => 64,
                "🇸🇪 Швеция #1" => 75,
                "🇫🇷 Франция #1" => 88,
                _ => null
            })
        };

        try
        {
            await controller.InitializeAsync();
            await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.Equal(4, controller.ActiveProbePorts.Count);

            AppStateSnapshot calibrated = await controller.RunGeminiCalibrationNowAsync();
            Assert.Equal(4, receivedProbePorts.Count);
            Assert.Equal("ready", calibrated.GeminiCalibration.Status);
            Assert.Equal("🇨🇭 Швейцария #1", calibrated.GeminiCalibration.ActiveNode);
            Assert.Equal(42, calibrated.GeminiCalibration.ActiveNodePingMs);

            // Dead node dropped by ping pre-filter must never be HTTP-probed!
            lock (parallelProber.ProbeLog)
                Assert.DoesNotContain("🇦🇹 Австрия Мёртвая", parallelProber.ProbeLog);

            // Background reserve refill automatically tops up reserve to 4 without changing ActiveNode!
            DateTime deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline && controller.GetSnapshot().GeminiCalibration.ReserveCount < 4)
            {
                await Task.Delay(50);
            }

            GeminiCalibrationStatus finalStatus = controller.GetSnapshot().GeminiCalibration;
            Assert.Equal("ready", finalStatus.Status);
            Assert.Equal("🇨🇭 Швейцария #1", finalStatus.ActiveNode);
            Assert.Equal(4, finalStatus.ReserveCount);
        }
        finally
        {
            await controller.StopCoreAsync();
            if (Directory.Exists(tempDir))
            {
                try
                {
                    Directory.Delete(tempDir, recursive: true);
                }
                catch
                {
                    // Best-effort temp cleanup.
                }
            }
        }
    }

    private static List<ServerNode> CreateSampleStaticNodes()
    {
        const string yaml = """
            proxies:
              - name: "🇺🇸 США #1"
                type: vless
                server: 198.51.100.41
                port: 443
                uuid: "00000000-0000-0000-0000-000000000041"
              - name: "🇩🇪 Германия #1"
                type: vless
                server: 198.51.100.42
                port: 443
                uuid: "00000000-0000-0000-0000-000000000042"
            """;
        return SubscriptionService.ParseSubscriptionYaml(yaml).Nodes;
    }

    private static string CreateWorkDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "CarbonVPN_GeminiCfg_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    [Fact]
    public async Task Recovery_ActualSelectorSwitchPreservesOtherSocketsManualChoiceAndCountryList()
    {
        var folder = Directory.CreateTempSubdirectory("CarbonRecovery-");
        using TaggedFakeSocks5Proxy primary = new("A"), reserve = new("B"), independent = new("C");
        primary.Start();
        reserve.Start();
        independent.Start();
        string seed = Path.Combine(folder.FullName, "seed.yaml");
        File.WriteAllText(seed, $$"""
            proxies:
              - { name: "🇩🇪 Германия #1", type: socks5, server: 127.0.0.2, port: {{primary.Port}} }
              - { name: "🇳🇱 Нидерланды #1", type: socks5, server: 127.0.0.2, port: {{reserve.Port}} }
              - { name: "🇺🇸 США #1", type: socks5, server: 127.0.0.2, port: {{independent.Port}} }
            """);
        ConfigStore store = new(folder.FullName);
        var cfg = store.Load();
        cfg.AutoPingEnabled = false;
        // Keep the preferred port busy. The core needs both TCP and UDP and
        // the connection tests must follow its actual port after a fallback.
        using var taken = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        cfg.MixedPort = ((IPEndPoint)taken.Client.LocalEndPoint!).Port;
        cfg.ApiPort = GetFreePort();
        cfg.ProbePort = GetFreePort();
        cfg.MainPinnedServer = "🇩🇪 Германия #1";
        cfg.MainSelectionMode = "PinnedServer";
        cfg.MainRecovery = new() { Enabled = true, Restricted = true, Countries = ["DE", "NL"] };
        cfg.Tunnels = [new()
        {
            Id = "voice", Name = "Voice", Domains = ["voice.invalid"],
            RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "🇺🇸 США #1"
        }];
        store.Save(cfg);
        int checks = 0, reserves = 0, lost = 0, replied = 0;
        bool online = false;
        using var controller = new VpnController(folder.FullName, RuntimeDir, seed)
        {
            IsSelfTestMode = true, UplinkForTests = () => Volatile.Read(ref online)
        };
        controller.RecoveryProbeForTests = async (target, ct) =>
        {
            Interlocked.Increment(ref checks);
            if (target != "MAIN-VPN") Interlocked.Increment(ref reserves);
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            bool ok = await api.CheckRouteAsync(target,
                ["http://127.0.0.1:1/first", "http://127.0.0.1:1/second"], ct);
            if (!ok) Interlocked.Increment(ref lost);
            if (ok && primary.Fail && target == "MAIN-VPN") Interlocked.Increment(ref replied);
            return ok;
        };
        try
        {
            await controller.InitializeAsync();
            var running = await controller.StartCoreAsync(true);
            Assert.True(running.CoreRunning);
            Assert.NotEqual(cfg.MixedPort, running.MixedPort);
            using var other = await OpenHttpConnectTunnelAsync(running.MixedPort, "voice.invalid", 443);
            Assert.Equal("C:PING", await TaggedEchoAsync(other));
            using var live = await OpenHttpConnectTunnelAsync(running.MixedPort, "game.invalid", 443);
            Assert.Equal("A:PING", await TaggedEchoAsync(live));
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            Assert.DoesNotContain("🇺🇸 США #1", (await api.GetProxiesAsync())["MAIN-VPN"].All);
            using var initial = new CancellationTokenSource(TimeSpan.FromSeconds(8));
            while (!controller.GetSnapshot().RouteHealth.Any(h => h.Group == "MAIN-VPN" && h.State == "offline"))
                await Task.Delay(50, initial.Token);
            controller.RetryRoutes();
            await Task.Delay(150);
            Assert.Equal(0, Volatile.Read(ref checks));
            Volatile.Write(ref online, true);
            controller.RetryRoutes();
            while (!controller.GetSnapshot().RouteHealth.Any(h => h.Group == "MAIN-VPN" && h.State == "verified"))
                await Task.Delay(50, initial.Token);
            int idle = Volatile.Read(ref checks);
            // Let the post-verification cooldown expire. A healthy route must
            // not generate any more requests simply because its timer elapsed.
            await Task.Delay(5200);
            Assert.Equal(idle, Volatile.Read(ref checks));
            var outage = System.Diagnostics.Stopwatch.StartNew();
            primary.Fail = true;
            using var failed = await OpenHttpConnectTunnelAsync(running.MixedPort, "other.invalid", 443);
            await failed.GetStream().WriteAsync("PING"u8.ToArray());
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(15));
            try
            {
                while (await api.SelectorAsync("MAIN-VPN", limit.Token) != "🇳🇱 Нидерланды #1")
                    await Task.Delay(50, limit.Token);
            }
            catch (OperationCanceledException)
            {
                var health = controller.GetSnapshot().RouteHealth.FirstOrDefault(x => x.Group == "MAIN-VPN");
                Assert.Fail($"No replacement: state={health?.State}, probes={checks}, failures={lost}, " +
                    $"standbys={reserves}, verified={replied}.");
            }
            await AssertClientClosedAsync(live);
            using var after = await OpenHttpConnectTunnelAsync(running.MixedPort, "game.invalid", 443);
            Assert.Equal("B:PING", await TaggedEchoAsync(after));
            output.WriteLine("Main loopback: first reply {0} ms, idle probes 0, outage probes {1}.",
                outage.ElapsedMilliseconds, Volatile.Read(ref checks) - idle);
            Assert.Equal("C:PING", await TaggedEchoAsync(other));
            Assert.True(lost >= 1 && reserves >= 1 && replied >= 1);
            Assert.Equal(cfg.MainPinnedServer, store.Load().MainPinnedServer);
            Assert.Equal(cfg.MainPinnedServer, controller.GetSnapshot().MainPinnedServer);
            await controller.StopCoreAsync();
            int before = checks;
            controller.RetryRoutes();
            await Task.Delay(150);
            Assert.Equal(before, checks);
        }
        finally
        {
            await controller.StopCoreAsync();
            folder.Delete(true);
        }
    }

    [Fact]
    public async Task Recovery_TwoFailingRoutesCanSwitchInTheSameBatchWithDifferentCountries()
    {
        var folder = Directory.CreateTempSubdirectory("CarbonParallelRecovery-");
        using TaggedFakeSocks5Proxy primary = new("A"), dutch = new("B"), finnish = new("C");
        primary.Start();
        dutch.Start();
        finnish.Start();
        string seed = Path.Combine(folder.FullName, "seed.yaml");
        File.WriteAllText(seed, $$"""
            proxies:
              - { name: "🇩🇪 Germany", type: socks5, server: 127.0.0.2, port: {{primary.Port}} }
              - { name: "🇫🇮 Finland", type: socks5, server: 127.0.0.2, port: {{finnish.Port}} }
              - { name: "🇳🇱 Netherlands", type: socks5, server: 127.0.0.2, port: {{dutch.Port}} }
            """);
        var config = new AppConfig
        {
            AutoPingEnabled = false, MixedPort = GetFreePort(), ApiPort = GetFreePort(), ProbePort = GetFreePort(),
            MainPinnedServer = "🇩🇪 Germany", MainSelectionMode = "PinnedServer",
            MainRecovery = new() { Enabled = true, Restricted = true, Countries = ["DE", "NL"] },
            Tunnels = [
                new() { Id = "chat", Name = "Discord", Domains = ["voice.invalid"],
                    RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "🇩🇪 Germany",
                    Recovery = new() { Enabled = true } },
                new() { Id = "mail", Name = "Mail", Domains = ["mail.invalid"], RouteMode = TunnelRouteMode.MainVpn },
                new() { Id = "game", Name = "Game", Domains = ["game.invalid"],
                    RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "🇫🇮 Finland" }
            ]
        };
        new ConfigStore(folder.FullName).Save(config);
        using var controller = new VpnController(folder.FullName, RuntimeDir, seed) { IsSelfTestMode = true };
        using var wait = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        int checks = 0;
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        controller.RecoveryProbeForTests = async (target, ct) =>
        {
            await start.Task.WaitAsync(ct);
            // Make the two standbys equally fast, keeping catalog order for chat.
            if (target is not ("MAIN-VPN" or "TUNNEL_chat")) return target is "🇫🇮 Finland" or "🇳🇱 Netherlands";
            Interlocked.Increment(ref checks);
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            return await api.CheckRouteAsync(target, ["http://127.0.0.1:1/check"], ct);
        };
        try
        {
            await controller.InitializeAsync(wait.Token);
            var running = await controller.StartCoreAsync(true, wait.Token);
            Assert.True(running.CoreRunning);
            using var stable = await OpenHttpConnectTunnelAsync(running.MixedPort, "game.invalid", 443);
            Assert.Equal("C:PING", await TaggedEchoAsync(stable));
            primary.Fail = true;
            start.SetResult();
            while (controller.GetSnapshot().RouteHealth.Count(h => h.State == "verified") < 2)
                await Task.Delay(50, wait.Token);
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            Assert.Equal("🇳🇱 Netherlands", await api.SelectorAsync("MAIN-VPN", wait.Token));
            Assert.Equal("🇫🇮 Finland", await api.SelectorAsync("TUNNEL_chat", wait.Token));
            using var mail = await OpenHttpConnectTunnelAsync(running.MixedPort, "mail.invalid", 443);
            using var chat = await OpenHttpConnectTunnelAsync(running.MixedPort, "voice.invalid", 443);
            Assert.Equal("B:PING", await TaggedEchoAsync(mail));
            Assert.Equal("C:PING", await TaggedEchoAsync(chat));
            Assert.Equal("C:PING", await TaggedEchoAsync(stable));
            Assert.Equal(4, Volatile.Read(ref checks)); // one failed and one confirmed request per group
        }
        finally
        {
            start.TrySetCanceled();
            await controller.StopCoreAsync();
            folder.Delete(true);
        }
    }

    private static int GetFreePort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    private static async Task<TcpClient> OpenHttpConnectTunnelAsync(int proxyPort, string host, int port)
    {
        TcpClient client = new();
        await client.ConnectAsync(IPAddress.Loopback, proxyPort);
        NetworkStream stream = client.GetStream();
        byte[] req = Encoding.ASCII.GetBytes($"CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
        await stream.WriteAsync(req);

        byte[] buf = new byte[512];
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(5));
        int read = await stream.ReadAsync(buf, cts.Token);
        string resp = Encoding.ASCII.GetString(buf, 0, read);
        Assert.Contains("200", resp);
        return client;
    }

    private static async Task<string> TaggedEchoAsync(TcpClient client)
    {
        NetworkStream stream = client.GetStream();
        await stream.WriteAsync("PING"u8.ToArray());
        byte[] buf = new byte[64];
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(3));
        int read = 0;
        do
        {
            int count = await stream.ReadAsync(buf.AsMemory(read), cts.Token);
            if (count == 0) throw new EndOfStreamException();
            read += count;
        } while (read < buf.Length && !buf.AsSpan(0, read).EndsWith(":PING"u8));
        return Encoding.ASCII.GetString(buf, 0, read);
    }

    private static async Task AssertClientClosedAsync(TcpClient client)
    {
        NetworkStream stream = client.GetStream();
        byte[] buf = new byte[64];
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(3));
        try
        {
            int n = await stream.ReadAsync(buf, cts.Token);
            Assert.Equal(0, n);
        }
        catch (IOException)
        {
            // Connection reset by Mihomo is also expected.
        }
    }

    private sealed class FakeGeminiProber : IGeminiNodeProber
    {
        public GeminiProbeVerdict DefaultApiVerdict { get; set; } = GeminiProbeVerdict.Clean;
        public Dictionary<string, GeminiProbeVerdict> ApiVerdicts { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, int> ProbeElapsedMs { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, GeminiProbeVerdict> WebVerdicts { get; } = new(StringComparer.Ordinal);
        public List<string> ApiProbeLog { get; } = [];

        public Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct)
        {
            ApiProbeLog.Add(nodeName);
            GeminiProbeVerdict verdict = ApiVerdicts.TryGetValue(nodeName, out GeminiProbeVerdict v)
                ? v
                : DefaultApiVerdict;
            int elapsed = ProbeElapsedMs.TryGetValue(nodeName, out int ms) ? ms : 200;
            return Task.FromResult(new GeminiProbeResult(verdict, 200, verdict == GeminiProbeVerdict.Clean ? "CH" : "RU", elapsed));
        }

        public Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct)
        {
            GeminiProbeVerdict verdict = WebVerdicts.TryGetValue(nodeName, out GeminiProbeVerdict v)
                ? v
                : GeminiProbeVerdict.Clean;
            return Task.FromResult(verdict);
        }
    }

    private sealed class SequenceGeminiProber(Func<string, GeminiProbeResult> handler) : IGeminiNodeProber
    {
        public List<string> ProbeLog { get; } = [];

        public Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct)
        {
            lock (ProbeLog)
            {
                ProbeLog.Add(nodeName);
            }

            return Task.FromResult(handler(nodeName));
        }

        public Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct) =>
            Task.FromResult(GeminiProbeVerdict.Clean);
    }

    private sealed class ParallelTestProber(
        int maxConcurrency,
        Func<string, CancellationToken, Task<GeminiProbeResult>> handler) : IGeminiNodeProber
    {
        public int MaxConcurrency { get; } = maxConcurrency;
        public List<string> ProbeLog { get; } = [];

        public async Task<GeminiProbeResult> ProbeApiAsync(string nodeName, CancellationToken ct)
        {
            lock (ProbeLog)
            {
                ProbeLog.Add(nodeName);
            }

            return await handler(nodeName, ct).ConfigureAwait(false);
        }

        public Task<GeminiProbeVerdict> ProbeWebAsync(string nodeName, CancellationToken ct) =>
            Task.FromResult(GeminiProbeVerdict.Clean);
    }

    private sealed class TaggedFakeSocks5Proxy(string tag) : IDisposable
    {
        public volatile bool Fail;
        public volatile bool Silent;
        private readonly TcpListener _listener = new(IPAddress.Parse("127.0.0.2"), 0);
        private readonly CancellationTokenSource _cts = new();

        public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

        public void Start()
        {
            _listener.Start();
            _ = Task.Run(AcceptLoopAsync);
        }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(_cts.Token);
                    _ = Task.Run(() => HandleClientAsync(client));
                }
                catch
                {
                    break;
                }
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                try
                {
                    NetworkStream s = client.GetStream();
                    byte[] buf = new byte[512];
                    // A read may split or coalesce SOCKS frames. Consume exactly
                    // the announced bytes before considering application data.
                    await s.ReadExactlyAsync(buf.AsMemory(0, 2), _cts.Token);
                    if (buf[0] != 5 || buf[1] == 0) return;
                    int methods = buf[1];
                    await s.ReadExactlyAsync(buf.AsMemory(0, methods), _cts.Token);
                    if (!buf.AsSpan(0, methods).Contains((byte)0)) return;
                    if (Fail) return;
                    await s.WriteAsync(new byte[] { 5, 0 }, _cts.Token);

                    await s.ReadExactlyAsync(buf.AsMemory(0, 4), _cts.Token);
                    if (buf[0] != 5 || buf[1] != 1 || buf[2] != 0) return;
                    int size = buf[3] switch { 1 => 4, 4 => 16, 3 => 0, _ => -1 };
                    if (size < 0) return;
                    if (size == 0)
                    {
                        await s.ReadExactlyAsync(buf.AsMemory(0, 1), _cts.Token);
                        size = buf[0];
                    }
                    await s.ReadExactlyAsync(buf.AsMemory(0, size + 2), _cts.Token);
                    await s.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, _cts.Token);

                    byte[] prefix = Encoding.ASCII.GetBytes(tag + ":");
                    while (!_cts.IsCancellationRequested)
                    {
                        const int read = 4;
                        await s.ReadExactlyAsync(buf.AsMemory(0, read), _cts.Token);
                        if (Silent) continue;
                        if (buf.AsSpan(0, 4).SequenceEqual("HEAD"u8))
                        {
                            using var request = new StreamReader(s, Encoding.ASCII, leaveOpen: true);
                            while (await request.ReadLineAsync(_cts.Token) is { Length: > 0 }) { }
                            await Task.Delay(15, _cts.Token);
                            await s.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(), _cts.Token);
                            return;
                        }
                        byte[] reply = new byte[prefix.Length + read];
                        Buffer.BlockCopy(prefix, 0, reply, 0, prefix.Length);
                        Buffer.BlockCopy(buf, 0, reply, prefix.Length, read);
                        await s.WriteAsync(reply, _cts.Token);
                    }
                }
                catch
                {
                    // Normal disconnect.
                }
            }
        }

        public void Dispose()
        {
            _cts.Cancel();
            _listener.Stop();
            _cts.Dispose();
        }
    }
}
