using System.Net;
using System.Net.Sockets;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class GeminiCalibrationTests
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
        string workDir = CreateWorkDirWithGeo();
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

            // All required processes, domains, Kill-Switch REJECT fallbacks, and DNS nameserver-policy
            foreach (string proc in MihomoConfigGenerator.SmartGoogleAiProcesses)
            {
                Assert.Contains($"PROCESS-NAME,{proc},{MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);
                Assert.Contains($"PROCESS-NAME,{proc},REJECT", enabledCfg.Yaml);
            }

            foreach (string domain in MihomoConfigGenerator.SmartGoogleAiDomains)
            {
                Assert.Contains($"DOMAIN-SUFFIX,{domain},{MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);
                Assert.Contains($"DOMAIN-SUFFIX,{domain},REJECT", enabledCfg.Yaml);
                Assert.Contains($"+.{domain}:", enabledCfg.Yaml);
            }

            Assert.Contains($"https://1.1.1.1/dns-query#{MihomoConfigGenerator.SmartGoogleAiGroupName}", enabledCfg.Yaml);

            // SMART_GOOGLE_AI rules and its Kill-Switch MUST appear ABOVE user tunnels!
            int smartRuleIdx = enabledCfg.Yaml.IndexOf($"DOMAIN-SUFFIX,gemini.google.com,{MihomoConfigGenerator.SmartGoogleAiGroupName}", StringComparison.Ordinal);
            int smartKillSwitchIdx = enabledCfg.Yaml.IndexOf("DOMAIN-SUFFIX,gemini.google.com,REJECT", StringComparison.Ordinal);
            int manualRuleIdx = enabledCfg.Yaml.IndexOf("DOMAIN-SUFFIX,gemini.google.com,TUNNEL_manual_google", StringComparison.Ordinal);
            Assert.True(smartRuleIdx > 0);
            Assert.True(smartKillSwitchIdx > smartRuleIdx);
            Assert.True(manualRuleIdx > smartKillSwitchIdx, "SMART_GOOGLE_AI rules and Kill-Switch must precede manual tunnels.");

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
        Assert.Contains("не найдены", status.LastError, StringComparison.OrdinalIgnoreCase);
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
            Assert.Contains("подписк", ex.Message, StringComparison.OrdinalIgnoreCase);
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
            Name = "Google AI",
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

    [Fact]
    public async Task VpnController_SelfTestMode_SmartGoogleAiOverridesManualTunnel_FailsOverAndHotReloadsCleanly()
    {
        if (!File.Exists(MihomoExe))
        {
            return;
        }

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
            GeminiProberFactory = (_, _) => fakeProber
        };

        try
        {
            await controller.InitializeAsync();
            await controller.StartCoreAsync(bypassForeignCheck: true);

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

            using (MihomoApiClient directApi = new(apiPort, cfg.ApiSecret))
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

            // Simulate GeoBlocked on US #1 during watchdog tick -> instant failover of SMART_GOOGLE_AI to US #2!
            fakeProber.ApiVerdicts["🇺🇸 США #1"] = GeminiProbeVerdict.GeoBlocked;
            GeminiWatchdogOutcome outcome = await controller.RunGeminiWatchdogTickAsync();
            Assert.Equal(GeminiWatchdogOutcome.FailedOverFromReserve, outcome);

            await AssertClientClosedAsync(geminiUs1);
            Assert.Equal("KEEP:PING", await TaggedEchoAsync(keepClient));

            using (TcpClient geminiUs2 = await OpenHttpConnectTunnelAsync(mixedPort, "gemini.google.com", 443))
            {
                Assert.Equal("US2:PING", await TaggedEchoAsync(geminiUs2));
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

    private static string CreateWorkDirWithGeo()
    {
        string dir = Path.Combine(Path.GetTempPath(), "CarbonVPN_GeminiCfg_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        foreach (string file in new[] { "Country.mmdb", "ASN.mmdb", "geoip.dat", "geosite.dat" })
        {
            string src = Path.Combine(RuntimeDir, file);
            if (File.Exists(src))
            {
                File.Copy(src, Path.Combine(dir, file), overwrite: true);
            }
        }

        return dir;
    }

    private static int GetFreePort()
    {
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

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
        int read = await stream.ReadAsync(buf, cts.Token);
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

    private sealed class TaggedFakeSocks5Proxy(string tag) : IDisposable
    {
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
                    int n = await s.ReadAsync(buf, _cts.Token);
                    if (n < 2 || buf[0] != 5) return;
                    await s.WriteAsync(new byte[] { 5, 0 }, _cts.Token);

                    n = await s.ReadAsync(buf, _cts.Token);
                    if (n < 7 || buf[0] != 5 || buf[1] != 1) return;
                    await s.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, _cts.Token);

                    byte[] prefix = Encoding.ASCII.GetBytes(tag + ":");
                    while (!_cts.IsCancellationRequested)
                    {
                        int read = await s.ReadAsync(buf, _cts.Token);
                        if (read <= 0) break;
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
