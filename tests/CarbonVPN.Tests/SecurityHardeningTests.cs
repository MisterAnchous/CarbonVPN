extern alias guard;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Security.AccessControl;
using System.Security.Principal;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using guard::CarbonVPN.Guard;
using G = guard::CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

// Stage 03 regression & security hardening suite:
// - 03.1 Strict nested protocol/group/route validation before YAML serialization + IPC AST gate + secret-free UI errors
// - 03.2 GuardMaintenance stop-error propagation, exit verification, idempotency, local crash config cleanup,
//        no clash:// auto-hijack in installer, and WFP SYSTEM-SID invariant.
[Collection("ClashLoopback")]
public sealed class SecurityHardeningTests : IDisposable
{
    private const string ValidSecret = "0123456789abcdef0123456789abcdef";
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-Security-").FullName;

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
            // Best-effort temp cleanup.
        }
    }

    private static string BuildMinimalValidYaml(string proxiesSection, string? groupsSection = null, string? rulesSection = null)
    {
        string groups = groupsSection ?? """
            proxy-groups:
              - name: MAIN-VPN
                type: select
                proxies:
                  - test-node
            """;
        string rules = rulesSection ?? """
            rules:
              - MATCH,MAIN-VPN
            """;
        return $"""
            mixed-port: 28757
            allow-lan: false
            bind-address: 127.0.0.1
            mode: rule
            log-level: info
            ipv6: false
            find-process-mode: always
            external-controller: 127.0.0.1:28756
            external-controller-cors:
              allow-origins: []
              allow-private-network: false
            secret: {ValidSecret}
            geo-auto-update: false
            profile:
              store-selected: false
            tun:
              enable: false
              device: CarbonVPN-TUN
            dns:
              enable: true
              enhanced-mode: redir-host
              nameserver:
                - https://1.1.1.1/dns-query
            {proxiesSection}
            {groups}
            {rules}
            """;
    }

    // 03.1 Protocol schemas, local file blocking, proxy-group & rule hardening

    [Theory]
    [InlineData("tailscale", "state-dir: C:\\Windows\\Temp\\ts")]
    [InlineData("zerotier", "network: 8056c2e21c000001\n    state-dir: C:\\Windows\\Temp\\zt")]
    [InlineData("easytier", "network-name: net\n    state-dir: C:\\Windows\\Temp\\et")]
    [InlineData("direct", "")]
    [InlineData("dns", "")]
    [InlineData("reject", "")]
    [InlineData("rematch", "target-sub-rule: sub")]
    [InlineData("unknown-proto", "server: 198.51.100.1\n    port: 443")]
    public void CoreYamlValidator_RejectsUnsupportedAndDangerousProxyProtocols(string protoType, string extraFields)
    {
        string extra = string.IsNullOrWhiteSpace(extraFields) ? "" : $"\n    {extraFields}";
        string yaml = BuildMinimalValidYaml($"""
            proxies:
              - name: test-node
                type: {protoType}{extra}
            """);

        Assert.False(CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out string? coreErr));
        Assert.False(string.IsNullOrWhiteSpace(coreErr));
        Assert.False(G.CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out string? guardErr));
        Assert.False(string.IsNullOrWhiteSpace(guardErr));
    }

    [Theory]
    [InlineData("vless", "server: 198.51.100.1\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    certificate: C:\\Windows\\win.ini")]
    [InlineData("vless", "server: 198.51.100.1\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    private-key: C:\\Windows\\System32\\config\\SAM")]
    [InlineData("vless", "server: 198.51.100.1\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    private_key: C:\\Windows\\win.ini")]
    [InlineData("vless", "server: 198.51.100.1\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    interface-name: Ethernet")]
    [InlineData("vless", "server: 198.51.100.1\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    routing-mark: 255")]
    [InlineData("vless", "server: 198.51.100.1\n    port: 443\n    uuid: 11111111-2222-3333-4444-555555555555\n    xhttp-opts:\n      download-settings:\n        certificate: C:\\Windows\\win.ini")]
    [InlineData("trojan", "server: 198.51.100.1\n    port: 443\n    password: pass\n    certificate: config.yaml")]
    [InlineData("ss", "server: 198.51.100.1\n    port: 8388\n    cipher: aes-256-gcm\n    password: pass\n    plugin: v2ray-plugin\n    plugin-opts:\n      mode: websocket\n      certificate: C:\\Windows\\win.ini")]
    [InlineData("ssh", "server: 198.51.100.1\n    port: 22\n    username: root\n    private-key: C:\\Users\\Admin\\.ssh\\id_rsa")]
    [InlineData("hysteria2", "server: 198.51.100.1\n    port: 443\n    password: pass\n    realm-opts:\n      enable: true\n      certificate: config.yaml")]
    [InlineData("socks5", "server: 198.51.100.1\n    port: 1080\n    unknown-field: evil")]
    public void CoreYamlValidator_RejectsLocalFileReadFieldsAndUnknownProxyOptions(string protoType, string fields)
    {
        string yaml = BuildMinimalValidYaml($"""
            proxies:
              - name: test-node
                type: {protoType}
                {fields}
            """);

        Assert.False(CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out string? coreErr), $"Unexpectedly accepted:\n{yaml}");
        Assert.False(string.IsNullOrWhiteSpace(coreErr));
        Assert.False(G.CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out string? guardErr));
        Assert.False(string.IsNullOrWhiteSpace(guardErr));
    }

    [Fact]
    public void CoreYamlValidator_AcceptsInlinePemForSshPrivateKey_RejectsFilePath()
    {
        string inlineSshYaml = BuildMinimalValidYaml("""
            proxies:
              - name: test-node
                type: ssh
                server: 198.51.100.1
                port: 22
                username: tunnel
                private-key: |
                  -----BEGIN OPENSSH PRIVATE KEY-----
                  b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAA
                  -----END OPENSSH PRIVATE KEY-----
            """);

        Assert.True(CoreYamlValidator.Validate(inlineSshYaml, 28756, ValidSecret, out string? err), err);
        Assert.True(G.CoreYamlValidator.Validate(inlineSshYaml, 28756, ValidSecret, out string? gErr), gErr);
    }

    [Theory]
    [InlineData("include-all: true")]
    [InlineData("include-all-proxies: true")]
    [InlineData("include-all-providers: true")]
    [InlineData("include_all: true")]
    [InlineData("filter: '.*'")]
    [InlineData("exclude-filter: 'RU'")]
    [InlineData("exclude-type: 'ss'")]
    [InlineData("empty-fallback: DIRECT")]
    [InlineData("dialer-proxy: test-node")]
    [InlineData("use:\n      - external-provider")]
    public void CoreYamlValidator_RejectsDynamicGroupInclusionAndForbiddenGroupOptions(string injectedField)
    {
        string yaml = BuildMinimalValidYaml(
            """
            proxies:
              - name: test-node
                type: socks5
                server: 198.51.100.1
                port: 1080
            """,
            groupsSection: $"""
            proxy-groups:
              - name: MAIN-VPN
                type: select
                proxies:
                  - test-node
                {injectedField}
            """);

        Assert.False(CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out _));
        Assert.False(G.CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out _));
    }

    [Theory]
    [InlineData("GEOIP,CN,DIRECT")]
    [InlineData("PROCESS-PATH,C:\\Windows\\System32\\cmd.exe,DIRECT")]
    [InlineData("DOMAIN-REGEX,(a+)+$,DIRECT")]
    [InlineData("RULE-SET,evil-external-set,DIRECT")]
    [InlineData("DOMAIN,bad,domain.com,DIRECT")]
    [InlineData("PROCESS-NAME,evil.exe,DIRECT,EXTRA")]
    [InlineData("IP-CIDR,0.0.0.0/0,DIRECT,no-resolve")]
    [InlineData("IP-CIDR,1.2.3/24,DIRECT,no-resolve")]
    [InlineData("IP-CIDR,198.51.100.5/24,DIRECT,no-resolve")]
    [InlineData("IP-CIDR6,fe80::1%eth0/64,DIRECT,no-resolve")]
    [InlineData("DOMAIN,example.com,NON_EXISTENT_GROUP")]
    [InlineData("AND,((PROCESS-PATH,C:\\cmd.exe),(NETWORK,UDP)),DIRECT")]
    public void CoreYamlValidator_RejectsForbiddenOrMalformedRoutingRules(string badRule)
    {
        string yaml = BuildMinimalValidYaml(
            """
            proxies:
              - name: test-node
                type: socks5
                server: 198.51.100.1
                port: 1080
            """,
            rulesSection: $"""
            rules:
              - {badRule}
              - MATCH,MAIN-VPN
            """);

        Assert.False(CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out _), $"Accepted bad rule: {badRule}");
        Assert.False(G.CoreYamlValidator.Validate(yaml, 28756, ValidSecret, out _), $"Guard accepted bad rule: {badRule}");
    }

    [Fact]
    public void NodeCatalog_SanitizesUntrustedSubscriptionProxies_DropsFileAccessAndMaliciousNodes()
    {
        const string untrustedYaml = """
            proxies:
              - name: "🇩🇪 Clean Node"
                type: vless
                server: 198.51.100.10
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                tls: true
                servername: clean.example.com
              - name: "🇩🇪 Evil File Read VLESS"
                type: vless
                server: 198.51.100.11
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                certificate: C:\Windows\win.ini
              - name: "🇩🇪 Evil SSH File Read"
                type: ssh
                server: 198.51.100.12
                port: 22
                username: root
                private-key: C:\Users\Admin\.ssh\id_rsa
              - name: "🇩🇪 Evil Tailscale StateDir"
                type: tailscale
                server: 198.51.100.13
                port: 443
                state-dir: C:\Windows\Temp\evil
              - name: "🇩🇪 Evil Interface Bind"
                type: trojan
                server: 198.51.100.14
                port: 443
                password: secret
                interface-name: Ethernet
            """;

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(untrustedYaml);
        ServerNode only = Assert.Single(nodes);
        Assert.Equal("🇩🇪 Clean Node", only.Name);

        AppConfig cfg = new() { ApiPort = 28756, ApiSecret = ValidSecret, MainCountryCode = "DE" };
        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
        Assert.True(CoreYamlValidator.Validate(generated.Yaml, 28756, ValidSecret, out string? err), err);
        Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, 28756, ValidSecret, out string? gErr), gErr);
    }

    [Theory]
    [InlineData("app.exe,DIRECT")]
    [InlineData("app.exe\nMATCH,DIRECT")]
    [InlineData("bad|name.exe")]
    [InlineData("..")]
    public void RouteNormalizers_RejectControlCharsSeparatorsAndInvalidProcessNames(string rawProc)
    {
        Assert.Equal(string.Empty, MihomoConfigGenerator.NormalizeProcessName(rawProc));
    }

    [Theory]
    [InlineData("evil.com,DIRECT")]
    [InlineData("evil.com\r\nMATCH,DIRECT")]
    [InlineData("bad host.com")]
    [InlineData("198.51.100.1")]
    [InlineData("-badlabel.com")]
    [InlineData("javascript://evil.com")]
    public void RouteNormalizers_RejectInvalidOrAmbiguousDomains(string rawDomain)
    {
        Assert.Equal(string.Empty, MihomoConfigGenerator.NormalizeDomain(rawDomain));
    }

    [Theory]
    [InlineData("198.51.100.1/24,DIRECT")]
    [InlineData("1.2.3")]
    [InlineData("1.2.3/24")]
    [InlineData("198.51.100.5/24")]
    [InlineData("0.0.0.0/0")]
    [InlineData("::/0")]
    [InlineData("fe80::1%eth0")]
    [InlineData("198.51.100.1/99")]
    [InlineData("not-an-ip/24")]
    public void RouteNormalizers_RejectInvalidOrAmbiguousIpCidrs(string rawCidr)
    {
        Assert.Equal(string.Empty, MihomoConfigGenerator.NormalizeIpCidr(rawCidr));
    }

    [Fact]
    public void RoutingEngine_ApplySaveTunnel_RejectsInvalidRouteValuesBeforeSavingOrSerializing()
    {
        RoutingEngine engine = new();
        AppConfig cfg = new();

        Assert.Throws<ArgumentException>(() => engine.ApplySaveTunnel(cfg, new TunnelRule
        {
            Id = "bad,id",
            Name = "Bad Id",
            Processes = ["app.exe"]
        }, k => k));

        Assert.Throws<ArgumentException>(() => engine.ApplySaveTunnel(cfg, new TunnelRule
        {
            Id = "ok_id",
            Name = "Bad Proc",
            Processes = ["app.exe,DIRECT"]
        }, k => k));

        Assert.Throws<ArgumentException>(() => engine.ApplySaveTunnel(cfg, new TunnelRule
        {
            Id = "ok_id",
            Name = "Bad Domain",
            Domains = ["evil.com,DIRECT"]
        }, k => k));

        Assert.Throws<ArgumentException>(() => engine.ApplySaveTunnel(cfg, new TunnelRule
        {
            Id = "ok_id",
            Name = "Bad Cidr",
            IpCidrs = ["198.51.100.5/24"]
        }, k => k));

        // Valid values normalize cleanly and succeed.
        SaveTunnelMutation ok = engine.ApplySaveTunnel(cfg, new TunnelRule
        {
            Id = "good_id",
            Name = "Good",
            Processes = [@"C:\Program Files\Demo\demo.exe"],
            Domains = ["https://Example.COM/path?a=1"],
            IpCidrs = ["203.0.113.5", "2001:db8::/32"]
        }, k => k);
        Assert.Equal(["demo.exe"], ok.SavedRule.Processes);
        Assert.Equal(["example.com"], ok.SavedRule.Domains);
        Assert.Equal(["203.0.113.5/32", "2001:db8::/32"], ok.SavedRule.IpCidrs);
    }

    [Theory]
    [InlineData("https://panel.example.invalid/sub/CANARY?key=short")]
    [InlineData("https%3A%2F%2Fpanel.example.invalid%2FCANARY")]
    [InlineData("client_secret=CANARY access_token=CANARY sub_token=CANARY api_key=CANARY")]
    [InlineData("user_token=CANARY x_api_key=CANARY proxy_secret=CANARY bearer_token=CANARY")]
    [InlineData("pbk=CANARY sid=CANARY")]
    [InlineData(@"C:\Users\CANARY\AppData\Local\CarbonVPN\profiles\private.dat")]
    [InlineData("server=CANARY.example.invalid 198.51.100.42 [2001:db8::42]")]
    [InlineData("CANARY.org:443")]
    [InlineData("myvpn.org/sub/0123456789abcdef0123456789abcdefCANARY")]
    [InlineData("token 0123456789abcdef0123456789abcdefCANARY.")]
    public void PublicDiagnosticsKeepTheReasonButNoProviderOrPersonalData(string privateData)
    {
        foreach (string text in new[] { MihomoConfigGenerator.SanitizeUiError("Request failed " + privateData),
            CoreErrorSanitizer.RedactSecrets("Request failed " + privateData) })
        {
            Assert.Contains("Request failed", text);
            Assert.DoesNotContain("CANARY", text);
            Assert.DoesNotContain("198.51.100.42", text);
            Assert.DoesNotContain("2001:db8", text);
        }
        // Technical type/file names must not be falsely redacted as hostnames.
        Assert.Contains("System.IO.IOException", CoreErrorSanitizer.RedactSecrets("System.IO.IOException"));
    }

    [Fact]
    public void ErrorSanitizer_RedactsSecretsPemBlocksAndRawYamlFromUiErrors()
    {
        const string leakedSecret = "SUPER_SECRET_API_KEY_9876543210ABCDEF";
        const string leakedPassword = "MyVerySecretProxyPassword123!";
        const string leakedUuid = "11111111-2222-3333-4444-555555555555";
        const string rawDiagnostic = $"""
            time="2026-12-14T10:00:00Z" level=error msg="Parse config error"
            secret: {leakedSecret}
            proxies:
              - name: demo
                password: {leakedPassword}
                uuid: {leakedUuid}
                uri: vless://{leakedUuid}@198.51.100.1:443
            -----BEGIN PRIVATE KEY-----
            MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC
            -----END PRIVATE KEY-----
            """;

        string diagSanitized = CoreErrorSanitizer.SanitizeCoreDiagnostic(rawDiagnostic);
        string uiSanitized = MihomoConfigGenerator.SanitizeUiError(rawDiagnostic);

        foreach (string text in new[] { diagSanitized, uiSanitized })
        {
            Assert.DoesNotContain(leakedSecret, text, StringComparison.Ordinal);
            Assert.DoesNotContain(leakedPassword, text, StringComparison.Ordinal);
            Assert.DoesNotContain(leakedUuid, text, StringComparison.Ordinal);
            Assert.DoesNotContain("MIIEvQIBADAN", text, StringComparison.Ordinal);
        }

        // CoreYamlValidator must not echo untrusted secret-like key or scalar values either.
        string evilYaml = BuildMinimalValidYaml("""
            proxies:
              - name: test-node
                type: socks5
                server: 198.51.100.1
                port: 1080
            """) + $"\n\"password={leakedPassword}\": true\n";
        Assert.False(CoreYamlValidator.Validate(evilYaml, 28756, ValidSecret, out string? yamlErr));
        Assert.NotNull(yamlErr);
        Assert.DoesNotContain(leakedPassword, yamlErr, StringComparison.Ordinal);
    }

    [Fact]
    public void CleanupLocalConfigFilesRemovesOrphanedTestExitDirectories()
    {
        string workDir = Path.Combine(Path.GetTempPath(), $"cvpn_cleanup_{Guid.NewGuid():N}");
        string orphan = Path.Combine(workDir, "test-exit-" + Guid.NewGuid().ToString("N"));
        string active = Path.Combine(workDir, "test-exit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(orphan);
        Directory.CreateDirectory(active);
        try
        {
            using var activeCfg = MihomoProcessSupervisor.OpenRuntimeConfig(Path.Combine(active, "config.yaml"), "mode: rule\n");
            MihomoProcessSupervisor.CleanupLocalConfigFiles(workDir);
            Assert.False(Directory.Exists(orphan));
            Assert.True(Directory.Exists(active));
        }
        finally
        {
            if (Directory.Exists(workDir)) Directory.Delete(workDir, recursive: true);
        }
    }

    // 03.2 GuardMaintenance lifecycle, local core crash cleanup, installer clash:// policy

    private sealed class FakeMaintenanceOps : IGuardMaintenanceOps
    {
        public bool ServiceExists { get; set; } = true;
        public bool TrustedImage { get; set; } = true;
        public bool Running { get; set; } = true;
        public bool WfpInstalled { get; set; } = true;
        public bool GuardRequestedFlag { get; set; } = true;
        public bool FailureRecoveryEnabled { get; set; } = true;
        public Exception? ThrowOnRestore { get; set; }
        public Exception? ThrowOnStop { get; set; }
        public Exception? ThrowOnStart { get; set; }
        public Exception? ThrowOnSetBaseline { get; set; }
        public List<string> Log { get; } = [];

        public bool ServiceKeyExists() => ServiceExists;
        public bool IsRegisteredWithTrustedImage() => ServiceExists && TrustedImage;
        public void EnsureProtectedWorkDir() => Log.Add("ensure-dir");
        public void ConfigureService(params string[] args)
        {
            Log.Add("sc:" + args[0]);
            if (args[0] == "create") ServiceExists = true;
        }
        public void DisableFailureRecovery()
        {
            if (!ServiceExists) throw new Win32Exception(1060);
            FailureRecoveryEnabled = false;
            Log.Add("disable-recovery");
        }
        public void RestoreFailureRecovery()
        {
            Log.Add("restore-recovery");
            if (ThrowOnRestore is not null) throw ThrowOnRestore;
            FailureRecoveryEnabled = true;
        }
        public void StartServiceAndVerifyRunning()
        {
            Log.Add("start");
            if (ThrowOnStart is not null) throw ThrowOnStart;
            Running = true;
        }
        public void StopServiceAndVerifyExited()
        {
            Log.Add("stop-verify");
            if (ThrowOnStop is not null) throw ThrowOnStop;
            Running = false;
        }
        public bool DeleteServiceIfPresent()
        {
            Log.Add("delete-service");
            bool had = ServiceExists;
            ServiceExists = false;
            return had;
        }
        public bool IsWfpBaselineInstalled() => WfpInstalled;
        public bool IsGuardRequested() => GuardRequestedFlag;
        public void SetWfpBaseline(bool enabled)
        {
            Log.Add(enabled ? "wfp-on" : "wfp-off");
            if (ThrowOnSetBaseline is not null) throw ThrowOnSetBaseline;
            WfpInstalled = enabled;
        }
        public void WriteWfpGuardState(bool enabled)
        {
            GuardRequestedFlag = enabled;
            Log.Add(enabled ? "reg-1" : "reg-0");
        }
        public void TryCleanupWorkDir(bool removeDirectory) => Log.Add(removeDirectory ? "cleanup-dir" : "cleanup-file");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GuardMaintenance_FailedActivationDisarmsRecoveryUntilRollbackIsSafe(bool existing)
    {
        var ops = new FakeMaintenanceOps
        {
            ServiceExists = existing, Running = existing, WfpInstalled = false, GuardRequestedFlag = false,
            ThrowOnStart = new IOException("start failed")
        };
        Assert.Throws<IOException>(new GuardMaintenance(ops).EnableGuard);
        int start = ops.Log.IndexOf("start");
        Assert.True(start > 0);
        string[] rollback = existing
            ? ["disable-recovery", "stop-verify", "reg-0", "wfp-off", "restore-recovery", "start"]
            : ["disable-recovery", "stop-verify", "reg-0", "wfp-off", "delete-service"];
        Assert.Equal(rollback, ops.Log.Skip(start + 1));
        Assert.False(ops.WfpInstalled || ops.GuardRequestedFlag);
        Assert.Equal(existing, ops.ServiceExists);
        Assert.Equal(existing, ops.FailureRecoveryEnabled);
    }

    [Fact]
    public void GuardMaintenance_TearDownAll_NeverSwallowsStopErrorOrDeletesBeforeHostExit()
    {
        FakeMaintenanceOps ops = new()
        {
            ThrowOnStop = new TimeoutException("CarbonVPN Guard service host process did not exit in time.")
        };
        GuardMaintenance maintenance = new(ops);

        Assert.Throws<TimeoutException>(() => maintenance.TearDownAll(removeWorkRoot: true));

        Assert.Equal(["disable-recovery", "stop-verify", "restore-recovery"], ops.Log);
        Assert.True(ops.FailureRecoveryEnabled);
        Assert.True(ops.ServiceExists);
        Assert.True(ops.WfpInstalled);
        Assert.True(ops.GuardRequestedFlag);
    }

    [Fact]
    public void GuardMaintenance_FailedPrepareRestoresRecoveryWithoutChangingGuard()
    {
        var ops = new FakeMaintenanceOps { ThrowOnStop = new TimeoutException() };
        var maintenance = new GuardMaintenance(ops);
        Assert.Same(ops.ThrowOnStop, Assert.Throws<TimeoutException>(maintenance.PrepareUpdate));
        Assert.True(ops.FailureRecoveryEnabled);
        Assert.True(ops.GuardRequestedFlag);
        Assert.True(ops.WfpInstalled);
        Assert.Equal(["disable-recovery", "stop-verify", "restore-recovery"], ops.Log);

        ops.ThrowOnStop = null;
        maintenance.PrepareUpdate();
        Assert.False(ops.FailureRecoveryEnabled);
        Assert.False(ops.Running);
        maintenance.ResumeService();
        Assert.True(ops.FailureRecoveryEnabled);
        Assert.True(ops.Running);
    }

    [Fact]
    public void GuardMaintenance_FailedTeardownRestoresRecoveryOnlyForTrustedService()
    {
        var ops = new FakeMaintenanceOps { ThrowOnSetBaseline = new IOException() };
        var maintenance = new GuardMaintenance(ops);
        Assert.Throws<IOException>(() => maintenance.TearDownAll(removeWorkRoot: true));
        Assert.True(ops.FailureRecoveryEnabled);
        Assert.True(ops.GuardRequestedFlag);
        Assert.True(ops.ServiceExists);
        ops.TrustedImage = false;
        ops.Log.Clear();
        Assert.Throws<IOException>(() => maintenance.TearDownAll(removeWorkRoot: true));
        Assert.DoesNotContain("restore-recovery", ops.Log);
    }

    [Fact]
    public void GuardMaintenance_FailedPrepareReportsBothStopAndRecoveryErrors()
    {
        var ops = new FakeMaintenanceOps { ThrowOnStop = new TimeoutException(), ThrowOnRestore = new IOException() };
        var failure = Assert.Throws<AggregateException>(new GuardMaintenance(ops).PrepareUpdate);
        Assert.Equal([ops.ThrowOnStop, ops.ThrowOnRestore], failure.InnerExceptions);
        Assert.True(ops.WfpInstalled);
    }

    [Fact]
    public void GuardMaintenance_TearDownAll_AndDisable_AndUpdate_AreIdempotent()
    {
        FakeMaintenanceOps ops = new();
        GuardMaintenance maintenance = new(ops);

        // PrepareUpdate + Resume are idempotent
        maintenance.PrepareUpdate();
        maintenance.PrepareUpdate();
        maintenance.ResumeService();
        maintenance.ResumeService();
        Assert.True(ops.Running);
        Assert.True(ops.FailureRecoveryEnabled);

        // DisableGuardKeepService is idempotent
        ops.Log.Clear();
        maintenance.DisableGuardKeepService();
        Assert.False(ops.WfpInstalled);
        Assert.False(ops.GuardRequestedFlag);
        Assert.True(ops.Running);
        maintenance.DisableGuardKeepService();
        Assert.False(ops.WfpInstalled);
        Assert.True(ops.Running);

        // TearDownAll succeeds first time (disables recovery -> stops & verifies -> clears WFP -> deletes service -> cleans dir)
        ops.WfpInstalled = true;
        ops.GuardRequestedFlag = true;
        ops.Log.Clear();
        maintenance.TearDownAll(removeWorkRoot: true);
        Assert.Equal(["disable-recovery", "stop-verify", "reg-0", "wfp-off", "delete-service", "cleanup-dir"], ops.Log);
        Assert.False(ops.ServiceExists);
        Assert.False(ops.WfpInstalled);

        // Repeated TearDownAll when already removed is idempotent and does not fail
        ops.Log.Clear();
        maintenance.TearDownAll(removeWorkRoot: true);
        Assert.Equal(["wfp-off", "cleanup-dir"], ops.Log);
    }

    [Fact]
    public async Task LocalMihomoSupervisor_UnexpectedCrash_DeletesRuntimeConfigAndTempFiles()
    {
        string workDir = Path.Combine(_root, "crash-work");
        Directory.CreateDirectory(workDir);
        string strayTemp = Path.Combine(workDir, "config.yaml.tmp.stale123");
        File.WriteAllText(strayTemp, "stale: true\n");

        int apiPort = CoreSessionService.GetFreeLoopbackPort();
        var parsed = SubscriptionService.ParseSubscriptionYaml(
            "vless://33333333-3333-3333-3333-333333333333@203.0.113.30:443?encryption=none&security=tls&sni=de.example.com&type=tcp#DE");
        AppConfig cfg = new() { ApiPort = apiPort, MixedPort = 0, ApiSecret = ValidSecret, MainCountryCode = "DE" };
        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(
            cfg, parsed.Nodes, enableTun: false, overrideMixedPort: 0, overrideApiPort: apiPort, overrideProbePorts: []);

        using MihomoProcessSupervisor supervisor = new();
        TaskCompletionSource<int> exited = new(TaskCreationOptions.RunContinuationsAsynchronously);
        supervisor.UnexpectedExit += (code, _) => exited.TrySetResult(code);

        await supervisor.StartAsync(generated.Yaml, workDir, TestPaths.ResolveMihomoExe(), apiPort, ValidSecret)
            .WaitAsync(TimeSpan.FromSeconds(10));

        string configPath = Path.Combine(workDir, "config.yaml");
        Assert.False(File.Exists(configPath));
        await supervisor.HotReloadAsync(generated.Yaml);
        Assert.False(File.Exists(configPath));
        int pid = Assert.IsType<int>(supervisor.ProcessId);

        // Kill ONLY our own isolated test mihomo.exe process to simulate unexpected local crash.
        using (Process proc = Process.GetProcessById(pid))
        {
            proc.Kill(entireProcessTree: true);
            proc.WaitForExit(3000);
        }

        int code = await exited.Task.WaitAsync(TimeSpan.FromSeconds(6));
        Assert.NotEqual(0, code);
        Assert.False(supervisor.IsRunning);
        Assert.False(File.Exists(configPath));
        Assert.False(File.Exists(strayTemp));
    }

    [Fact]
    public void CoreSessionService_StartupRecovery_RemovesStaleRuntimeConfigs()
    {
        string dataDir = Path.Combine(_root, "startup-clean");
        string workDir = Path.Combine(dataDir, "work");
        string probeDir = Path.Combine(dataDir, "probe_work");
        Directory.CreateDirectory(workDir);
        Directory.CreateDirectory(probeDir);
        string staleWorkCfg = Path.Combine(workDir, "config.yaml");
        string staleWorkTmp = Path.Combine(workDir, "config.yaml.tmp.abc");
        string staleProbeCfg = Path.Combine(probeDir, "config.yaml");
        File.WriteAllText(staleWorkCfg, "secret: leaked");
        File.WriteAllText(staleWorkTmp, "secret: leaked");
        File.WriteAllText(staleProbeCfg, "secret: leaked");

        using CoreSessionService session = new(dataDir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        session.ConfigureStartupBackends();

        Assert.False(File.Exists(staleWorkCfg));
        Assert.False(File.Exists(staleWorkTmp));
        Assert.False(File.Exists(staleProbeCfg));
    }

    [Fact]
    public void InstallerScript_DoesNotAutoClaimOrBlindlyDeleteThirdPartyClashScheme()
    {
        string repoRoot = ResolveRepoRoot();
        string issText = File.ReadAllText(Path.Combine(repoRoot, "installer", "CarbonVPN.iss"));

        // registerclash task must be opt-in (unchecked by default and in silent installs).
        Assert.Contains("Name: \"registerclash\";", issText, StringComparison.Ordinal);
        string registerTaskLine = issText.Split('\n').Single(l => l.Contains("Name: \"registerclash\";", StringComparison.Ordinal));
        Assert.Contains("Flags: unchecked", registerTaskLine, StringComparison.Ordinal);

        // HKLM\Software\Classes\clash must NOT blindly have uninsdeletekey (would delete another app's handler).
        string clashRootRegLine = issText.Split('\n').Single(l =>
            l.Contains("Subkey: \"Software\\Classes\\clash\";", StringComparison.Ordinal) &&
            l.Contains("URL:Clash Protocol", StringComparison.Ordinal));
        Assert.DoesNotContain("uninsdeletekey", clashRootRegLine, StringComparison.Ordinal);
        Assert.Contains("RemoveOwnedProtocolScheme", issText, StringComparison.Ordinal);
    }

    [Fact]
    public void GuardWfpPermitInvariant_StrictlyRequiresLocalSystemSid()
    {
        // Documents and enforces the WFP ALE_USER_ID invariant from the Stage 03.2 privilege evaluation:
        // only NT AUTHORITY\SYSTEM (S-1-5-18) matches Guard Core/Endpoint filters.
        byte[] sdBytes = FilteringEngine.GetSystemUserSecurityDescriptorCopy();
        RawSecurityDescriptor sd = new(sdBytes, 0);
        SecurityIdentifier systemSid = new(WellKnownSidType.LocalSystemSid, null);
        Assert.Equal(systemSid, sd.Owner);
        Assert.NotNull(sd.DiscretionaryAcl);
        CommonAce ace = Assert.IsType<CommonAce>(Assert.Single(sd.DiscretionaryAcl!));
        Assert.Equal(systemSid, ace.SecurityIdentifier);
        Assert.Equal(1, ace.AccessMask);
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
        throw new DirectoryNotFoundException("Could not locate CarbonVPN repo root.");
    }
}
