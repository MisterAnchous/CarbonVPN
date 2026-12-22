using System.Buffers.Binary;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class CoreAndCapabilitiesTests
{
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
        throw new InvalidOperationException("Could not locate CarbonVPN.sln above test directory.");
    }

    [Fact]
    public void UpstreamManifest_IsValidAndMatchesBuildDocsAndCi()
    {
        string root = ResolveRepoRoot();
        string manifestPath = Path.Combine(root, "core", "upstream.json");
        Assert.True(File.Exists(manifestPath), "Missing core/upstream.json");

        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(manifestPath));
        JsonElement rootEl = doc.RootElement;
        string version = rootEl.GetProperty("version").GetString()!;
        string commit = rootEl.GetProperty("upstreamCommit").GetString()!;
        string goVersion = rootEl.GetProperty("goVersion").GetString()!;

        Assert.Matches(@"^v\d+\.\d+\.\d+-carbon\.\d+$", version);
        Assert.Equal(40, commit.Length);
        Assert.True(rootEl.GetProperty("requiredHooks").GetArrayLength() >= 6);

        string buildMd = File.ReadAllText(Path.Combine(root, "core", "BUILD.md"));
        Assert.Contains(version, buildMd, StringComparison.Ordinal);
        Assert.Contains(commit, buildMd, StringComparison.Ordinal);

        foreach (var (file, job) in new[] { ("ci.yml", "build-and-test"), ("release.yml", "build-and-attest") })
        {
            string workflow = File.ReadAllText(Path.Combine(root, ".github", "workflows", file));
            Assert.True(RunsPinnedGoTests(workflow, job, goVersion), file);
        }
    }

    private static bool RunsPinnedGoTests(string workflow, string job, string goVersion)
    {
        var yaml = new YamlStream();
        yaml.Load(new StringReader(workflow));
        var steps = (YamlSequenceNode)yaml.Documents.Single().RootNode["jobs"][job]["steps"];
        bool pinned = false;
        foreach (var step in steps.Children.Cast<YamlMappingNode>())
        {
            bool required = !step.Children.ContainsKey("if") && !step.Children.ContainsKey("continue-on-error");
            if (step.Children.TryGetValue("uses", out var uses) &&
                uses.ToString().StartsWith("actions/setup-go@", StringComparison.Ordinal))
            {
                pinned = required && step.Children.TryGetValue("with", out var options) &&
                    options is YamlMappingNode map && map.Children.TryGetValue("go-version", out var version) &&
                    version.ToString() == goVersion;
            }
            if (pinned && required && step.Children.TryGetValue("run", out var run) &&
                run.ToString().Trim() == @".\scripts\Test-CarbonForkUpdate.ps1")
                return true;
        }
        return false;
    }

    [Fact]
    public void GoWorkflowCheckRejectsCommentsWrongToolchainAndOptionalSteps()
    {
        const string workflow = """
            jobs:
              check:
                steps:
                  - uses: actions/setup-go@pinned
                    with: { go-version: '1.2.3' }
                  - name: test
                    run: |
                      .\scripts\Test-CarbonForkUpdate.ps1
            """;
        static bool Valid(string input) => RunsPinnedGoTests(input, "check", "1.2.3");
        Assert.True(Valid(workflow));
        Assert.False(Valid(workflow.Replace(@".\scripts", @"# .\scripts")));
        Assert.False(Valid(workflow.Replace("1.2.3", "1.2.4") + "\n# 1.2.3"));
        Assert.False(Valid(workflow.Replace("name: test", "if: false")));
        Assert.False(Valid(workflow.Replace("name: test", "continue-on-error: true")));
    }

    public static IEnumerable<object?[]> CapabilityMatrixCases()
    {
        string pubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"; // 32 zero bytes in raw url base64
        string wgKey = Convert.ToBase64String(new byte[32]);
        using ECDsa masqueKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string masquePrivKey = Convert.ToBase64String(masqueKey.ExportECPrivateKey());
        string masquePubKey = Convert.ToBase64String(masqueKey.ExportSubjectPublicKeyInfo());

        // (Name, Protocol, ProxyMap, ExpFrag, ExpEch, ExpSmux, ExpVision, ExpReality, ExpXhttp, ExpHttp3, ExpUdp, ExpChains, ExpTransport, ExpSecurity)
        yield return
        [
            "vless-tcp-reality-vision", "vless",
            new Dictionary<string, object?>
            {
                ["type"] = "vless", ["server"] = "198.51.100.1", ["port"] = 443,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["tls"] = true, ["udp"] = true,
                ["flow"] = "xtls-rprx-vision", ["servername"] = "www.example.com", ["client-fingerprint"] = "chrome",
                ["reality-opts"] = new Dictionary<string, object?> { ["public-key"] = pubKey, ["short-id"] = "01ab" }
            },
            true, false, false, true, true, true, false, true, true, "TCP", "REALITY"
        ];
        yield return
        [
            "vless-ws-tls", "vless",
            new Dictionary<string, object?>
            {
                ["type"] = "vless", ["server"] = "198.51.100.2", ["port"] = 443,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["tls"] = true, ["udp"] = true,
                ["network"] = "ws", ["ws-opts"] = new Dictionary<string, object?> { ["path"] = "/ws" }
            },
            true, true, true, false, true, true, false, true, true, "WS", "TLS"
        ];
        yield return
        [
            "vless-xhttp-tls", "vless",
            new Dictionary<string, object?>
            {
                ["type"] = "vless", ["server"] = "198.51.100.3", ["port"] = 443,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["tls"] = true, ["udp"] = true,
                ["network"] = "xhttp", ["xhttp-opts"] = new Dictionary<string, object?> { ["path"] = "/xhttp", ["mode"] = "auto" }
            },
            true, true, false, false, true, true, false, true, true, "XHTTP", "TLS"
        ];
        yield return
        [
            "vless-grpc-tls", "vless",
            new Dictionary<string, object?>
            {
                ["type"] = "vless", ["server"] = "198.51.100.4", ["port"] = 443,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["tls"] = true, ["udp"] = true,
                ["network"] = "grpc", ["grpc-opts"] = new Dictionary<string, object?> { ["grpc-service-name"] = "svc" }
            },
            true, true, false, false, true, true, false, true, true, "gRPC", "TLS"
        ];
        yield return
        [
            "vmess-tcp-tls", "vmess",
            new Dictionary<string, object?>
            {
                ["type"] = "vmess", ["server"] = "198.51.100.5", ["port"] = 443,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["alterId"] = 0, ["cipher"] = "auto",
                ["tls"] = true, ["udp"] = true
            },
            true, true, true, false, true, false, false, true, true, "TCP", "TLS"
        ];
        yield return
        [
            "vmess-mkcp-plain", "vmess",
            new Dictionary<string, object?>
            {
                ["type"] = "vmess", ["server"] = "198.51.100.6", ["port"] = 4000,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["alterId"] = 0, ["cipher"] = "auto",
                ["network"] = "mkcp", ["mkcp-opts"] = new Dictionary<string, object?> { ["header"] = "none" }
            },
            false, false, false, false, false, false, false, true, true, "KCP", null
        ];
        yield return
        [
            "trojan-tcp-tls", "trojan",
            new Dictionary<string, object?>
            {
                ["type"] = "trojan", ["server"] = "198.51.100.7", ["port"] = 443,
                ["password"] = "compat-trojan-pass", ["sni"] = "trojan.example.invalid", ["udp"] = true
            },
            true, true, true, false, true, false, false, true, true, "TCP", "TLS"
        ];
        yield return
        [
            "trojan-grpc-tls", "trojan",
            new Dictionary<string, object?>
            {
                ["type"] = "trojan", ["server"] = "198.51.100.8", ["port"] = 443,
                ["password"] = "compat-trojan-pass", ["network"] = "grpc",
                ["grpc-opts"] = new Dictionary<string, object?> { ["grpc-service-name"] = "tr" }
            },
            true, true, false, false, true, false, false, true, true, "gRPC", "TLS"
        ];
        yield return
        [
            "ss-plain", "ss",
            new Dictionary<string, object?>
            {
                ["type"] = "ss", ["server"] = "198.51.100.9", ["port"] = 8388,
                ["cipher"] = "aes-256-gcm", ["password"] = "compat-ss-pass", ["udp"] = true
            },
            false, false, true, false, false, false, false, true, true, null, null
        ];
        yield return
        [
            "ss-v2ray-plugin-tls", "ss",
            new Dictionary<string, object?>
            {
                ["type"] = "ss", ["server"] = "198.51.100.10", ["port"] = 443,
                ["cipher"] = "aes-256-gcm", ["password"] = "compat-ss-pass",
                ["plugin"] = "v2ray-plugin",
                ["plugin-opts"] = new Dictionary<string, object?> { ["mode"] = "websocket", ["tls"] = true, ["host"] = "ss.example.invalid" }
            },
            true, true, true, false, false, false, false, true, true, "WS", "TLS"
        ];
        yield return
        [
            "ss-shadow-tls", "ss",
            new Dictionary<string, object?>
            {
                ["type"] = "ss", ["server"] = "198.51.100.11", ["port"] = 443,
                ["cipher"] = "aes-256-gcm", ["password"] = "compat-ss-pass",
                ["plugin"] = "shadow-tls",
                ["plugin-opts"] = new Dictionary<string, object?> { ["host"] = "stls.example.invalid", ["password"] = "stls-pass", ["version"] = 3 }
            },
            true, false, true, false, false, false, false, true, true, "TCP", "ShadowTLS"
        ];
        yield return
        [
            "hysteria2-quic", "hysteria2",
            new Dictionary<string, object?>
            {
                ["type"] = "hysteria2", ["server"] = "198.51.100.12", ["port"] = 443,
                ["password"] = "compat-hy2-pass", ["sni"] = "hy2.example.invalid"
            },
            false, true, false, false, false, false, true, true, true, "QUIC", "TLS"
        ];
        yield return
        [
            "tuic-v5", "tuic",
            new Dictionary<string, object?>
            {
                ["type"] = "tuic", ["server"] = "198.51.100.13", ["port"] = 443,
                ["uuid"] = "11111111-2222-3333-4444-555555555555", ["password"] = "tuic-pass", ["sni"] = "tuic.example.invalid"
            },
            false, true, false, false, false, false, true, true, true, "QUIC", "TLS"
        ];
        yield return
        [
            "anytls-tcp", "anytls",
            new Dictionary<string, object?>
            {
                ["type"] = "anytls", ["server"] = "198.51.100.14", ["port"] = 443,
                ["password"] = "anytls-pass", ["sni"] = "anytls.example.invalid"
            },
            true, true, false, false, false, false, false, true, true, "TCP", "TLS"
        ];
        yield return
        [
            "trusttunnel-h2", "trusttunnel",
            new Dictionary<string, object?>
            {
                ["type"] = "trusttunnel", ["server"] = "198.51.100.15", ["port"] = 443,
                ["username"] = "u", ["password"] = "p", ["sni"] = "tt.example.invalid", ["quic"] = false
            },
            true, true, false, false, false, false, false, true, true, "H2", "TLS"
        ];
        yield return
        [
            "trusttunnel-quic", "trusttunnel",
            new Dictionary<string, object?>
            {
                ["type"] = "trusttunnel", ["server"] = "198.51.100.16", ["port"] = 443,
                ["username"] = "u", ["password"] = "p", ["sni"] = "ttq.example.invalid", ["quic"] = true
            },
            false, true, false, false, false, false, true, true, true, "QUIC", "TLS"
        ];
        yield return
        [
            "gost-relay-tls", "gost-relay",
            new Dictionary<string, object?>
            {
                ["type"] = "gost-relay", ["server"] = "198.51.100.17", ["port"] = 443,
                ["tls"] = true, ["sni"] = "gost.example.invalid"
            },
            true, false, false, false, false, false, false, true, true, "TCP", "TLS"
        ];
        yield return
        [
            "gost-relay-plain", "gost-relay",
            new Dictionary<string, object?>
            {
                ["type"] = "gost-relay", ["server"] = "198.51.100.18", ["port"] = 8443,
                ["tls"] = false
            },
            false, false, false, false, false, false, false, true, true, "TCP", null
        ];
        yield return
        [
            "wireguard-udp", "wireguard",
            new Dictionary<string, object?>
            {
                ["type"] = "wireguard", ["server"] = "198.51.100.19", ["port"] = 51820,
                ["private-key"] = wgKey, ["public-key"] = wgKey, ["ip"] = "10.0.0.2/32", ["udp"] = true
            },
            false, false, false, false, false, false, false, true, true, "UDP", null
        ];
        yield return
        [
            "masque-quic", "masque",
            new Dictionary<string, object?>
            {
                ["type"] = "masque", ["server"] = "198.51.100.20", ["port"] = 443,
                ["private-key"] = masquePrivKey, ["public-key"] = masquePubKey, ["ip"] = "172.16.0.2", ["udp"] = true
            },
            false, false, false, false, false, false, true, true, true, "QUIC", "TLS"
        ];
        yield return
        [
            "http-tls", "http",
            new Dictionary<string, object?>
            {
                ["type"] = "http", ["server"] = "198.51.100.21", ["port"] = 443,
                ["tls"] = true, ["sni"] = "proxy.example.invalid"
            },
            true, false, false, false, false, false, false, false, true, null, "TLS"
        ];
        yield return
        [
            "socks5-plain", "socks5",
            new Dictionary<string, object?>
            {
                ["type"] = "socks5", ["server"] = "198.51.100.22", ["port"] = 1080, ["udp"] = true
            },
            false, false, false, false, false, false, false, true, true, null, null
        ];
        yield return
        [
            "ssh-tcp", "ssh",
            new Dictionary<string, object?>
            {
                ["type"] = "ssh", ["server"] = "198.51.100.23", ["port"] = 22,
                ["username"] = "ops", ["password"] = "ssh-pass"
            },
            false, false, false, false, false, false, false, false, true, "TCP", null
        ];
    }

    [Theory]
    [MemberData(nameof(CapabilityMatrixCases))]
    public void ProtocolCapabilities_MatchesEveryDeclaredProtocolAndTransport(
        string name,
        string protocol,
        Dictionary<string, object?> rawProxy,
        bool expFrag,
        bool expEch,
        bool expSmux,
        bool expVision,
        bool expReality,
        bool expXhttp,
        bool expHttp3,
        bool expUdp,
        bool expChains,
        string? expTransport,
        string? expSecurity)
    {
        rawProxy["name"] = name;
        ServerNode node = new()
        {
            Name = name,
            Protocol = protocol,
            Server = rawProxy["server"]!.ToString()!,
            Port = Convert.ToInt32(rawProxy["port"]),
            RawProxy = rawProxy
        };

        ProtocolCapabilities caps = ProtocolCapabilities.Inspect(node);
        Assert.Equal(expFrag, caps.SupportsTlsFragment);
        Assert.Equal(expEch, caps.SupportsEch);
        Assert.Equal(expSmux, caps.SupportsSmux);
        Assert.Equal(expVision, caps.SupportsVision);
        Assert.Equal(expReality, caps.SupportsReality);
        Assert.Equal(expXhttp, caps.SupportsXhttp);
        Assert.Equal(expHttp3, caps.SupportsHttp3);
        Assert.Equal(expUdp, caps.SupportsUdp);
        Assert.Equal(expChains, caps.SupportsChains);
        Assert.Equal(expTransport, caps.Transport);
        Assert.Equal(expSecurity, caps.Security);

        // Verify AntiDpiSettings delegates identically to ProtocolCapabilities
        Assert.Equal(expFrag, AntiDpiSettings.SupportsTlsFragment(protocol, rawProxy));
        Assert.Equal(expEch, AntiDpiSettings.SupportsEch(protocol, rawProxy, out _));
        Assert.Equal(expSmux, AntiDpiSettings.SupportsSmux(protocol, rawProxy));

        // Verify ServerNodeDto projection stays in sync
        ServerNodeDto dto = ServerNodeDto.FromNode(node);
        Assert.Equal(expTransport, dto.Transport);
        Assert.Equal(expSecurity, dto.Security);
        Assert.Equal(expFrag, dto.Capabilities.TlsFragment);
        Assert.Equal(expEch, dto.Capabilities.Ech);
        Assert.Equal(expSmux, dto.Capabilities.Smux);
        Assert.Equal(expVision, dto.Capabilities.Vision);
        Assert.Equal(expReality, dto.Capabilities.Reality);
        Assert.Equal(expXhttp, dto.Capabilities.Xhttp);
        Assert.Equal(expHttp3, dto.Capabilities.Http3);
        Assert.Equal(expUdp, dto.Capabilities.Udp);
        Assert.Equal(expChains, dto.Capabilities.Chains);
    }

    [Fact]
    public async Task AllDeclaredProtocolCapabilityCombinations_WithAntiDpiOverrides_PassRealMihomoValidation()
    {
        string mihomoExe = TestPaths.ResolveMihomoExe();
        List<ServerNode> nodes = [];
        foreach (object?[] row in CapabilityMatrixCases())
        {
            string name = (string)row[0]!;
            string protocol = (string)row[1]!;
            Dictionary<string, object?> raw = new((Dictionary<string, object?>)row[2]!, StringComparer.Ordinal)
            {
                ["name"] = name
            };
            nodes.Add(new ServerNode
            {
                Name = name,
                Protocol = protocol,
                CountryCode = "DE",
                CountryNameRu = "Германия",
                Server = raw["server"]!.ToString()!,
                Port = Convert.ToInt32(raw["port"]),
                RawProxy = raw
            });
        }

        AppConfig cfg = new()
        {
            ApiSecret = CoreSessionService.GenerateEphemeralApiSecret(),
            MainCountryCode = "DE",
            TlsFragmentEnabled = true,
            TlsFragmentPreset = AntiDpiSettings.FragmentPresetBalanced,
            EchEnabled = true,
            EchQueryServerName = "ech.example.invalid",
            SmuxEnabled = true,
            SmuxProtocol = AntiDpiSettings.SmuxProtocolH2Mux,
            NodeCompatibilityOverrides = new Dictionary<string, NodeCompatibilityOverride>(StringComparer.Ordinal)
            {
                ["trojan-tcp-tls"] = new()
                {
                    ModeId = "tls_fragment_aggressive",
                    TlsFragmentEnabled = true,
                    TlsFragmentPreset = AntiDpiSettings.FragmentPresetAggressive,
                    SmuxEnabled = false
                },
                ["gost-relay-tls"] = new()
                {
                    ModeId = "tls_fragment_balanced",
                    TlsFragmentEnabled = true,
                    TlsFragmentPreset = AntiDpiSettings.FragmentPresetBalanced
                }
            }
        };

        // Ensure raw nodes are NOT mutated by BuildProxiesForMihomo
        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
        Assert.False(nodes.Single(n => n.Name == "gost-relay-tls").RawProxy.ContainsKey("tls-fragment"));
        Assert.Contains("tls-fragment:", generated.Yaml, StringComparison.Ordinal);

        string tempDir = Path.Combine(Path.GetTempPath(), "CarbonVPN-Compatibility-Matrix-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, generated.Yaml, tempDir);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task DiagnoseNode_DistinguishesAllSevenFailureCauses_AndSuccess_OnRealIsolatedCore()
    {
        using var _locale = AppLocalization.BeginIsolatedDefaultScope("en");
        string mihomoExe = TestPaths.ResolveMihomoExe();
        string workDir = Path.Combine(Path.GetTempPath(), "CarbonVPN-Compatibility-Diag-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(workDir);

        using var http204 = RespondWith(204);
        using var http502 = RespondWith(502);
        await using LoopbackSocks5Server goodSocks = await LoopbackSocks5Server.StartAsync(rejectAuth: false);
        await using LoopbackSocks5Server authRejectSocks = await LoopbackSocks5Server.StartAsync(rejectAuth: true);
        using var ws404Server = RespondWith(404);
        await using LoopbackTlsServer untrustedTls = await LoopbackTlsServer.StartAsync(sniDpiBlock: null, trojanPassword: null, forwardPort: 0);
        await using LoopbackDnsServer nxDns = await LoopbackDnsServer.StartAsync(null);

        int closedPort = AllocateClosedLoopbackPort();
        AppConfig baseCfg = new() { ApiSecret = CoreSessionService.GenerateEphemeralApiSecret() };

        try
        {
            // 0. OK: Working node + confirmed HTTP 204 exit
            ServerNode okNode = MakeSocksNode("node-ok", "127.0.0.1", goodSocks.Port);
            NodeCompatibilityReport okReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                okNode, [okNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.True(okReport.Compatible, $"Expected OK, got {okReport.FailureKind}: {okReport.Summary}");
            Assert.Equal(NodeCompatibilityFailureKinds.Ok, okReport.FailureKind);
            Assert.True(okReport.LatencyMs is > 0);

            // 1. DNS error (verified via isolated loopback NXDOMAIN DNS server so even Fake-IP host TUN is handled accurately!)
            ServerNode dnsNode = MakeSocksNode("node-dns", "nonexistent-compat-host.invalid", 1080);
            NodeCompatibilityReport dnsReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                dnsNode, [dnsNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204", probeDnsServer: nxDns.Url);
            Assert.False(dnsReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.DnsError, dnsReport.FailureKind);
            Assert.False(dnsReport.CanAutoTune);

            // 2. Unreachable host/port
            ServerNode unreachableNode = MakeSocksNode("node-unreachable", "127.0.0.1", closedPort);
            NodeCompatibilityReport unreachableReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                unreachableNode, [unreachableNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(unreachableReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.Unreachable, unreachableReport.FailureKind);
            Assert.False(unreachableReport.CanAutoTune);

            // 3. TLS error (untrusted self-signed cert, strict cert verification preserved)
            ServerNode tlsNode = new()
            {
                Name = "node-tls-bad",
                Protocol = "trojan",
                Server = "127.0.0.1",
                Port = untrustedTls.Port,
                RawProxy = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = "node-tls-bad",
                    ["type"] = "trojan",
                    ["server"] = "127.0.0.1",
                    ["port"] = untrustedTls.Port,
                    ["password"] = "secret-never-leak-12345",
                    ["sni"] = "untrusted.example.invalid",
                    ["skip-cert-verify"] = false
                }
            };
            NodeCompatibilityReport tlsReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                tlsNode, [tlsNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(tlsReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.TlsError, tlsReport.FailureKind);
            AssertNoSecretLeak(tlsReport, "secret-never-leak-12345");

            // Auto-tune on untrusted TLS cert MUST NEVER weaken skip-cert-verify
            (NodeCompatibilityReport tuneTlsReport, NodeCompatibilityOverride? tuneTlsWin) =
                await NodeCompatibilityService.AutoTuneNodeAsync(
                    tlsNode, [tlsNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(tuneTlsReport.Compatible);
            Assert.Null(tuneTlsWin);
            Assert.Equal(false, tlsNode.RawProxy["skip-cert-verify"]);

            // 4. Server mismatch (SOCKS5 rejects credentials)
            ServerNode mismatchNode = MakeSocksNode("node-mismatch", "127.0.0.1", authRejectSocks.Port, user: "user1", pass: "wrong-pass-999");
            NodeCompatibilityReport mismatchReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                mismatchNode, [mismatchNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(mismatchReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.ServerMismatch, mismatchReport.FailureKind);
            AssertNoSecretLeak(mismatchReport, "wrong-pass-999");

            // 5a. Transport incompatible (live WebSocket rejected with HTTP 404)
            ServerNode wsNode = new()
            {
                Name = "node-ws-404",
                Protocol = "vless",
                Server = "127.0.0.1",
                Port = ws404Server.Port,
                RawProxy = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = "node-ws-404",
                    ["type"] = "vless",
                    ["server"] = "127.0.0.1",
                    ["port"] = ws404Server.Port,
                    ["uuid"] = "11111111-2222-3333-4444-555555555555",
                    ["tls"] = false,
                    ["network"] = "ws",
                    ["ws-opts"] = new Dictionary<string, object?> { ["path"] = "/missing-ws" }
                }
            };
            NodeCompatibilityReport wsReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                wsNode, [wsNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(wsReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.TransportIncompatible, wsReport.FailureKind);
            AssertNoSecretLeak(wsReport, "11111111-2222-3333-4444-555555555555");

            // 5b. Transport incompatible (static capability mismatch: Vision over WS)
            ServerNode staticBadNode = new()
            {
                Name = "node-static-bad",
                Protocol = "vless",
                Server = "127.0.0.1",
                Port = goodSocks.Port,
                RawProxy = new Dictionary<string, object?>(StringComparer.Ordinal)
                {
                    ["name"] = "node-static-bad",
                    ["type"] = "vless",
                    ["server"] = "127.0.0.1",
                    ["port"] = goodSocks.Port,
                    ["uuid"] = "11111111-2222-3333-4444-555555555555",
                    ["tls"] = true,
                    ["flow"] = "xtls-rprx-vision",
                    ["network"] = "ws"
                }
            };
            NodeCompatibilityReport staticReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                staticBadNode, [staticBadNode], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(staticReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.TransportIncompatible, staticReport.FailureKind);

            // 6. Intermediate hop failure (dialer-proxy hop unreachable)
            ServerNode deadHop = MakeSocksNode("hop-1-dead", "127.0.0.1", closedPort);
            ServerNode chainedExit = MakeSocksNode("exit-chained", "127.0.0.1", goodSocks.Port);
            chainedExit.RawProxy["dialer-proxy"] = deadHop.Name;
            NodeCompatibilityReport hopReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                chainedExit, [deadHop, chainedExit], baseCfg, mihomoExe, workDir, probeExitUrl: http204.Origin + "/generate_204");
            Assert.False(hopReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.IntermediateHopFailed, hopReport.FailureKind);
            Assert.True(hopReport.UsesChain);
            Assert.Equal(deadHop.DisplayName, hopReport.FirstHopName);

            // 7. No confirmed exit (proxy connects cleanly, exit returns HTTP 502 instead of 204)
            NodeCompatibilityReport noExitReport = await NodeCompatibilityService.DiagnoseNodeAsync(
                okNode, [okNode], baseCfg, mihomoExe, workDir, probeExitUrl: http502.Origin + "/generate_204");
            Assert.False(noExitReport.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.NoConfirmedExit, noExitReport.FailureKind);
        }
        finally
        {
            try { Directory.Delete(workDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task AutoTuneNode_FindsTlsFragmentModeUnderDpiSniBlock_PreservesStrictCertPinningAndSubscription()
    {
        using var _locale = AppLocalization.BeginIsolatedDefaultScope("en");
        string mihomoExe = TestPaths.ResolveMihomoExe();
        string runtimeDir = Path.GetDirectoryName(mihomoExe)!;
        string dataDir = Path.Combine(Path.GetTempPath(), "CarbonVPN-Compatibility-AutoTune-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dataDir);

        const string blockedSni = "dpi-blocked-sni-fragment-verification.example.invalid";
        const string trojanPassword = "compat-strict-trojan-password";

        using var http204 = RespondWith(204);
        await using LoopbackDnsServer localDns = await LoopbackDnsServer.StartAsync(IPAddress.Loopback);
        await using LoopbackTlsServer dpiTrojan = await LoopbackTlsServer.StartAsync(
            sniDpiBlock: blockedSni,
            trojanPassword: trojanPassword,
            forwardPort: http204.Port,
            bindAddress: IPAddress.Loopback);

        // Build a local subscription YAML with a strict SHA-256 certificate pin (skip-cert-verify: false!).
        // Use a synthetic domain resolved to 127.0.0.1 via isolated loopback DNS so we stay on the fast
        // 127.0.0.1/32 loopback path while preserving NodeCatalog's production block on literal 127.0.0.1.
        string yamlSub = $"""
            proxies:
              - name: "DE DPI Trojan"
                type: trojan
                server: dpi-node.example.invalid
                port: {dpiTrojan.Port}
                password: "{trojanPassword}"
                sni: "{blockedSni}"
                fingerprint: "{dpiTrojan.CertSha256Hex}"
                skip-cert-verify: false
                udp: true
            """;
        string seedFile = Path.Combine(dataDir, "seed.yaml");
        await File.WriteAllTextAsync(seedFile, yamlSub);

        using VpnController controller = new(dataDir, runtimeDir, seedSubscriptionFile: seedFile);
        try
        {
            await controller.InitializeAsync();
            AppStateSnapshot initialSnap = controller.GetSnapshot();
            ServerNodeDto nodeDto = Assert.Single(initialSnap.Servers);
            string nodeId = nodeDto.Id;
            Assert.Null(nodeDto.CompatibilityModeId);
            Assert.False(nodeDto.HasTlsFragment);
            Assert.True(nodeDto.Capabilities.TlsFragment);

            // The mock server rejects the unsplit first record.
            NodeCompatibilityReport before = await controller.DiagnoseNodeCompatibilityAsync(nodeId, probeExitUrl: http204.Origin + "/generate_204", probeDnsServer: localDns.Url);
            Assert.False(before.Compatible);
            Assert.Equal(NodeCompatibilityFailureKinds.TlsError, before.FailureKind);
            Assert.True(before.CanAutoTune);
            AssertNoSecretLeak(before, trojanPassword);

            NodeCompatibilityReport tuned = await controller.AutoTuneNodeCompatibilityAsync(nodeId, probeExitUrl: http204.Origin + "/generate_204", probeDnsServer: localDns.Url);
            Assert.True(tuned.Compatible, $"Expected auto-tune success, got {tuned.FailureKind}. " +
                string.Join(", ", tuned.Steps.Select(step => $"{step.Id}={step.Status}")));
            Assert.True(tuned.AutoTuned);
            Assert.True(tuned.HasActiveOverride);
            Assert.Equal("tls_fragment_balanced", tuned.AppliedModeId);
            Assert.True(tuned.LatencyMs is > 0);
            AssertNoSecretLeak(tuned, trojanPassword);

            AppStateSnapshot afterSnap = controller.GetSnapshot();
            ServerNodeDto updatedDto = Assert.Single(afterSnap.Servers);
            Assert.Equal("tls_fragment_balanced", updatedDto.CompatibilityModeId);
            Assert.True(updatedDto.HasTlsFragment);
            Assert.Equal(yamlSub, await File.ReadAllTextAsync(seedFile));

            NodeCompatibilityReport recheck = await controller.DiagnoseNodeCompatibilityAsync(nodeId, probeExitUrl: http204.Origin + "/generate_204", probeDnsServer: localDns.Url);
            Assert.True(recheck.Compatible, $"Recheck failed ({recheck.FailureKind}): {recheck.Summary} | {string.Join("; ", recheck.Steps.Select(s => $"{s.Id}={s.Status}:{s.Detail}"))}");
            Assert.True(recheck.HasActiveOverride);
            Assert.Equal("tls_fragment_balanced", recheck.AppliedModeId);

            AppStateSnapshot clearedSnap = await controller.ClearNodeCompatibilityOverrideAsync(nodeId);
            ServerNodeDto clearedDto = Assert.Single(clearedSnap.Servers);
            Assert.Null(clearedDto.CompatibilityModeId);
            Assert.False(clearedDto.HasTlsFragment);
        }
        finally
        {
            controller.Dispose();
            try { Directory.Delete(dataDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task AutoTuneNode_DisablesConflictingGlobalSmuxForSpecificNode_WithoutMutatingGlobalOrSubscription()
    {
        using var _locale = AppLocalization.BeginIsolatedDefaultScope("en");
        string mihomoExe = TestPaths.ResolveMihomoExe();
        string runtimeDir = Path.GetDirectoryName(mihomoExe)!;
        string dataDir = Path.Combine(Path.GetTempPath(), "CarbonVPN-Compatibility-SmuxTune-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dataDir);

        const string trojanPassword = "compat-nosmux-password";
        using var http204 = RespondWith(204);
        await using LoopbackDnsServer localDns = await LoopbackDnsServer.StartAsync(IPAddress.Loopback);
        await using LoopbackTlsServer plainTrojan = await LoopbackTlsServer.StartAsync(
            sniDpiBlock: null,
            trojanPassword: trojanPassword,
            forwardPort: http204.Port,
            bindAddress: IPAddress.Loopback);

        string yamlSub = $"""
            proxies:
              - name: "NL Plain Trojan"
                type: trojan
                server: plain-node.example.invalid
                port: {plainTrojan.Port}
                password: "{trojanPassword}"
                sni: "plain-trojan.example.invalid"
                fingerprint: "{plainTrojan.CertSha256Hex}"
                skip-cert-verify: false
                udp: true
            """;
        string seedFile = Path.Combine(dataDir, "seed.yaml");
        await File.WriteAllTextAsync(seedFile, yamlSub);

        using VpnController controller = new(dataDir, runtimeDir, seedSubscriptionFile: seedFile);
        try
        {
            await controller.InitializeAsync();
            // Enable global smux — plain Trojan server does not speak sing-mux!
            await controller.SetAntiDpiSettingsAsync(smuxEnabled: true, smuxProtocol: AntiDpiSettings.SmuxProtocolH2Mux);

            string nodeId = Assert.Single(controller.GetSnapshot().Servers).Id;
            NodeCompatibilityReport before = await controller.DiagnoseNodeCompatibilityAsync(nodeId, probeExitUrl: http204.Origin + "/generate_204", probeDnsServer: localDns.Url);
            Assert.False(before.Compatible);
            Assert.True(before.CanAutoTune);

            NodeCompatibilityReport tuned = await controller.AutoTuneNodeCompatibilityAsync(nodeId, probeExitUrl: http204.Origin + "/generate_204", probeDnsServer: localDns.Url);
            Assert.True(tuned.Compatible, $"Expected smux-off auto-tune to succeed, got {tuned.FailureKind}: {tuned.Summary}");
            Assert.Equal("disable_smux", tuned.AppliedModeId);

            // Global SmuxEnabled remains true, while this specific node has HasSmux=false!
            AppStateSnapshot snap = controller.GetSnapshot();
            Assert.True(snap.SmuxEnabled);
            ServerNodeDto dto = Assert.Single(snap.Servers);
            Assert.Equal("disable_smux", dto.CompatibilityModeId);
            Assert.False(dto.HasSmux);
        }
        finally
        {
            controller.Dispose();
            try { Directory.Delete(dataDir, recursive: true); } catch { }
        }
    }

    private static ServerNode MakeSocksNode(string name, string host, int port, string? user = null, string? pass = null)
    {
        Dictionary<string, object?> raw = new(StringComparer.Ordinal)
        {
            ["name"] = name,
            ["type"] = "socks5",
            ["server"] = host,
            ["port"] = port,
            ["udp"] = true
        };
        if (!string.IsNullOrEmpty(user)) raw["username"] = user;
        if (!string.IsNullOrEmpty(pass)) raw["password"] = pass;
        return new ServerNode
        {
            Name = name,
            Protocol = "socks5",
            Server = host,
            Port = port,
            RawProxy = raw
        };
    }

    private static int AllocateClosedLoopbackPort()
    {
        using TcpListener l = new(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return port;
    }

    private static void AssertNoSecretLeak(NodeCompatibilityReport report, string secret)
    {
        Assert.DoesNotContain(secret, report.Summary, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, report.Recommendation, StringComparison.Ordinal);
        foreach (NodeCompatibilityStep step in report.Steps)
        {
            Assert.DoesNotContain(secret, step.Label, StringComparison.Ordinal);
            Assert.DoesNotContain(secret, step.Detail, StringComparison.Ordinal);
        }
    }

    private static LocalHttpServer RespondWith(int status)
    {
        string reason = status switch
        {
            204 => "No Content",
            404 => "Not Found",
            502 => "Bad Gateway",
            _ => throw new ArgumentOutOfRangeException(nameof(status))
        };
        return new LocalHttpServer((_, _) => (status, reason, [], []));
    }

    private sealed class LoopbackSocks5Server : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly List<Task> _clients = [];
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        public int Port { get; }

        private LoopbackSocks5Server(TcpListener listener, bool rejectAuth)
        {
            _listener = listener;
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            _loop = Task.Run(() => ServeAsync(rejectAuth, _cts.Token));
        }

        public static Task<LoopbackSocks5Server> StartAsync(bool rejectAuth)
        {
            TcpListener l = new(IPAddress.Loopback, 0);
            l.Start();
            return Task.FromResult(new LoopbackSocks5Server(l, rejectAuth));
        }

        private async Task ServeAsync(bool rejectAuth, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                    _clients.Add(HandleClientAsync(client, rejectAuth, ct));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }

        private static async Task HandleClientAsync(TcpClient client, bool rejectAuth, CancellationToken ct)
        {
            using TcpClient c = client;
            try
            {
                NetworkStream ns = c.GetStream();
                byte[] head = new byte[2];
                await ns.ReadExactlyAsync(head, ct).ConfigureAwait(false);
                byte[] methods = new byte[head[1]];
                await ns.ReadExactlyAsync(methods, ct).ConfigureAwait(false);

                if (rejectAuth)
                {
                    if (methods.Contains((byte)0x02))
                    {
                        await ns.WriteAsync(new byte[] { 0x05, 0x02 }, ct).ConfigureAwait(false);
                        byte[] authVer = new byte[2];
                        await ns.ReadExactlyAsync(authVer, ct).ConfigureAwait(false);
                        byte[] u = new byte[authVer[1]];
                        await ns.ReadExactlyAsync(u, ct).ConfigureAwait(false);
                        byte[] pLen = new byte[1];
                        await ns.ReadExactlyAsync(pLen, ct).ConfigureAwait(false);
                        byte[] p = new byte[pLen[0]];
                        await ns.ReadExactlyAsync(p, ct).ConfigureAwait(false);
                        await ns.WriteAsync(new byte[] { 0x01, 0x01 }, ct).ConfigureAwait(false); // Auth failed
                    }
                    else
                    {
                        await ns.WriteAsync(new byte[] { 0x05, 0xFF }, ct).ConfigureAwait(false);
                    }
                    return;
                }

                await ns.WriteAsync(new byte[] { 0x05, 0x00 }, ct).ConfigureAwait(false);
                byte[] req = new byte[4];
                await ns.ReadExactlyAsync(req, ct).ConfigureAwait(false);
                string host;
                if (req[3] == 1)
                {
                    byte[] ip = new byte[4];
                    await ns.ReadExactlyAsync(ip, ct).ConfigureAwait(false);
                    host = new IPAddress(ip).ToString();
                }
                else if (req[3] == 3)
                {
                    byte[] len = new byte[1];
                    await ns.ReadExactlyAsync(len, ct).ConfigureAwait(false);
                    byte[] dom = new byte[len[0]];
                    await ns.ReadExactlyAsync(dom, ct).ConfigureAwait(false);
                    host = Encoding.ASCII.GetString(dom);
                }
                else
                {
                    byte[] ip6 = new byte[16];
                    await ns.ReadExactlyAsync(ip6, ct).ConfigureAwait(false);
                    host = new IPAddress(ip6).ToString();
                }
                byte[] portBytes = new byte[2];
                await ns.ReadExactlyAsync(portBytes, ct).ConfigureAwait(false);
                int targetPort = BinaryPrimitives.ReadUInt16BigEndian(portBytes);

                using TcpClient remote = new();
                await remote.ConnectAsync(host, targetPort, ct).ConfigureAwait(false);
                await ns.WriteAsync(new byte[] { 0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0 }, ct).ConfigureAwait(false);

                NetworkStream rns = remote.GetStream();
                Task up = ns.CopyToAsync(rns, ct);
                Task down = rns.CopyToAsync(ns, ct);
                var completed = await Task.WhenAny(up, down).ConfigureAwait(false);
                await completed.ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            catch (EndOfStreamException) { /* A reachability probe disconnects before the handshake. */ }
            catch (IOException ex) when (ex.InnerException is SocketException) { }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or
                SocketError.ConnectionAborted or SocketError.NotConnected) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            await _loop.ConfigureAwait(false);
            _listener.Stop();
            await Task.WhenAll(_clients).ConfigureAwait(false);
            _cts.Dispose();
        }
    }

    private sealed class LoopbackTlsServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly List<Task> _clients = [];
        private readonly X509Certificate2 _cert;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        public int Port { get; }
        public string CertSha256Hex { get; }

        private LoopbackTlsServer(TcpListener listener, X509Certificate2 cert, string? sniDpiBlock, string? trojanPassword, int forwardPort)
        {
            _listener = listener;
            _cert = cert;
            Port = ((IPEndPoint)listener.LocalEndpoint).Port;
            CertSha256Hex = Convert.ToHexStringLower(cert.GetCertHash(HashAlgorithmName.SHA256));
            _loop = Task.Run(() => ServeAsync(sniDpiBlock, trojanPassword, forwardPort, _cts.Token));
        }

        public static Task<LoopbackTlsServer> StartAsync(string? sniDpiBlock, string? trojanPassword, int forwardPort, IPAddress? bindAddress = null)
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            CertificateRequest req = new("CN=compat.example.invalid", key, HashAlgorithmName.SHA256);
            SubjectAlternativeNameBuilder san = new();
            san.AddDnsName("compat.example.invalid");
            san.AddDnsName("dpi-blocked-sni-fragment-verification.example.invalid");
            san.AddDnsName("dpi-blocked.example.invalid");
            san.AddDnsName("plain-trojan.example.invalid");
            san.AddDnsName("untrusted.example.invalid");
            req.CertificateExtensions.Add(san.Build());
            using X509Certificate2 ephemeral = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(2));
            // Export/re-import with PFX so Windows SChannel can use the private key cleanly.
            byte[] pfx = ephemeral.Export(X509ContentType.Pfx);
            X509Certificate2 cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);

            TcpListener l = new(bindAddress ?? IPAddress.Loopback, 0);
            l.Start();
            return Task.FromResult(new LoopbackTlsServer(l, cert, sniDpiBlock, trojanPassword, forwardPort));
        }

        private async Task ServeAsync(string? sniDpiBlock, string? trojanPassword, int forwardPort, CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    TcpClient client = await _listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                    _clients.Add(HandleClientAsync(client, sniDpiBlock, trojanPassword, forwardPort, ct));
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }

        private async Task HandleClientAsync(TcpClient client, string? sniDpiBlock, string? trojanPassword, int forwardPort, CancellationToken ct)
        {
            using TcpClient c = client;
            try
            {
                NetworkStream ns = c.GetStream();
                Stream innerStream = ns;

                if (!string.IsNullOrEmpty(sniDpiBlock))
                {
                    byte[] hdr = new byte[5];
                    await ns.ReadExactlyAsync(hdr, ct).ConfigureAwait(false);
                    int recLen = (hdr[3] << 8) | hdr[4];
                    byte[] body = new byte[recLen];
                    await ns.ReadExactlyAsync(body, ct).ConfigureAwait(false);

                    byte[] needle = Encoding.ASCII.GetBytes(sniDpiBlock);
                    if (body.AsSpan().IndexOf(needle) >= 0)
                    {
                        c.LingerState = new LingerOption(true, 0);
                        c.Close();
                        return;
                    }

                    byte[] prefix = new byte[5 + recLen];
                    Buffer.BlockCopy(hdr, 0, prefix, 0, 5);
                    Buffer.BlockCopy(body, 0, prefix, 5, recLen);
                    innerStream = new PrefixedReadStream(prefix, ns);
                }

                await using SslStream ssl = new(innerStream, leaveInnerStreamOpen: false);
                try
                {
                    await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
                    {
                        ServerCertificate = _cert,
                        ClientCertificateRequired = false,
                        EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13
                    }, ct).ConfigureAwait(false);
                }
                catch (Exception ex) when (trojanPassword is null && ex is (IOException or AuthenticationException))
                {
                    // The untrusted-certificate fixture expects a TCP probe or a rejected handshake.
                    return;
                }

                if (string.IsNullOrEmpty(trojanPassword) || forwardPort <= 0)
                {
                    return;
                }

                // Minimal Trojan server handler: 56 hex chars (SHA224(password)) + "\r\n" + CMD(1) + ATYP + ADDR + PORT + "\r\n"
                byte[] hashAndCrLf = new byte[58];
                await ssl.ReadExactlyAsync(hashAndCrLf, ct).ConfigureAwait(false);
                if (hashAndCrLf[56] != '\r' || hashAndCrLf[57] != '\n')
                {
                    return;
                }

                byte[] cmdAtyp = new byte[2];
                await ssl.ReadExactlyAsync(cmdAtyp, ct).ConfigureAwait(false);
                if (cmdAtyp[0] != 0x01) return; // CONNECT only

                string destHost;
                if (cmdAtyp[1] == 0x01)
                {
                    byte[] ip = new byte[4];
                    await ssl.ReadExactlyAsync(ip, ct).ConfigureAwait(false);
                    destHost = new IPAddress(ip).ToString();
                }
                else if (cmdAtyp[1] == 0x03)
                {
                    byte[] len = new byte[1];
                    await ssl.ReadExactlyAsync(len, ct).ConfigureAwait(false);
                    byte[] dom = new byte[len[0]];
                    await ssl.ReadExactlyAsync(dom, ct).ConfigureAwait(false);
                    destHost = Encoding.ASCII.GetString(dom);
                }
                else
                {
                    byte[] ip6 = new byte[16];
                    await ssl.ReadExactlyAsync(ip6, ct).ConfigureAwait(false);
                    destHost = new IPAddress(ip6).ToString();
                }

                byte[] portBuf = new byte[2];
                await ssl.ReadExactlyAsync(portBuf, ct).ConfigureAwait(false);
                byte[] tailCrLf = new byte[2];
                await ssl.ReadExactlyAsync(tailCrLf, ct).ConfigureAwait(false);

                // This fixture accepts plain connections only.
                if (destHost.Contains("mux", StringComparison.OrdinalIgnoreCase) ||
                    destHost.Contains("v2ray", StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                using TcpClient target = new();
                await target.ConnectAsync(IPAddress.Loopback, forwardPort, ct).ConfigureAwait(false);
                NetworkStream tns = target.GetStream();
                Task up = ssl.CopyToAsync(tns, ct);
                Task down = tns.CopyToAsync(ssl, ct);
                await down.ConfigureAwait(false);
                await ssl.FlushAsync(ct).ConfigureAwait(false);
                target.Client.Shutdown(SocketShutdown.Both);
                try { await up.WaitAsync(TimeSpan.FromMilliseconds(200), ct).ConfigureAwait(false); }
                catch (TimeoutException) { /* The test client may keep its read side open. */ }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
            catch (EndOfStreamException) { /* A reachability probe disconnects before the handshake. */ }
            catch (IOException ex) when (ex.InnerException is SocketException) { }
            catch (SocketException ex) when (ex.SocketErrorCode is SocketError.ConnectionReset or
                SocketError.ConnectionAborted or SocketError.NotConnected) { }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            await _loop.ConfigureAwait(false);
            _listener.Stop();
            await Task.WhenAll(_clients).ConfigureAwait(false);
            _cert.Dispose();
            _cts.Dispose();
        }
    }

    private sealed class PrefixedReadStream(byte[] prefix, Stream inner) : Stream
    {
        private int _offset;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => inner.CanWrite;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() => inner.Flush();
        public override Task FlushAsync(CancellationToken cancellationToken) => inner.FlushAsync(cancellationToken);
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => inner.WriteAsync(buffer, cancellationToken);
        public override int Read(byte[] buffer, int offset, int count)
        {
            if (_offset < prefix.Length)
            {
                int take = Math.Min(count, prefix.Length - _offset);
                Buffer.BlockCopy(prefix, _offset, buffer, offset, take);
                _offset += take;
                return take;
            }
            return inner.Read(buffer, offset, count);
        }
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_offset < prefix.Length)
            {
                int take = Math.Min(buffer.Length, prefix.Length - _offset);
                prefix.AsMemory(_offset, take).CopyTo(buffer);
                _offset += take;
                return ValueTask.FromResult(take);
            }
            return inner.ReadAsync(buffer, cancellationToken);
        }
        protected override void Dispose(bool disposing)
        {
            if (disposing) inner.Dispose();
            base.Dispose(disposing);
        }
    }

    private sealed class LoopbackDnsServer : IAsyncDisposable
    {
        private readonly UdpClient _udp;
        private readonly IPAddress? _answerIpv4;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loop;
        public string Url { get; }

        private LoopbackDnsServer(UdpClient udp, IPAddress? answerIpv4)
        {
            _udp = udp;
            _answerIpv4 = answerIpv4;
            int port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            Url = $"udp://127.0.0.1:{port}";
            _loop = Task.Run(() => ServeAsync(_cts.Token));
        }

        public static Task<LoopbackDnsServer> StartAsync(IPAddress? answerIpv4)
        {
            UdpClient udp = new(new IPEndPoint(IPAddress.Loopback, 0));
            return Task.FromResult(new LoopbackDnsServer(udp, answerIpv4));
        }

        private async Task ServeAsync(CancellationToken ct)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    UdpReceiveResult res = await _udp.ReceiveAsync(ct).ConfigureAwait(false);
                    byte[] req = res.Buffer;
                    if (req.Length < 12) continue;

                    int end = 12;
                    while (end < req.Length && req[end] != 0) end += req[end] + 1;
                    int qEnd = Math.Min(req.Length, end + 5);
                    ushort qType = qEnd >= 4 ? (ushort)((req[qEnd - 4] << 8) | req[qEnd - 3]) : (ushort)0;

                    if (_answerIpv4 is not null && qType == 1)
                    {
                        byte[] ipBytes = _answerIpv4.GetAddressBytes();
                        byte[] resp = new byte[qEnd + 16];
                        Buffer.BlockCopy(req, 0, resp, 0, qEnd);
                        resp[2] = 0x81; // QR=1, RD=1
                        resp[3] = 0x80; // RA=1, RCODE=0 (NOERROR)
                        resp[6] = 0; resp[7] = 1; // ANCOUNT=1
                        resp[8] = 0; resp[9] = 0;
                        resp[10] = 0; resp[11] = 0;
                        int o = qEnd;
                        resp[o++] = 0xC0; resp[o++] = 0x0C; // pointer to QNAME
                        resp[o++] = 0x00; resp[o++] = 0x01; // TYPE A
                        resp[o++] = 0x00; resp[o++] = 0x01; // CLASS IN
                        resp[o++] = 0x00; resp[o++] = 0x00; resp[o++] = 0x00; resp[o++] = 0x3C; // TTL 60s
                        resp[o++] = 0x00; resp[o++] = 0x04; // RDLENGTH 4
                        Buffer.BlockCopy(ipBytes, 0, resp, o, 4);
                        await _udp.SendAsync(resp, res.RemoteEndPoint, ct).ConfigureAwait(false);
                    }
                    else
                    {
                        byte[] resp = new byte[qEnd];
                        Buffer.BlockCopy(req, 0, resp, 0, qEnd);
                        resp[2] = 0x81; // QR=1, RD=1
                        resp[3] = _answerIpv4 is null ? (byte)0x83 : (byte)0x80; // NXDOMAIN vs NOERROR(0 answers for AAAA)
                        resp[6] = 0; resp[7] = 0;
                        resp[8] = 0; resp[9] = 0;
                        resp[10] = 0; resp[11] = 0;
                        await _udp.SendAsync(resp, res.RemoteEndPoint, ct).ConfigureAwait(false);
                    }
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            await _loop.ConfigureAwait(false);
            _udp.Dispose();
            _cts.Dispose();
        }
    }
}
