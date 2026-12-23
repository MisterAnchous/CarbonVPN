using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class JsonImportTests
{
    // Valid 32-byte X25519 public key (raw URL-safe base64, 43 chars) — synthetic test fixture only.
    private const string ValidRealityPubKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    // Valid 32-byte WireGuard keys (standard base64, 44 chars) — synthetic test fixtures only.
    private const string ValidWgPrivKey = "cGVyZmVjdGx5LXN5bnRoZXRpYy10ZXN0LWtleS0wMDA=";
    private const string ValidWgPubKey = "c3ludGhldGljLXB1YmxpYy10ZXN0LWtleS0wMDAwMDA=";
    private const string ValidWgPsk = "c3ludGhldGljLXBzay10ZXN0LWtleS0wMDAwMDAwMDA=";
    private const string ValidUuid = "11111111-2222-3333-4444-555555555555";
    private const string ValidEchConfig = "AEj+DQBEAQAgACAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMgAEAAEAAQASY2xvdWRmbGFyZS1lY2guY29tAAA=";

    [Fact]
    public void SplitDownloadUsesCertificateVerificationByDefault()
    {
        string json = BuildRepresentativeCorpus().Single(c => c.Id == "xray-vless-xhttp-download-settings").Json;
        string extra = Uri.EscapeDataString("""
            {"downloadSettings":{"address":"down.example.invalid","port":443,"security":"tls"}}
            """);
        string uri = $"vless://{ValidUuid}@198.51.100.52:443?security=tls&type=xhttp&mode=stream-up&extra={extra}#Split";
        foreach (var source in new[] { json, uri })
        {
            var node = Assert.Single(SubscriptionPipeline.Default.Parse(source).Nodes);
            var options = Assert.IsType<Dictionary<string, object?>>(node.RawProxy["xhttp-opts"]);
            var download = Assert.IsType<Dictionary<string, object?>>(options["download-settings"]);
            Assert.Equal(false, download["skip-cert-verify"]);
        }
    }

    [Fact]
    public void NamesStayUniqueAcrossExistingSuffixes()
    {
        var names = new JsonSubscriptionHelpers.ImportNames();
        string Add(string name) => JsonSubscriptionHelpers.MakeUniqueName(name, "node", names);
        Assert.Equal("node #2", Add("node #2"));
        Assert.Equal("node", Add("node"));
        Assert.Equal("node #3", Add("node"));
        for (int i = 4; i <= 2000; i++) Assert.Equal($"node #{i}", Add("node"));
    }

    [Fact]
    public void ImportHonorsRelayTagsAndRejectsConstrainedDirectDetours()
    {
        const string input = """
            {"outbounds":[
              {"type":"socks","tag":"DIRECT","server":"relay.invalid","server_port":1080},
              {"type":"selector","tag":"via","outbounds":["DIRECT"]},
              {"type":"socks","tag":"exit","detour":"via","server":"exit.invalid","server_port":1080},
              {"type":"direct","tag":"uplink","bind_interface":"required"},
              {"type":"socks","tag":"restricted","detour":"uplink","server":"restricted.invalid","server_port":1080}
            ]}
            """;
        var parsed = SubscriptionPipeline.Default.Parse(input);
        Assert.Equal(2, parsed.Nodes.Count);
        Assert.DoesNotContain(parsed.Nodes, n => n.Name == "restricted");
        var group = Assert.Single(parsed.Routing!.ExportStaticGroups());
        Assert.DoesNotContain("DIRECT", Assert.IsType<List<string>>(group["proxies"]));
        Assert.Equal(3, SubscriptionPipeline.Default.Parse(input.Replace(",\"bind_interface\":\"required\"", "")).Nodes.Count);
    }

    [Fact]
    public void ExpandedImportsHonorBudgetsBeforeCloning()
    {
        const string line = "mierus://user:pass@198.51.100.70?port=6666&port=9998&protocol=TCP&protocol=UDP#";
        Assert.Empty(SubscriptionPipeline.Default.Parse(line + new string('a', 300)).Nodes);
        Assert.Empty(SubscriptionPipeline.Default.Parse(line + "pair", new(MaxNodeCount: 1)).Nodes);
        const string json = """
            {"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"test.invalid","port":443,
            "users":[{"id":"11111111-2222-3333-4444-555555555555"},{"id":"11111111-2222-3333-4444-555555555556"}]}]},
            "streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"test.invalid"},"padding":"PAD"}}]}
            """;
        string padded = json.Replace("PAD", new string('a', 1024));
        Assert.Equal(2, SubscriptionPipeline.Default.Parse(padded).Nodes.Count);
        Assert.Empty(SubscriptionPipeline.Default.Parse(padded, new(MaxDecompressedBytes: 1600)).Nodes);
    }

    [Theory]
    [InlineData("invalid")]
    [InlineData("30000:10000")]
    [InlineData("0")]
    [InlineData("10:65536")]
    [InlineData("")]
    [InlineData("1:65535:2")]
    public void HysteriaPortHoppingRejectsOutOfBoundsOrInvalidRanges(string ports)
    {
        const string input = """
            {"outbounds":[{"type":"hysteria2","server":"node.invalid","server_ports":["1234","4000:4200"],
             "password":"test","tls":{"enabled":true,"server_name":"node.invalid"}}]}
            """;
        var node = Assert.Single(SubscriptionPipeline.Default.Parse(input).Nodes);
        Assert.Equal(1234, node.Port);
        Assert.Equal("1234,4000-4200", node.RawProxy["ports"]);
        var rejected = SubscriptionPipeline.Default.Parse(input.Replace("4000:4200", ports));
        Assert.Empty(rejected.Nodes);
        Assert.Equal(1, rejected.ToSafeReport().SkippedNodes);
    }

    [Fact]
    public void HysteriaPortHoppingValidatesEveryMemberAndTheActualCoreRangeLimit()
    {
        static string Hy2(string list) => $$$"""
            {"outbounds":[{"type":"hysteria2","server":"node.invalid","server_ports":[{{{list}}}],
             "password":"test","tls":{"enabled":true,"server_name":"node.invalid"}}]}
            """;
        var overlap = SubscriptionPipeline.Default.Parse(Hy2("\"1234\",\"1:65535\""));
        Assert.Equal("1-65535", Assert.Single(overlap.Nodes).RawProxy["ports"]);
        Assert.Empty(SubscriptionPipeline.Default.Parse(Hy2("\"1234\",null")).Nodes);
        string ports = string.Join(',', Enumerable.Range(1, 28).Select(n => n * 2));
        Assert.Equal(ports, Assert.Single(SubscriptionPipeline.Default.Parse(Hy2(ports)).Nodes).RawProxy["ports"]);
        foreach (var build in new Func<string, string>[] {
            p => Hy2(System.Text.Json.JsonSerializer.Serialize(p.Split(','))[1..^1]),
            p => $"proxies:\n  - {{name: London, type: hysteria2, server: node.invalid, port: 443, ports: '{p}', password: test}}",
            p => $"hysteria2://test@node.invalid:443/?mport={p}#London"
        })
        {
            var accepted = SubscriptionPipeline.Default.Parse(build(ports));
            Assert.Equal(ports, Assert.Single(accepted.Nodes).RawProxy["ports"]);
            foreach (var invalid in new[] { ports + ",58", "100,65536", "443,3-1" })
            {
                var rejected = SubscriptionPipeline.Default.Parse(build(invalid));
                Assert.Empty(rejected.Nodes);
                Assert.Equal(1, rejected.ToSafeReport().SkippedNodes);
            }
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void SingleWireGuardPeerPreservesNarrowAllowedRanges(bool singBox)
    {
        string doc = singBox ? $$"""
            { "endpoints": [{ "type": "wireguard", "tag": "Berlin", "address": ["10.8.0.2/32"],
              "private_key": "{{ValidWgPrivKey}}", "peers": [{ "address": "wg.invalid", "port": 51820,
              "public_key": "{{ValidWgPubKey}}", "allowed_ips": ["10.0.0.0/8"] }] }] }
            """ : $$"""
            { "outbounds": [{ "tag": "Berlin", "protocol": "wireguard", "settings": {
              "secretKey": "{{ValidWgPrivKey}}", "address": ["10.8.0.2/32"], "peers": [{
              "publicKey": "{{ValidWgPubKey}}", "endpoint": "wg.invalid:51820", "allowedIPs": ["10.0.0.0/8"] }] } }] }
            """;
        doc = singBox
            ? doc.Replace("\"private_key\":", "\"mtu\":9001,\"private_key\":").Replace("\"public_key\":", "\"persistent_keepalive_interval\":7200,\"public_key\":")
            : doc.Replace("\"secretKey\":", "\"mtu\":9001,\"secretKey\":").Replace("\"publicKey\":", "\"keepAlive\":7200,\"publicKey\":");
        Assert.Empty(SubscriptionPipeline.Default.Parse(doc.Replace("9001", "500")).Nodes);
        Assert.Empty(SubscriptionPipeline.Default.Parse(doc.Replace("7200", "65536")).Nodes);
        var node = Assert.Single(SubscriptionPipeline.Default.Parse(doc, includePartial: false).Nodes);
        Assert.Equal(9001, node.RawProxy["mtu"]);
        Assert.Equal(7200, node.RawProxy["persistent-keepalive"]);
        var peer = Assert.IsType<Dictionary<string, object?>>(Assert.Single(Assert.IsType<List<object?>>(node.RawProxy["peers"])));
        Assert.Equal("10.0.0.0/8", Assert.Single(Assert.IsAssignableFrom<IEnumerable<object?>>(peer["allowed-ips"])));
        string yaml = MihomoConfigGenerator.Generate(new(), [node], false).Yaml;
        Assert.Contains("10.0.0.0/8", yaml);
        Assert.DoesNotContain("0.0.0.0/0", yaml);
        Assert.Empty(SubscriptionPipeline.Default.Parse(doc.Replace("10.0.0.0/8", "invalid"), includePartial: false).Nodes);
        Assert.Empty(SubscriptionPipeline.Default.Parse(doc.Replace("\"10.0.0.0/8\"", ""), includePartial: false).Nodes);
    }

    private sealed record CorpusCase(
        string Id,
        string Format,
        string Json,
        int ExpectedCompatible,
        int ExpectedPartial,
        int ExpectedIncompatible,
        bool Representative = true);

    private static List<CorpusCase> BuildRepresentativeCorpus()
    {
        List<CorpusCase> cases = [];

        // 50 REPRESENTATIVE XRAY JSON EXAMPLES (synthetic & anonymized panel outputs)

        // 1-6: VLESS + REALITY + Vision across fingerprints & shortIds (Remnawave / 3x-ui / Marzban style)
        string[] fps = ["chrome", "firefox", "safari", "ios", "android", "edge"];
        for (int i = 0; i < fps.Length; i++)
        {
            cases.Add(new($"xray-vless-reality-vision-{i + 1}", "xray-json", $$"""
            {
              "remarks": "🇩🇪 DE Reality Vision {{i + 1}}",
              "log": { "loglevel": "warning" },
              "inbounds": [{ "port": 10808, "listen": "127.0.0.1", "protocol": "socks" }],
              "routing": { "domainStrategy": "IPIfNonMatch", "rules": [{ "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" }] },
              "outbounds": [
                {
                  "tag": "proxy",
                  "protocol": "vless",
                  "settings": {
                    "vnext": [{
                      "address": "de{{i + 1}}.example.invalid",
                      "port": 443,
                      "users": [{ "id": "{{ValidUuid}}", "encryption": "none", "flow": "xtls-rprx-vision", "level": 0 }]
                    }]
                  },
                  "streamSettings": {
                    "network": "tcp",
                    "security": "reality",
                    "realitySettings": {
                      "serverName": "www.microsoft.com",
                      "fingerprint": "{{fps[i]}}",
                      "publicKey": "{{ValidRealityPubKey}}",
                      "shortId": "{{(i + 1):x2}}abcd",
                      "spiderX": "/"
                    }
                  }
                },
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "block", "protocol": "blackhole" }
              ]
            }
            """, 1, 0, 0));
        }

        // 7: VLESS + REALITY + xtls-rprx-vision-udp443 + raw network alias
        cases.Add(new("xray-vless-reality-raw-udp443", "xray-json", $$"""
        {
          "remarks": "🇳🇱 NL Vision UDP443",
          "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "nl1.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none", "flow": "xtls-rprx-vision-udp443" }] }] },
            "streamSettings": {
              "network": "raw",
              "security": "reality",
              "realitySettings": { "serverName": "yahoo.com", "fingerprint": "random", "publicKey": "{{ValidRealityPubKey}}", "shortId": "" }
            }
          }]
        }
        """, 1, 0, 0));

        // 8-12: VLESS + XHTTP / SplitHTTP across modes (auto, packet-up, stream-up, stream-one, downloadSettings + xmux)
        string[] xhttpModes = ["auto", "packet-up", "stream-up", "stream-one"];
        for (int i = 0; i < xhttpModes.Length; i++)
        {
            cases.Add(new($"xray-vless-xhttp-{xhttpModes[i]}", "xray-json", $$"""
            {
              "remarks": "🇫🇮 FI XHTTP {{xhttpModes[i]}}",
              "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": { "vnext": [{ "address": "fi{{i + 1}}.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
                "streamSettings": {
                  "network": "{{(i == 1 ? "splithttp" : "xhttp")}}",
                  "security": "{{(i % 2 == 0 ? "reality" : "tls")}}",
                  "realitySettings": { "serverName": "cdn.example.com", "fingerprint": "chrome", "publicKey": "{{ValidRealityPubKey}}", "shortId": "1a2b" },
                  "tlsSettings": { "serverName": "fi{{i + 1}}.example.invalid", "alpn": ["h2"], "fingerprint": "chrome" },
                  "xhttpSettings": {
                    "mode": "{{xhttpModes[i]}}",
                    "path": "/xhttp-{{i + 1}}",
                    "host": "cdn{{i + 1}}.example.invalid",
                    "extra": {
                      "headers": { "X-Client": "test" },
                      "xPaddingBytes": "100-500",
                      "noGRPCHeader": true,
                      "scMaxEachPostBytes": 1000000,
                      "scMinPostsIntervalMs": 30,
                      "xmux": { "maxConcurrency": "16-32", "maxConnections": 0, "cMaxReuseTimes": 0, "hMaxRequestTimes": "600-900", "hMaxReusableSecs": "1800-3000" }
                    }
                  }
                }
              }]
            }
            """, 1, 0, 0));
        }

        // 12: VLESS XHTTP stream-up with split downloadSettings
        cases.Add(new("xray-vless-xhttp-download-settings", "xray-json", $$"""
        {
          "remarks": "🇸🇪 SE XHTTP SplitDown",
          "outbounds": [{
            "tag": "proxy",
            "protocol": "vless",
            "settings": { "vnext": [{ "address": "se-up.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "xhttp",
              "security": "tls",
              "tlsSettings": { "serverName": "se-up.example.invalid", "alpn": ["h2"] },
              "xhttpSettings": {
                "mode": "stream-up",
                "path": "/up",
                "extra": {
                  "downloadSettings": {
                    "address": "se-down.example.invalid",
                    "port": 443,
                    "network": "xhttp",
                    "security": "tls",
                    "tlsSettings": { "serverName": "se-down.example.invalid", "alpn": ["h2"] },
                    "xhttpSettings": { "path": "/down", "host": "se-down.example.invalid" }
                  }
                }
              }
            }
          }]
        }
        """, 1, 0, 0));

        // 13-17: VLESS WS (with ?ed=2048), HTTPUpgrade, gRPC, H2, TCP+HTTP header
        cases.Add(new("xray-vless-ws-tls-ed", "xray-json", $$"""
        {
          "remarks": "🇺🇸 US VLESS WS",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "us-ws.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "ws", "security": "tls",
              "tlsSettings": { "serverName": "us-ws.example.invalid", "alpn": ["http/1.1"], "fingerprint": "chrome" },
              "wsSettings": { "path": "/ws?ed=2048", "headers": { "Host": "cdn-us.example.invalid" } }
            }
          }]
        }
        """, 1, 0, 0));

        cases.Add(new("xray-vless-httpupgrade-tls", "xray-json", $$"""
        {
          "remarks": "🇬🇧 UK VLESS HTTPUpgrade",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "uk-hu.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "httpupgrade", "security": "tls",
              "tlsSettings": { "serverName": "uk-hu.example.invalid", "fingerprint": "firefox" },
              "httpupgradeSettings": { "path": "/upgrade", "host": "uk-hu.example.invalid" }
            }
          }]
        }
        """, 1, 0, 0));

        cases.Add(new("xray-vless-grpc-reality", "xray-json", $$"""
        {
          "remarks": "🇯🇵 JP VLESS gRPC REALITY",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "jp-grpc.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "grpc", "security": "reality",
              "realitySettings": { "serverName": "aws.amazon.com", "fingerprint": "chrome", "publicKey": "{{ValidRealityPubKey}}", "shortId": "aa11" },
              "grpcSettings": { "serviceName": "grpc-svc", "multiMode": true, "idle_timeout": 60 }
            }
          }]
        }
        """, 1, 0, 0));

        cases.Add(new("xray-vless-h2-tls", "xray-json", $$"""
        {
          "remarks": "🇫🇷 FR VLESS H2",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "fr-h2.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "h2", "security": "tls",
              "tlsSettings": { "serverName": "fr-h2.example.invalid", "alpn": ["h2"] },
              "httpSettings": { "host": ["fr-h2.example.invalid"], "path": "/h2path" }
            }
          }]
        }
        """, 1, 0, 0));

        cases.Add(new("xray-vless-tcp-http-header", "xray-json", $$"""
        {
          "remarks": "🇵🇱 PL VLESS HTTP Header",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "pl-http.example.invalid", "port": 80, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "tcp", "security": "none",
              "tcpSettings": { "header": { "type": "http", "request": { "method": "GET", "path": ["/"], "headers": { "Host": ["static.example.invalid"] } } } }
            }
          }]
        }
        """, 1, 0, 0));

        // 18-20: VLESS + ECH, VLESS + native VLESS encryption, VLESS + freedom TLS fragment
        cases.Add(new("xray-vless-tls-ech", "xray-json", $$"""
        {
          "remarks": "🇨🇭 CH VLESS ECH",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "ch-ech.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": {
              "network": "ws", "security": "tls",
              "tlsSettings": { "serverName": "ch-ech.example.invalid", "echConfigList": "{{ValidEchConfig}}", "fingerprint": "chrome" },
              "wsSettings": { "path": "/ech" }
            }
          }]
        }
        """, 1, 0, 0));

        cases.Add(new("xray-vless-postquantum-encryption", "xray-json", $$"""
        {
          "remarks": "🇸🇬 SG VLESS Encryption",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "sg-enc.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "mlkem768x25519plus.native.0rtt.{{ValidRealityPubKey}}" }] }] },
            "streamSettings": { "network": "tcp", "security": "none" }
          }]
        }
        """, 1, 0, 0));

        cases.Add(new("xray-vless-freedom-tlshello-fragment", "xray-json", $$"""
        {
          "remarks": "🇩🇪 DE Fragment",
          "outbounds": [
            {
              "tag": "proxy", "protocol": "vless",
              "settings": { "vnext": [{ "address": "de-frag.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
              "streamSettings": {
                "network": "ws", "security": "tls",
                "tlsSettings": { "serverName": "de-frag.example.invalid", "fingerprint": "chrome" },
                "wsSettings": { "path": "/ws" },
                "sockopt": { "dialerProxy": "fragment", "tcpFastOpen": true, "tcpMptcp": true }
              }
            },
            {
              "tag": "fragment", "protocol": "freedom",
              "settings": { "fragment": { "packets": "tlshello", "length": "10-20", "interval": "10-20" } }
            }
          ]
        }
        """, 1, 0, 0));

        // 21-27: VMess across TCP, WS+TLS, gRPC+TLS, HTTPUpgrade, H2, mKCP, plain auto
        string[] vmessSpecs = [
            """{"net":"tcp","sec":"none","cipher":"auto","port":10086,"extra":""}""",
            """{"net":"ws","sec":"tls","cipher":"aes-128-gcm","port":443,"extra":"\"wsSettings\":{\"path\":\"/vm\",\"headers\":{\"Host\":\"vm.example.invalid\"}}"}""",
            """{"net":"grpc","sec":"tls","cipher":"chacha20-poly1305","port":443,"extra":"\"grpcSettings\":{\"serviceName\":\"vm-grpc\"}"}""",
            """{"net":"httpupgrade","sec":"tls","cipher":"auto","port":443,"extra":"\"httpupgradeSettings\":{\"path\":\"/vmu\",\"host\":\"vmu.example.invalid\"}"}""",
            """{"net":"h2","sec":"tls","cipher":"auto","port":443,"extra":"\"httpSettings\":{\"host\":[\"vmh2.example.invalid\"],\"path\":\"/h2\"}"}""",
            """{"net":"kcp","sec":"none","cipher":"auto","port":20000,"extra":"\"kcpSettings\":{\"mtu\":1350,\"tti\":50,\"uplinkCapacity\":12,\"downlinkCapacity\":100,\"congestion\":true,\"seed\":\"kcpseed\",\"header\":{\"type\":\"srtp\"}}"}""",
            """{"net":"tcp","sec":"tls","cipher":"zero","port":443,"extra":""}"""
        ];
        for (int i = 0; i < vmessSpecs.Length; i++)
        {
            using JsonDocument specDoc = JsonDocument.Parse(vmessSpecs[i]);
            var r = specDoc.RootElement;
            string net = r.GetProperty("net").GetString()!;
            string sec = r.GetProperty("sec").GetString()!;
            string cipher = r.GetProperty("cipher").GetString()!;
            int port = r.GetProperty("port").GetInt32();
            string extra = r.GetProperty("extra").GetString()!;
            string extraComma = string.IsNullOrEmpty(extra) ? "" : "," + extra;
            string tlsPart = sec == "tls" ? $$""", "tlsSettings": { "serverName": "vm{{i}}.example.invalid" }""" : "";
            cases.Add(new($"xray-vmess-{i + 1}-{net}", "xray-json", $$"""
            {
              "remarks": "🇳🇱 NL VMess {{i + 1}}",
              "outbounds": [{
                "tag": "proxy", "protocol": "vmess",
                "settings": { "vnext": [{ "address": "vm{{i}}.example.invalid", "port": {{port}}, "users": [{ "id": "{{ValidUuid}}", "alterId": 0, "security": "{{cipher}}" }] }] },
                "streamSettings": { "network": "{{net}}", "security": "{{sec}}"{{tlsPart}}{{extraComma}} }
              }]
            }
            """, 1, 0, 0));
        }

        // 28-32: Trojan (TCP+TLS, WS+TLS, gRPC+TLS, HTTPUpgrade+TLS, TCP+REALITY)
        cases.Add(new("xray-trojan-tcp-tls", "xray-json", """
        { "remarks": "🇩🇪 DE Trojan TCP", "outbounds": [{ "tag": "proxy", "protocol": "trojan", "settings": { "servers": [{ "address": "tr1.example.invalid", "port": 443, "password": "secret-password-1" }] }, "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "tr1.example.invalid", "alpn": ["h2","http/1.1"] } } }] }
        """, 1, 0, 0));
        cases.Add(new("xray-trojan-ws-tls", "xray-json", """
        { "remarks": "🇫🇷 FR Trojan WS", "outbounds": [{ "tag": "proxy", "protocol": "trojan", "settings": { "servers": [{ "address": "tr2.example.invalid", "port": 443, "password": "secret-password-2" }] }, "streamSettings": { "network": "ws", "security": "tls", "tlsSettings": { "serverName": "tr2.example.invalid" }, "wsSettings": { "path": "/trojan-ws", "headers": { "Host": "tr2.example.invalid" } } } }] }
        """, 1, 0, 0));
        cases.Add(new("xray-trojan-grpc-tls", "xray-json", """
        { "remarks": "🇯🇵 JP Trojan gRPC", "outbounds": [{ "tag": "proxy", "protocol": "trojan", "settings": { "servers": [{ "address": "tr3.example.invalid", "port": 443, "password": "secret-password-3" }] }, "streamSettings": { "network": "grpc", "security": "tls", "tlsSettings": { "serverName": "tr3.example.invalid" }, "grpcSettings": { "serviceName": "tr-svc" } } }] }
        """, 1, 0, 0));
        cases.Add(new("xray-trojan-httpupgrade-tls", "xray-json", """
        { "remarks": "🇸🇬 SG Trojan HU", "outbounds": [{ "tag": "proxy", "protocol": "trojan", "settings": { "servers": [{ "address": "tr4.example.invalid", "port": 443, "password": "secret-password-4" }] }, "streamSettings": { "network": "httpupgrade", "security": "tls", "tlsSettings": { "serverName": "tr4.example.invalid" }, "httpupgradeSettings": { "path": "/trhu" } } }] }
        """, 1, 0, 0));
        cases.Add(new("xray-trojan-reality", "xray-json", $$"""
        { "remarks": "🇫🇮 FI Trojan REALITY", "outbounds": [{ "tag": "proxy", "protocol": "trojan", "settings": { "servers": [{ "address": "tr5.example.invalid", "port": 443, "password": "secret-password-5" }] }, "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "www.cloudflare.com", "fingerprint": "chrome", "publicKey": "{{ValidRealityPubKey}}", "shortId": "1234" } } }] }
        """, 1, 0, 0));

        // 33-38: Shadowsocks (AES-128-GCM, AES-256-GCM, ChaCha20, SS-2022 128, SS-2022 256, UoT v2)
        string[] ssMethods = [
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "aes-256-gcm"
        ];
        string[] ssPasswords = [
            "ss-pass-1", "ss-pass-2", "ss-pass-3",
            "MTIzNDU2Nzg5MDEyMzQ1Ng==", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI=", "ss-pass-6"
        ];
        for (int i = 0; i < ssMethods.Length; i++)
        {
            string uot = i == 5 ? ", \"uot\": true, \"UoTVersion\": 2" : "";
            cases.Add(new($"xray-ss-{i + 1}", "xray-json", $$"""
            { "remarks": "🇺🇸 US SS {{i + 1}}", "outbounds": [{ "tag": "proxy", "protocol": "shadowsocks", "settings": { "servers": [{ "address": "ss{{i}}.example.invalid", "port": {{8388 + i}}, "method": "{{ssMethods[i]}}", "password": "{{ssPasswords[i]}}"{{uot}} }] } }] }
            """, 1, 0, 0));
        }

        // 39-41: WireGuard, SOCKS5, HTTP outbounds in Xray
        cases.Add(new("xray-wireguard", "xray-json", $$"""
        { "remarks": "🇨🇦 CA WireGuard", "outbounds": [{ "tag": "wg-out", "protocol": "wireguard", "settings": { "secretKey": "{{ValidWgPrivKey}}", "address": ["10.7.0.2/32", "fd00::2/128"], "peers": [{ "publicKey": "{{ValidWgPubKey}}", "preSharedKey": "{{ValidWgPsk}}", "endpoint": "wg.example.invalid:51820", "keepAlive": 25 }], "mtu": 1420, "reserved": [1, 2, 3] } }] }
        """, 1, 0, 0));
        cases.Add(new("xray-socks5", "xray-json", """
        { "remarks": "🇳🇱 NL SOCKS5", "outbounds": [{ "tag": "socks-out", "protocol": "socks", "settings": { "servers": [{ "address": "socks.example.invalid", "port": 1080, "users": [{ "user": "u1", "pass": "p1" }] }] } }] }
        """, 1, 0, 0));
        cases.Add(new("xray-http-tls", "xray-json", """
        { "remarks": "🇩🇪 DE HTTPS Proxy", "outbounds": [{ "tag": "http-out", "protocol": "http", "settings": { "servers": [{ "address": "https-proxy.example.invalid", "port": 8443, "users": [{ "user": "u2", "pass": "p2" }] }] }, "streamSettings": { "security": "tls", "tlsSettings": { "serverName": "https-proxy.example.invalid" } } }] }
        """, 1, 0, 0));

        // 42-44: Xray chains (dialerProxy + legacy proxySettings.tag) and Remnawave/3x-ui config array with independent scopes
        cases.Add(new("xray-chain-dialer-proxy", "xray-json", $$"""
        {
          "remarks": "🇩🇪 DE via 🇷🇺 RU Relay",
          "outbounds": [
            {
              "tag": "exit", "protocol": "vless",
              "settings": { "vnext": [{ "address": "de-exit.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
              "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "yahoo.com", "fingerprint": "chrome", "publicKey": "{{ValidRealityPubKey}}", "shortId": "11" }, "sockopt": { "dialerProxy": "relay" } }
            },
            {
              "tag": "relay", "protocol": "vless",
              "settings": { "vnext": [{ "address": "ru-relay.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
              "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "ru-relay.example.invalid" } }
            }
          ]
        }
        """, 2, 0, 0));

        cases.Add(new("xray-chain-proxy-settings", "xray-json", """
        {
          "remarks": "🇺🇸 US via 🇩🇪 DE Legacy Chain",
          "outbounds": [
            { "tag": "exit", "protocol": "trojan", "proxySettings": { "tag": "hop" }, "settings": { "servers": [{ "address": "us-exit.example.invalid", "port": 443, "password": "pw1" }] }, "streamSettings": { "security": "tls", "tlsSettings": { "serverName": "us-exit.example.invalid" } } },
            { "tag": "hop", "protocol": "shadowsocks", "settings": { "servers": [{ "address": "de-hop.example.invalid", "port": 8388, "method": "aes-256-gcm", "password": "pw2" }] } }
          ]
        }
        """, 2, 0, 0));

        cases.Add(new("xray-remnawave-config-array", "xray-json", $$"""
        [
          {
            "remarks": "🇩🇪 DE Array 1",
            "outbounds": [
              { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "arr1.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none", "flow": "xtls-rprx-vision" }] }] }, "streamSettings": { "network": "tcp", "security": "reality", "realitySettings": { "serverName": "apple.com", "fingerprint": "chrome", "publicKey": "{{ValidRealityPubKey}}", "shortId": "01" }, "sockopt": { "dialerProxy": "relay" } } },
              { "tag": "relay", "protocol": "shadowsocks", "settings": { "servers": [{ "address": "rel1.example.invalid", "port": 8388, "method": "aes-256-gcm", "password": "p1" }] } }
            ]
          },
          {
            "remarks": "🇳🇱 NL Array 2",
            "outbounds": [
              { "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "arr2.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] }, "streamSettings": { "network": "ws", "security": "tls", "tlsSettings": { "serverName": "arr2.example.invalid" }, "wsSettings": { "path": "/ws2" } } }
            ]
          }
        ]
        """, 3, 0, 0));

        // 45-47: Standalone outbound, JSON with comments & trailing commas, Base64-encoded Xray JSON
        cases.Add(new("xray-standalone-outbound", "xray-json", $$"""
        { "tag": "🇫🇮 FI Standalone", "protocol": "vless", "settings": { "vnext": [{ "address": "fi-solo.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] }, "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "fi-solo.example.invalid" } } }
        """, 1, 0, 0));

        cases.Add(new("xray-jsonc-comments", "xray-json", $$"""
        {
          // Exported from v2rayN
          "remarks": "🇸🇪 SE Comments",
          "outbounds": [
            {
              "tag": "proxy",
              "protocol": "trojan",
              "settings": { "servers": [{ "address": "se-c.example.invalid", "port": 443, "password": "pw", }] },
              "streamSettings": { "security": "tls", "tlsSettings": { "serverName": "se-c.example.invalid", }, },
            },
          ],
        }
        """, 1, 0, 0));

        string b64XrayInner = $$$$"""{"remarks":"🇩🇪 DE Base64 Xray","outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"b64x.example.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"b64x.example.invalid"}}}]}""";
        cases.Add(new("xray-base64-wrapped", "base64-xray-json", Convert.ToBase64String(Encoding.UTF8.GetBytes(b64XrayInner)), 1, 0, 0));

        // 48-49: Realistic PartiallyCompatible Xray configs (mux.enabled=true, sockopt mark/keepalive)
        cases.Add(new("xray-partial-mux-enabled", "xray-json", $$"""
        {
          "remarks": "🇩🇪 DE With Mux",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "de-mux.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": { "network": "ws", "security": "tls", "tlsSettings": { "serverName": "de-mux.example.invalid" }, "wsSettings": { "path": "/mux" } },
            "mux": { "enabled": true, "concurrency": 8 }
          }]
        }
        """, 0, 1, 0));

        cases.Add(new("xray-partial-sockopt-tuning", "xray-json", $$"""
        {
          "remarks": "🇳🇱 NL Sockopt Tuning",
          "outbounds": [{
            "tag": "proxy", "protocol": "trojan",
            "settings": { "servers": [{ "address": "nl-sock.example.invalid", "port": 443, "password": "pw" }] },
            "streamSettings": { "security": "tls", "tlsSettings": { "serverName": "nl-sock.example.invalid" }, "sockopt": { "mark": 255, "tcpKeepAliveIdle": 30 } }
          }]
        }
        """, 0, 1, 0));

        // 50: Realistic Incompatible Xray node (QUIC transport — unsupported in mihomo)
        cases.Add(new("xray-incompat-quic-transport", "xray-json", $$"""
        {
          "remarks": "🇺🇸 US Legacy QUIC",
          "outbounds": [{
            "tag": "proxy", "protocol": "vmess",
            "settings": { "vnext": [{ "address": "us-quic.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "security": "auto" }] }] },
            "streamSettings": { "network": "quic", "security": "none" }
          }]
        }
        """, 0, 0, 1));

        // 50 REPRESENTATIVE SING-BOX JSON EXAMPLES (synthetic & anonymized outputs)

        // 51-56: VLESS + REALITY + Vision / uTLS / WS / gRPC / HTTPUpgrade / H2
        cases.Add(new("sb-vless-reality-vision", "singbox-json", $$"""
        {
          "inbounds": [{ "type": "tun", "tag": "tun-in", "interface_name": "sb-tun" }],
          "route": { "rules": [{ "geosite": "cn", "outbound": "direct" }] },
          "outbounds": [
            {
              "type": "vless", "tag": "🇩🇪 DE SB Vision",
              "server": "sb-de1.example.invalid", "server_port": 443,
              "uuid": "{{ValidUuid}}", "flow": "xtls-rprx-vision", "packet_encoding": "xudp",
              "tls": { "enabled": true, "server_name": "www.microsoft.com", "utls": { "enabled": true, "fingerprint": "chrome" }, "reality": { "enabled": true, "public_key": "{{ValidRealityPubKey}}", "short_id": "a1b2" } }
            },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" }
          ]
        }
        """, 1, 0, 0));

        cases.Add(new("sb-vless-ws-tls-ed", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇳🇱 NL SB WS", "server": "sb-nl1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "sb-nl1.example.invalid", "alpn": ["http/1.1"] }, "transport": { "type": "ws", "path": "/ws", "headers": { "Host": "cdn.example.invalid" }, "max_early_data": 2048, "early_data_header_name": "Sec-WebSocket-Protocol" } }] }
        """, 1, 0, 0));

        cases.Add(new("sb-vless-grpc-tls", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇯🇵 JP SB gRPC", "server": "sb-jp1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "sb-jp1.example.invalid" }, "transport": { "type": "grpc", "service_name": "sb-svc", "idle_timeout": "30s" } }] }
        """, 1, 0, 0));

        cases.Add(new("sb-vless-httpupgrade", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇬🇧 UK SB HU", "server": "sb-uk1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "sb-uk1.example.invalid" }, "transport": { "type": "httpupgrade", "host": "sb-uk1.example.invalid", "path": "/hu" } }] }
        """, 1, 0, 0));

        cases.Add(new("sb-vless-h2-tls", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇫🇷 FR SB H2", "server": "sb-fr1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "sb-fr1.example.invalid" }, "transport": { "type": "http", "host": ["sb-fr1.example.invalid"], "path": "/h2" } }] }
        """, 1, 0, 0));

        cases.Add(new("sb-vless-tls-ech-smux", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇨🇭 CH SB ECH+Mux", "server": "sb-ch1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "sb-ch1.example.invalid", "ech": { "enabled": true, "config": ["{{ValidEchConfig}}"] } }, "multiplex": { "enabled": true, "protocol": "h2mux", "max_connections": 4, "min_streams": 4, "padding": true, "brutal": { "enabled": true, "up_mbps": 50, "down_mbps": 100 } } }] }
        """, 1, 0, 0));

        // 57-62: Hysteria2 variants (standard, salamander obfs, bandwidth, port hopping, ECH, insecure)
        for (int i = 0; i < 6; i++)
        {
            string extra = i switch
            {
                0 => "",
                1 => """, "obfs": { "type": "salamander", "password": "sal-password" }""",
                2 => """, "up_mbps": 100, "down_mbps": 300""",
                3 => """, "server_ports": ["20000:25000", "30000:35000"], "hop_interval": "30s" """,
                4 => $$""", "up_mbps": 50, "down_mbps": 150, "obfs": { "type": "salamander", "password": "sal2" }""",
                _ => ""
            };
            string tlsExtra = i == 5 ? ", \"insecure\": true" : i == 4 ? $$""", "ech": { "enabled": true, "query_server_name": "cloudflare-ech.com" }""" : "";
            cases.Add(new($"sb-hysteria2-{i + 1}", "singbox-json", $$"""
            { "outbounds": [{ "type": "hysteria2", "tag": "🇫🇮 FI Hy2 {{i + 1}}", "server": "hy2-{{i}}.example.invalid", "server_port": 443, "password": "hy2-pass-{{i}}"{{extra}}, "tls": { "enabled": true, "server_name": "hy2-{{i}}.example.invalid"{{tlsExtra}} } }] }
            """, 1, 0, 0));
        }

        // 63-67: TUIC v5 variants (bbr, cubic, quic/native udp_relay_mode, udp_over_stream, zero_rtt + disable_sni)
        string[] tuicCc = ["bbr", "cubic", "new_reno", "bbr", "bbr"];
        for (int i = 0; i < tuicCc.Length; i++)
        {
            string extra = i == 3 ? ", \"udp_over_stream\": true" : i == 4 ? ", \"zero_rtt_handshake\": true, \"heartbeat\": \"10s\"" : "";
            string disableSni = i == 4 ? ", \"disable_sni\": true" : "";
            cases.Add(new($"sb-tuic-{i + 1}", "singbox-json", $$"""
            { "outbounds": [{ "type": "tuic", "tag": "🇸🇪 SE TUIC {{i + 1}}", "server": "tuic-{{i}}.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "password": "tuic-pw-{{i}}", "congestion_control": "{{tuicCc[i]}}", "udp_relay_mode": "{{(i % 2 == 0 ? "native" : "quic")}}"{{extra}}, "tls": { "enabled": true, "server_name": "tuic-{{i}}.example.invalid", "alpn": ["h3"]{{disableSni}} } }] }
            """, 1, 0, 0));
        }

        // 68-72: AnyTLS variants (standard, idle session tuning, uTLS, ECH, TFO+MPTCP)
        for (int i = 0; i < 5; i++)
        {
            string idle = i >= 1 ? ", \"idle_session_check_interval\": \"30s\", \"idle_session_timeout\": \"60s\", \"min_idle_session\": 2" : "";
            string tfo = i == 4 ? ", \"tcp_fast_open\": true, \"tcp_multi_path\": true" : "";
            string utls = i >= 2 ? ", \"utls\": { \"enabled\": true, \"fingerprint\": \"firefox\" }" : "";
            string ech = i == 3 ? ", \"ech\": { \"enabled\": true, \"query_server_name\": \"cloudflare-ech.com\" }" : "";
            cases.Add(new($"sb-anytls-{i + 1}", "singbox-json", $$"""
            { "outbounds": [{ "type": "anytls", "tag": "🇩🇪 DE AnyTLS {{i + 1}}", "server": "anytls-{{i}}.example.invalid", "server_port": 443, "password": "any-pw-{{i}}"{{idle}}{{tfo}}, "tls": { "enabled": true, "server_name": "anytls-{{i}}.example.invalid", "alpn": ["h2"]{{utls}}{{ech}} } }] }
            """, 1, 0, 0));
        }

        // 73-77: WireGuard (legacy outbound, legacy with base64 reserved, IPv4+IPv6, sing-box 1.11 endpoints, multi-peer endpoint)
        cases.Add(new("sb-wg-legacy-outbound", "singbox-json", $$"""
        { "outbounds": [{ "type": "wireguard", "tag": "🇳🇱 NL WG Legacy", "server": "wg1.example.invalid", "server_port": 51820, "local_address": ["10.0.0.2/32"], "private_key": "{{ValidWgPrivKey}}", "peer_public_key": "{{ValidWgPubKey}}", "pre_shared_key": "{{ValidWgPsk}}", "reserved": [10, 20, 30], "mtu": 1408 }] }
        """, 1, 0, 0));

        cases.Add(new("sb-wg-legacy-b64-reserved", "singbox-json", $$"""
        { "outbounds": [{ "type": "wireguard", "tag": "🇺🇸 US WG B64Res", "server": "wg2.example.invalid", "server_port": 2408, "local_address": ["172.16.0.2/32", "2606:4700:110::2/128"], "private_key": "{{ValidWgPrivKey}}", "peer_public_key": "{{ValidWgPubKey}}", "reserved": "AQID", "workers": 2 }] }
        """, 1, 0, 0));

        cases.Add(new("sb-wg-111-endpoint", "singbox-json", $$"""
        { "endpoints": [{ "type": "wireguard", "tag": "🇩🇪 DE WG Endpoint", "address": ["10.8.0.2/32", "fd08::2/128"], "private_key": "{{ValidWgPrivKey}}", "mtu": 1280, "peers": [{ "address": "wg3.example.invalid", "port": 51820, "public_key": "{{ValidWgPubKey}}", "allowed_ips": ["0.0.0.0/0", "::/0"], "reserved": [4, 5, 6], "persistent_keepalive_interval": 25 }] }] }
        """, 1, 0, 0));

        cases.Add(new("sb-wg-111-multipeer", "singbox-json", $$"""
        { "endpoints": [{ "type": "wireguard", "tag": "🇫🇮 FI WG MultiPeer", "address": ["10.9.0.2/32"], "private_key": "{{ValidWgPrivKey}}", "peers": [{ "address": "wgp1.example.invalid", "port": 51820, "public_key": "{{ValidWgPubKey}}", "allowed_ips": ["10.9.0.0/24"] }, { "address": "wgp2.example.invalid", "port": 51821, "public_key": "{{ValidWgPubKey}}", "allowed_ips": ["0.0.0.0/0"] }] }] }
        """, 1, 0, 0));

        cases.Add(new("sb-wg-detour", "singbox-json", $$"""
        {
          "outbounds": [
            { "type": "vless", "tag": "entry-vless", "server": "entry.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "entry.example.invalid" } },
            { "type": "wireguard", "tag": "🇺🇸 US WG via VLESS", "detour": "entry-vless", "server": "wg-hop.example.invalid", "server_port": 51820, "local_address": ["10.10.0.2/32"], "private_key": "{{ValidWgPrivKey}}", "peer_public_key": "{{ValidWgPubKey}}" }
          ]
        }
        """, 2, 0, 0));

        // 78-83: Trojan (TCP, WS, gRPC, HTTPUpgrade, REALITY, smux)
        cases.Add(new("sb-trojan-tcp", "singbox-json", """
        { "outbounds": [{ "type": "trojan", "tag": "🇩🇪 DE SB Trojan", "server": "sb-tr1.example.invalid", "server_port": 443, "password": "pw1", "tls": { "enabled": true, "server_name": "sb-tr1.example.invalid" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-trojan-ws", "singbox-json", """
        { "outbounds": [{ "type": "trojan", "tag": "🇳🇱 NL SB Trojan WS", "server": "sb-tr2.example.invalid", "server_port": 443, "password": "pw2", "tls": { "enabled": true, "server_name": "sb-tr2.example.invalid" }, "transport": { "type": "ws", "path": "/trws" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-trojan-grpc", "singbox-json", """
        { "outbounds": [{ "type": "trojan", "tag": "🇯🇵 JP SB Trojan gRPC", "server": "sb-tr3.example.invalid", "server_port": 443, "password": "pw3", "tls": { "enabled": true, "server_name": "sb-tr3.example.invalid" }, "transport": { "type": "grpc", "service_name": "tr-g" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-trojan-hu", "singbox-json", """
        { "outbounds": [{ "type": "trojan", "tag": "🇬🇧 UK SB Trojan HU", "server": "sb-tr4.example.invalid", "server_port": 443, "password": "pw4", "tls": { "enabled": true, "server_name": "sb-tr4.example.invalid" }, "transport": { "type": "httpupgrade", "path": "/trhu" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-trojan-reality", "singbox-json", $$"""
        { "outbounds": [{ "type": "trojan", "tag": "🇸🇬 SG SB Trojan REALITY", "server": "sb-tr5.example.invalid", "server_port": 443, "password": "pw5", "tls": { "enabled": true, "server_name": "www.apple.com", "utls": { "enabled": true, "fingerprint": "safari" }, "reality": { "enabled": true, "public_key": "{{ValidRealityPubKey}}", "short_id": "beef" } } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-trojan-smux", "singbox-json", """
        { "outbounds": [{ "type": "trojan", "tag": "🇨🇦 CA SB Trojan Smux", "server": "sb-tr6.example.invalid", "server_port": 443, "password": "pw6", "tls": { "enabled": true, "server_name": "sb-tr6.example.invalid" }, "multiplex": { "enabled": true, "protocol": "smux", "max_connections": 2 } }] }
        """, 1, 0, 0));

        // 84-89: Shadowsocks (standard, 2022, UoT, obfs-local, v2ray-plugin, tcp-only)
        cases.Add(new("sb-ss-gcm", "singbox-json", """
        { "outbounds": [{ "type": "shadowsocks", "tag": "🇩🇪 DE SB SS", "server": "sb-ss1.example.invalid", "server_port": 8388, "method": "aes-256-gcm", "password": "ss-password-1" }] }
        """, 1, 0, 0));
        cases.Add(new("sb-ss-2022", "singbox-json", """
        { "outbounds": [{ "type": "shadowsocks", "tag": "🇳🇱 NL SB SS2022", "server": "sb-ss2.example.invalid", "server_port": 8389, "method": "2022-blake3-aes-128-gcm", "password": "MTIzNDU2Nzg5MDEyMzQ1Ng==" }] }
        """, 1, 0, 0));
        cases.Add(new("sb-ss-uot", "singbox-json", """
        { "outbounds": [{ "type": "shadowsocks", "tag": "🇫🇮 FI SB SS UoT", "server": "sb-ss3.example.invalid", "server_port": 8390, "method": "chacha20-ietf-poly1305", "password": "ss-password-3", "udp_over_tcp": { "enabled": true, "version": 2 } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-ss-obfs", "singbox-json", """
        { "outbounds": [{ "type": "shadowsocks", "tag": "🇸🇪 SE SB SS Obfs", "server": "sb-ss4.example.invalid", "server_port": 8391, "method": "aes-128-gcm", "password": "ss-password-4", "plugin": "obfs-local", "plugin_opts": "obfs=http;obfs-host=bing.com" }] }
        """, 1, 0, 0));
        cases.Add(new("sb-ss-v2ray-plugin", "singbox-json", """
        { "outbounds": [{ "type": "shadowsocks", "tag": "🇺🇸 US SB SS V2Ray", "server": "sb-ss5.example.invalid", "server_port": 443, "method": "aes-256-gcm", "password": "ss-password-5", "plugin": "v2ray-plugin", "plugin_opts": "mode=websocket;tls;host=sb-ss5.example.invalid;path=/ssws" }] }
        """, 1, 0, 0));
        cases.Add(new("sb-ss-tcp-only", "singbox-json", """
        { "outbounds": [{ "type": "shadowsocks", "tag": "🇵🇱 PL SB SS TCP", "server": "sb-ss6.example.invalid", "server_port": 8392, "method": "aes-256-gcm", "password": "ss-password-6", "network": "tcp" }] }
        """, 1, 0, 0));

        // 90-94: VMess (global_padding + authenticated_length, WS, gRPC), SOCKS5, HTTP, Hysteria v1
        cases.Add(new("sb-vmess-modern", "singbox-json", $$"""
        { "outbounds": [{ "type": "vmess", "tag": "🇩🇪 DE SB VMess", "server": "sb-vm1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "security": "auto", "alter_id": 0, "global_padding": true, "authenticated_length": true, "tls": { "enabled": true, "server_name": "sb-vm1.example.invalid" }, "transport": { "type": "ws", "path": "/vm" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-vmess-http-plain", "singbox-json", $$"""
        { "outbounds": [{ "type": "vmess", "tag": "🇳🇱 NL SB VMess HTTP", "server": "sb-vm2.example.invalid", "server_port": 80, "uuid": "{{ValidUuid}}", "security": "aes-128-gcm", "transport": { "type": "http", "host": ["sb-vm2.example.invalid"], "path": "/stream", "method": "GET" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-socks5", "singbox-json", """
        { "outbounds": [{ "type": "socks", "tag": "🇺🇸 US SB SOCKS5", "server": "sb-socks.example.invalid", "server_port": 1080, "version": "5", "username": "u", "password": "p" }] }
        """, 1, 0, 0));
        cases.Add(new("sb-http-tls", "singbox-json", """
        { "outbounds": [{ "type": "http", "tag": "🇬🇧 UK SB HTTPS", "server": "sb-http.example.invalid", "server_port": 8443, "username": "u", "password": "p", "headers": { "X-Env": "test" }, "tls": { "enabled": true, "server_name": "sb-http.example.invalid" } }] }
        """, 1, 0, 0));
        cases.Add(new("sb-hysteria-v1", "singbox-json", """
        { "outbounds": [{ "type": "hysteria", "tag": "🇫🇷 FR SB Hy1", "server": "sb-hy1.example.invalid", "server_port": 443, "up_mbps": 50, "down_mbps": 100, "auth_str": "hy1-secret", "tls": { "enabled": true, "server_name": "sb-hy1.example.invalid" } }] }
        """, 1, 0, 0));

        // 95-97: sing-box static selector/urltest groups + detour chain + Base64 sing-box + TLS fragment
        cases.Add(new("sb-detour-via-static-urltest-group", "singbox-json", $$"""
        {
          "outbounds": [
            { "type": "vless", "tag": "hop-1", "server": "hop1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "hop1.example.invalid" } },
            { "type": "vless", "tag": "hop-2", "server": "hop2.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "hop2.example.invalid" } },
            { "type": "urltest", "tag": "auto-relay", "outbounds": ["hop-1", "hop-2"] },
            { "type": "trojan", "tag": "🇺🇸 US Exit via AutoRelay", "detour": "auto-relay", "server": "exit.example.invalid", "server_port": 443, "password": "exit-pw", "tls": { "enabled": true, "server_name": "exit.example.invalid" } }
          ]
        }
        """, 3, 0, 0));

        string b64SbInner = $$$$"""{"outbounds":[{"type":"anytls","tag":"🇸🇪 SE Base64 AnyTLS","server":"b64sb.example.invalid","server_port":443,"password":"pw","tls":{"enabled":true,"server_name":"b64sb.example.invalid"}}]}""";
        cases.Add(new("sb-base64-wrapped", "base64-singbox-json", Convert.ToBase64String(Encoding.UTF8.GetBytes(b64SbInner)), 1, 0, 0));

        cases.Add(new("sb-tls-fragment", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇩🇪 DE SB Frag", "server": "sb-frag.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "sb-frag.example.invalid", "fragment": true } }] }
        """, 1, 0, 0));

        // 98-99: Realistic PartiallyCompatible sing-box configs (dialer domain_strategy/connect_timeout, WG system_interface)
        cases.Add(new("sb-partial-dialer-tuning", "singbox-json", $$"""
        { "outbounds": [{ "type": "vless", "tag": "🇩🇪 DE SB DialerTune", "server": "sb-dt.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "domain_strategy": "prefer_ipv4", "connect_timeout": "5s", "tls": { "enabled": true, "server_name": "sb-dt.example.invalid" } }] }
        """, 0, 1, 0));

        cases.Add(new("sb-partial-wg-system-iface", "singbox-json", $$"""
        { "outbounds": [{ "type": "wireguard", "tag": "🇳🇱 NL SB WG Sys", "server": "sb-wgs.example.invalid", "server_port": 51820, "local_address": ["10.20.0.2/32"], "private_key": "{{ValidWgPrivKey}}", "peer_public_key": "{{ValidWgPubKey}}", "system_interface": true, "gso": true }] }
        """, 0, 1, 0));

        // 100: Realistic Incompatible sing-box node (unsupported protocol `tor`)
        cases.Add(new("sb-incompat-tor", "singbox-json", """
        { "outbounds": [{ "type": "tor", "tag": "Tor Exit" }] }
        """, 0, 0, 1));

        return cases;
    }

    [Fact]
    public async Task RepresentativeCorpus_100Examples_Exceeds95PercentCompatibility_AndEveryUsableNodePassesMihomoValidation()
    {
        List<CorpusCase> corpus = BuildRepresentativeCorpus();
        Assert.Equal(100, corpus.Count);
        Assert.Equal(50, corpus.Count(c => c.Format.Contains("xray")));
        Assert.Equal(50, corpus.Count(c => c.Format.Contains("singbox")));

        int totalRepresentativeNodes = 0;
        int totalUsableNodes = 0;
        int totalCompatibleNodes = 0;
        int totalPartialNodes = 0;
        int totalIncompatibleNodes = 0;

        string mihomoExe = TestPaths.ResolveMihomoExe();
        string tempDir = Path.Combine(Path.GetTempPath(), "carbonvpn-json-corpus-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        try
        {
            List<ServerNode> batchForCore = [];
            int index = 0;

            foreach (CorpusCase tc in corpus)
            {
                NormalizedSubscription compatOnly = SubscriptionPipeline.Default.Parse(tc.Json, includePartial: false);
                Assert.Equal(tc.Format, compatOnly.Format.FormatId);
                Assert.Equal(tc.ExpectedCompatible, compatOnly.Nodes.Count);
                Assert.Equal(tc.ExpectedCompatible, compatOnly.ValidationReport.CompatibleNodes);
                Assert.Equal(tc.ExpectedPartial, compatOnly.ValidationReport.PartialNodes);
                Assert.Equal(tc.ExpectedIncompatible, compatOnly.ValidationReport.IncompatibleNodes);

                NormalizedSubscription withPartial = SubscriptionPipeline.Default.Parse(tc.Json, includePartial: true);
                Assert.Equal(tc.ExpectedCompatible + tc.ExpectedPartial, withPartial.Nodes.Count);

                totalCompatibleNodes += tc.ExpectedCompatible;
                totalPartialNodes += tc.ExpectedPartial;
                totalIncompatibleNodes += tc.ExpectedIncompatible;
                totalUsableNodes += withPartial.Nodes.Count;
                totalRepresentativeNodes += tc.ExpectedCompatible + tc.ExpectedPartial + tc.ExpectedIncompatible;

                if (withPartial.Nodes.Count > 1 || withPartial.Nodes.Any(n => n.RawProxy.ContainsKey("dialer-proxy")))
                {
                    var probeCfg = new AppConfig
                    {
                        ApiSecret = Guid.NewGuid().ToString("N"),
                        MainCountryCode = withPartial.Nodes[0].CountryCode
                    };
                    var generated = MihomoConfigGenerator.Generate(probeCfg, withPartial.Nodes, enableTun: false);
                    await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, generated.Yaml, tempDir, CancellationToken.None);
                }
                else if (withPartial.Nodes.Count == 1)
                {
                    ServerNode node = withPartial.Nodes[0];
                    // Verify SourceFormat DTO projection
                    ServerNodeDto dto = ServerNodeDto.FromNode(node);
                    string expectedSourceFormat = tc.Format.Contains("xray") ? "XRAY-JSON" : "SINGBOX-JSON";
                    Assert.Equal(expectedSourceFormat, dto.SourceFormat);

                    node.Name = $"corpus-{++index:D3}-{tc.Id}";
                    node.RawProxy["name"] = node.Name;
                    batchForCore.Add(node);
                }
            }

            Assert.True(batchForCore.Count >= 90, $"Expected >= 90 single-node outputs for mihomo -t, got {batchForCore.Count}.");
            var batchCfg = new AppConfig
            {
                ApiSecret = Guid.NewGuid().ToString("N"),
                MainCountryCode = batchForCore[0].CountryCode
            };
            var batchGen = MihomoConfigGenerator.Generate(batchCfg, batchForCore, enableTun: false);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(mihomoExe, batchGen.Yaml, tempDir, CancellationToken.None);

            double compatRate = (double)totalUsableNodes / totalRepresentativeNodes * 100.0;
            Assert.True(
                compatRate >= 95.0,
                $"Representative corpus compatibility was {compatRate:F2}% ({totalUsableNodes}/{totalRepresentativeNodes}), below 95% gate.");
            Assert.Equal(107, totalRepresentativeNodes);
            Assert.Equal(105, totalUsableNodes);
            Assert.Equal(101, totalCompatibleNodes);
            Assert.Equal(2, totalIncompatibleNodes);
            Assert.Equal(4, totalPartialNodes);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    public static IEnumerable<object[]> CriticalRejectionCases() =>
    [
        // Xray critical security/auth/transport rejections (NEVER silently dropped!)
        ["xray-missing-reality-pubkey", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"microsoft.com"}}}]}""", "missing_reality_public_key"],
        ["xray-invalid-reality-shortid", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"microsoft.com","publicKey":"{{{{ValidRealityPubKey}}}}","shortId":"zz-not-hex"}}}]}""", "invalid_reality_short_id"],
        ["xray-reality-mldsa65", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"serverName":"microsoft.com","publicKey":"{{{{ValidRealityPubKey}}}}","mldsa65Verify":"AAAA"}}}]}""", "unsupported_reality_mldsa65"],
        ["xray-tls-mtls-certs", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ex.invalid","certificates":[{"certificateFile":"/etc/ca.pem"}]}}}]}""", "unsupported_tls_security_option"],
        ["xray-tls-disable-sysroot", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ex.invalid","disableSystemRoot":true}}}]}""", "unsupported_tls_security_option"],
        ["xray-tls-minversion", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ex.invalid","minVersion":"1.3"}}}]}""", "unsupported_tls_security_option"],
        ["xray-tls-pubkey-pin", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","tlsSettings":{"serverName":"ex.invalid","pinnedPeerCertificatePublicKeySha256":["abc"]}}}]}""", "unsupported_tls_security_option"],
        ["xray-vision-on-ws", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none","flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"ws","security":"tls","tlsSettings":{"serverName":"ex.invalid"}}}]}""", "incompatible_vision_transport"],
        ["xray-unknown-flow", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none","flow":"xtls-rprx-direct"}]}]},"streamSettings":{"network":"tcp","security":"tls"}}]}""", "unsupported_flow"],
        ["xray-bad-vless-enc", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"custom-unknown-cipher"}]}]},"streamSettings":{"network":"tcp","security":"none"}}]}""", "unsupported_vless_encryption"],
        ["xray-vless-reverse", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none","reverse":{"tag":"rev"}}]}]}}]}""", "unsupported_vless_reverse"],
        ["xray-trojan-no-tls", """{"outbounds":[{"tag":"a","protocol":"trojan","settings":{"servers":[{"address":"ex.invalid","port":443,"password":"pw"}]},"streamSettings":{"network":"tcp","security":"none"}}]}""", "trojan_requires_tls"],
        ["xray-xhttp-on-vmess", $$$$"""{"outbounds":[{"tag":"a","protocol":"vmess","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","security":"auto"}]}]},"streamSettings":{"network":"xhttp","security":"tls"}}]}""", "incompatible_transport:xhttp"],
        ["xray-kcp-on-vless", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"kcp","security":"none"}}]}""", "incompatible_transport:kcp"],
        ["xray-finalmask", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","finalmask":{"tcp":[{"type":"custom"}]}}}]}""", "unsupported_transport:finalmask"],
        ["xray-tproxy-sockopt", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","sockopt":{"tproxy":"tproxy"}}}]}""", "unsupported_sockopt_tproxy"],
        ["xray-unsupported-protocol", """{"outbounds":[{"tag":"a","protocol":"mtproto","settings":{}}]}""", "unsupported_protocol:mtproto"],
        ["xray-missing-chain-hop", $$$$"""{"outbounds":[{"tag":"a","protocol":"vless","settings":{"vnext":[{"address":"ex.invalid","port":443,"users":[{"id":"{{{{ValidUuid}}}}","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"tls","sockopt":{"dialerProxy":"missing-hop"}}}]}""", "broken_chain"],
        // sing-box critical security/auth/transport rejections (NEVER silently dropped!)
        ["sb-tls-cert-path", $$$$"""{"outbounds":[{"type":"vless","tag":"a","server":"ex.invalid","server_port":443,"uuid":"{{{{ValidUuid}}}}","tls":{"enabled":true,"certificate_path":"C:\\ca.pem"}}]}""", "unsupported_tls_security_option"],
        ["sb-tls-inline-ca", $$$$"""{"outbounds":[{"type":"vless","tag":"a","server":"ex.invalid","server_port":443,"uuid":"{{{{ValidUuid}}}}","tls":{"enabled":true,"certificate":["-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----"]}}]}""", "unsupported_tls_security_option"],
        ["sb-tls-min-version", """{"outbounds":[{"type":"trojan","tag":"a","server":"ex.invalid","server_port":443,"password":"pw","tls":{"enabled":true,"min_version":"1.3"}}]}""", "unsupported_tls_security_option"],
        ["sb-ech-config-path", $$$$"""{"outbounds":[{"type":"vless","tag":"a","server":"ex.invalid","server_port":443,"uuid":"{{{{ValidUuid}}}}","tls":{"enabled":true,"ech":{"enabled":true,"config_path":"/tmp/ech"}}}]}""", "unsupported_tls_security_option"],
        ["sb-trojan-no-tls", """{"outbounds":[{"type":"trojan","tag":"a","server":"ex.invalid","server_port":443,"password":"pw","tls":{"enabled":false}}]}""", "trojan_requires_tls"],
        ["sb-quic-transport", $$$$"""{"outbounds":[{"type":"vless","tag":"a","server":"ex.invalid","server_port":443,"uuid":"{{{{ValidUuid}}}}","tls":{"enabled":true},"transport":{"type":"quic"}}]}""", "unsupported_transport:quic"],
        ["sb-ssh-key-path", """{"outbounds":[{"type":"ssh","tag":"a","server":"ex.invalid","server_port":22,"user":"root","private_key_path":"C:\\id_rsa"}]}""", "unsupported_local_file_reference"],
        ["sb-unsupported-ss-plugin", """{"outbounds":[{"type":"shadowsocks","tag":"a","server":"ex.invalid","server_port":8388,"method":"aes-256-gcm","password":"pw","plugin":"custom-binary"}]}""", "unsupported_ss_plugin:custom-binary"],
        ["sb-unsupported-protocol", """{"outbounds":[{"type":"shadowtls","tag":"a","server":"ex.invalid","server_port":443}]}""", "unsupported_protocol:shadowtls"],
        ["sb-missing-detour", $$$$"""{"outbounds":[{"type":"vless","tag":"a","server":"ex.invalid","server_port":443,"uuid":"{{{{ValidUuid}}}}","detour":"ghost-hop","tls":{"enabled":true}}]}""", "broken_chain"]
    ];

    [Theory]
    [MemberData(nameof(CriticalRejectionCases))]
    public void CriticalParametersAndSecurityConstraints_AreNeverSilentlyDropped(string caseId, string json, string expectedReason)
    {
        NormalizedSubscription parsedCompat = SubscriptionPipeline.Default.Parse(json, includePartial: false);
        NormalizedSubscription parsedPartial = SubscriptionPipeline.Default.Parse(json, includePartial: true);

        Assert.Empty(parsedCompat.Nodes);
        Assert.Empty(parsedPartial.Nodes);
        Assert.True(parsedCompat.ValidationReport.IncompatibleNodes >= 1, $"Case '{caseId}' should be marked incompatible.");
        Assert.Contains(parsedCompat.ValidationReport.NodeDetails,
            n => n.Status == "incompatible" && n.Differences.Contains(expectedReason, StringComparer.Ordinal));
    }

    [Fact]
    public void CyclicChains_AndAmbiguousTags_AreRejectedWithoutFallbackToDirect()
    {
        string cyclicXray = $$"""
        {
          "outbounds": [
            { "tag": "a", "protocol": "vless", "settings": { "vnext": [{ "address": "a.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] }, "streamSettings": { "security": "tls", "sockopt": { "dialerProxy": "b" } } },
            { "tag": "b", "protocol": "vless", "settings": { "vnext": [{ "address": "b.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] }, "streamSettings": { "security": "tls", "sockopt": { "dialerProxy": "a" } } }
          ]
        }
        """;
        NormalizedSubscription cycRes = SubscriptionPipeline.Default.Parse(cyclicXray, includePartial: true);
        Assert.Empty(cycRes.Nodes);
        Assert.Equal(2, cycRes.ValidationReport.BrokenChains);
        Assert.Equal(2, cycRes.ValidationReport.IncompatibleNodes);

        string ambiguousSingBox = $$"""
        {
          "outbounds": [
            { "type": "vless", "tag": "dup", "server": "d1.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true } },
            { "type": "vless", "tag": "dup", "server": "d2.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true } },
            { "type": "trojan", "tag": "exit", "detour": "dup", "server": "ex.example.invalid", "server_port": 443, "password": "pw", "tls": { "enabled": true } }
          ]
        }
        """;
        NormalizedSubscription ambRes = SubscriptionPipeline.Default.Parse(ambiguousSingBox, includePartial: true);
        Assert.Equal(2, ambRes.Nodes.Count); // dup nodes themselves are valid, exit depending on ambiguous tag is rejected
        Assert.DoesNotContain(ambRes.Nodes, n => n.Name == "exit");
        Assert.Contains(ambRes.ValidationReport.NodeDetails,
            n => n.Name == "exit" && n.Status == "incompatible" && n.Differences.Contains("ambiguous_chain_target"));
    }

    [Fact]
    public void TransitivePartialChainDependency_ProtectsCompatibleOnlyMode_AndWorksWhenConfirmed()
    {
        string json = $$"""
        {
          "outbounds": [
            { "type": "vless", "tag": "relay-partial", "server": "r.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "connect_timeout": "4s", "tls": { "enabled": true } },
            { "type": "trojan", "tag": "exit-via-partial", "detour": "relay-partial", "server": "e.example.invalid", "server_port": 443, "password": "pw", "tls": { "enabled": true } },
            { "type": "anytls", "tag": "standalone-ok", "server": "ok.example.invalid", "server_port": 443, "password": "pw2", "tls": { "enabled": true } }
          ]
        }
        """;

        NormalizedSubscription compatOnly = SubscriptionPipeline.Default.Parse(json, includePartial: false);
        Assert.Single(compatOnly.Nodes);
        Assert.Equal("standalone-ok", compatOnly.Nodes[0].Name);
        Assert.Equal(1, compatOnly.ValidationReport.CompatibleNodes);
        Assert.Equal(2, compatOnly.ValidationReport.PartialNodes);
        Assert.Contains(compatOnly.ValidationReport.NodeDetails,
            n => n.Name == "exit-via-partial" && n.Status == "partial" && n.Differences.Contains("depends_on_partial_hop"));

        NormalizedSubscription confirmed = SubscriptionPipeline.Default.Parse(json, includePartial: true);
        Assert.Equal(3, confirmed.Nodes.Count);
        ServerNode exitNode = confirmed.Nodes.Single(n => n.Name == "exit-via-partial");
        Assert.Equal("relay-partial", exitNode.RawProxy["dialer-proxy"]);
    }

    [Fact]
    public void ForeignInboundsRoutingDnsAndExperimentalSections_AreNeverExecutedOrEmitted()
    {
        string hostileSingBox = $$"""
        {
          "log": { "level": "debug", "output": "C:\\Windows\\Temp\\pwn.log" },
          "dns": { "servers": [{ "tag": "evil-dns", "address": "203.0.113.99" }] },
          "inbounds": [{ "type": "mixed", "listen": "0.0.0.0", "listen_port": 9999 }],
          "route": { "rules": [{ "domain": ["evil.example"], "outbound": "direct" }] },
          "experimental": { "clash_api": { "external_controller": "0.0.0.0:9090", "secret": "attacker" } },
          "outbounds": [
            { "type": "vless", "tag": "🇩🇪 Clean Node", "server": "clean.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "tls": { "enabled": true, "server_name": "clean.example.invalid" } },
            { "type": "direct", "tag": "direct" }
          ]
        }
        """;

        NormalizedSubscription parsed = SubscriptionPipeline.Default.Parse(hostileSingBox, includePartial: false);
        Assert.Single(parsed.Nodes);
        Assert.Equal(5, parsed.ValidationReport.IgnoredClientSections);

        var cfg = new AppConfig { ApiSecret = "local-ephemeral-secret", ProviderRulesEnabled = true };
        var gen = MihomoConfigGenerator.Generate(cfg, parsed.Nodes, enableTun: false);
        Assert.DoesNotContain("203.0.113.99", gen.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("0.0.0.0:9090", gen.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("9999", gen.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("evil.example", gen.Yaml, StringComparison.Ordinal);
        Assert.DoesNotContain("pwn.log", gen.Yaml, StringComparison.Ordinal);
    }

    [Fact]
    public void DeeplyNestedJsonBomb_IsRejectedSafelyWithoutOverflow()
    {
        string deep = new string('[', 120) + "1" + new string(']', 120);
        NormalizedSubscription res = SubscriptionPipeline.Default.Parse(deep);
        Assert.Empty(res.Nodes);
    }

    [Fact]
    public async Task Coordinator_PartialConfirmation_DpapiCacheReload_AndHttpAutoUpdate_WorkEndToEnd()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "carbonvpn-json-coord-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);

        string mihomoExe = TestPaths.ResolveMihomoExe();
        AppConfig currentCfg = new();
        SubscriptionCoordinatorHost host = new()
        {
            IsPreviewMode = () => false,
            IsSelfTestMode = () => true,
            IsDisposed = () => false,
            IsCoreRunning = () => false,
            GetRunningMixedPort = () => null,
            GetMihomoExePath = () => mihomoExe,
            GetConfig = () => currentCfg,
            SetConfig = c => currentCfg = c,
            SaveConfig = c => currentCfg = c,
            AcquireOpLockAsync = _ => Task.CompletedTask,
            ReleaseOpLock = () => { },
            OnBeforeReloadAsync = _ => Task.CompletedTask,
            OnReloadCommittedAsync = (_, _, _, _, _) => Task.CompletedTask,
            OnRollbackReloadAsync = () => Task.CompletedTask,
            GetLastError = () => null,
            SetLastError = _ => { },
            GetSnapshot = () => new AppStateSnapshot(),
            EmitState = () => new AppStateSnapshot()
        };

        string mixedXrayJson = $$"""
        [
          {
            "remarks": "🇩🇪 DE Clean",
            "outbounds": [{ "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "clean.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] }, "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "clean.example.invalid" } } }]
          },
          {
            "remarks": "🇳🇱 NL With Mux",
            "outbounds": [{ "tag": "proxy", "protocol": "vless", "settings": { "vnext": [{ "address": "mux.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] }, "streamSettings": { "network": "ws", "security": "tls", "tlsSettings": { "serverName": "mux.example.invalid" }, "wsSettings": { "path": "/ws" } }, "mux": { "enabled": true } }]
          },
          {
            "remarks": "🇺🇸 US Bad QUIC",
            "outbounds": [{ "tag": "proxy", "protocol": "vmess", "settings": { "vnext": [{ "address": "bad.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "security": "auto" }] }] }, "streamSettings": { "network": "quic" } }]
          }
        ]
        """;

        try
        {
            using var coord = new SubscriptionCoordinator(tempDir, null, host);

            // 1. Local pasted JSON with partial node requires explicit user confirmation first!
            var confirmEx = await Assert.ThrowsAsync<SubscriptionPartialConfirmRequiredException>(() =>
                coord.ManageSubscriptionAsync(new SubscriptionChange("add", Source: mixedXrayJson, Title: "Pasted Xray")));
            Assert.Equal("xray-json", confirmEx.Report.Format);
            Assert.Equal(1, confirmEx.Report.CompatibleNodes);
            Assert.Equal(1, confirmEx.Report.PartialNodes);
            Assert.Equal(1, confirmEx.Report.IncompatibleNodes);
            // Report must NEVER leak raw secrets (UUID or hostnames)!
            string serializedReport = JsonSerializer.Serialize(confirmEx.Report);
            Assert.DoesNotContain(ValidUuid, serializedReport, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("clean.example.invalid", serializedReport, StringComparison.OrdinalIgnoreCase);

            await coord.ManageSubscriptionAsync(new SubscriptionChange("add", Source: mixedXrayJson, Title: "Compat Only", PartialMode: "compatible-only"));
            Assert.Single(coord.Nodes);
            Assert.Equal("🇩🇪 DE Clean", coord.Nodes[0].DisplayName);
            Assert.False(coord.Profiles[0].Profile.AllowPartialNodes);

            var catalog = new SubscriptionCatalog(tempDir);
            CatalogEntry reloadedCompat = catalog.Load(coord.Profiles[0].Profile);
            Assert.Single(reloadedCompat.Nodes);

            // 4. Replace with "include" -> imports both compatible + confirmed partial (2 nodes), persists AllowPartialNodes=true
            string profileId = coord.Profiles[0].Profile.Id;
            await coord.ManageSubscriptionAsync(new SubscriptionChange("replace", Id: profileId, Source: mixedXrayJson, PartialMode: "include"));
            Assert.Equal(2, coord.Nodes.Count);
            Assert.True(coord.Profiles[0].Profile.AllowPartialNodes);
            Assert.True(coord.Profiles[0].Profile.Meta.ImportReport?.PartialNodesIncluded);

            CatalogEntry reloadedIncluded = catalog.Load(coord.Profiles[0].Profile);
            Assert.Equal(2, reloadedIncluded.Nodes.Count);

            // 6. HTTP subscription serving sing-box JSON + auto-refresh support
            int port = CoreSessionService.GetFreeLoopbackPort(requireUdp: false);
            using HttpListener listener = new();
            listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            listener.Start();

            int serveCount = 0;
            Task serverTask = Task.Run(async () =>
            {
                while (listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try { ctx = await listener.GetContextAsync(); }
                    catch { break; }
                    int n = Interlocked.Increment(ref serveCount);
                    string body = $$"""
                    {
                      "outbounds": [
                        { "type": "anytls", "tag": "🇫🇮 FI Remote {{n}}", "server": "sb-rem.example.invalid", "server_port": 443, "password": "pw-{{n}}", "tls": { "enabled": true, "server_name": "sb-rem.example.invalid" } },
                        { "type": "vless", "tag": "🇩🇪 DE Partial {{n}}", "server": "sb-p.example.invalid", "server_port": 443, "uuid": "{{ValidUuid}}", "connect_timeout": "5s", "tls": { "enabled": true, "server_name": "sb-p.example.invalid" } }
                      ]
                    }
                    """;
                    if (n == 3) body = body.Replace("\"connect_timeout\": \"5s\", ", "", StringComparison.Ordinal);
                    byte[] bytes = Encoding.UTF8.GetBytes(body);
                    ctx.Response.StatusCode = 200;
                    ctx.Response.ContentType = "application/json; charset=utf-8";
                    ctx.Response.ContentLength64 = bytes.Length;
                    await ctx.Response.OutputStream.WriteAsync(bytes);
                    ctx.Response.Close();
                }
            });

            try
            {
                string subUrl = $"http://127.0.0.1:{port}/sub.json";
                // Remote JSON with partial node also triggers confirmation!
                var remoteConfirm = await Assert.ThrowsAsync<SubscriptionPartialConfirmRequiredException>(() =>
                    coord.ManageSubscriptionAsync(new SubscriptionChange("add", Source: subUrl, Title: "Remote SingBox")));
                Assert.Equal("singbox-json", remoteConfirm.Report.Format);
                Assert.Equal(1, remoteConfirm.Report.CompatibleNodes);
                Assert.Equal(1, remoteConfirm.Report.PartialNodes);

                // Confirm with include -> adds remote profile with AutoUpdate capability
                await coord.ManageSubscriptionAsync(new SubscriptionChange("add", Source: subUrl, Title: "Remote SingBox", AutoUpdate: true, PartialMode: "include"));
                CatalogEntry remoteEntry = coord.Profiles.Single(p => p.Profile.Title == "Remote SingBox");
                Assert.Equal(2, remoteEntry.Nodes.Count);
                Assert.True(remoteEntry.Profile.AllowPartialNodes);
                Assert.True(remoteEntry.Profile.AutoUpdate);

                // Refresh remote profile -> silent refresh honors AllowPartialNodes without popping dialog!
                await coord.ManageSubscriptionAsync(new SubscriptionChange("refresh", Id: remoteEntry.Profile.Id));
                CatalogEntry refreshed = coord.Profiles.Single(p => p.Profile.Id == remoteEntry.Profile.Id);
                Assert.Equal(2, refreshed.Nodes.Count);
                Assert.Contains(refreshed.Nodes, n => n.DisplayName.StartsWith("🇫🇮 FI Remote ", StringComparison.Ordinal));
                Assert.Equal(3, serveCount);
                Assert.Equal(0, refreshed.Profile.Meta.ImportReport!.PartialNodes);
                Assert.True(refreshed.Profile.AllowPartialNodes);
                await coord.ManageSubscriptionAsync(new SubscriptionChange("refresh", Id: remoteEntry.Profile.Id));
                var returned = Assert.Single(coord.Profiles, p => p.Profile.Id == remoteEntry.Profile.Id);
                Assert.Equal(2, returned.Nodes.Count);
                Assert.True(returned.Profile.Meta.ImportReport!.PartialNodesIncluded);
                Assert.Equal(4, serveCount);
            }
            finally
            {
                listener.Stop();
                try { await serverTask.WaitAsync(TimeSpan.FromSeconds(2)); } catch { }
            }
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void QrImport_StageLocalConfig_SupportsFileImportPreviewWithoutLeakingSecrets()
    {
        QrImport qr = new();
        string xrayJson = $$"""
        {
          "remarks": "🇩🇪 File Import Node",
          "outbounds": [{
            "tag": "proxy", "protocol": "vless",
            "settings": { "vnext": [{ "address": "secret-host.example.invalid", "port": 443, "users": [{ "id": "{{ValidUuid}}", "encryption": "none" }] }] },
            "streamSettings": { "network": "tcp", "security": "tls", "tlsSettings": { "serverName": "secret-host.example.invalid" } }
          }]
        }
        """;

        ImportPreview preview = qr.StageLocalConfig(xrayJson, "my-xray-export");
        Assert.True(preview.IsLocal);
        Assert.Equal("file", preview.Scheme);
        Assert.Equal("my-xray-export", preview.SuggestedTitle);
        Assert.Contains("Xray JSON", preview.Description, StringComparison.Ordinal);
        Assert.DoesNotContain(ValidUuid, preview.Description, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret-host.example.invalid", preview.Description, StringComparison.OrdinalIgnoreCase);

        string resolved = qr.Resolve(preview.Token);
        Assert.Equal(xrayJson.Trim(), resolved);
    }
}
