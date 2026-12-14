using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class ModernProtocolsTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-ModernProto-").FullName;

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
            // Ignore transient temp cleanup issues.
        }
    }

    private static string MihomoExe => TestPaths.ResolveMihomoExe();

    private static string MakeWgKey(byte seed)
    {
        byte[] bytes = new byte[32];
        for (int i = 0; i < bytes.Length; i++)
        {
            bytes[i] = (byte)(seed + i * 7);
        }

        return Convert.ToBase64String(bytes);
    }

    private static (string EcPrivateB64, string EcPublicB64) CreateMasqueKeyPair()
    {
        using ECDsa ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string priv = Convert.ToBase64String(ecdsa.ExportECPrivateKey());
        string pub = Convert.ToBase64String(ecdsa.ExportSubjectPublicKeyInfo());
        return (priv, pub);
    }

    private static string CreateSelfSignedPemCert()
    {
        using RSA rsa = RSA.Create(2048);
        CertificateRequest req = new("CN=carbonvpn-test.invalid", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));
        return cert.ExportCertificatePem();
    }

    private async Task ValidateNodesWithMihomoAndGuardYamlAsync(IReadOnlyList<ServerNode> nodes)
    {
        AppConfig cfg = new()
        {
            ApiPort = 28756,
            ApiSecret = Guid.NewGuid().ToString("N"),
            MainVpnEnabled = true,
            MainCountryCode = nodes[0].CountryCode
        };

        GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
        Assert.True(
            CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? validatorError),
            $"CoreYamlValidator failed: {validatorError}");

        string workDir = Path.Combine(_root, "validate-" + Guid.NewGuid().ToString("N"));
        await MihomoConfigGenerator.ValidateWithMihomoAsync(MihomoExe, generated.Yaml, workDir);
    }

    [Fact]
    public async Task ClashYaml_ImportsAllModernMihomoProtocols_AndPassesRealMihomoValidation()
    {
        (string masquePriv, string masquePub) = CreateMasqueKeyPair();
        string ovpnCaPem = CreateSelfSignedPemCert().Replace("\r\n", "\n", StringComparison.Ordinal);
        string indentedCa = string.Join("\n", ovpnCaPem.Split('\n').Select(line => "      " + line));
        string wgPriv = MakeWgKey(11);
        string wgPub = MakeWgKey(29);

        string yaml = $$"""
            proxies:
              - name: "🇩🇪 Germany AnyTLS"
                type: anytls
                server: 198.51.100.10
                port: 8443
                password: anytls-secret-password
                sni: anytls.example.com
                alpn: [h2, http/1.1]
                client-fingerprint: chrome
                idle-session-check-interval: 30
                idle-session-timeout: 30
                min-idle-session: 1
              - name: "🇳🇱 Netherlands Mieru TCP"
                type: mieru
                server: 198.51.100.11
                port: 8443
                transport: TCP
                username: mieru-user
                password: mieru-password
                multiplexing: MULTIPLEXING_HIGH
              - name: "🇫🇮 Finland Mieru Range"
                type: mieru
                server: 198.51.100.12
                port-range: 2012-2022
                transport: UDP
                username: mieru-user
                password: mieru-password
              - name: "🇺🇸 USA MASQUE QUIC"
                type: masque
                server: 198.51.100.13
                port: 2408
                private-key: "{{masquePriv}}"
                public-key: "{{masquePub}}"
                ip: 172.16.0.2/32
                sni: consumer-masque.cloudflareclient.com
              - name: "🇬🇧 UK MASQUE H2"
                type: masque
                server: 198.51.100.14
                port: 443
                network: h2
                private-key: "{{masquePriv}}"
                public-key: "{{masquePub}}"
                ip: 172.16.0.3/32
              - name: "🇸🇪 Sweden SSH Tunnel"
                type: ssh
                server: 198.51.100.15
                port: 22
                username: tunnel
                password: ssh-password
              - name: "🇯🇵 Japan Snell v2"
                type: snell
                server: 198.51.100.16
                port: 30001
                psk: 1234567890
                version: 2
              - name: "🇰🇷 Korea Snell v4"
                type: snell
                server: 198.51.100.17
                port: 30002
                psk: snell-v4-psk
                version: 4
                obfs-opts:
                  mode: tls
                  host: bing.com
              - name: "🇫🇷 France Hysteria v1 Ports"
                type: hysteria
                server: 198.51.100.18
                ports: 20000-20010
                auth-str: hy1-auth-secret
                up: 50 Mbps
                down: 100 Mbps
                sni: hy1.example.com
              - name: "🇵🇱 Poland SSR"
                type: ssr
                server: 198.51.100.19
                port: 8388
                cipher: aes-256-cfb
                password: ssr-password
                obfs: tls1.2_ticket_auth
                protocol: auth_aes128_md5
              - name: "🇨🇭 Switzerland ShadowQUIC"
                type: shadowquic
                server: 198.51.100.20
                port: 443
                username: sq-user
                password: sq-password
                sni: sq.example.com
                alpn: [h3]
              - name: "🇳🇴 Norway Sudoku"
                type: sudoku
                server: 198.51.100.21
                port: 8080
                key: 0123456789abcdef0123456789abcdef
                aead-method: chacha20-poly1305
                http-mask: true
                http-mask-mode: auto
              - name: "🇦🇹 Austria TrustTunnel"
                type: trusttunnel
                server: 198.51.100.22
                port: 443
                username: tt-user
                password: tt-pass
                sni: tt.example.com
                quic: true
              - name: "🇪🇸 Spain GOST Relay"
                type: gost-relay
                server: 198.51.100.23
                port: 8443
                username: gost-user
                password: gost-pass
                tls: true
                sni: gost.example.com
              - name: "🇨🇦 Canada OpenVPN"
                type: openvpn
                server: 198.51.100.24
                port: 1194
                proto: udp
                username: ovpn-user
                password: ovpn-pass
                ca: |
            {{indentedCa}}
              - name: "🇩🇪 Germany WG MultiPeer"
                type: wireguard
                ip: 10.7.0.2/32
                private-key: "{{wgPriv}}"
                peers:
                  - server: 198.51.100.25
                    port: 51820
                    public-key: "{{wgPub}}"
                    allowed-ips:
                      - 0.0.0.0/0
              - name: "🇩🇪 Germany VLESS SplitHTTP Alias"
                type: vless
                server: 198.51.100.26
                port: 443
                uuid: 11111111-2222-3333-4444-555555555555
                tls: true
                servername: split.example.com
                network: splithttp
                splithttp-opts:
                  path: /split
                  host: split.example.com
                  mode: packet-up
              - name: "🇳🇱 Netherlands Alias Shadowsocks"
                type: shadowsocks
                server: 198.51.100.27
                port: 8388
                cipher: aes-256-gcm
                password: ss-alias-password
              - name: "🇫🇮 Finland Alias Hy2"
                type: hy2
                server: 198.51.100.28
                port: 8443
                password: hy2-alias-password
            """;

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(yaml);
        Assert.Equal(19, nodes.Count);

        ServerNode mieruRange = Assert.Single(nodes, n => n.Name == "🇫🇮 Finland Mieru Range");
        Assert.Equal("mieru", mieruRange.Protocol);
        Assert.Equal(2012, mieruRange.Port);
        Assert.False(mieruRange.RawProxy.ContainsKey("port"));
        Assert.Equal("2012-2022", mieruRange.RawProxy["port-range"]);

        ServerNode snellV2 = Assert.Single(nodes, n => n.Name == "🇯🇵 Japan Snell v2");
        Assert.False(snellV2.RawProxy.ContainsKey("udp"));
        Assert.Equal("1234567890", snellV2.RawProxy["psk"]);

        ServerNode snellV4 = Assert.Single(nodes, n => n.Name == "🇰🇷 Korea Snell v4");
        Assert.Equal(true, snellV4.RawProxy["udp"]);

        ServerNode wgMulti = Assert.Single(nodes, n => n.Name == "🇩🇪 Germany WG MultiPeer");
        Assert.Equal("198.51.100.25", wgMulti.Server);
        Assert.Equal(51820, wgMulti.Port);
        Assert.False(wgMulti.RawProxy.ContainsKey("server"));

        ServerNode splitVless = Assert.Single(nodes, n => n.Name == "🇩🇪 Germany VLESS SplitHTTP Alias");
        Assert.Equal("xhttp", splitVless.RawProxy["network"]);
        Assert.True(splitVless.RawProxy.ContainsKey("xhttp-opts"));
        Assert.False(splitVless.RawProxy.ContainsKey("splithttp-opts"));

        ServerNode ssAlias = Assert.Single(nodes, n => n.Name == "🇳🇱 Netherlands Alias Shadowsocks");
        Assert.Equal("ss", ssAlias.Protocol);
        Assert.Equal("ss", ssAlias.RawProxy["type"]);

        ServerNode hy2Alias = Assert.Single(nodes, n => n.Name == "🇫🇮 Finland Alias Hy2");
        Assert.Equal("hysteria2", hy2Alias.Protocol);
        Assert.Equal("hysteria2", hy2Alias.RawProxy["type"]);

        // Validate every single node together AND ensure CoreYamlValidator + real mihomo.exe -t succeed.
        await ValidateNodesWithMihomoAndGuardYamlAsync(nodes);
    }

    [Fact]
    public async Task UriParser_SupportsAnyTls_AndPassesRealMihomoValidation()
    {
        string uris = string.Join("\n", [
            "anytls://mySecretPass@198.51.100.30:8443/?sni=edge.example.com&insecure=1&fp=chrome&alpn=h2,http/1.1&hpkp=65b3acd7db555768304a16abb6f4366c1a0c0bb5cec81429617f0150d7d66726&idle_session_check_interval=30&idle_session_timeout=60&min_idle_session=2#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20AnyTLS",
            "anytls://user:colonPass%2B1@198.51.100.31/?sni=defaultport.example.com#%F0%9F%87%B3%F0%9F%87%B1%20NL%20AnyTLS%20DefaultPort",
            "anytls://ipv6pass@[2001:db8::42]:9443/?sni=v6.example.com&disable_reuse=1#%F0%9F%87%BA%F0%9F%87%B8%20US%20AnyTLS%20v6"
        ]);

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(uris);
        Assert.Equal(3, nodes.Count);

        ServerNode de = nodes[0];
        Assert.Equal("anytls", de.Protocol);
        Assert.Equal("URI", de.SourceFormat);
        Assert.Equal("198.51.100.30", de.Server);
        Assert.Equal(8443, de.Port);
        Assert.Equal("mySecretPass", de.RawProxy["password"]);
        Assert.Equal("edge.example.com", de.RawProxy["sni"]);
        Assert.Equal(true, de.RawProxy["skip-cert-verify"]);
        Assert.Equal("chrome", de.RawProxy["client-fingerprint"]);
        Assert.Equal(30, de.RawProxy["idle-session-check-interval"]);
        Assert.Equal(60, de.RawProxy["idle-session-timeout"]);
        Assert.Equal(2, de.RawProxy["min-idle-session"]);

        ServerNode nl = nodes[1];
        Assert.Equal(443, nl.Port);
        Assert.Equal("colonPass+1", nl.RawProxy["password"]);

        ServerNode us = nodes[2];
        Assert.Equal("2001:db8::42", us.Server);
        Assert.Equal(9443, us.Port);
        Assert.Equal(true, us.RawProxy["disable-reuse"]);

        await ValidateNodesWithMihomoAndGuardYamlAsync(nodes);
    }

    [Fact]
    public async Task UriParser_SupportsWireGuardAndWgAndAmneziaWg_AndPassesRealMihomoValidation()
    {
        // Deliberately craft 32-byte keys whose Base64 encoding contains both '+' and '/'.
        byte[] privRaw = Enumerable.Range(0, 32).Select(i => (byte)(0xFB - i)).ToArray();
        byte[] pubRaw = Enumerable.Range(0, 32).Select(i => (byte)(0xFE - i * 3)).ToArray();
        byte[] pskRaw = Enumerable.Range(0, 32).Select(i => (byte)(0xFC - i * 2)).ToArray();
        string privKey = Convert.ToBase64String(privRaw);
        string pubKey = Convert.ToBase64String(pubRaw);
        string pskKey = Convert.ToBase64String(pskRaw);
        Assert.Contains('/', privKey);
        Assert.Contains('+', privKey);

        string wgStandard =
            $"wireguard://{privKey}@198.51.100.40:51820/?publickey={pubKey}&address=10.66.66.2/32,fd42:42:42::2/128&presharedkey={pskKey}&reserved=1,2,3&mtu=1280&keepalive=25&dns=1.1.1.1,8.8.8.8&remote-dns-resolve=1#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20WG";
        string wgShortScheme =
            $"wg://{Uri.EscapeDataString(privKey)}@198.51.100.41:51821/?public-key={Uri.EscapeDataString(pubKey)}&address=172.16.0.2/32&reserved=AQID&jc=4&jmin=40&jmax=70&s1=15&s2=25&h1=1001&h2=1002&h3=1003&h4=1004#%F0%9F%87%B3%F0%9F%87%B1%20Netherlands%20AWG";

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(wgStandard + "\n" + wgShortScheme);
        Assert.Equal(2, nodes.Count);

        ServerNode de = nodes[0];
        Assert.Equal("wireguard", de.Protocol);
        Assert.Equal("198.51.100.40", de.Server);
        Assert.Equal(51820, de.Port);
        Assert.Equal(privKey, de.RawProxy["private-key"]);
        Assert.Equal(pubKey, de.RawProxy["public-key"]);
        Assert.Equal(pskKey, de.RawProxy["pre-shared-key"]);
        Assert.Equal("10.66.66.2/32", de.RawProxy["ip"]);
        Assert.Equal("fd42:42:42::2/128", de.RawProxy["ipv6"]);
        Assert.Equal(1280, de.RawProxy["mtu"]);
        Assert.Equal(25, de.RawProxy["persistent-keepalive"]);
        Assert.Equal(true, de.RawProxy["remote-dns-resolve"]);
        List<object?> reservedDe = Assert.IsType<List<object?>>(de.RawProxy["reserved"]);
        Assert.Equal([1, 2, 3], reservedDe.Cast<int>().ToArray());

        ServerNode nl = nodes[1];
        Assert.Equal("wireguard", nl.Protocol);
        Assert.Equal(51821, nl.Port);
        List<object?> reservedNl = Assert.IsType<List<object?>>(nl.RawProxy["reserved"]);
        Assert.Equal([1, 2, 3], reservedNl.Cast<int>().ToArray());
        Dictionary<string, object?> awg = Assert.IsType<Dictionary<string, object?>>(nl.RawProxy["amnezia-wg-option"]);
        Assert.Equal(4, awg["jc"]);
        Assert.Equal("1001", awg["h1"]);

        // Missing local address must be rejected instead of producing invalid YAML.
        string incompleteWg = $"wireguard://{Uri.EscapeDataString(privKey)}@198.51.100.42:51820/?publickey={Uri.EscapeDataString(pubKey)}#BrokenWG";
        Assert.Empty(SubscriptionService.ParseSubscriptionYaml(incompleteWg).Nodes);

        await ValidateNodesWithMihomoAndGuardYamlAsync(nodes);
    }

    [Fact]
    public async Task UriParser_SupportsVlessXhttpAndSplitHttpWithExtra_AndPassesRealMihomoValidation()
    {
        const string realityPubKey = "ppQ9FwLrLIa0AOrp1WvcyiaQ37vg2WSy_CD4bIdiTUw";
        string extraJson = JsonSerializer.Serialize(new
        {
            headers = new Dictionary<string, string> { ["X-Custom"] = "a+b" },
            noGRPCHeader = true,
            xPaddingBytes = "100-1000",
            scMaxEachPostBytes = 1000000,
            scMinPostsIntervalMs = 30,
            xmux = new
            {
                maxConcurrency = "16-32",
                maxConnections = 0,
                cMaxReuseTimes = "64-128",
                hMaxRequestTimes = "600-900",
                hMaxReusableSecs = "1800-3000",
                hKeepAlivePeriod = 30
            },
            downloadSettings = new
            {
                address = "198.51.100.55",
                port = 443,
                security = "reality",
                realitySettings = new
                {
                    publicKey = realityPubKey,
                    shortId = "01234567",
                    serverName = "dl.example.com",
                    fingerprint = "chrome"
                },
                xhttpSettings = new
                {
                    path = "/dl-path",
                    host = "dl.example.com"
                }
            }
        });

        string xhttpReality =
            $"vless://11111111-2222-3333-4444-555555555555@198.51.100.50:443?encryption=none&security=reality&sni=cdn.example.com&fp=chrome&pbk={realityPubKey}&sid=6ba85179f3a2b4c5&type=xhttp&path=%2Fxhttp&host=cdn.example.com&mode=packet-up&extra={Uri.EscapeDataString(extraJson)}#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20XHTTP";
        string splitHttpTls =
            "vless://22222222-2222-3333-4444-555555555555@198.51.100.51:443?encryption=none&security=tls&sni=split.example.com&fp=firefox&alpn=h2&type=splithttp&path=%2Fsplit&host=split.example.com&mode=stream-one#%F0%9F%87%B3%F0%9F%87%B1%20NL%20SplitHTTP";
        string minimalXhttp =
            "vless://33333333-2222-3333-4444-555555555555@198.51.100.52:443?security=tls&sni=min.example.com&type=xhttp#%F0%9F%87%AB%F0%9F%87%AE%20FI%20Minimal%20XHTTP";

        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(
            string.Join("\n", [xhttpReality, splitHttpTls, minimalXhttp]));
        Assert.Equal(3, nodes.Count);

        ServerNode de = nodes[0];
        Assert.Equal("xhttp", de.RawProxy["network"]);
        Dictionary<string, object?> xhttpOpts = Assert.IsType<Dictionary<string, object?>>(de.RawProxy["xhttp-opts"]);
        Assert.Equal("/xhttp", xhttpOpts["path"]);
        Assert.Equal("cdn.example.com", xhttpOpts["host"]);
        Assert.Equal("packet-up", xhttpOpts["mode"]);
        Assert.Equal(true, xhttpOpts["no-grpc-header"]);
        Assert.Equal("100-1000", xhttpOpts["x-padding-bytes"]);
        Dictionary<string, object?> headers = Assert.IsType<Dictionary<string, object?>>(xhttpOpts["headers"]);
        Assert.Equal("a+b", headers["X-Custom"]);
        Dictionary<string, object?> reuse = Assert.IsType<Dictionary<string, object?>>(xhttpOpts["reuse-settings"]);
        Assert.Equal("16-32", reuse["max-concurrency"]);
        Assert.Equal(30, reuse["h-keep-alive-period"]);
        Dictionary<string, object?> ds = Assert.IsType<Dictionary<string, object?>>(xhttpOpts["download-settings"]);
        Assert.Equal("198.51.100.55", ds["server"]);
        Assert.Equal("/dl-path", ds["path"]);

        ServerNode nl = nodes[1];
        Assert.Equal("xhttp", nl.RawProxy["network"]);
        Dictionary<string, object?> nlOpts = Assert.IsType<Dictionary<string, object?>>(nl.RawProxy["xhttp-opts"]);
        Assert.Equal("stream-one", nlOpts["mode"]);
        Assert.Equal("/split", nlOpts["path"]);

        await ValidateNodesWithMihomoAndGuardYamlAsync(nodes);
    }

    [Fact]
    public async Task UriParser_SupportsShadowsocksSip002Plugins_AndPassesRealMihomoValidation()
    {
        string userInfo = Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:superSecretPass"));
        string shadowTlsJsonB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(
            """{"host":"b64.example.com","password":"b64-stls-password","version":3}"""));

        string uris = string.Join("\n", [
            $"ss://{userInfo}@198.51.100.60:8388/?plugin={Uri.EscapeDataString("obfs-local;obfs=http;obfs-host=cdn.example.com")}#%F0%9F%87%A9%F0%9F%87%AA%20SS%20Obfs%20HTTP",
            $"ss://{userInfo}@198.51.100.61:8388/?plugin={Uri.EscapeDataString("simple-obfs;obfs=tls;obfs-host=tls.example.com")}&uot=1#%F0%9F%87%B3%F0%9F%87%B1%20SS%20Obfs%20TLS",
            $"ss://{userInfo}@198.51.100.62:443/?plugin={Uri.EscapeDataString("v2ray-plugin;mode=websocket;tls;host=ws.example.com;path=/ssws;mux=0;skip-cert-verify=1")}#%F0%9F%87%AB%F0%9F%87%AE%20SS%20v2ray-plugin",
            $"ss://{userInfo}@198.51.100.63:443/?plugin={Uri.EscapeDataString("shadow-tls;host=stls.example.com;password=stls\\;pass\\=1;version=3;alpn=h2,http/1.1;fp=chrome")}#%F0%9F%87%B8%F0%9F%87%AA%20SS%20ShadowTLS",
            $"ss://{userInfo}@198.51.100.64:443/?plugin={Uri.EscapeDataString("shadow-tls;" + shadowTlsJsonB64)}#%F0%9F%87%B5%F0%9F%87%B1%20SS%20ShadowTLS%20B64",
            $"ss://{userInfo}@198.51.100.65:443/?plugin={Uri.EscapeDataString("gost-plugin;mode=websocket;tls;host=gost.example.com;path=/gs")}#%F0%9F%87%AB%F0%9F%87%B7%20SS%20Gost",
            $"ss://{userInfo}@198.51.100.66:443/?plugin={Uri.EscapeDataString("restls;host=restls.example.com;password=restls-pass;version-hint=tls13;fp=chrome")}#%F0%9F%87%AC%F0%9F%87%A7%20SS%20Restls",
            $"ss://{userInfo}@198.51.100.67:4000/?plugin={Uri.EscapeDataString("kcptun;key=kcp-key;crypt=aes;mode=fast;mtu=1350;nocomp")}#%F0%9F%87%BA%F0%9F%87%B8%20SS%20KcpTun"
        ]);

        // Test both plain URI list and Base64-encoded subscription body.
        string base64Sub = Convert.ToBase64String(Encoding.UTF8.GetBytes(uris));
        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(base64Sub);
        Assert.Equal(8, nodes.Count);

        ServerNode obfsHttp = nodes[0];
        Assert.Equal("obfs", obfsHttp.RawProxy["plugin"]);
        Dictionary<string, object?> obfsOpts = Assert.IsType<Dictionary<string, object?>>(obfsHttp.RawProxy["plugin-opts"]);
        Assert.Equal("http", obfsOpts["mode"]);
        Assert.Equal("cdn.example.com", obfsOpts["host"]);

        ServerNode obfsTls = nodes[1];
        Assert.Equal(true, obfsTls.RawProxy["udp-over-tcp"]);

        ServerNode v2ray = nodes[2];
        Assert.Equal("v2ray-plugin", v2ray.RawProxy["plugin"]);
        Dictionary<string, object?> v2Opts = Assert.IsType<Dictionary<string, object?>>(v2ray.RawProxy["plugin-opts"]);
        Assert.Equal("websocket", v2Opts["mode"]);
        Assert.Equal(true, v2Opts["tls"]);
        Assert.Equal(false, v2Opts["mux"]);
        Assert.Equal("/ssws", v2Opts["path"]);

        ServerNode shadowTls = nodes[3];
        Assert.Equal("shadow-tls", shadowTls.RawProxy["plugin"]);
        Assert.Equal("chrome", shadowTls.RawProxy["client-fingerprint"]);
        Dictionary<string, object?> stlsOpts = Assert.IsType<Dictionary<string, object?>>(shadowTls.RawProxy["plugin-opts"]);
        Assert.Equal("stls.example.com", stlsOpts["host"]);
        Assert.Equal("stls;pass=1", stlsOpts["password"]);
        Assert.Equal(3, stlsOpts["version"]);

        ServerNode shadowTlsB64 = nodes[4];
        Dictionary<string, object?> stlsB64Opts = Assert.IsType<Dictionary<string, object?>>(shadowTlsB64.RawProxy["plugin-opts"]);
        Assert.Equal("b64.example.com", stlsB64Opts["host"]);
        Assert.Equal("b64-stls-password", stlsB64Opts["password"]);
        Assert.Equal(3, stlsB64Opts["version"]);

        await ValidateNodesWithMihomoAndGuardYamlAsync(nodes);
    }

    [Fact]
    public async Task UriParser_SupportsMierusUri_AndPassesRealMihomoValidation()
    {
        string mieruUri =
            "mierus://user1:pass1@198.51.100.70?handshake-mode=HANDSHAKE_NO_WAIT&multiplexing=MULTIPLEXING_HIGH&port=6666&port=9998-9999&protocol=TCP&protocol=UDP#GermanyMieru";
        (List<ServerNode> nodes, _, _) = SubscriptionService.ParseSubscriptionYaml(mieruUri);
        Assert.Equal(2, nodes.Count);

        Assert.Equal("mieru", nodes[0].Protocol);
        Assert.Equal(6666, nodes[0].Port);
        Assert.Equal("TCP", nodes[0].RawProxy["transport"]);

        Assert.Equal("mieru", nodes[1].Protocol);
        Assert.Equal(9998, nodes[1].Port);
        Assert.Equal("UDP", nodes[1].RawProxy["transport"]);
        Assert.Equal("9998-9999", nodes[1].RawProxy["port-range"]);
        Assert.False(nodes[1].RawProxy.ContainsKey("port"));

        await ValidateNodesWithMihomoAndGuardYamlAsync(nodes);
    }

    [Fact]
    public void ServerNodeDtoAndGuardProbe_MapModernProtocolsAndTransportsAccurately()
    {
        string privKey = MakeWgKey(5);
        string pubKey = MakeWgKey(9);
        string mixed = string.Join("\n", [
            "anytls://p@198.51.100.80:8443/?sni=a.example.com#AnyTLSNode",
            $"wireguard://{Uri.EscapeDataString(privKey)}@198.51.100.81:51820/?publickey={Uri.EscapeDataString(pubKey)}&address=10.0.0.2/32&jc=4#AwgNode",
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.82:443?security=tls&alpn=h3,h2&type=xhttp&path=%2Fx#XhttpH3Node",
            "vless://11111111-2222-3333-4444-555555555555@198.51.100.83:443?security=tls&type=httpupgrade&path=%2Fu#UpgradeNode",
            $"ss://{Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:p"))}@198.51.100.84:443/?plugin={Uri.EscapeDataString("shadow-tls;host=e.com;password=p;version=3")}#SsStlsNode",
            $"ss://{Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:p"))}@198.51.100.85:443/?plugin={Uri.EscapeDataString("v2ray-plugin;mode=websocket;tls;host=e.com;path=/ws")}#SsV2rayNode"
        ]);

        List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(mixed).Nodes;
        Assert.Equal(6, nodes.Count);

        ServerNodeDto anyTls = ServerNodeDto.FromNode(nodes[0]);
        Assert.Equal("anytls", anyTls.Protocol);
        Assert.Equal("TCP", anyTls.Transport);
        Assert.Equal("TLS", anyTls.Security);
        Assert.Equal(6, GuardClient.Probe(10, nodes[0], ["198.51.100.80"]).Protocol);

        ServerNodeDto awg = ServerNodeDto.FromNode(nodes[1]);
        Assert.Equal("wireguard", awg.Protocol);
        Assert.Equal("AWG", awg.Transport);
        Assert.Null(awg.Security);
        Assert.Equal(17, GuardClient.Probe(10, nodes[1], ["198.51.100.81"]).Protocol);

        ServerNodeDto xhttp = ServerNodeDto.FromNode(nodes[2]);
        Assert.Equal("vless", xhttp.Protocol);
        Assert.Equal("XHTTP", xhttp.Transport);
        Assert.Equal("TLS", xhttp.Security);
        // XHTTP with ALPN h3 may use QUIC or TCP, so Guard permits both on the server IP:port.
        Assert.Equal(0, GuardClient.Probe(10, nodes[2], ["198.51.100.82"]).Protocol);

        ServerNodeDto upgrade = ServerNodeDto.FromNode(nodes[3]);
        Assert.Equal("HTTPUpgrade", upgrade.Transport);
        Assert.Equal("TLS", upgrade.Security);

        ServerNodeDto ssStls = ServerNodeDto.FromNode(nodes[4]);
        Assert.Equal("ss", ssStls.Protocol);
        Assert.Equal("TCP", ssStls.Transport);
        Assert.Equal("ShadowTLS", ssStls.Security);

        ServerNodeDto ssV2ray = ServerNodeDto.FromNode(nodes[5]);
        Assert.Equal("WS", ssV2ray.Transport);
        Assert.Equal("TLS", ssV2ray.Security);
    }

    [Fact]
    public async Task EndToEnd_EncryptedStorageReloadRoutingAndCoreStartup_WithModernProtocols()
    {
        static int FreePort()
        {
            using TcpListener listener = new(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }

        string wgPriv = MakeWgKey(17);
        string wgPub = MakeWgKey(33);
        string anyTlsUri = "anytls://secret-anytls-token@127.0.0.2:8443/?sni=de.example.invalid#%F0%9F%87%A9%F0%9F%87%AA%20Berlin%20AnyTLS";
        string wgUri = $"wireguard://{Uri.EscapeDataString(wgPriv)}@127.0.0.3:51820/?publickey={Uri.EscapeDataString(wgPub)}&address=10.8.0.2/32#%F0%9F%87%B3%F0%9F%87%B1%20Amsterdam%20WG";
        string xhttpUri = "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@127.0.0.4:443?security=tls&sni=fi.example.invalid&type=xhttp&path=%2Fx#%F0%9F%87%AB%F0%9F%87%AE%20Helsinki%20XHTTP";
        string ssPluginUri = $"ss://{Convert.ToBase64String(Encoding.UTF8.GetBytes("aes-256-gcm:secret-ss-pass"))}@127.0.0.5:443/?plugin={Uri.EscapeDataString("shadow-tls;host=se.example.invalid;password=stls-secret;version=3")}#%F0%9F%87%B8%F0%9F%87%AA%20Stockholm%20SS";

        // Verify SubscriptionCatalog.Inspect recognizes every new single-server URI scheme (also used by QR import).
        Assert.True(SubscriptionCatalog.Inspect(anyTlsUri).Local);
        Assert.True(SubscriptionCatalog.Inspect(wgUri).Local);
        Assert.True(SubscriptionCatalog.Inspect(wgUri.Replace("wireguard://", "wg://", StringComparison.Ordinal)).Local);
        Assert.True(SubscriptionCatalog.Inspect(xhttpUri).Local);
        Assert.True(SubscriptionCatalog.Inspect(ssPluginUri).Local);

        ConfigStore store = new(_root);
        AppConfig cfg = store.Load();
        cfg.ApiPort = FreePort();
        cfg.MixedPort = FreePort();
        cfg.ProbePort = FreePort();
        cfg.AutoPingEnabled = false;
        store.Save(cfg);

        string anyTlsId;
        string xhttpId;
        using (VpnController app = new(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
        {
            await app.InitializeAsync();
            await app.ManageSubscriptionAsync(new("add", Source: anyTlsUri, Title: "AnyTLS"));
            await app.ManageSubscriptionAsync(new("add", Source: wgUri, Title: "WG"));
            await app.ManageSubscriptionAsync(new("add", Source: xhttpUri, Title: "XHTTP"));
            AppStateSnapshot snap = await app.ManageSubscriptionAsync(new("add", Source: ssPluginUri, Title: "SS"));

            Assert.Equal(4, snap.Servers.Count);
            anyTlsId = Assert.Single(snap.Servers, s => s.Protocol == "anytls").Id;
            xhttpId = Assert.Single(snap.Servers, s => s.Transport == "XHTTP").Id;

            // Secrets must be DPAPI-encrypted on disk and never exposed in config.json or UI snapshot.
            string snapshotJson = JsonSerializer.Serialize(snap);
            Assert.DoesNotContain("secret-anytls-token", snapshotJson);
            Assert.DoesNotContain(wgPriv, snapshotJson);
            Assert.DoesNotContain("secret-ss-pass", snapshotJson);
            Assert.DoesNotContain("stls-secret", snapshotJson);
            foreach (string profileFile in Directory.GetFiles(Path.Combine(_root, "profiles"), "*.dat"))
            {
                string rawText = Encoding.UTF8.GetString(File.ReadAllBytes(profileFile));
                Assert.DoesNotContain("secret-anytls-token", rawText);
                Assert.DoesNotContain(wgPriv, rawText);
                Assert.DoesNotContain("stls-secret", rawText);
            }

            await app.SetFavoriteServersAsync([anyTlsId, xhttpId]);
            await app.SelectMainCountryAsync("DE", anyTlsId);
            await app.SaveTunnelAsync(new TunnelRule
            {
                Id = "xhttp_app",
                Name = "XHTTP App",
                RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = xhttpId,
                KillSwitch = true,
                Processes = ["demo.exe"]
            });

            AppStateSnapshot started = await app.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            Assert.Equal(anyTlsId, started.ActiveMainNode);

            // The requested port can be taken between probing and startup.
            using MihomoApiClient api = new(Assert.IsType<int>(app.ActiveApiPort), Assert.IsType<string>(app.ActiveApiSecret));
            var proxies = await api.GetProxiesAsync();
            Assert.Equal(anyTlsId, proxies["MAIN-VPN"].Now);
            Assert.Equal(xhttpId, proxies["TUNNEL_xhttp_app"].Now);
            foreach (ServerNodeDto srv in snap.Servers)
            {
                Assert.True(proxies.ContainsKey(srv.Id), $"Mihomo runtime missing proxy {srv.Name} ({srv.Protocol})");
            }

            await app.StopCoreAsync();
        }

        // Reload from encrypted DPAPI profiles on a fresh VpnController instance.
        using VpnController reloaded = new(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await reloaded.InitializeAsync();
        AppStateSnapshot reloadedSnap = reloaded.GetSnapshot();
        Assert.Equal(4, reloadedSnap.Servers.Count);
        Assert.Contains(reloadedSnap.Servers, s => s.Id == anyTlsId && s.Protocol == "anytls" && s.Security == "TLS");
        Assert.Contains(reloadedSnap.Servers, s => s.Id == xhttpId && s.Transport == "XHTTP" && s.Security == "TLS");
        Assert.Contains(reloadedSnap.Servers, s => s.Protocol == "wireguard" && s.Transport == "UDP");
        Assert.Contains(reloadedSnap.Servers, s => s.Protocol == "ss" && s.Security == "ShadowTLS");
        Assert.Equal(anyTlsId, reloadedSnap.MainPinnedServer);
        Assert.Equal(xhttpId, reloadedSnap.Tunnels.Single(t => t.Id == "xhttp_app").TargetKey);
    }
}
