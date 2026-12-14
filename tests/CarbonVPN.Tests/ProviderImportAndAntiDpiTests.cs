extern alias guard;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Microsoft.Win32;
using G = guard::CarbonVPN.Protection;
using Xunit;
using YamlDotNet.RepresentationModel;

namespace CarbonVPN.Tests;

// Isolated tests for one-click provider deep-links, single-instance pipe handoff,
// protocol registration, flclashx-* headers, device limits, renewal URLs and
// Anti-DPI 2026 (TLS ClientHello fragmentation, ECH, smux, mihomo -t validation,
// live no-TUN hot-reload, and SettingsBackup round-trip).
[Collection("ClashLoopback")]
public sealed class ProviderImportAndAntiDpiTests
{
    private const string ValidSecret = "0123456789abcdef0123456789abcdef";

    private const string MultiProtocolYaml = """
        proxies:
          - name: "🇩🇪 Germany VLESS TLS"
            type: vless
            server: 198.51.100.10
            port: 443
            uuid: "11111111-1111-1111-1111-111111111111"
            tls: true
            servername: vless-tls.example.com
            network: tcp
          - name: "🇩🇪 Germany VLESS REALITY Vision"
            type: vless
            server: 198.51.100.11
            port: 443
            uuid: "11111111-1111-1111-1111-111111111112"
            tls: true
            flow: xtls-rprx-vision
            servername: www.microsoft.com
            client-fingerprint: chrome
            reality-opts:
              public-key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
              short-id: "0123456789abcdef"
          - name: "🇩🇪 Germany VLESS XHTTP"
            type: vless
            server: 198.51.100.12
            port: 443
            uuid: "11111111-1111-1111-1111-111111111113"
            tls: true
            servername: xhttp.example.com
            network: xhttp
            xhttp-opts:
              path: /xhttp
              mode: auto
          - name: "🇳🇱 Netherlands Trojan"
            type: trojan
            server: 198.51.100.13
            port: 443
            password: "trojan-secret-password"
            sni: trojan.example.com
          - name: "🇫🇮 Finland AnyTLS"
            type: anytls
            server: 198.51.100.14
            port: 443
            password: "anytls-secret-password"
            sni: anytls.example.com
          - name: "🇷🇺 Moscow Hysteria2"
            type: hysteria2
            server: 198.51.100.15
            port: 443
            password: "hy2-secret-password"
            sni: hy2.example.com
          - name: "🇸🇪 Sweden WireGuard"
            type: wireguard
            server: 198.51.100.16
            port: 51820
            ip: 10.66.0.2/32
            private-key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
            public-key: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
          - name: "🇵🇱 Poland SS V2Ray TLS"
            type: ss
            server: 198.51.100.17
            port: 443
            cipher: aes-256-gcm
            password: "ss-secret-password"
            plugin: v2ray-plugin
            plugin-opts:
              mode: websocket
              tls: true
              host: ss.example.com
              path: /ws
        """;

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_q5_{prefix}_{Guid.NewGuid():N}");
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

    private static int GetFreePort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    // -------------------------------------------------------------------------
    // Deep-link parsing, single-instance handoff, protocol registry
    // -------------------------------------------------------------------------

    [Fact]
    public void DeepLinkParser_ParsesClashAndCarbonVpnLinks_IncludingEncodedAndRawInnerQueries()
    {
        ParsedDeepLink clash = DeepLinkParser.Parse(
            "clash://install-config?url=https%3A%2F%2Fsub.provider.example%2Fapi%2Fv1%2Ftoken123%3Fflag%3D1&name=My%20Provider");
        Assert.Equal("clash", clash.Scheme);
        Assert.False(clash.IsLocal);
        Assert.Equal("https://sub.provider.example/api/v1/token123?flag=1", clash.Source);
        Assert.Equal("https://sub.provider.example/••••", clash.Description);
        Assert.Equal("My Provider", clash.SuggestedTitle);

        // Double-encoded URL + base64 profile name
        string b64Name = Uri.EscapeDataString("base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("Быстрый VPN")));
        ParsedDeepLink carbonQuery = DeepLinkParser.Parse(
            $"carbonvpn://import?url=https%253A%252F%252Fpanel.example.org%252Fsub%252Fabc&name={b64Name}");
        Assert.Equal("carbonvpn", carbonQuery.Scheme);
        Assert.Equal("https://panel.example.org/sub/abc", carbonQuery.Source);
        Assert.Equal("Быстрый VPN", carbonQuery.SuggestedTitle);

        // Raw unencoded inner query string before &name=...
        ParsedDeepLink rawInnerQuery = DeepLinkParser.Parse(
            "clash://install-config?url=https://panel.example.org/sub?token=xyz&fmt=clash&name=DirectLink");
        Assert.Equal("https://panel.example.org/sub?token=xyz&fmt=clash", rawInnerQuery.Source);
        Assert.Equal("DirectLink", rawInnerQuery.SuggestedTitle);

        // Path shorthand for carbonvpn://add/<uri> with single VLESS node
        const string vlessUri = "vless://33333333-3333-3333-3333-333333333333@198.51.100.5:443?security=tls&sni=node.example.com#DE%20Node";
        ParsedDeepLink localNode = DeepLinkParser.Parse($"carbonvpn://add/{Uri.EscapeDataString(vlessUri)}");
        Assert.Equal("carbonvpn", localNode.Scheme);
        Assert.True(localNode.IsLocal);
        Assert.Equal(vlessUri, localNode.Source);
        Assert.Contains("VLESS", localNode.Description);

        // SubscriptionCatalog.Inspect delegates deep-links seamlessly too
        var inspected = SubscriptionCatalog.Inspect("clash://install-config?url=https%3A%2F%2Fsub.example.net%2Fsecret");
        Assert.Equal("https://sub.example.net/secret", inspected.Source);
        Assert.False(inspected.Local);
        Assert.Equal("https://sub.example.net/••••", inspected.Description);
    }

    [Theory]
    [InlineData("")]
    [InlineData("clash://install-config")]
    [InlineData("clash://install-config?url=javascript:alert(1)")]
    [InlineData("carbonvpn://import?url=file:///C:/Windows/win.ini")]
    [InlineData("carbonvpn://import?url=https://user:pass@sub.example.com/tok")]
    [InlineData("clash://install-config?url=https://sub.example.com/a\r\nb")]
    [InlineData("http://example.com")]
    public void DeepLinkParser_RejectsUnsafeOrMalformedDeepLinks(string raw)
    {
        Assert.False(DeepLinkParser.TryParse(raw, out _, out string? error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void QrImport_StageDeepLink_ProducesOpaqueTokenWithoutLeakingRawUrl()
    {
        QrImport store = new();
        ImportPreview preview = store.StageDeepLink(
            "carbonvpn://install-config?url=https%3A%2F%2Fsecret.example.com%2Fsuper-secret-token&name=ProviderX");

        Assert.Equal("carbonvpn", preview.Scheme);
        Assert.Equal("ProviderX", preview.SuggestedTitle);
        Assert.Equal("https://secret.example.com/••••", preview.Description);
        Assert.DoesNotContain("super-secret-token", preview.Description, StringComparison.Ordinal);
        Assert.Equal("https://secret.example.com/super-secret-token", store.Resolve(preview.Token));

        store.Forget();
        Assert.Throws<InvalidOperationException>(() => store.Resolve(preview.Token));
    }

    [Fact]
    public async Task SingleInstanceChannel_ForwardsDeepLinkMessagesOverPerUserNamedPipe()
    {
        string testPipe = $"CarbonVPN.Test.SingleInstance.{Guid.NewGuid():N}";
        using CancellationTokenSource cts = new(TimeSpan.FromSeconds(10));
        TaskCompletionSource<SingleInstanceMessage> firstMsg = new(TaskCreationOptions.RunContinuationsAsynchronously);
        TaskCompletionSource<SingleInstanceMessage> secondMsg = new(TaskCreationOptions.RunContinuationsAsynchronously);

        int count = 0;
        Task server = SingleInstanceChannel.StartServerAsync(msg =>
        {
            if (Interlocked.Increment(ref count) == 1) firstMsg.TrySetResult(msg);
            else secondMsg.TrySetResult(msg);
        }, cts.Token, testPipe);

        // Give server loop a brief moment to create the pipe instance.
        await Task.Delay(80);

        const string uri = "clash://install-config?url=https%3A%2F%2Fsub.example.com%2Fabc&name=Test";
        Assert.True(SingleInstanceChannel.TrySend(new SingleInstanceMessage("deepLink", uri), TimeSpan.FromSeconds(2), testPipe));
        Assert.True(SingleInstanceChannel.TrySend(new SingleInstanceMessage("activate"), TimeSpan.FromSeconds(2), testPipe));

        SingleInstanceMessage m1 = await firstMsg.Task.WaitAsync(TimeSpan.FromSeconds(4));
        SingleInstanceMessage m2 = await secondMsg.Task.WaitAsync(TimeSpan.FromSeconds(4));

        Assert.Equal("deepLink", m1.Action);
        Assert.Equal(uri, m1.Uri);
        Assert.Equal("activate", m2.Action);
        Assert.Null(m2.Uri);

        cts.Cancel();
        await server;
    }

    [Fact]
    public void ProtocolRegistrationService_RegistersAndRespectsExistingThirdPartyClashHandler()
    {
        if (!OperatingSystem.IsWindows())
        {
            return;
        }

        string tempDir = CreateTempDir("proto");
        string testRoot = $@"Software\CarbonVPN_Test_{Guid.NewGuid():N}";
        string classesSubKey = $@"{testRoot}\Classes";
        try
        {
            string carbonExe = Path.Combine(tempDir, "CarbonVPN.exe");
            string otherExe = Path.Combine(tempDir, "OtherClash.exe");
            File.WriteAllText(carbonExe, string.Empty);
            File.WriteAllText(otherExe, string.Empty);

            // 1. Clean state -> EnsureDefaultRegistrations claims ONLY carbonvpn://, never auto-claims clash://
            ProtocolRegistrationStatus status1 = ProtocolRegistrationService.EnsureDefaultRegistrations(carbonExe, classesSubKey);
            Assert.True(status1.CarbonVpnRegistered);
            Assert.False(status1.ClashRegistered);
            Assert.False(status1.ClashClaimedByOther);

            // 2. Simulate existing third-party Clash client claiming clash:// (even if its exe is absent on disk)
            string missingThirdPartyExe = Path.Combine(tempDir, "DeletedClashVerge.exe");
            using (RegistryKey cmd = Registry.CurrentUser.CreateSubKey($@"{classesSubKey}\clash\shell\open\command")!)
            {
                cmd.SetValue(null, $"\"{missingThirdPartyExe}\" \"%1\"", RegistryValueKind.String);
            }

            ProtocolRegistrationStatus statusMissingOther = ProtocolRegistrationService.EnsureDefaultRegistrations(carbonExe, classesSubKey);
            Assert.True(statusMissingOther.CarbonVpnRegistered);
            Assert.False(statusMissingOther.ClashRegistered);
            Assert.True(statusMissingOther.ClashClaimedByOther);
            Assert.Equal("DeletedClashVerge", statusMissingOther.ClashCurrentHandler);

            // 3. Simulate live third-party Clash client claiming clash://
            using (RegistryKey cmd = Registry.CurrentUser.CreateSubKey($@"{classesSubKey}\clash\shell\open\command")!)
            {
                cmd.SetValue(null, $"\"{otherExe}\" \"%1\"", RegistryValueKind.String);
            }

            ProtocolRegistrationStatus statusOther = ProtocolRegistrationService.EnsureDefaultRegistrations(carbonExe, classesSubKey);
            Assert.True(statusOther.CarbonVpnRegistered);
            Assert.False(statusOther.ClashRegistered);
            Assert.True(statusOther.ClashClaimedByOther);
            Assert.Equal("OtherClash", statusOther.ClashCurrentHandler);

            // 4. Explicit user opt-in registers clash:// for CarbonVPN
            ProtocolRegistrationStatus statusReclaimed = ProtocolRegistrationService.RegisterSchemes(carbonExe, includeClash: true, classesSubKey);
            Assert.True(statusReclaimed.CarbonVpnRegistered);
            Assert.True(statusReclaimed.ClashRegistered);
            Assert.False(statusReclaimed.ClashClaimedByOther);
        }
        finally
        {
            try { Registry.CurrentUser.DeleteSubKeyTree(testRoot, throwOnMissingSubKey: false); } catch { }
            CleanupDir(tempDir);
        }
    }

    // -------------------------------------------------------------------------
    // flclashx-* headers, renewal button URL, and device limits
    // -------------------------------------------------------------------------

    [Fact]
    public void SubscriptionService_ParsesFlClashXHeaders_DeviceLimits_AndSanitizesUrls()
    {
        string b64ServiceName = "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("UltraVPN Pro"));
        string b64Announce = "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes("Новые серверы в Европе"));

        Dictionary<string, IEnumerable<string>> headers = new(StringComparer.OrdinalIgnoreCase)
        {
            ["Subscription-Userinfo"] = ["upload=1000; download=2000; total=10000; expire=1924992000"],
            ["flclashx-servicename"] = [b64ServiceName],
            ["flclashx-announce"] = [b64Announce],
            ["flclashx-renew-url"] = ["https://billing.example.com/renew?plan=pro"],
            ["flclashx-renew-title"] = ["Продлить тариф"],
            ["flclashx-support-url"] = ["tg://resolve?domain=ultravpn_support"],
            ["flclashx-devices"] = ["2/5"],
            ["flclashx-update-interval"] = ["6"],
            ["flclashx-refill-date"] = ["2027-01-15T00:00:00Z"]
        };

        SubscriptionMeta meta = new();
        SubscriptionService.ApplyResponseHeaders(headers, meta);

        Assert.Equal("UltraVPN Pro", meta.Title);
        Assert.Equal("Новые серверы в Европе", meta.AnnounceText);
        Assert.Equal("https://billing.example.com/renew?plan=pro", meta.ProviderWebPageUrl);
        Assert.Equal("Продлить тариф", meta.RenewLabel);
        Assert.Equal("tg://resolve?domain=ultravpn_support", meta.SupportUrl);
        Assert.Equal(2, meta.ActiveDevices);
        Assert.Equal(5, meta.DeviceLimit);
        Assert.False(meta.DeviceLimitReached);
        Assert.Equal(6, meta.SuggestedUpdateIntervalHours);
        Assert.True(meta.RefillUnix > 1_700_000_000);

        // Reject unsafe URLs (javascript:, file:, loopback, tg: for web page)
        Assert.Null(SubscriptionService.SanitizeExternalUrl("javascript:alert(1)"));
        Assert.Null(SubscriptionService.SanitizeExternalUrl("file:///C:/Windows/calc.exe"));
        Assert.Null(SubscriptionService.SanitizeExternalUrl("http://127.0.0.1:8080/admin"));
        Assert.Null(SubscriptionService.SanitizeExternalUrl("tg://resolve?domain=test", allowTelegram: false));
        Assert.Equal("tg://resolve?domain=test", SubscriptionService.SanitizeExternalUrl("tg://resolve?domain=test", allowTelegram: true));
    }

    [Fact]
    public async Task VpnController_SubscriptionFetch_ExtractsFlClashXMetaAndHandlesDeviceLimitRejection()
    {
        bool rejectForDeviceLimit = false;
        using TcpListener listener = new(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;

        using CancellationTokenSource stop = new();
        Task serverTask = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                try
                {
                    using TcpClient client = await listener.AcceptTcpClientAsync(stop.Token);
                    using NetworkStream stream = client.GetStream();
                    using StreamReader reader = new(stream, Encoding.ASCII, leaveOpen: true);
                    _ = await reader.ReadLineAsync(stop.Token);
                    while (await reader.ReadLineAsync(stop.Token) is { Length: > 0 }) { }

                    if (rejectForDeviceLimit)
                    {
                        byte[] errBody = Encoding.UTF8.GetBytes("HWID device limit exceeded");
                        string resp =
                            "HTTP/1.1 403 Forbidden\r\n" +
                            "x-hwid-limit: true\r\n" +
                            "flclashx-device-limit: 3\r\n" +
                            "profile-web-page-url: https://cabinet.example.com/devices\r\n" +
                            $"Content-Length: {errBody.Length}\r\nConnection: close\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), stop.Token);
                        await stream.WriteAsync(errBody, stop.Token);
                    }
                    else
                    {
                        byte[] bodyBytes = Encoding.UTF8.GetBytes(MultiProtocolYaml);
                        string resp =
                            "HTTP/1.1 200 OK\r\n" +
                            "Subscription-Userinfo: upload=512; download=1024; total=1048576; expire=1924992000\r\n" +
                            "flclashx-servicename: CloudNet\r\n" +
                            "flclashx-device-limit: 3\r\n" +
                            "flclashx-devices-used: 2\r\n" +
                            "profile-web-page-url: https://cabinet.example.com/renew\r\n" +
                            "support-url: https://t.me/cloudnet_help\r\n" +
                            "Profile-Update-Interval: 8\r\n" +
                            $"Content-Length: {bodyBytes.Length}\r\nConnection: close\r\n\r\n";
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(resp), stop.Token);
                        await stream.WriteAsync(bodyBytes, stop.Token);
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }
        });

        string dir = CreateTempDir("sub-flclashx");
        try
        {
            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();

            AppStateSnapshot added = await controller.ManageSubscriptionAsync(
                new("add", Source: $"http://127.0.0.1:{port}/sub"));

            SubscriptionView profile = Assert.Single(added.Subscriptions);
            Assert.Equal("CloudNet", profile.Title);
            Assert.Equal(3, profile.Meta.DeviceLimit);
            Assert.Equal(2, profile.Meta.ActiveDevices);
            Assert.False(profile.Meta.DeviceLimitReached);
            Assert.Equal("https://cabinet.example.com/renew", profile.Meta.ProviderWebPageUrl);
            Assert.Equal("https://t.me/cloudnet_help", profile.Meta.SupportUrl);
            Assert.Equal(8, profile.IntervalHours);

            // Simulate panel rejecting refresh due to HWID device limit exceeded
            rejectForDeviceLimit = true;
            AppStateSnapshot refreshed = await controller.RefreshSubscriptionAsync();
            SubscriptionView afterLimit = Assert.Single(refreshed.Subscriptions);
            Assert.True(afterLimit.Meta.DeviceLimitReached);
            Assert.Equal(3, afterLimit.Meta.DeviceLimit);
            Assert.Equal("https://cabinet.example.com/devices", afterLimit.Meta.ProviderWebPageUrl);
            Assert.Equal(AppLocalization.FL(refreshed.Language, "sub.deviceLimitWithMax", 3), afterLimit.Meta.LastError);
            // Existing working nodes must remain intact on refresh error!
            Assert.NotEmpty(refreshed.Servers);
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            try { await serverTask; } catch { }
            CleanupDir(dir);
        }
    }

    // -------------------------------------------------------------------------
    // Anti-DPI 2026 (TLS fragmentation, ECH, smux)
    // -------------------------------------------------------------------------

    [Fact]
    public void AntiDpiSettings_ValidatesInputsAndAppliesOnlyToCompatibleProtocolsWithoutMutatingNodes()
    {
        // Validation checks
        Assert.True(AntiDpiSettings.TryNormalizeRange("10-30", 1, 16384, out string r1, out _));
        Assert.Equal("10-30", r1);
        Assert.True(AntiDpiSettings.TryNormalizeRange("40-10", 1, 16384, out string r2, out _));
        Assert.Equal("10-40", r2);
        Assert.False(AntiDpiSettings.TryNormalizeRange("0-30", 1, 16384, out _, out _));
        Assert.False(AntiDpiSettings.TryNormalizeRange("10-30\nallow-lan: true", 1, 16384, out _, out _));

        Assert.True(AntiDpiSettings.TryNormalizeEchQueryServerName("cloudflare-ech.com", out string echHost, out _));
        Assert.Equal("cloudflare-ech.com", echHost);
        Assert.False(AntiDpiSettings.TryNormalizeEchQueryServerName("localhost", out _, out _));
        Assert.False(AntiDpiSettings.TryNormalizeEchQueryServerName("https://cloudflare-ech.com", out _, out _));
        Assert.False(AntiDpiSettings.TryNormalizeEchConfig("not-valid-base64!!!", out _, out _));

        List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(MultiProtocolYaml).Nodes;
        AppConfig cfg = new()
        {
            TlsFragmentEnabled = true,
            TlsFragmentPreset = "aggressive",
            EchEnabled = true,
            EchQueryServerName = "cloudflare-ech.com",
            SmuxEnabled = true,
            SmuxProtocol = "yamux",
            SmuxMaxConnections = 6,
            SmuxPadding = true,
            SmuxOnlyTcp = true
        };

        List<Dictionary<string, object?>> projected = AntiDpiSettings.BuildProxiesForMihomo(cfg, nodes);
        Dictionary<string, Dictionary<string, object?>> byName = projected.ToDictionary(
            p => p["name"]!.ToString()!, StringComparer.Ordinal);

        // 1. VLESS + TLS + TCP -> gets tls-fragment, ech-opts, smux
        var vlessTls = byName["🇩🇪 Germany VLESS TLS"];
        Assert.True(vlessTls.ContainsKey("tls-fragment"));
        Assert.True(vlessTls.ContainsKey("ech-opts"));
        Assert.True(vlessTls.ContainsKey("smux"));
        var fragDict = Assert.IsType<Dictionary<string, object?>>(vlessTls["tls-fragment"]);
        Assert.Equal("5-15", fragDict["length"]);
        Assert.Equal("10-25", fragDict["interval"]);

        // 2. VLESS + REALITY + Vision -> gets tls-fragment ONLY (never ECH, never smux!)
        var vlessReality = byName["🇩🇪 Germany VLESS REALITY Vision"];
        Assert.True(vlessReality.ContainsKey("tls-fragment"));
        Assert.False(vlessReality.ContainsKey("ech-opts"));
        Assert.False(vlessReality.ContainsKey("smux"));

        // 3. VLESS + XHTTP -> gets tls-fragment + ech-opts, NO smux (XHTTP has its own xmux)
        var vlessXhttp = byName["🇩🇪 Germany VLESS XHTTP"];
        Assert.True(vlessXhttp.ContainsKey("tls-fragment"));
        Assert.True(vlessXhttp.ContainsKey("ech-opts"));
        Assert.False(vlessXhttp.ContainsKey("smux"));

        // 4. Trojan -> gets tls-fragment, ech-opts, smux
        var trojan = byName["🇳🇱 Netherlands Trojan"];
        Assert.True(trojan.ContainsKey("tls-fragment"));
        Assert.True(trojan.ContainsKey("ech-opts"));
        Assert.True(trojan.ContainsKey("smux"));

        // 5. AnyTLS -> gets tls-fragment + ech-opts, NO smux
        var anytls = byName["🇫🇮 Finland AnyTLS"];
        Assert.True(anytls.ContainsKey("tls-fragment"));
        Assert.True(anytls.ContainsKey("ech-opts"));
        Assert.False(anytls.ContainsKey("smux"));

        // 6. Hysteria2 -> gets ech-opts ONLY (QUIC is not TCP-fragmented or smux'd)
        var hy2 = byName["🇷🇺 Moscow Hysteria2"];
        Assert.False(hy2.ContainsKey("tls-fragment"));
        Assert.True(hy2.ContainsKey("ech-opts"));
        Assert.False(hy2.ContainsKey("smux"));

        // 7. WireGuard -> gets NONE
        var wg = byName["🇸🇪 Sweden WireGuard"];
        Assert.False(wg.ContainsKey("tls-fragment"));
        Assert.False(wg.ContainsKey("ech-opts"));
        Assert.False(wg.ContainsKey("smux"));

        // 8. Shadowsocks + v2ray-plugin TLS -> tls-fragment, plugin-opts.ech-opts, smux
        var ssTls = byName["🇵🇱 Poland SS V2Ray TLS"];
        Assert.True(ssTls.ContainsKey("tls-fragment"));
        Assert.True(ssTls.ContainsKey("smux"));
        var pluginOpts = Assert.IsType<Dictionary<string, object?>>(ssTls["plugin-opts"]);
        Assert.True(pluginOpts.ContainsKey("ech-opts"));

        // CRITICAL: Cached RawProxy objects MUST remain completely unmutated!
        foreach (ServerNode node in nodes)
        {
            Assert.False(node.RawProxy.ContainsKey("tls-fragment"));
            Assert.False(node.RawProxy.ContainsKey("ech-opts"));
            Assert.False(node.RawProxy.ContainsKey("smux"));
        }
    }

    [Fact]
    public void SubscriptionService_ParsesAntiDpiUriParams_ForVlessTrojanAnyTlsAndHy2()
    {
        const string uris = """
            vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?security=tls&sni=edge.example.com&ech=cloudflare-ech.com&fragment=12-24,4-9&smux=h2mux&smux-only-tcp=1#DE%20AntiDPI
            anytls://secretpass@198.51.100.21:443?sni=any.example.com&ech=cloudflare-ech.com&tls-fragment=1#FI%20AnyTLS
            hy2://secretpass@198.51.100.22:443?sni=hy2.example.com&ech=cloudflare-ech.com#NL%20Hy2
            """;

        List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(uris).Nodes;
        Assert.Equal(3, nodes.Count);

        ServerNode vless = nodes[0];
        var vlessDto = ServerNodeDto.FromNode(vless);
        Assert.True(vlessDto.HasTlsFragment);
        Assert.True(vlessDto.HasEch);
        Assert.True(vlessDto.HasSmux);

        var frag = Assert.IsType<Dictionary<string, object?>>(vless.RawProxy["tls-fragment"]);
        Assert.Equal("12-24", frag["length"]);
        Assert.Equal("4-9", frag["interval"]);

        var ech = Assert.IsType<Dictionary<string, object?>>(vless.RawProxy["ech-opts"]);
        Assert.Equal(true, ech["enable"]);
        Assert.Equal("cloudflare-ech.com", ech["query-server-name"]);

        var smux = Assert.IsType<Dictionary<string, object?>>(vless.RawProxy["smux"]);
        Assert.Equal("h2mux", smux["protocol"]);
        Assert.Equal(true, smux["only-tcp"]);

        ServerNode anytls = nodes[1];
        Assert.True(ServerNodeDto.FromNode(anytls).HasTlsFragment);
        Assert.True(ServerNodeDto.FromNode(anytls).HasEch);
        Assert.False(ServerNodeDto.FromNode(anytls).HasSmux);

        ServerNode hy2 = nodes[2];
        Assert.False(ServerNodeDto.FromNode(hy2).HasTlsFragment);
        Assert.True(ServerNodeDto.FromNode(hy2).HasEch);
        Assert.False(ServerNodeDto.FromNode(hy2).HasSmux);
    }

    [Fact]
    public async Task Generate_FullAntiDpi2026Stack_PassesCoreAndGuardValidatorsAndRealMihomo()
    {
        string workDir = CreateTempDir("antidpi-mihomo");
        try
        {
            List<ServerNode> nodes = SubscriptionService.ParseSubscriptionYaml(MultiProtocolYaml).Nodes;
            AppConfig cfg = new()
            {
                MainVpnEnabled = true,
                MainCountryCode = "DE",
                ApiPort = 28756,
                MixedPort = 28757,
                ApiSecret = ValidSecret,
                GuardEnabled = true,
                TlsFragmentEnabled = true,
                TlsFragmentPreset = "balanced",
                EchEnabled = true,
                EchQueryServerName = "cloudflare-ech.com",
                SmuxEnabled = true,
                SmuxProtocol = "h2mux",
                SmuxMaxConnections = 4,
                SmuxPadding = true,
                SmuxOnlyTcp = false,
                Tunnels =
                [
                    new TunnelRule
                    {
                        Id = "split_browser",
                        Name = "Split Tunnel",
                        Enabled = true,
                        AlwaysOn = true,
                        RouteMode = TunnelRouteMode.CountryAuto,
                        TargetKey = "NL",
                        Domains = ["example.org"]
                    }
                ]
            };

            GeneratedMihomoConfig generated = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: true);
            Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, ValidSecret, out string? coreErr), coreErr);
            Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, ValidSecret, out string? guardErr), guardErr);

            // Real mihomo.exe -t verification (both TUN and no-TUN)
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, workDir);
            GeneratedMihomoConfig noTun = MihomoConfigGenerator.Generate(cfg, nodes, enableTun: false);
            await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), noTun.Yaml, workDir);

            // Parse YAML and verify split-tunneling and Guard DNS remain intact
            YamlStream yaml = new();
            yaml.Load(new StringReader(generated.Yaml));
            YamlMappingNode root = (YamlMappingNode)yaml.Documents[0].RootNode;
            List<string> rules = [.. ((YamlSequenceNode)root["rules"]).Children.Select(c => c.ToString())];
            Assert.Contains("DOMAIN-SUFFIX,example.org,TUNNEL_split_browser", rules);
            Assert.Equal("MATCH,MAIN-VPN", rules[^1]);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public async Task VpnController_LiveSelfTest_HotReloadsAntiDpiSettingsAndRoundTripsBackup()
    {
        string dir = CreateTempDir("live-antidpi");
        try
        {
            ConfigStore store = new(dir);
            AppConfig cfg = store.Load();
            cfg.ApiPort = GetFreePort();
            cfg.MixedPort = GetFreePort();
            cfg.ProbePort = GetFreePort();
            cfg.AutoPingEnabled = false;
            store.Save(cfg);

            using VpnController controller = new(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await controller.InitializeAsync();
            await controller.ManageSubscriptionAsync(new("add",
                Source: "vless://33333333-3333-3333-3333-333333333333@198.51.100.30:443?security=tls&sni=de.example.com&type=tcp#DE%20TLS"));

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true);
            Assert.True(started.CoreRunning);
            Assert.False(started.TlsFragmentEnabled);
            Assert.False(started.EchEnabled);
            Assert.False(started.SmuxEnabled);

            // Hot-reload Anti-DPI 2026 settings live in running mihomo (no-TUN)
            AppStateSnapshot updated = await controller.SetAntiDpiSettingsAsync(
                tlsFragmentEnabled: true,
                tlsFragmentPreset: "aggressive",
                echEnabled: true,
                echQueryServerName: "cloudflare-ech.com",
                smuxEnabled: true,
                smuxProtocol: "yamux",
                smuxMaxConnections: 6,
                smuxPadding: true,
                smuxOnlyTcp: true);

            Assert.True(updated.TlsFragmentEnabled);
            Assert.Equal("aggressive", updated.TlsFragmentPreset);
            Assert.Equal("5-15", updated.TlsFragmentLength);
            Assert.Equal("10-25", updated.TlsFragmentInterval);
            Assert.True(updated.EchEnabled);
            Assert.Equal("cloudflare-ech.com", updated.EchQueryServerName);
            Assert.True(updated.SmuxEnabled);
            Assert.Equal("yamux", updated.SmuxProtocol);
            Assert.Equal(6, updated.SmuxMaxConnections);
            Assert.True(updated.SmuxPadding);
            Assert.True(updated.SmuxOnlyTcp);

            // Invalid ECH domain must throw cleanly without corrupting active settings
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                controller.SetAntiDpiSettingsAsync(echQueryServerName: "http://evil.invalid\nallow-lan: true"));
            Assert.Equal("cloudflare-ech.com", controller.GetSnapshot().EchQueryServerName);

            // Backup & restore round-trip
            string backupPath = Path.Combine(dir, "antidpi.carbonbackup");
            await controller.ExportBackupAsync(backupPath);
            await controller.StopCoreAsync();

            string otherDir = Directory.CreateDirectory(Path.Combine(dir, "restored")).FullName;
            using VpnController second = new(otherDir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await second.InitializeAsync();
            var (backup, _) = second.InspectBackup(backupPath);
            AppStateSnapshot restored = await second.RestoreBackupAsync(backup);

            Assert.True(restored.TlsFragmentEnabled);
            Assert.Equal("aggressive", restored.TlsFragmentPreset);
            Assert.Equal("5-15", restored.TlsFragmentLength);
            Assert.Equal("10-25", restored.TlsFragmentInterval);
            Assert.True(restored.EchEnabled);
            Assert.Equal("cloudflare-ech.com", restored.EchQueryServerName);
            Assert.True(restored.SmuxEnabled);
            Assert.Equal("yamux", restored.SmuxProtocol);
            Assert.Equal(6, restored.SmuxMaxConnections);
            Assert.True(restored.SmuxPadding);
            Assert.True(restored.SmuxOnlyTcp);
        }
        finally
        {
            CleanupDir(dir);
        }
    }
}
