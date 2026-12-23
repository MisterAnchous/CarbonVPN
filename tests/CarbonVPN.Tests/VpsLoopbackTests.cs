using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class SingBoxFactAttribute : FactAttribute
{
    internal static string? Path => Environment.GetEnvironmentVariable("CARBONVPN_TEST_SING_BOX");

    public SingBoxFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Path)) Skip = "Set CARBONVPN_TEST_SING_BOX to the verified Windows amd64 1.14.9 executable.";
    }
}

[Collection("ClashLoopback")]
public sealed class VpsLoopbackTests
{
    private static TcpListener Listen()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return listener;
    }

    private static int Port(TcpListener listener) => ((IPEndPoint)listener.LocalEndpoint).Port;

    // Both transports share one port on the same address. A TCP allocation on
    // 127.0.0.1 cannot reserve the relay's TCP and UDP sockets on 127.0.0.2.
    private static (TcpListener Tcp, UdpClient Udp) ReservePair(IPAddress address)
    {
        for (int attempt = 0; ; ++attempt)
        {
            // Windows excludes different ranges for the two protocols. Binding
            // port zero can walk an entire consecutive UDP exclusion block.
            var tcp = new TcpListener(address, RandomNumberGenerator.GetInt32(20000, 45000));
            try
            {
                tcp.Start();
                return (tcp, new UdpClient(new IPEndPoint(address, Port(tcp))));
            }
            catch (SocketException e) when (attempt < 20 &&
                e.SocketErrorCode is SocketError.AddressAlreadyInUse or SocketError.AccessDenied)
            { tcp.Dispose(); }
            catch { tcp.Dispose(); throw; }
        }
    }

    private static Process Start(string work, string verb)
    {
        var start = new ProcessStartInfo(SingBoxFactAttribute.Path!)
        {
            WorkingDirectory = work, UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, RedirectStandardError = true
        };
        start.ArgumentList.Add(verb);
        start.ArgumentList.Add("-c");
        start.ArgumentList.Add("server.json");
        return Process.Start(start) ?? throw new InvalidOperationException();
    }

    [SingBoxFact]
    public async Task ServerCheckAndRealTcpUdpAcrossBothTransportsWithoutTun()
    {
        using (var binary = File.OpenRead(SingBoxFactAttribute.Path!))
            Assert.Equal("3B05BED4DCBFCAF2CEA3DE786486D8BCC0354582B104A31DB67C3A7C27FF9B2C",
                Convert.ToHexString(await SHA256.HashDataAsync(binary)));
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(75));
        var ct = limit.Token;
        var folder = Directory.CreateTempSubdirectory("VpsLoopback-");
        string file = Path.Combine(folder.FullName, "server.json");
        try
        {
            // Validate the exact production config offline. Only the loopback variant can start.
            using (var real = VpsPackage.Generate("192.0.2.54", "DE"))
            {
                await File.WriteAllBytesAsync(file, real.ServerConfig, ct);
                using var check = Start(folder.FullName, "check");
                await check.WaitForExitAsync(ct);
                Assert.Equal(0, check.ExitCode);
            }
            using var output = Listen();
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            var address = IPAddress.Parse("127.0.0.2");
            using var handshake = new TcpListener(address, 0);
            handshake.Start();
            var pair = ReservePair(address);
            using var reserve = pair.Tcp;
            using var reserveUdp = pair.Udp;
            int port = Port(reserve), handshakePort = Port(handshake);
            using var pack = VpsPackage.Generate("127.0.0.2", "DE", port, "127.0.0.2", handshakePort);
            // REALITY expects a TLS 1.3 endpoint with X25519. Windows Schannel's
            // offered groups depend on machine policy. Use a third local TLS listener.
            var test = System.Text.Json.Nodes.JsonNode.Parse(pack.ServerConfig)!;
            var inbounds = test["inbounds"]!.AsArray();
            var tls = inbounds[1]!["tls"]!.DeepClone();
            tls["alpn"] = new System.Text.Json.Nodes.JsonArray("h2", "http/1.1");
            inbounds.Add(new System.Text.Json.Nodes.JsonObject
            {
                ["type"] = "trojan", ["tag"] = "handshake", ["listen"] = "127.0.0.2",
                ["listen_port"] = handshakePort, ["tls"] = tls, ["users"] = inbounds[1]!["users"]!.DeepClone()
            });
            await File.WriteAllTextAsync(file, test.ToJsonString(), ct);
            handshake.Stop();
            reserve.Stop();
            reserveUdp.Dispose();
            using var server = Start(folder.FullName, "run");
            try
            {
                await Task.Delay(500, ct);
                if (server.HasExited)
                {
                    var error = await server.StandardError.ReadToEndAsync(ct);
                    var reason = error.Contains("bind", StringComparison.OrdinalIgnoreCase) ? "bind" :
                        error.Contains("decode", StringComparison.OrdinalIgnoreCase) ? "config" : "startup";
                    Assert.Fail($"Local server failed at {reason}, exit {server.ExitCode}");
                }
                var nodes = SubscriptionService.ParseSubscriptionYaml(pack.ClientYaml(true, true)).Nodes;
                Assert.Equal(2, nodes.Count);
                foreach (var node in nodes)
                {
                    await IsolatedExit.RunAsync(node, new AppConfig(), TestPaths.ResolveMihomoExe(), folder.FullName,
                        async (port, token) =>
                        {
                            var probe = Assert.Single(folder.GetDirectories("test-exit-*"));
                            Assert.Empty(probe.GetFiles("config.yaml*"));
                            async Task Respond()
                            {
                                using var incoming = await output.AcceptTcpClientAsync(token);
                                using var stream = incoming.GetStream();
                                var buffer = new byte[4];
                                await stream.ReadExactlyAsync(buffer, token);
                                Assert.Equal("HEAD", Encoding.ASCII.GetString(buffer));
                                using var request = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                                while (await request.ReadLineAsync(token) is { Length: > 0 }) { }
                                await stream.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(), token);
                            }
                            var response = Respond();
                            var https = await NodeCompatibilityService.ExecuteMixedConnectExitCheckAsync(port,
                                $"http://127.0.0.1:{Port(output)}/", 6000, token);
                            Assert.True(https.Ok, node.Protocol + " TCP " + https.ErrorMessage + " received=" + response.Status);
                            await response;
                            using var relay = await SocksDatagrams.OpenAsync(port, token);
                            using var time = CancellationTokenSource.CreateLinkedTokenSource(token);
                            time.CancelAfter(TimeSpan.FromSeconds(8));
                            var packet = RandomNumberGenerator.GetBytes(142);
                            var echoed = relay.ExchangeAsync((IPEndPoint)udp.Client.LocalEndPoint!, packet, time.Token);
                            var arrived = await udp.ReceiveAsync(time.Token);
                            Assert.Equal(packet, arrived.Buffer);
                            await udp.SendAsync(packet, arrived.RemoteEndPoint, time.Token);
                            Assert.Equal(packet, await echoed);
                            return true;
                        }, ct);
                }
            }
            finally
            {
                if (!server.HasExited) server.Kill();
                await server.WaitForExitAsync();
            }
            // Same keys, IP and TCP server. Leave UDP open but silent.
            inbounds.RemoveAt(1);
            await File.WriteAllTextAsync(file, test.ToJsonString(), ct);
            using var silent = await ClaimStoppedUdpPortAsync(new IPEndPoint(address, port), ct);
            using var tcpOnly = Start(folder.FullName, "run");
            try
            {
                await Task.Delay(500, ct);
                Assert.False(tcpOnly.HasExited);
                await VerifyFallbackAsync(folder.FullName, pack, output, silent, ct);
            }
            finally
            {
                await limit.CancelAsync();
                if (!tcpOnly.HasExited) tcpOnly.Kill();
                await tcpOnly.WaitForExitAsync();
            }
        }
        finally
        {
            for (int i = 0; ; ++i)
            {
                try { folder.Delete(true); break; }
                catch (IOException) when (i < 25) { await Task.Delay(80); }
            }
        }
    }

    private static async Task<UdpClient> ClaimStoppedUdpPortAsync(IPEndPoint endpoint, CancellationToken ct)
    {
        // Windows can finish pending QUIC I/O after the child has exited.
        for (int attempt = 0; ; ++attempt)
        {
            try { return new UdpClient(endpoint); }
            catch (SocketException e) when (attempt < 50 && e.SocketErrorCode == SocketError.AddressAlreadyInUse)
            { await Task.Delay(100, ct); }
        }
    }

    private static async Task VerifyFallbackAsync(string root, VpsPackage pack, TcpListener output,
        UdpClient silent, CancellationToken ct)
    {
        string yaml = pack.ClientYaml(true, true);
        var source = new SourcePayload("", yaml);
        var nodes = SubscriptionService.ParseSubscriptionYaml(yaml).Nodes;
        var profile = new SubscriptionProfile { VerifiedVpsDigest = source.BodyHash };
        var entry = new SubscriptionCatalog(root).Stage(SubscriptionCatalog.Create(profile, source, nodes, new()));
        const string other = """
            proxies:
              - { name: "🇳🇱 Netherlands", type: socks5, server: 127.0.0.2, port: 31233, udp: true }
            """;
        var alternate = new SubscriptionCatalog(root).Stage(SubscriptionCatalog.Create(new(),
            new SourcePayload("", other), SubscriptionService.ParseSubscriptionYaml(other).Nodes, new()));
        string primary = entry.Nodes.Single(n => n.Protocol == "hysteria2").Name;
        string backup = entry.Nodes.Single(n => n.Protocol == "vless").Name;
        var store = new ConfigStore(root);
        store.Save(new AppConfig
        {
            Profiles = [entry.Profile, alternate.Profile], AutoPingEnabled = false, ProviderRulesEnabled = false,
            MainPinnedServer = primary, MainSelectionMode = "PinnedServer", MainCountryCode = "DE",
            MixedPort = CoreSessionService.GetFreeLoopbackPort(true),
            ProbePort = CoreSessionService.GetFreeLoopbackPort(true),
            ApiPort = CoreSessionService.GetFreeLoopbackPort(true)
        });
        using var controller = new VpnController(root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await controller.InitializeAsync(ct);
        Assert.Equal(2, controller.GetSnapshot().Servers.Count(s => s.IsPersonalServer));
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
        deadline.CancelAfter(TimeSpan.FromSeconds(25));
        var token = deadline.Token;
        int answered = 0;
        async Task Respond()
        {
            while (!token.IsCancellationRequested)
            {
                using var incoming = await output.AcceptTcpClientAsync(token);
                using var stream = incoming.GetStream();
                using var request = new StreamReader(stream, Encoding.ASCII, leaveOpen: true);
                while (await request.ReadLineAsync(token) is { Length: > 0 }) { }
                await Task.Delay(10, token);
                await stream.WriteAsync("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray(), token);
                Interlocked.Increment(ref answered);
            }
        }
        var serving = Respond();
        string url = $"http://127.0.0.1:{Port(output)}/";
        controller.RecoveryProbeForTests = async (target, cancellation) =>
        {
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            return (await api.MeasureDelayDetailedAsync(target, url, 2500, "204", cancellation)).DelayMs > 0;
        };
        try
        {
            var state = await controller.StartCoreAsync(true, token);
            Assert.False(state.MainRecovery.Enabled);
            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            Assert.NotEmpty((await silent.ReceiveAsync(token)).Buffer);
            while (!controller.GetSnapshot().RouteHealth.Any(h => h.Group == "MAIN-VPN" && h.State == "verified"))
                await Task.Delay(50, token);
            Assert.Equal(backup, await api.SelectorAsync("MAIN-VPN", token));
            Assert.True((await api.MeasureDelayDetailedAsync("MAIN-VPN", url, 2500, "204", token)).DelayMs > 0);
            Assert.True(Volatile.Read(ref answered) >= 3);
            Assert.Equal(primary, store.Load().MainPinnedServer);
            // Changing the country must not implicitly trust the other provider.
            await controller.SelectMainCountryAsync("NL", ct: token);
            Assert.Equal("REJECT", await api.SelectorAsync("MAIN-VPN", token));
            // Explicitly allowing that subscription restores the ordinary selector.
            var restored = await controller.SetMainRecoveryAsync(new() { ProfileIds = [alternate.Profile.Id] }, token);
            Assert.False(restored.MainConfirmed);
            Assert.Equal("COUNTRY_NL", await api.SelectorAsync("MAIN-VPN", token));
            Assert.Null(store.Load().MainPinnedServer);
            // Verify-only monitoring can already publish MAIN-VPN as checking, never verified or restricted.
            Assert.DoesNotContain(controller.GetSnapshot().RouteHealth,
                h => h.Group == "MAIN-VPN" && (h.State == "verified" || h.Restricted));
            Assert.False(controller.GetSnapshot().MainConfirmed);
            await controller.SelectMainCountryAsync("NL", alternate.Nodes.Single().Name, token);
            Assert.Equal(alternate.Nodes.Single().Name, await api.SelectorAsync("MAIN-VPN", token));
        }
        finally
        {
            await deadline.CancelAsync();
            await controller.StopCoreAsync();
            try { await serving; }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        }
    }
}
