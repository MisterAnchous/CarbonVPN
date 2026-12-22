using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class WireGuardLoopbackTests
{
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task IsolatedWireGuardProfileCarriesRealUdp(bool viaFirstHop, bool busyPort)
    {
        string root = Directory.CreateTempSubdirectory("CarbonVPN-WG-").FullName;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ct = timeout.Token;
        using var peer = Process.Start(new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory, "wg-peer.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardInput = true, RedirectStandardOutput = true,
            Environment = { ["CVPN_LOOPBACK_TEST"] = "1" }
        })!;
        try
        {
            var profile = new StringBuilder();
            while (await peer.StandardOutput.ReadLineAsync(ct) is { Length: > 0 } line)
                profile.AppendLine(line);

            using var occupied = new TcpListener(IPAddress.Loopback, 0);
            if (busyPort) occupied.Start();
            int requested = busyPort ? ((IPEndPoint)occupied.LocalEndpoint).Port : CoreSessionService.GetFreeLoopbackPort(true);
            new ConfigStore(root).Save(new AppConfig
            {
                AutoPingEnabled = false, MixedPort = requested,
                ApiPort = CoreSessionService.GetFreeLoopbackPort(true),
                ProbePort = CoreSessionService.GetFreeLoopbackPort(true)
            });
            using var app = new VpnController(root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var state = await app.ManageSubscriptionAsync(new("add", Source: profile.ToString()), ct);
            var node = Assert.Single(state.Servers);
            using var first = new TcpListener(IPAddress.Parse("127.0.0.3"), 0);
            string selected = node.Id;
            if (viaFirstHop)
            {
                first.Start();
                int port = ((IPEndPoint)first.LocalEndpoint).Port;
                state = await app.ManageSubscriptionAsync(new("add", Source:
                    $"proxies:\n - {{name: relay, type: socks5, server: 127.0.0.3, port: {port}, udp: true}}"), ct);
                var entry = state.Servers.Single(n => n.Name == "relay");
                state = await app.ChangeChainAsync(null, entry.Id, node.Id, ct);
                selected = Assert.Single(state.UserChains).Id;
            }
            await app.SelectMainCountryAsync(node.CountryCode, selected, ct);
            var started = await app.StartCoreAsync(bypassForeignCheck: true, ct: ct);
            Assert.True(started.CoreRunning);
            int mixed = started.MixedPort;
            if (busyPort) Assert.NotEqual(requested, mixed);

            using var ctrl = new TcpClient();
            await ctrl.ConnectAsync(IPAddress.Loopback, mixed, ct);
            if (busyPort) Assert.False(occupied.Pending());
            var stream = ctrl.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct);
            var reply = new byte[10];
            await stream.ReadExactlyAsync(reply.AsMemory(0, 2), ct);
            Assert.Equal(0, reply[1]);
            await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 127, 0, 0, 1, 0, 0 }, ct);
            await stream.ReadExactlyAsync(reply, ct);
            Assert.Equal(0, reply[1]);

            using var socket = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            socket.Connect(IPAddress.Loopback, mixed);
            byte[] data = [0, 0, 0, 1, 192, 0, 2, 10, 0, 80, .. "Stage15-WG"u8];
            await socket.SendAsync(data, ct);
            var echo = socket.ReceiveAsync(ct).AsTask();
            if (viaFirstHop)
            {
                var target = Assert.Single(SubscriptionPipeline.Default.Parse(profile.ToString()).Nodes);
                await ForwardHandshakeAndEcho(first, target.Port, echo, ct);
            }
            Assert.Equal(data, (await echo).Buffer);
            await app.StopCoreAsync();
        }
        finally
        {
            peer.StandardInput.Close();
            if (!peer.WaitForExit(3000)) peer.Kill();
            Directory.Delete(root, true);
        }
    }

    private static async Task ForwardHandshakeAndEcho(TcpListener first, int port, Task echo, CancellationToken ct)
    {
        // A TCP allocation does not reserve the corresponding UDP port on Windows.
        // UDP ASSOCIATE advertises the relay's independently allocated endpoint.
        using var relay = new UdpClient(new IPEndPoint(((IPEndPoint)first.LocalEndpoint).Address, 0));
        using var upstream = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        upstream.Connect(IPAddress.Parse("127.0.0.2"), port);
        while (true)
        {
            using var session = await first.AcceptTcpClientAsync(ct);
            var stream = session.GetStream();
            var buf = new byte[10];
            await stream.ReadExactlyAsync(buf.AsMemory(0, 3), ct);
            await stream.WriteAsync(new byte[] { 5, 0 }, ct);
            await stream.ReadExactlyAsync(buf, ct);
            if (buf[1] != 3) continue; // Ignore independent TCP health checks.
            int localPort = ((IPEndPoint)relay.Client.LocalEndPoint!).Port;
            await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 3, (byte)(localPort >> 8), (byte)localPort }, ct);
            byte[] header = [0, 0, 0, 1, 127, 0, 0, 2, (byte)(port >> 8), (byte)port];
            var incoming = relay.ReceiveAsync(ct).AsTask();
            var outgoing = upstream.ReceiveAsync(ct).AsTask();
            IPEndPoint? client = null;
            int replies = 0;
            while (!echo.IsCompleted)
            {
                Task ready = await Task.WhenAny(incoming, outgoing, echo);
                if (ready == echo) break;
                if (ready == incoming)
                {
                    var packet = await incoming;
                    Assert.Equal(header, packet.Buffer[..10]);
                    client = packet.RemoteEndPoint;
                    await upstream.SendAsync(packet.Buffer.AsMemory(10), ct);
                    incoming = relay.ReceiveAsync(ct).AsTask();
                }
                else
                {
                    var result = await outgoing;
                    byte[] reply = [.. header, .. result.Buffer];
                    await relay.SendAsync(reply, client!, ct);
                    replies++;
                    outgoing = upstream.ReceiveAsync(ct).AsTask();
                }
            }
            Assert.True(replies >= 2);
            return;
        }
    }
}
