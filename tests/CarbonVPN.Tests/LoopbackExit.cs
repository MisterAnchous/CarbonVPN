using System.Net;
using System.Net.Sockets;
using System.Text;
using Xunit;

namespace CarbonVPN.Tests;

// Terminates all SOCKS requests locally. It never dials the requested host.
internal static class LoopbackExit
{
    internal static async Task<TcpClient> OpenHttpConnectTunnelAsync(int proxyPort, string host, int port)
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

    internal static async Task<string> TaggedEchoAsync(TcpClient client)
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

    internal static async Task AssertClientClosedAsync(TcpClient client)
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

    // Keep the same local UDP source port. A fresh client per sample would
    // miss old associations that still send to a withdrawn destination.
    internal sealed class TaggedUdp : IDisposable
    {
        private readonly TcpClient _control = new();
        private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
        private int _sequence;

        public async Task OpenAsync(int mixedPort, CancellationToken ct)
        {
            await _control.ConnectAsync(IPAddress.Loopback, mixedPort, ct);
            var stream = _control.GetStream();
            byte[] buf = new byte[10];
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct);
            await stream.ReadExactlyAsync(buf.AsMemory(0, 2), ct);
            Assert.Equal(0, buf[1]);
            await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, ct);
            await stream.ReadExactlyAsync(buf, ct);
            Assert.True(buf[1] == 0 && buf[3] == 1);
            _udp.Connect(IPAddress.Loopback, (buf[8] << 8) | buf[9]);
        }

        public Task<string> EchoAsync(byte destination, CancellationToken ct) =>
            EchoAsync(new IPAddress(new byte[] { 192, 0, 2, destination }), ct);

        public async Task<string> EchoAsync(IPAddress destination, CancellationToken ct)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(3));
            string payload = $"PING-{++_sequence}";
            byte atyp = destination.AddressFamily == AddressFamily.InterNetworkV6 ? (byte)4 : (byte)1;
            byte[] header = [0, 0, 0, atyp, .. destination.GetAddressBytes(), 0x1f, 0x90];
            byte[] packet = [.. header, .. Encoding.ASCII.GetBytes(payload)];
            await _udp.SendAsync(packet, timeout.Token);
            var reply = await _udp.ReceiveAsync(timeout.Token);
            Assert.True(reply.Buffer.AsSpan().StartsWith(header));
            string text = Encoding.ASCII.GetString(reply.Buffer.AsSpan(header.Length));
            Assert.EndsWith(":" + payload, text);
            return text.Split(':')[0];
        }

        public void Dispose()
        {
            _udp.Dispose();
            _control.Dispose();
        }
    }

    internal sealed class TaggedFakeSocks5Proxy(string tag) : IDisposable
    {
        public volatile bool Fail;
        public volatile bool Silent;
        public volatile bool AbortRequest;
        private int _accepted, _httpBytes, _datagrams;
        public int Datagrams => Volatile.Read(ref _datagrams);
        public int Accepted => Volatile.Read(ref _accepted);
        public int HttpBytes => Volatile.Read(ref _httpBytes);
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
                    Interlocked.Increment(ref _accepted);
                    _ = Task.Run(() => HandleClientAsync(client));
                }
                catch
                {
                    break;
                }
            }
        }

        private async Task ServeDatagramsAsync(NetworkStream control, CancellationToken ct)
        {
            using var udp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
            int port = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            await control.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 1, (byte)(port >> 8), (byte)port }, ct);
            using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            var receive = RelayAsync();
            try
            {
                if (await control.ReadAsync(new byte[1], ct) != 0)
                    throw new InvalidDataException("Unexpected data on UDP control stream.");
            }
            finally
            {
                stop.Cancel();
                try { await receive; }
                catch (OperationCanceledException) when (stop.IsCancellationRequested) { }
            }

            async Task RelayAsync()
            {
                byte[] prefix = Encoding.ASCII.GetBytes(tag + ":");
                while (!stop.IsCancellationRequested)
                {
                    var packet = await udp.ReceiveAsync(stop.Token);
                    if (Silent || packet.Buffer.Length < 10 || packet.Buffer[3] is not (1 or 4)) continue;
                    int header = packet.Buffer[3] == 4 ? 22 : 10;
                    if (packet.Buffer.Length < header) continue;
                    Interlocked.Increment(ref _datagrams);
                    byte[] reply = [.. packet.Buffer.AsSpan(0, header), .. prefix, .. packet.Buffer.AsSpan(header)];
                    await udp.SendAsync(reply, packet.RemoteEndPoint, stop.Token);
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
                    if (buf[0] != 5 || buf[1] is not (1 or 3) || buf[2] != 0) return;
                    bool udp = buf[1] == 3;
                    int size = buf[3] switch { 1 => 4, 4 => 16, 3 => 0, _ => -1 };
                    if (size < 0) return;
                    if (size == 0)
                    {
                        await s.ReadExactlyAsync(buf.AsMemory(0, 1), _cts.Token);
                        size = buf[0];
                    }
                    await s.ReadExactlyAsync(buf.AsMemory(0, size + 2), _cts.Token);
                    if (udp)
                    {
                        await ServeDatagramsAsync(s, _cts.Token);
                        return;
                    }
                    await s.WriteAsync(new byte[] { 5, 0, 0, 1, 0, 0, 0, 0, 0, 0 }, _cts.Token);

                    byte[] prefix = Encoding.ASCII.GetBytes(tag + ":");
                    while (!_cts.IsCancellationRequested)
                    {
                        const int read = 4;
                        await s.ReadExactlyAsync(buf.AsMemory(0, read), _cts.Token);
                        if (AbortRequest) return;
                        if (Silent) continue;
                        if (buf.AsSpan(0, 4).SequenceEqual("HEAD"u8))
                        {
                            using var request = new StreamReader(s, Encoding.ASCII, leaveOpen: true);
                            int bytes = read + 2;
                            while (await request.ReadLineAsync(_cts.Token) is { Length: > 0 } line)
                                bytes += line.Length + 2;
                            await Task.Delay(15, _cts.Token);
                            byte[] response = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"u8.ToArray();
                            Interlocked.Add(ref _httpBytes, bytes + response.Length);
                            await s.WriteAsync(response, _cts.Token);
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
