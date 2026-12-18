using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed record ExitResult(bool Https, bool Udp);

/// <summary>One outbound, no TUN and no DIRECT fallback. The mixed socket and API
/// bind to local ephemeral ports. This cannot change the active VPN's selector.</summary>
internal static class IsolatedExit
{
    internal static async Task<T> RunAsync<T>(ServerNode node, AppConfig settings, string core, string work,
        Func<int, CancellationToken, Task<T>> check, CancellationToken ct)
    {
        if (UserChains.RequiresHop(node)) throw new InvalidDataException();
        int api = CoreSessionService.GetFreeLoopbackPort();
        int port = CoreSessionService.ResolveMixedPort(api);
        string secret = CoreSessionService.GenerateEphemeralApiSecret();
        var outbound = AntiDpiSettings.BuildProxiesForMihomo(settings, [node]).Single();
        outbound["name"] = "CHECK-EXIT";
        string doc = JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["mixed-port"] = port, ["bind-address"] = "127.0.0.1", ["allow-lan"] = false,
            ["external-controller"] = $"127.0.0.1:{api}", ["secret"] = secret,
            ["mode"] = "rule", ["tun"] = new { enable = false }, ["ipv6"] = settings.Ipv6Enabled,
            ["log-level"] = "silent", ["proxies"] = new[] { outbound },
            ["rules"] = new[] { "MATCH,CHECK-EXIT", "MATCH,REJECT" }
        });
        string directory = Path.Combine(work, "test-exit-" + Guid.NewGuid().ToString("N"));
        using var supervisor = new MihomoProcessSupervisor();
        try
        {
            await supervisor.StartAsync(doc, directory, core, api, secret, ct).ConfigureAwait(false);
            if (supervisor.ApiClient == null) throw new InvalidOperationException();
            return await check(port, ct).ConfigureAwait(false);
        }
        finally
        {
            await supervisor.StopAsync().ConfigureAwait(false);
            try { if (Directory.Exists(directory)) Directory.Delete(directory, recursive: true); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
    }

    internal static async Task<ExitResult> CheckAsync(ServerNode node, AppConfig settings, string core, string work,
        CancellationToken ct)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(18));
        try
        {
            return await RunAsync(node, settings, core, work, async (port, token) =>
            {
                var udp = CheckDatagramAsync(port, token);
                var https = await NodeCompatibilityService.ExecuteMixedConnectExitCheckAsync(port,
                    "https://cp.cloudflare.com/generate_204", 5000, token).ConfigureAwait(false);
                if (!https.Ok)
                    https = await NodeCompatibilityService.ExecuteMixedConnectExitCheckAsync(port,
                        "https://www.gstatic.com/generate_204", 4000, token).ConfigureAwait(false);
                return new ExitResult(https.Ok, await udp.ConfigureAwait(false));
            }, limit.Token).ConfigureAwait(false);
        }
        catch (Exception ex) when (!ct.IsCancellationRequested && ex is not OutOfMemoryException)
        { return new(false, false); }
    }

    internal static async Task<bool> CheckDatagramAsync(int mixedPort, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            // Validate transaction, question, success and actual answers from a
            // DNS server beyond the proxy. The tunnel's transport alone proves nothing about UDP.
            byte[] query = Convert.FromHexString("000001000001000000000000076578616D706C6503636F6D0000010001");
            RandomNumberGenerator.Fill(query.AsSpan(0, 2));
            using var relay = await SocksDatagrams.OpenAsync(mixedPort, timeout.Token).ConfigureAwait(false);
            var answer = await relay.ExchangeAsync(new(IPAddress.Parse("1.1.1.1"), 53), query, timeout.Token)
                .ConfigureAwait(false);
            return IsDnsAnswer(query, answer);
        }
        catch (Exception ex) when (ex is OperationCanceledException or SocketException or IOException or InvalidDataException)
        { return false; }
    }

    internal static bool IsDnsAnswer(ReadOnlySpan<byte> query, ReadOnlySpan<byte> answer)
    {
        if (query.Length < 17 || answer.Length <= query.Length ||
            !answer[..2].SequenceEqual(query[..2]) || (answer[2] & 0xFA) != 0x80 || (answer[3] & 15) != 0 ||
            BinaryPrimitives.ReadUInt16BigEndian(answer[4..]) != 1 ||
            !answer[12..query.Length].SequenceEqual(query[12..])) return false;

        // This probe asks for the IPv4 records of a single, fixed zone apex.
        // Accept an echoed owner or its DNS compression pointer. A positive
        // answer count alone does not prove that the records actually arrived.
        int count = BinaryPrimitives.ReadUInt16BigEndian(answer[6..]);
        var records = answer[query.Length..];
        var owner = query[12..^4];
        if (count == 0 || count > records.Length / 16) return false;
        for (int i = 0; i < count; ++i)
        {
            if (records.Length >= 2 && BinaryPrimitives.ReadUInt16BigEndian(records) == 0xC00C)
                records = records[2..];
            else if (records.StartsWith(owner)) records = records[owner.Length..];
            else return false;

            if (records.Length < 14 || BinaryPrimitives.ReadUInt32BigEndian(records) != 0x00010001 ||
                BinaryPrimitives.ReadUInt16BigEndian(records[8..]) != 4) return false;
            records = records[14..];
        }
        return true;
    }
}

internal sealed class SocksDatagrams : IDisposable
{
    private readonly TcpClient _control = new(AddressFamily.InterNetwork);
    private readonly UdpClient _udp = new(new IPEndPoint(IPAddress.Loopback, 0));
    private SocksDatagrams() { }

    internal static async Task<SocksDatagrams> OpenAsync(int mixedPort, CancellationToken ct)
    {
        var client = new SocksDatagrams();
        try
        {
            await client._control.ConnectAsync(IPAddress.Loopback, mixedPort, ct).ConfigureAwait(false);
            var stream = client._control.GetStream();
            byte[] reply = new byte[10];
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, ct).ConfigureAwait(false);
            await stream.ReadExactlyAsync(reply.AsMemory(0, 2), ct).ConfigureAwait(false);
            if (reply[0] != 5 || reply[1] != 0) throw new InvalidDataException();
            await stream.WriteAsync(new byte[] { 5, 3, 0, 1, 0, 0, 0, 0, 0, 0 }, ct).ConfigureAwait(false);
            await stream.ReadExactlyAsync(reply, ct).ConfigureAwait(false);
            if (!reply.AsSpan(0, 4).SequenceEqual(new byte[] { 5, 0, 0, 1 })) throw new InvalidDataException();
            var relay = new IPAddress(reply.AsSpan(4, 4));
            if (!relay.Equals(IPAddress.Any) && !relay.Equals(IPAddress.Loopback)) throw new InvalidDataException();
            int port = BinaryPrimitives.ReadUInt16BigEndian(reply.AsSpan(8));
            // The diagnostic core owns the same fixed TCP/UDP mixed port.
            if (port != mixedPort) throw new InvalidDataException();
            client._udp.Connect(IPAddress.Loopback, port);
            return client;
        }
        catch { client.Dispose(); throw; }
    }

    internal async Task<byte[]> ExchangeAsync(IPEndPoint endpoint, ReadOnlyMemory<byte> data, CancellationToken ct)
    {
        if (endpoint.AddressFamily != AddressFamily.InterNetwork || data.Length is 0 or > 1400)
            throw new ArgumentOutOfRangeException();
        byte[] frame = new byte[data.Length + 10];
        frame[3] = 1;
        endpoint.Address.TryWriteBytes(frame.AsSpan(4, 4), out _);
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(8, 2), (ushort)endpoint.Port);
        data.CopyTo(frame.AsMemory(10));
        await _udp.SendAsync(frame, ct).ConfigureAwait(false);
        var packet = (await _udp.ReceiveAsync(ct).ConfigureAwait(false)).Buffer;
        if (packet.Length <= 10 || !packet.AsSpan(0, 10).SequenceEqual(frame.AsSpan(0, 10)))
            throw new InvalidDataException();
        return packet[10..];
    }

    public void Dispose()
    {
        _control.Dispose();
        _udp.Dispose();
    }
}
