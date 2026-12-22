using System.Net;
using System.Net.Sockets;

// Test fixture only. The destination is a label for the local SOCKS echo server.
bool checkApi = args is [_, "--check-api"];
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
using var client = new TcpClient();
await client.ConnectAsync(IPAddress.Loopback, int.Parse(checkApi ? args[0] : args.Single()), timeout.Token);
using var stream = client.GetStream();
await stream.WriteAsync(checkApi
    ? "CONNECT www.googleapis.com:443 HTTP/1.1\r\nHost: www.googleapis.com:443\r\n\r\n"u8.ToArray()
    : "CONNECT path-check.invalid:443 HTTP/1.1\r\nHost: path-check.invalid:443\r\n\r\n"u8.ToArray(), timeout.Token);
using var reader = new StreamReader(stream);
if (await reader.ReadLineAsync(timeout.Token) is not { } status || !status.Contains("200")) return 1;
while (await reader.ReadLineAsync(timeout.Token) is { Length: > 0 }) { }
if (checkApi)
{
    await stream.WriteAsync("PING"u8.ToArray(), timeout.Token);
    byte[] tag = new byte[6];
    await stream.ReadExactlyAsync(tag, timeout.Token);
    Console.WriteLine(System.Text.Encoding.ASCII.GetString(tag));
    return 0;
}
await stream.WriteAsync("PING\n"u8.ToArray(), timeout.Token);
if (await reader.ReadLineAsync(timeout.Token) != "PING") return 2;
Console.WriteLine("ready");
await Console.In.ReadLineAsync(timeout.Token);
return 0;
