using System.Net;
using System.Net.Sockets;

// Test fixture only. Hold one loopback CONNECT open while the parent checks /connections.
using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
using var client = new TcpClient();
await client.ConnectAsync(IPAddress.Loopback, int.Parse(args.Single()), timeout.Token);
using var stream = client.GetStream();
await stream.WriteAsync("CONNECT path-check.invalid:443 HTTP/1.1\r\nHost: path-check.invalid:443\r\n\r\n"u8.ToArray(), timeout.Token);
using var reader = new StreamReader(stream);
if (await reader.ReadLineAsync(timeout.Token) is not { } status || !status.Contains("200")) return 1;
while (await reader.ReadLineAsync(timeout.Token) is { Length: > 0 }) { }
await stream.WriteAsync("PING\n"u8.ToArray(), timeout.Token);
if (await reader.ReadLineAsync(timeout.Token) != "PING") return 2;
Console.WriteLine("ready");
await Console.In.ReadLineAsync(timeout.Token);
return 0;
