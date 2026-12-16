using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CarbonVPN.Tests;

internal sealed class LocalHttpServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _loop;

    public int Port { get; }
    public string Origin { get; }

    public LocalHttpServer(
        Func<string, Dictionary<string, string>, (int Status, string Reason, Dictionary<string, string> Headers, byte[] Body)> handler,
        IPAddress? bindAddress = null)
    {
        var address = bindAddress ?? IPAddress.Loopback;
        _listener = new TcpListener(address, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        Origin = new UriBuilder("http", address.ToString(), Port).Uri.GetLeftPart(UriPartial.Authority);
        _loop = Task.Run(async () =>
        {
            while (!_stop.IsCancellationRequested)
            {
                try
                {
                    using TcpClient client = await _listener.AcceptTcpClientAsync(_stop.Token);
                    using NetworkStream stream = client.GetStream();
                    using StreamReader reader = new(stream, Encoding.ASCII, leaveOpen: true);
                    string? reqLine = await reader.ReadLineAsync(_stop.Token);
                    if (string.IsNullOrEmpty(reqLine)) continue;
                    string path = reqLine.Split(' ').ElementAtOrDefault(1) ?? "/";
                    Dictionary<string, string> reqHeaders = new(StringComparer.OrdinalIgnoreCase);
                    while (await reader.ReadLineAsync(_stop.Token) is { Length: > 0 } line)
                    {
                        int colon = line.IndexOf(':');
                        if (colon > 0)
                        {
                            reqHeaders[line[..colon].Trim()] = line[(colon + 1)..].Trim();
                        }
                    }

                    var (status, reason, headers, body) = handler(path, reqHeaders);
                    StringBuilder sb = new();
                    sb.Append($"HTTP/1.1 {status} {reason}\r\n");
                    bool hasLength = false;
                    foreach (var kv in headers)
                    {
                        if (kv.Key.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)) hasLength = true;
                        sb.Append($"{kv.Key}: {kv.Value}\r\n");
                    }
                    if (!hasLength)
                    {
                        sb.Append($"Content-Length: {body.Length}\r\n");
                    }
                    sb.Append("Connection: close\r\n\r\n");
                    try
                    {
                        await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), _stop.Token);
                        if (body.Length > 0) await stream.WriteAsync(body, _stop.Token);
                    }
                    catch (IOException ex) when (ex.InnerException is SocketException)
                    {
                        // Redirect and size-limit tests may close the socket before reading the body.
                    }
                }
                catch (OperationCanceledException ex) when (ex.CancellationToken == _stop.Token && _stop.IsCancellationRequested)
                {
                    return;
                }
            }
        });
    }

    public void Dispose()
    {
        _stop.Cancel();
        try
        {
            _loop.WaitAsync(TimeSpan.FromSeconds(2)).GetAwaiter().GetResult();
        }
        finally
        {
            _listener.Stop();
            _stop.Dispose();
        }
    }
}
