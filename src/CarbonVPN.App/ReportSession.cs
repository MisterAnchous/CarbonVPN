using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Threading.Channels;
using CarbonVPN.Core.Models;

namespace CarbonVPN.App;

internal sealed class ReportSession
{
    private readonly CancellationTokenSource _stop = new();
    private readonly Channel<ReportEvent> _queue = Channel.CreateBounded<ReportEvent>(
        new BoundedChannelOptions(128) { SingleReader = true, FullMode = BoundedChannelFullMode.DropOldest });
    private readonly ReportStore _store;
    private readonly string _client;
    private readonly Func<AppStateSnapshot> _snapshot;
    private readonly Func<int?> _proxy;
    private readonly Func<Uri, int, CancellationToken, Task<bool>> _verifyRoute;
    private readonly Func<int, HttpMessageHandler> _handler;
    private readonly Task _writer;
    private readonly Task _sender;
    private readonly object _disk = new();
    private readonly SemaphoreSlim _wake = new(0, 1);

    internal ReportSession(ReportStore store, string client, Func<AppStateSnapshot> snapshot,
        Func<int?> proxy, Func<Uri, int, CancellationToken, Task<bool>> verifyRoute,
        Func<int, HttpMessageHandler>? handler = null)
    {
        _store = store;
        _client = client;
        _snapshot = snapshot;
        _proxy = proxy;
        _verifyRoute = verifyRoute;
        _handler = handler ?? (port => new SocketsHttpHandler
        {
            Proxy = new WebProxy(IPAddress.Loopback.ToString(), port),
            UseCookies = false, AllowAutoRedirect = false,
            ActivityHeadersPropagator = null, ConnectTimeout = TimeSpan.FromSeconds(6)
        });
        _writer = Task.Run(WriteAsync);
        _sender = Task.Run(SendAsync);
    }

    internal void Record(ReportEvent item) => _queue.Writer.TryWrite(item);

    internal void Wake()
    {
        try { _wake.Release(); }
        catch (Exception ex) when (ex is SemaphoreFullException or ObjectDisposedException) { }
    }

    internal async Task StopAsync()
    {
        _queue.Writer.TryComplete();
        await _stop.CancelAsync().ConfigureAwait(false);
        await Task.WhenAll(_writer, _sender).ConfigureAwait(false);
        _wake.Dispose();
        _stop.Dispose();
    }

    private async Task WriteAsync()
    {
        Guid session = Guid.NewGuid();
        int seq = 0;
        while (await _queue.Reader.WaitToReadAsync().ConfigureAwait(false))
        {
            try
            {
                if (_store.ReadChoice() != _client) return;
                var state = _snapshot();
                for (int i = 0; i < 32 && _queue.Reader.TryRead(out var item); i++)
                {
                    var projection = item.Project(state, session, ++seq);
                    lock (_disk) _store.Append(_client, projection);
                }
                lock (_disk) _store.Pending();
            }
            catch (Exception)
            {
                // Out of space or shutting down. Never recurse into reporting.
                if (_stop.IsCancellationRequested) return;
                await Task.Delay(1000).ConfigureAwait(false);
            }
        }
    }

    private async Task SendAsync()
    {
        CancellationToken ct = _stop.Token;
        int failures = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                bool connected = _proxy() is > 0;
                int delay = !connected ? 60 : failures == 0 ? 15 : Math.Min(1800, 15 << failures);
                await _wake.WaitAsync(TimeSpan.FromSeconds(delay + Random.Shared.Next(5)), ct).ConfigureAwait(false);
                for (int i = 0; i < 8 && _proxy() is int port && !ct.IsCancellationRequested; i++)
                {
                    if (port is < 1 or > 65535) break;
                    if (!await SendBatchAsync(port, ct).ConfigureAwait(false)) break;
                    failures = 0;
                    await Task.Delay(4000, ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception) { failures = Math.Min(7, failures + 1); }
        }
    }

    internal async Task<bool> SendBatchAsync(int port, CancellationToken ct)
    {
        bool Authorized() => !ct.IsCancellationRequested && !_stop.IsCancellationRequested &&
            _proxy() == port && _store.ReadChoice() == _client;
        if (!Authorized()) return false;
        List<(string Path, System.Text.Json.JsonElement Event)> rows;
        lock (_disk) rows = _store.Batch(_client);
        if (rows.Count == 0) return false;

        var destination = new Uri(ReportStore.Endpoint);
        using var verify = CancellationTokenSource.CreateLinkedTokenSource(ct);
        verify.CancelAfter(TimeSpan.FromSeconds(8));
        if (!await _verifyRoute(destination, port, verify.Token).ConfigureAwait(false) || !Authorized()) return false;
        using var http = new HttpClient(_handler(port)) { Timeout = TimeSpan.FromSeconds(12) };
        string batch = Guid.NewGuid().ToString("N");
        using var request = new HttpRequestMessage(HttpMethod.Post, destination)
        {
            Content = JsonContent.Create(new { client = _client, batch, events = rows.Select(r => r.Event) })
        };
        if (!Authorized()) return false;
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.NoContent ||
            !response.Headers.TryGetValues("x-carbon-batch", out var ack) || !ack.SequenceEqual([batch]))
            throw new HttpRequestException();
        lock (_disk)
        {
            // The server might already have received the POST when consent
            // changed. A late acknowledgement cannot commit this session.
            if (!Authorized()) return false;
            foreach (var row in rows) File.Delete(row.Path);
        }
        return true;
    }
}
