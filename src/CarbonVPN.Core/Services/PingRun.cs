using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

public sealed record PingResult(string Name, int? PingMs);
public sealed record PingProgress(string RunId, int Sequence, string Phase, int Total, int Done, int Answered,
    string[] Active, PingResult[] Results, string? Reason, string[]? Targets = null);

// Workers publish into a local buffer. Only the pump sends messages to the UI.
internal sealed class PingRun(string id, string[] names, Action<PingProgress> publish)
{
    private readonly object _sync = new();
    private readonly CancellationTokenSource _stop = new();
    private readonly List<PingResult> _results = [];
    private readonly HashSet<string> _active = new(StringComparer.Ordinal);
    private readonly TaskCompletionSource _first = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private int _sent, _next, _answered, _sequence;
    private string _phase = "preparing";
    private string? _reason;
    private bool _ended;

    public string Id => id;
    public bool Ended { get { lock (_sync) return _ended; } }
    public Task Completion { get; set; } = Task.CompletedTask;
    public PingProgress Status()
    {
        lock (_sync) return Snapshot(true);
    }

    private PingProgress Snapshot(bool full) => new(id, _sequence, _phase, names.Length, _results.Count,
        _answered, [.. _active], full ? [.. _results] : [.. _results.Skip(_sent)], _reason, full ? names : null);

    private void Flush()
    {
        PingProgress progress;
        lock (_sync)
        {
            _sequence++;
            progress = Snapshot(false);
            _sent = _results.Count;
        }
        publish(progress);
    }

    private readonly Dictionary<string, TaskCompletionSource<int?>> _listeners = new(StringComparer.Ordinal);

    public Task<int?>? Join(string name)
    {
        lock (_sync)
        {
            if (_ended || !names.Contains(name, StringComparer.Ordinal)) return null;
            var result = _results.Find(item => item.Name == name);
            if (result != null) return Task.FromResult(result.PingMs);
            if (!_listeners.TryGetValue(name, out var waiter))
                _listeners[name] = waiter = new(TaskCreationOptions.RunContinuationsAsynchronously);
            return waiter.Task;
        }
    }

    public void Cancel(string reason)
    {
        lock (_sync)
        {
            if (_ended || _reason != null) return;
            _reason = reason;
            _phase = "cancelling";
            _ = _stop.CancelAsync();
        }
    }

    public async Task ExecuteAsync(
        Func<CancellationToken, Task<Func<string, CancellationToken, Task<int?>>>> prepare,
        Action<IReadOnlyList<PingResult>> commit, int timeoutMs = 4500)
    {
        var token = _stop.Token;
        var failed = false;
        try
        {
            var measure = await prepare(token).ConfigureAwait(false);
            token.ThrowIfCancellationRequested();
            async Task Worker()
            {
                while (true)
                {
                    string name;
                    lock (_sync)
                    {
                        if (_next == names.Length || token.IsCancellationRequested) return;
                        name = names[_next++];
                        _active.Add(name);
                    }
                    int? ms = null;
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
                    timeout.CancelAfter(timeoutMs);
                    try { ms = await measure(name, timeout.Token).ConfigureAwait(false); }
                    catch (OperationCanceledException) when (token.IsCancellationRequested) { return; }
                    catch (Exception ex) when (ex is OperationCanceledException or HttpRequestException or IOException) { }
                    lock (_sync)
                    {
                        _active.Remove(name);
                        if (token.IsCancellationRequested) return;
                        if (ms > 0) _answered++;
                        _results.Add(new(name, ms > 0 ? ms : null));
                        if (_listeners.Remove(name, out var waiter)) waiter.TrySetResult(ms);
                        _first.TrySetResult();
                    }
                }
            }

            lock (_sync) if (!token.IsCancellationRequested) _phase = "running";
            var workers = Task.WhenAll(Enumerable.Range(0, Math.Min(names.Length, 10)).Select(_ => Worker()));
            Flush();
            await Task.WhenAny(_first.Task, workers).ConfigureAwait(false);
            while (!workers.IsCompleted)
            {
                bool pending;
                lock (_sync) pending = _sent != _results.Count;
                if (pending) Flush();
                await Task.WhenAny(workers, Task.Delay(100)).ConfigureAwait(false);
            }
            await workers.ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        catch { failed = true; }
        try { commit(_results); }
        catch { failed = true; }
        lock (_sync)
        {
            _active.Clear();
            foreach (var waiter in _listeners.Values) waiter.TrySetResult(null);
            _listeners.Clear();
            _phase = token.IsCancellationRequested ? "cancelled" : failed ? "failed" : "finished";
            if (failed) _reason ??= AppLocalization.T("ping.failedToComplete");
            _ended = true;
        }
        Flush();
        _stop.Dispose();
    }
}
