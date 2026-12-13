namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private readonly TrafficHistory _history;
    private readonly SemaphoreSlim _historyGate = new(1, 1);
    private string? _trafficWarning;
    private DateTimeOffset _lastCollection;
    private string? _trafficSession;
    private long _trafficCursor;

    private async Task CollectTrafficAsync(CancellationToken ct, bool final = false)
    {
        if (IsPreviewMode || !_supervisor.IsRunning) return;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromMilliseconds(final ? 1800 : 1100));
        try
        {
            await _historyGate.WaitAsync(limit.Token).ConfigureAwait(false);
            try
            {
                if (_supervisor.ApiClient is not { } api ||
                    (!final && DateTimeOffset.UtcNow - _lastCollection < TimeSpan.FromSeconds(1))) return;
                var snapshot = await api.ReadTrafficAsync(limit.Token, _trafficSession, _trafficCursor).ConfigureAwait(false);
                _history.Record(snapshot, DateTime.Today);
                _trafficSession = snapshot.Session;
                _trafficCursor = snapshot.Cursor;
                _lastCollection = DateTimeOffset.UtcNow;
                _trafficWarning = null;
            }
            finally { _historyGate.Release(); }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            _trafficWarning = "Установленное ядро не поддерживает точный учёт трафика.";
        }
        catch
        {
            _trafficWarning = "Сейчас статистика недоступна. Показаны последние сохранённые данные.";
        }
    }

    public async Task<TrafficReport> GetTrafficAsync(bool year, CancellationToken ct = default)
    {
        await CollectTrafficAsync(ct).ConfigureAwait(false);
        var today = DateTime.Today;
        try
        {
            var rows = await Task.Run(() => _history.Read(today, year), ct).ConfigureAwait(false);
            return new(TrafficHistory.Day(today), rows, _trafficWarning);
        }
        catch { throw new InvalidOperationException("Не удалось прочитать локальную статистику."); }
    }

    public async Task ClearTrafficAsync(CancellationToken ct = default)
    {
        await _historyGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_supervisor.ApiClient is { } api)
            {
                try { await api.ResetTrafficAsync(ct).ConfigureAwait(false); }
                catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound) { }
            }
            await Task.Run(_history.Clear, ct).ConfigureAwait(false);
            _lastCollection = default;
            _trafficSession = null;
            _trafficCursor = 0;
        }
        catch { throw new InvalidOperationException("Не удалось сбросить счётчики. Попробуйте ещё раз."); }
        finally { _historyGate.Release(); }
    }

    public async Task<string> StartDnsAsync(CancellationToken ct = default)
    {
        var api = _supervisor.ApiClient ?? throw new InvalidOperationException("Для просмотра DNS запустите ядро.");
        try { return await api.StartDnsWatchAsync(ct).ConfigureAwait(false); }
        catch { throw new InvalidOperationException("Журнал DNS недоступен. Проверьте версию ядра."); }
    }

    public async Task<DnsQuery[]?> GetDnsAsync(Guid watch, long after, CancellationToken ct = default)
    {
        if (_supervisor.ApiClient is not { } api) return null;
        return await api.ReadDnsAsync(watch, Math.Max(0, after), ct).ConfigureAwait(false);
    }

    public async Task StopDnsAsync(Guid watch)
    {
        if (_supervisor.ApiClient is not { } api) return;
        try { await api.EndDnsWatchAsync(watch).ConfigureAwait(false); }
        catch { /* The core drops an abandoned journal after five seconds. */ }
    }
}
