using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

/// <summary>
/// Manages persistent SQLite traffic history collection/reporting and on-demand core DNS query watch leases.
/// </summary>
internal sealed class TrafficInsightsService : IDisposable
{
    private readonly TrafficHistory _history;
    private readonly Func<bool> _isPreviewMode;
    private readonly Func<bool> _isCoreRunning;
    private readonly Func<MihomoApiClient?> _getApiClient;
    private readonly SemaphoreSlim _historyGate = new(1, 1);

    private string? _trafficWarning;
    private DateTimeOffset _lastCollection;
    private string? _trafficSession;
    private long _trafficCursor;
    private volatile bool _disposed;

    public TrafficInsightsService(
        string baseDataDir,
        Func<bool> isPreviewMode,
        Func<bool> isCoreRunning,
        Func<MihomoApiClient?> getApiClient)
    {
        _history = new TrafficHistory(baseDataDir);
        _isPreviewMode = isPreviewMode;
        _isCoreRunning = isCoreRunning;
        _getApiClient = getApiClient;
    }

    public async Task CollectTrafficAsync(CancellationToken ct, bool final = false)
    {
        if (_disposed || _isPreviewMode() || !_isCoreRunning()) return;
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromMilliseconds(final ? 1800 : 1100));
        try
        {
            await _historyGate.WaitAsync(limit.Token).ConfigureAwait(false);
            try
            {
                if (_disposed || _getApiClient() is not { } api ||
                    (!final && DateTimeOffset.UtcNow - _lastCollection < TimeSpan.FromSeconds(1))) return;
                var snapshot = await api.ReadTrafficAsync(limit.Token, _trafficSession, _trafficCursor).ConfigureAwait(false);
                _history.Record(snapshot, DateTime.Today);
                _trafficSession = snapshot.Session;
                _trafficCursor = snapshot.Cursor;
                _lastCollection = DateTimeOffset.UtcNow;
                _trafficWarning = null;
            }
            finally
            {
                try { _historyGate.Release(); } catch (ObjectDisposedException) { }
            }
        }
        catch (ObjectDisposedException) when (_disposed) { }
        catch (OperationCanceledException) when (ct.IsCancellationRequested || _disposed) { }
        catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            _trafficWarning = AppLocalization.T("insights.coreNoTrafficSupport");
        }
        catch
        {
            _trafficWarning = AppLocalization.T("insights.trafficUnavailableCached");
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
        catch { throw new InvalidOperationException(AppLocalization.T("insights.readLocalFailed")); }
    }

    public async Task ClearTrafficAsync(CancellationToken ct = default)
    {
        await _historyGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_getApiClient() is { } api)
            {
                try { await api.ResetTrafficAsync(ct).ConfigureAwait(false); }
                catch (HttpRequestException ex) when (ex.StatusCode == System.Net.HttpStatusCode.NotFound) { }
            }
            await Task.Run(_history.Clear, ct).ConfigureAwait(false);
            _lastCollection = default;
            _trafficSession = null;
            _trafficCursor = 0;
        }
        catch { throw new InvalidOperationException(AppLocalization.T("insights.resetFailed")); }
        finally { _historyGate.Release(); }
    }

    public async Task<string> StartDnsAsync(CancellationToken ct = default)
    {
        var api = _getApiClient() ?? throw new InvalidOperationException(AppLocalization.T("insights.dnsStartCoreFirst"));
        try { return await api.StartDnsWatchAsync(ct).ConfigureAwait(false); }
        catch { throw new InvalidOperationException(AppLocalization.T("insights.dnsUnavailable")); }
    }

    public async Task<DnsQuery[]?> GetDnsAsync(Guid watch, long after, CancellationToken ct = default)
    {
        if (_getApiClient() is not { } api) return null;
        return await api.ReadDnsAsync(watch, Math.Max(0, after), ct).ConfigureAwait(false);
    }

    public async Task StopDnsAsync(Guid watch)
    {
        if (_disposed || _getApiClient() is not { } api) return;
        try { await api.EndDnsWatchAsync(watch).ConfigureAwait(false); }
        catch { /* The core drops an abandoned journal after five seconds. */ }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _historyGate.Dispose();
    }
}
