using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private volatile PingRun? _pingRun;
    private readonly SemaphoreSlim _manualSlots = new(10, 10);
    public event Action<PingProgress>? PingUpdated;
    public PingProgress? GetPingRunStatus() => _pingRun?.Status();

    public async Task<string> StartPingRunAsync(string runId, string[] names)
        => (await BeginPingAsync(runId, names, default).ConfigureAwait(false)).Id;

    public void CancelPingRun(string runId)
    {
        if (_pingRun is { } run && run.Id == runId) run.Cancel("Проверка отменена");
    }

    private Task EndPingAsync(string reason)
    {
        var run = _pingRun;
        run?.Cancel(reason);
        return run?.Completion ?? Task.CompletedTask;
    }

    private async Task<PingRun> BeginPingAsync(string id, string[] names, CancellationToken ct)
    {
        if (!await _opLock.WaitAsync(0, ct).ConfigureAwait(false))
            throw new InvalidOperationException("Дождитесь завершения смены сети или настроек");
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_pingRun is { Ended: false }) throw new InvalidOperationException("Проверка уже запущена");
            if (IsPreviewMode || IsSelfTestMode) throw new InvalidOperationException("Замеры отключены в режиме просмотра");
            var catalog = _nodes;
            var byName = catalog.ToDictionary(n => n.Name, StringComparer.Ordinal);
            var targets = names.Distinct(StringComparer.Ordinal).Where(byName.ContainsKey).ToArray();
            if (targets.Length == 0) throw new InvalidOperationException("Список серверов изменился");
            var run = new PingRun(id, targets, value => PingUpdated?.Invoke(value));
            _pingRun = run;
            Interlocked.Increment(ref _manualPingInFlight);
            Interlocked.Increment(ref _manualPingVersion);
            run.Completion = Task.Run(async () =>
            {
                try
                {
                    await run.ExecuteAsync(async token =>
                    {
                        token.ThrowIfCancellationRequested();
                        var api = _supervisor.IsRunning && _supervisor.ApiClient is { } live
                            ? live : await EnsureProbeApiAsync(token).ConfigureAwait(false);
                        token.ThrowIfCancellationRequested();
                        string? bind = api == null ? await GetBestPhysicalIpv4Async(token).ConfigureAwait(false) : null;
                        return async (name, request) =>
                        {
                            await _manualSlots.WaitAsync(request).ConfigureAwait(false);
                            try
                            {
                                var node = byName[name];
                                return api != null
                                    ? await api.MeasureServerDelayAsync(name, request).ConfigureAwait(false)
                                    : await MeasureTcpPingAsync(node.Server, node.Port, bind, 2500, request).ConfigureAwait(false);
                            }
                            finally { _manualSlots.Release(); }
                        };
                    }, results =>
                    {
                        if (_disposed || catalog != _nodes || results.Count == 0) return;
                        foreach (var result in results) byName[result.Name].PingMs = result.PingMs;
                        _countries = NodeCatalog.BuildCountries(catalog);
                        SyncTunnelStatusMetadata(_lastSelectors);
                        EmitState();
                    }, timeoutMs: 6200).ConfigureAwait(false);
                }
                finally
                {
                    if (!_disposed && !_supervisor.IsRunning && _probeSupervisor.IsRunning) ResetProbeIdleTimer();
                    Interlocked.Decrement(ref _manualPingInFlight);
                }
            });
            return run;
        }
        finally { _opLock.Release(); }
    }
}
