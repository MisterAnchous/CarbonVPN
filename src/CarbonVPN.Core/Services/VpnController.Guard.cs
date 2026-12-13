using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private volatile string _guardState = "off";
    private CancellationTokenSource? _guardCts;
    private Task? _guardTask;

    private void ReadGuardState()
    {
        if (IsPreviewMode || IsSelfTestMode) return;
        _config.GuardEnabled = GuardClient.Installed();
        _guardState = _config.GuardEnabled ? "locked" : "off";
    }

    public async Task<AppStateSnapshot> SetGuardAsync(bool enabled, CancellationToken ct = default)
    {
        if (IsPreviewMode || IsSelfTestMode)
            throw new InvalidOperationException("Системная защита недоступна в тестовом режиме.");
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_config.GuardEnabled == enabled) return GetSnapshot();
            if (enabled && (_nodes.Count == 0 || !_profiles.Any(e => e.Profile.Enabled && e.Nodes.Count > 0)))
                throw new InvalidOperationException("Перед включением защиты добавьте подписку с доступными серверами.");
            if (enabled && _supervisor.ApiClient is { } api &&
                !(await api.GetVersionAsync(ct).ConfigureAwait(false) ?? "").Contains("-carbon.", StringComparison.Ordinal))
                throw new InvalidOperationException("Для защиты обновите ядро CarbonVPN.");

            // Cancellation of the UAC prompt leaves the current lease intact.
            try { await GuardClient.ConfigureAsync(enabled).ConfigureAwait(false); }
            catch
            {
                if (GuardClient.Installed() != _config.GuardEnabled) { ReadGuardState(); EmitState(); }
                throw;
            }
            await StopGuardAsync(revoke: false).ConfigureAwait(false);
            _config.GuardEnabled = enabled;
            _guardState = enabled ? "locked" : "off";
            try
            {
                if (_supervisor.IsRunning)
                    await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                if (enabled) _guardState = "error";
                EmitState();
                throw new InvalidOperationException(enabled
                    ? "Защита включена, но обновить DNS не удалось. Выключите защиту или перезапустите VPN."
                    : "Защита выключена. При следующем подключении будут восстановлены обычные параметры DNS.");
            }
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private void StartGuard()
    {
        if (!_config.GuardEnabled || IsSelfTestMode || IsPreviewMode || _guardCts != null ||
            !_config.MainVpnEnabled || _supervisor.ProcessId is not int pid || _supervisor.ApiClient is not { } api)
            return;
        var monitor = new GuardMonitor(pid, _nodes.ToDictionary(n => n.Name, StringComparer.Ordinal),
            api.ReadMainAsync, async (id, ct) =>
                await api.MeasureDelayAsync(id, "https://www.gstatic.com/generate_204", 1850, ct).ConfigureAwait(false) != null ||
                await api.MeasureDelayAsync(id, "https://cp.cloudflare.com/generate_204", 1500, ct).ConfigureAwait(false) != null,
            GuardClient.SendAsync);
        _guardCts = new();
        var token = _guardCts.Token;
        _guardState = "checking";
        _guardTask = Task.Run(async () =>
        {
            try
            {
                while (!token.IsCancellationRequested && _supervisor.ProcessId == pid)
                {
                    string state;
                    try { state = await monitor.CheckAsync(token).ConfigureAwait(false) ? "connected" : "locked"; }
                    catch when (!token.IsCancellationRequested) { state = "error"; }
                    if (state != _guardState)
                    {
                        await _opLock.WaitAsync(token).ConfigureAwait(false);
                        try
                        {
                            if (!token.IsCancellationRequested)
                            {
                                _guardState = state;
                                EmitState();
                            }
                        }
                        finally { _opLock.Release(); }
                    }
                    await Task.Delay(2000, token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested) { }
        });
    }

    private async Task StopGuardAsync(bool revoke = true, bool required = false)
    {
        var cts = Interlocked.Exchange(ref _guardCts, null);
        var task = Interlocked.Exchange(ref _guardTask, null);
        if (cts != null)
        {
            cts.Cancel();
            if (task != null) { try { await task.ConfigureAwait(false); } catch { } }
            cts.Dispose();
        }
        if (!_config.GuardEnabled || !revoke || IsPreviewMode || IsSelfTestMode) return;
        _guardState = "locked";
        if (!IsProcessElevated() || !_supervisor.IsRunning) return;
        try { await GuardClient.SendAsync(GuardRequest.Locked, CancellationToken.None).ConfigureAwait(false); }
        catch
        {
            _guardState = "error";
            if (required)
            {
                EmitState();
                throw new InvalidOperationException("Служба защиты не ответила. Маршрут не изменён. Проверьте усиленную защиту в настройках.");
            }
        }
    }
}
