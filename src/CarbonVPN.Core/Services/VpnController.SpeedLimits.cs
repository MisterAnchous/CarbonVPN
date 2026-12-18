using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    public async Task<AppStateSnapshot> SetSpeedLimitAsync(
        string process, int download, int upload, CancellationToken ct = default)
    {
        var rule = new AppSpeedLimit(process, download, upload);
        if (!rule.IsValid) throw new ArgumentException(AppLocalization.T("limits.invalid"));

        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var previous = _config.SpeedLimits;
            var next = previous.ToList();
            int index = next.FindIndex(l => string.Equals(l.Process, process, StringComparison.OrdinalIgnoreCase));
            if (download == 0 && upload == 0)
            {
                if (index < 0) return EmitState();
                next.RemoveAt(index);
            }
            else if (index >= 0) next[index] = rule;
            else if (next.Count < AppSpeedLimit.MaxRules) next.Add(rule);
            else throw new ArgumentException(AppLocalization.T("limits.invalid"));

            AppSpeedLimit[] updated = [.. next];
            var api = _core.IsRunning ? _core.ApiClient : null;
            try
            {
                if (api != null) await api.SetSpeedLimitsAsync(ActiveSpeedLimits(updated), ct).ConfigureAwait(false);
                RunInStateLock(() => _config.SpeedLimits = updated);
                _configStore.Save(_config);
            }
            catch
            {
                RunInStateLock(() => _config.SpeedLimits = previous);
                // The controller may have accepted the PUT even if its response was lost.
                if (api != null)
                {
                    try { await api.SetSpeedLimitsAsync(ActiveSpeedLimits(previous), CancellationToken.None).ConfigureAwait(false); }
                    catch { throw new InvalidOperationException(AppLocalization.T("limits.unsynced")); }
                }
                throw new InvalidOperationException(AppLocalization.T("limits.failed"));
            }
            return EmitState();
        }
        finally { _opLock.Release(); }
    }
}
