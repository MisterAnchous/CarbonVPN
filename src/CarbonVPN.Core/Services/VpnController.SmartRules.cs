using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private readonly SmartRuleSource _ruDirect;
    private readonly SmartRuleSource _adBlock;
    private readonly CancellationTokenSource _smartStop = new();
    private Timer? _smartTimer;

    // An isolated test can inject a synthetic source without enabling external requests.
    internal HttpClient? SmartRuleClient { get; set; }

    public async Task<AppStateSnapshot> SetSmartRuleAsync(string rule, bool enabled, CancellationToken ct = default)
    {
        SmartRuleSource source = rule switch
        {
            "ruDirect" => _ruDirect,
            "adBlock" => _adBlock,
            _ => throw new ArgumentException(AppLocalization.T("smart.unknownRule"))
        };
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (source.Enabled(_config) == enabled) return EmitState();
            source.Enable(_config, enabled);
            bool reload = source.Get(_config) != null && source.CanAffectRoute(_config);
            try
            {
                if (reload) await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                _configStore.Save(_config);
            }
            catch
            {
                source.Enable(_config, !enabled);
                if (reload) await RestoreSmartRulesAsync().ConfigureAwait(false);
                throw new InvalidOperationException(AppLocalization.T("smart.toggleFailed"));
            }
            source.Failed = false;
            if (enabled) QueueSmartUpdate(source);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private void QueueSmartUpdates()
    {
        QueueSmartUpdate(_ruDirect);
        QueueSmartUpdate(_adBlock);
    }

    private void QueueSmartUpdate(SmartRuleSource source)
    {
        if (_disposed || IsPreviewMode || (IsSelfTestMode && SmartRuleClient == null)) return;
        _ = Task.Run(() => RefreshSmartRuleAsync(source, _smartStop.Token));
    }

    private async Task RefreshSmartRuleAsync(SmartRuleSource source, CancellationToken ct)
    {
        try
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (!source.Due(_config)) return;
                source.Updating = true;
                EmitState();
            }
            finally { _opLock.Release(); }

            // Do not hold the controller lock while waiting for an external site.
            SmartList? fresh = null;
            try { fresh = await source.DownloadAsync(ct, SmartRuleClient).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or OperationCanceledException) { }

            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (!source.Enabled(_config)) return;
                source.Failed = fresh == null;
                if (fresh == null) return;

                SmartList? previous = source.Get(_config);
                bool changed = source.CanAffectRoute(_config) &&
                    (previous == null || !fresh.Domains.SequenceEqual(previous.Domains));
                source.Set(_config, fresh);
                try
                {
                    if (changed) await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                    source.Save(fresh);
                }
                catch
                {
                    source.Set(_config, previous);
                    source.Failed = true;
                    if (changed && !_disposed) await RestoreSmartRulesAsync().ConfigureAwait(false);
                }
            }
            finally
            {
                source.Updating = false;
                try { if (!_disposed) EmitState(); }
                finally { _opLock.Release(); }
            }
        }
        catch (Exception ex) when (_disposed && ex is OperationCanceledException or ObjectDisposedException) { }
    }

    private async Task RestoreSmartRulesAsync()
    {
        try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
        catch { _lastError = AppLocalization.T("smart.restoreFailed"); }
    }
}
