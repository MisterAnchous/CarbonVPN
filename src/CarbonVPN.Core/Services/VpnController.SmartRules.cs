using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private static readonly TimeSpan SmartRuleRefreshInterval = TimeSpan.FromDays(1);
    private static readonly TimeSpan SmartRuleRetryDelay = TimeSpan.FromMinutes(15);
    private static readonly TimeSpan MaintenanceCoalesceWindow = TimeSpan.FromMinutes(5);

    private readonly SmartRuleSource _ruDirect;
    private readonly SmartRuleSource _adBlock;
    private readonly object _smartLifecycleLock = new();
    private readonly CancellationTokenSource _smartStop = new();
    private CancellationTokenSource? _maintenanceCts;
    private SemaphoreSlim? _maintenanceSignal;
    private Task? _maintenanceTask;
    private Task? _lastSmartUpdateTask;
    private long _backgroundMaintenanceWakeCount;
    private bool _smartDisposed;

    // An isolated test can inject a synthetic source without enabling external requests.
    internal HttpClient? SmartRuleClient { get; set; }
    internal TimeSpan? SmartRuleRetryDelayOverride { get; set; }
    internal TimeSpan? MaintenanceCoalesceWindowOverride { get; set; }
    internal long BackgroundMaintenanceWakeCountForTests => Interlocked.Read(ref _backgroundMaintenanceWakeCount);
    internal bool IsBackgroundMaintenanceRunningForTests
    {
        get
        {
            lock (_smartLifecycleLock)
            {
                return _maintenanceTask is { IsCompleted: false };
            }
        }
    }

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
            RunInStateLock(() => source.Enable(_config, enabled));
            bool reload = source.Get(_config) != null && source.CanAffectRoute(_config);
            try
            {
                if (reload) await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                _configStore.Save(_config);
            }
            catch
            {
                RunInStateLock(() => source.Enable(_config, !enabled));
                if (reload) await RestoreSmartRulesAsync().ConfigureAwait(false);
                throw new InvalidOperationException(AppLocalization.T("smart.toggleFailed"));
            }
            source.Failed = false;
            if (enabled) QueueSmartUpdate(source);
            RescheduleBackgroundMaintenance();
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private bool AreSmartRulesScheduled =>
        !IsPreviewMode &&
        (!IsSelfTestMode || SmartRuleClient is not null) &&
        (_ruDirect.Enabled(_config) || _adBlock.Enabled(_config));

    private bool IsAnyBackgroundMaintenanceScheduled =>
        !_disposed &&
        !_smartDisposed &&
        !IsPreviewMode &&
        (AreSmartRulesScheduled ||
         ((!IsSelfTestMode || AutoUpdateSubscriptionCheckIntervalOverride is not null) &&
          _config.AutoUpdateSubscriptionEnabled &&
          _subscriptions.HasScheduledProfiles));

    /// <summary>
    /// Starts, signals, or stops the single unified background maintenance scheduler for both
    /// subscription auto-updates and SmartRules. Runs zero background loops/timers when both are disabled.
    /// </summary>
    private void RescheduleBackgroundMaintenance()
    {
        CancellationTokenSource? oldCts = null;
        Task? oldTask = null;

        lock (_smartLifecycleLock)
        {
            if (_smartDisposed || _disposed)
            {
                return;
            }

            if (!IsAnyBackgroundMaintenanceScheduled)
            {
                oldCts = _maintenanceCts;
                oldTask = _maintenanceTask;
                _maintenanceCts = null;
                _maintenanceTask = null;
                _maintenanceSignal = null;
            }
            else if (_maintenanceCts is not null && _maintenanceTask is { IsCompleted: false })
            {
                TrySignalMaintenance(_maintenanceSignal);
                return;
            }
            else
            {
                var cts = CancellationTokenSource.CreateLinkedTokenSource(_smartStop.Token);
                var signal = new SemaphoreSlim(0, 1);
                _maintenanceCts = cts;
                _maintenanceSignal = signal;
                _maintenanceTask = Task.Run(() => RunUnifiedMaintenanceLoopAsync(signal, cts.Token));
                return;
            }
        }

        if (oldCts is not null)
        {
            BackgroundChecks.Cancel(oldCts);
            BackgroundChecks.WaitForStop(oldTask, TimeSpan.FromSeconds(1));
            oldCts.Dispose();
        }
    }

    private static void TrySignalMaintenance(SemaphoreSlim? signal)
    {
        if (signal is null)
        {
            return;
        }

        try
        {
            if (signal.CurrentCount == 0)
            {
                signal.Release();
            }
        }
        catch (ObjectDisposedException) { }
        catch (SemaphoreFullException) { }
    }

    private TimeSpan? ComputeNextSmartRuleDelay(DateTimeOffset now, bool first)
    {
        if (!AreSmartRulesScheduled)
        {
            return null;
        }

        TimeSpan retryDelay = SmartRuleRetryDelayOverride is { } ov && ov > TimeSpan.Zero
            ? ov
            : SmartRuleRetryDelay;

        TimeSpan? d1 = BackgroundChecks.SmartRuleDelay(
            now,
            _ruDirect.Enabled(_config),
            _ruDirect.Get(_config)?.UpdatedAt,
            _ruDirect.Failed,
            SmartRuleRefreshInterval,
            retryDelay,
            first);
        TimeSpan? d2 = BackgroundChecks.SmartRuleDelay(
            now,
            _adBlock.Enabled(_config),
            _adBlock.Get(_config)?.UpdatedAt,
            _adBlock.Failed,
            SmartRuleRefreshInterval,
            retryDelay,
            first);

        if (d1 is null) return d2;
        if (d2 is null) return d1;
        return d1.Value <= d2.Value ? d1 : d2;
    }

    private async Task RunUnifiedMaintenanceLoopAsync(SemaphoreSlim signal, CancellationToken token)
    {
        bool firstSubscription = true;
        bool firstSmart = true;
        try
        {
            while (!token.IsCancellationRequested && !_disposed && !_smartDisposed)
            {
                DateTimeOffset now = DateTimeOffset.UtcNow;
                TimeSpan? subDelay = _subscriptions.ComputeNextAutoUpdateDelay(now, firstSubscription);
                TimeSpan? smartDelay = ComputeNextSmartRuleDelay(now, firstSmart);

                TimeSpan coalesceWindow = MaintenanceCoalesceWindowOverride
                    ?? (AutoUpdateSubscriptionCheckIntervalOverride is { } subOv && subOv < MaintenanceCoalesceWindow
                        ? TimeSpan.Zero
                        : MaintenanceCoalesceWindow);

                var (delay, runSubs, runSmart) = BackgroundChecks.PlanCoalescedWake(subDelay, smartDelay, coalesceWindow);
                if (delay is null)
                {
                    break;
                }

                if (delay.Value > TimeSpan.Zero)
                {
                    TimeSpan clamped = delay.Value < TimeSpan.FromMilliseconds(1)
                        ? TimeSpan.FromMilliseconds(1)
                        : delay.Value;
                    bool wokenEarly = await signal.WaitAsync(clamped, token).ConfigureAwait(false);
                    if (wokenEarly)
                    {
                        // Schedule changed (e.g. user toggled rule or edited profile interval); recompute immediately.
                        continue;
                    }
                }

                if (token.IsCancellationRequested || _disposed || _smartDisposed)
                {
                    break;
                }

                Interlocked.Increment(ref _backgroundMaintenanceWakeCount);

                if (runSmart)
                {
                    firstSmart = false;
                    await RunDueSmartRulesAsync(token).ConfigureAwait(false);
                }

                if (runSubs)
                {
                    firstSubscription = false;
                    try
                    {
                        await _subscriptions.RunScheduledAutoUpdateIfDueAsync(token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        break;
                    }
                    catch
                    {
                        // Background subscription auto-update stays silent on transient network errors.
                    }
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
            // Normal shutdown or schedule disable.
        }
        finally
        {
            lock (_smartLifecycleLock)
            {
                if (ReferenceEquals(_maintenanceSignal, signal))
                {
                    _maintenanceSignal = null;
                    _maintenanceTask = null;
                }
            }
            signal.Dispose();
        }
    }

    private async Task RunDueSmartRulesAsync(CancellationToken ct)
    {
        if (!AreSmartRulesScheduled)
        {
            return;
        }

        if (_ruDirect.Due(_config))
        {
            await RefreshSmartRuleAsync(_ruDirect, ct).ConfigureAwait(false);
        }

        if (_adBlock.Due(_config))
        {
            await RefreshSmartRuleAsync(_adBlock, ct).ConfigureAwait(false);
        }
    }

    private void QueueSmartUpdates()
    {
        if (!AreSmartRulesScheduled)
        {
            return;
        }

        if (_ruDirect.Enabled(_config)) QueueSmartUpdate(_ruDirect);
        if (_adBlock.Enabled(_config)) QueueSmartUpdate(_adBlock);
    }

    private void QueueSmartUpdate(SmartRuleSource source)
    {
        if (_disposed || IsPreviewMode || (IsSelfTestMode && SmartRuleClient == null)) return;

        CancellationToken token;
        lock (_smartLifecycleLock)
        {
            if (_smartDisposed || _disposed) return;
            token = _smartStop.Token;
            Task task = Task.Run(() => RefreshSmartRuleAsync(source, token));
            _lastSmartUpdateTask = task;
        }
    }

    private void DisposeSmartRules()
    {
        CancellationTokenSource? maintenanceCts;
        Task? maintenanceTask;
        Task? pendingTask;
        lock (_smartLifecycleLock)
        {
            if (_smartDisposed) return;
            _smartDisposed = true;
            maintenanceCts = _maintenanceCts;
            maintenanceTask = _maintenanceTask;
            _maintenanceCts = null;
            _maintenanceTask = null;
            _maintenanceSignal = null;
            pendingTask = _lastSmartUpdateTask;
            _lastSmartUpdateTask = null;
            BackgroundChecks.Cancel(_smartStop);
            BackgroundChecks.Cancel(maintenanceCts);
        }

        BackgroundChecks.WaitForStop(maintenanceTask, TimeSpan.FromSeconds(1.5));
        BackgroundChecks.WaitForStop(pendingTask, TimeSpan.FromSeconds(1.5));
        maintenanceCts?.Dispose();
        _smartStop.Dispose();
    }

    private async Task RefreshSmartRuleAsync(SmartRuleSource source, CancellationToken ct)
    {
        try
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (_disposed || !source.Due(_config)) return;
                source.Updating = true;
                NotifyStateChanged();
            }
            finally { _opLock.Release(); }

            // Do not hold the controller lock while waiting for an external site.
            SmartList? fresh = null;
            try { fresh = await source.DownloadAsync(ct, SmartRuleClient).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or OperationCanceledException) { }

            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (_disposed || !source.Enabled(_config)) return;
                source.Failed = fresh == null;
                if (fresh == null) return;

                SmartList? previous = source.Get(_config);
                bool changed = source.CanAffectRoute(_config) &&
                    (previous == null || !fresh.Domains.SequenceEqual(previous.Domains));
                RunInStateLock(() => source.Set(_config, fresh));
                try
                {
                    if (changed) await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                    source.Save(fresh);
                }
                catch
                {
                    RunInStateLock(() => source.Set(_config, previous));
                    source.Failed = true;
                    if (changed && !_disposed) await RestoreSmartRulesAsync().ConfigureAwait(false);
                }
            }
            finally
            {
                source.Updating = false;
                try { if (!_disposed) NotifyStateChanged(); }
                finally { _opLock.Release(); }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException) { }
    }

    private async Task RestoreSmartRulesAsync()
    {
        try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
        catch { RunInStateLock(() => _lastError = AppLocalization.T("smart.restoreFailed")); }
    }
}
