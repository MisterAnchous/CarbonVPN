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

    private SmartRuleSource SmartSource(string rule) => rule switch
    {
        "ruDirect" => _ruDirect,
        "adBlock" => _adBlock,
        _ => throw new ArgumentException(AppLocalization.T("smart.unknownRule"))
    };

    public async Task<ProviderRuleRow[]> PreviewRulesAsync(string fingerprint, int offset, CancellationToken ct = default)
    {
        if (fingerprint.Length != 64 || offset < 0) throw new ArgumentException();
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try { return _subscriptions.PreviewRules(fingerprint, offset); }
        finally { _opLock.Release(); }
    }

    public async Task<string[]> PreviewRegionalListAsync(CancellationToken ct = default)
    {
        var source = SmartSource("ruDirect");
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if ((source.Get(_config) ?? source.Pending) is { } cached) return [.. cached.Domains];
            if (IsPreviewMode || IsSelfTestMode) return [];
        }
        finally { _opLock.Release(); }
        // An explicit preview is read-only. It must not switch routing or accept list changes.
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(_lifecycleCts.Token, ct);
        limit.CancelAfter(TimeSpan.FromSeconds(10));
        return (await source.DownloadAsync(limit.Token, mixedPort: GetRunningMixedPortOrNull()).ConfigureAwait(false)).Domains;
    }

    public async Task<SmartRuleReview> ReviewSmartRuleAsync(string rule, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var source = SmartSource(rule);
            if (!source.Enabled(_config) || source.Review is not { } review)
                throw new InvalidOperationException(AppLocalization.T("smart.reviewChanged"));
            return review with { Domains = [.. review.Domains] };
        }
        finally { _opLock.Release(); }
    }

    public async Task<AppStateSnapshot> ApproveSmartRuleAsync(string rule, Guid token, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var source = SmartSource(rule);
            if (!source.Enabled(_config) || source.Review?.Token != token || source.Pending is not { } next ||
                source.Updating || source.Due(_config))
                throw new InvalidOperationException(AppLocalization.T("smart.reviewChanged"));
            await ApplySmartRuleAsync(source, next, ct).ConfigureAwait(false);
            RescheduleBackgroundMaintenance();
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    public async Task<AppStateSnapshot> SetSmartRuleAsync(string rule, bool enabled, CancellationToken ct = default)
    {
        var source = SmartSource(rule);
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
            else
            {
                var job = source.InFlight;
                source.InFlight = null;
                BackgroundChecks.Cancel(job);
                source.ForgetReview();
            }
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
        (AppMaintenanceScheduled || AreSmartRulesScheduled ||
         ((!IsSelfTestMode || AutoUpdateSubscriptionCheckIntervalOverride is not null) &&
          _config.AutoUpdateSubscriptionEnabled &&
          _subscriptions.HasScheduledProfiles));

    /// <summary>
    /// Share a single wake-up for subscriptions, smart lists and stable releases.
    /// No background loop runs when all three are disabled.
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
            _ruDirect.LastCheck(_config),
            _ruDirect.Failed,
            SmartRuleRefreshInterval,
            retryDelay,
            first);
        TimeSpan? d2 = BackgroundChecks.SmartRuleDelay(
            now,
            _adBlock.Enabled(_config),
            _adBlock.LastCheck(_config),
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
                if (AppCheckDelay() is { } app && (delay == null || app < delay))
                {
                    delay = app;
                    runSubs = runSmart = false;
                }
                if (delay is null) break;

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
                // No scheduled HTTP while Windows is still bringing up the link.
                while (!UplinkAvailable() && !token.IsCancellationRequested)
                {
                    if (await signal.WaitAsync(TimeSpan.FromSeconds(15), token).ConfigureAwait(false)) break;
                }
                if (!UplinkAvailable()) continue;

                QueueAppMaintenance(token);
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
            source.Queued = Task.Run(() => RefreshSmartRuleAsync(source, token));
        }
    }

    private void DisposeSmartRules()
    {
        CancellationTokenSource? maintenanceCts;
        Task? maintenanceTask;
        Task? directTask, adsTask;
        lock (_smartLifecycleLock)
        {
            if (_smartDisposed) return;
            _smartDisposed = true;
            maintenanceCts = _maintenanceCts;
            maintenanceTask = _maintenanceTask;
            _maintenanceCts = null;
            _maintenanceTask = null;
            _maintenanceSignal = null;
            directTask = _ruDirect.Queued;
            adsTask = _adBlock.Queued;
            BackgroundChecks.Cancel(_smartStop);
            BackgroundChecks.Cancel(maintenanceCts);
        }

        BackgroundChecks.WaitForStop(maintenanceTask, TimeSpan.FromSeconds(1.5));
        BackgroundChecks.WaitForStop(directTask, TimeSpan.FromSeconds(1.5));
        BackgroundChecks.WaitForStop(adsTask, TimeSpan.FromSeconds(1.5));
        maintenanceCts?.Dispose();
        _smartStop.Dispose();
    }

    private async Task RefreshSmartRuleAsync(SmartRuleSource source, CancellationToken ct)
    {
        using var job = CancellationTokenSource.CreateLinkedTokenSource(ct);
        try
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (_disposed || !source.Due(_config) || !AllowPlannedChecks()) return;
                source.InFlight = job;
                NotifyStateChanged();
            }
            finally { _opLock.Release(); }

            SmartList? fresh = null;
            try { fresh = await source.DownloadAsync(job.Token, SmartRuleClient, GetRunningMixedPortOrNull()).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or OperationCanceledException) { }

            await _opLock.WaitAsync(_lifecycleCts.Token).ConfigureAwait(false);
            try
            {
                if (_disposed || source.InFlight != job || job.IsCancellationRequested ||
                    !source.Enabled(_config) || GameInProgress()) return;
                source.Failed = fresh == null;
                if (fresh == null || source.NeedsReview(source.Get(_config), fresh)) return;
                await ApplySmartRuleAsync(source, fresh, job.Token).ConfigureAwait(false);
            }
            finally
            {
                if (source.InFlight == job) source.InFlight = null;
                try { if (!_disposed) NotifyStateChanged(); }
                finally { _opLock.Release(); }
            }
        }
        catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException or InvalidOperationException) { }
    }

    // Called with the controller lock held for both automatic tightening and
    // explicit approval. Publish the cache only after the live change succeeds.
    private async Task ApplySmartRuleAsync(SmartRuleSource source, SmartList fresh, CancellationToken ct)
    {
        SmartList? previous = source.Get(_config);
        bool changed = source.CanAffectRoute(_config) &&
            (previous == null || !fresh.Domains.SequenceEqual(previous.Domains));
        RunInStateLock(() => source.Set(_config, fresh));
        try
        {
            if (changed) await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
            source.Save(fresh);
            source.ForgetReview();
            source.Failed = false;
        }
        catch
        {
            RunInStateLock(() => source.Set(_config, previous));
            source.Failed = true;
            if (changed && !_disposed) await RestoreSmartRulesAsync().ConfigureAwait(false);
            throw new InvalidOperationException(AppLocalization.T("smart.toggleFailed"));
        }
    }

    private async Task RestoreSmartRulesAsync()
    {
        try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
        catch
        {
            if (_core.IsRunning) await FailClosedAsync().ConfigureAwait(false);
            RunInStateLock(() => _lastError = AppLocalization.T("smart.restoreFailed"));
            throw new InvalidOperationException(AppLocalization.T("smart.restoreFailed"));
        }
    }
}
