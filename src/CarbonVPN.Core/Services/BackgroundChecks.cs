using System.Diagnostics;
using System.Runtime.CompilerServices;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal static class BackgroundChecks
{
    internal static void StopLoop(CancellationTokenSource cts, Task? task, [CallerMemberName] string caller = "")
    {
        using (cts)
        {
            Cancel(cts, caller);
            WaitForStop(task, TimeSpan.FromSeconds(2), caller);
        }
    }

    internal static void Cancel(CancellationTokenSource? cts, [CallerMemberName] string caller = "")
    {
        try
        {
            cts?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // A superseded operation can finish and dispose its own source first.
        }
        catch (AggregateException ex)
        {
            ReportFailures(caller, ex);
        }
    }

    internal static void WaitForStop(Task? task, TimeSpan timeout, [CallerMemberName] string caller = "")
    {
        try
        {
            if (task?.Wait(timeout) == false)
                Trace.TraceWarning("{0} timed out waiting for a background operation", caller);
        }
        catch (AggregateException ex)
        {
            ReportFailures(caller, ex);
        }
    }

    private static void ReportFailures(string caller, AggregateException errors)
    {
        foreach (var error in errors.Flatten().InnerExceptions)
        {
            if (error is not OperationCanceledException)
                Trace.TraceWarning("{0} failed during shutdown ({1})", caller, error.GetType().Name);
        }
    }

    // Re-evaluate the due date after a manual refresh or a clock change. Once overdue,
    // a failed attempt must back off rather than immediately queueing another request.
    internal static TimeSpan SubscriptionDelay(DateTimeOffset now, DateTimeOffset? updated,
        TimeSpan interval, TimeSpan checkPeriod, bool first)
    {
        if (updated.HasValue && updated.Value <= now && now - updated.Value < interval)
        {
            var remaining = interval - (now - updated.Value);
            return remaining < checkPeriod ? remaining : checkPeriod;
        }
        return first && checkPeriod > TimeSpan.FromSeconds(15) ? TimeSpan.FromSeconds(15) : checkPeriod;
    }

    /// <summary>
    /// Computes the exact delay until a SmartRule list is due for refresh.
    /// Returns null when the rule is disabled (zero wakeups).
    /// </summary>
    internal static TimeSpan? SmartRuleDelay(
        DateTimeOffset now,
        bool enabled,
        DateTimeOffset? updatedAt,
        bool failed,
        TimeSpan refreshInterval,
        TimeSpan retryDelay,
        bool first)
    {
        if (!enabled)
        {
            return null;
        }

        if (updatedAt is { } updated && updated <= now && now - updated < refreshInterval)
        {
            return refreshInterval - (now - updated);
        }

        if (failed)
        {
            return retryDelay;
        }

        return first ? TimeSpan.Zero : retryDelay;
    }

    /// <summary>
    /// Selects the earliest non-null background deadline and coalesces tasks due within coalesceWindow
    /// so subscriptions and SmartRules share a single wakeup instead of separate timers.
    /// Returns null when no background maintenance tasks are active.
    /// </summary>
    internal static (TimeSpan? Delay, bool RunSubscriptions, bool RunSmartRules) PlanCoalescedWake(
        TimeSpan? subscriptionDelay,
        TimeSpan? smartRuleDelay,
        TimeSpan coalesceWindow)
    {
        if (subscriptionDelay is null && smartRuleDelay is null)
        {
            return (null, false, false);
        }

        if (subscriptionDelay is { } sub && smartRuleDelay is { } smart)
        {
            TimeSpan earliest = sub <= smart ? sub : smart;
            TimeSpan window = coalesceWindow > TimeSpan.Zero ? coalesceWindow : TimeSpan.Zero;
            bool runSub = sub <= earliest + window;
            bool runSmart = smart <= earliest + window;
            // Wait until the latest due time within the coalesced window so one wakeup executes both.
            TimeSpan wakeDelay = runSub && runSmart
                ? (sub >= smart ? sub : smart)
                : earliest;
            return (wakeDelay < TimeSpan.Zero ? TimeSpan.Zero : wakeDelay, runSub, runSmart);
        }

        if (subscriptionDelay is { } onlySub)
        {
            return (onlySub < TimeSpan.Zero ? TimeSpan.Zero : onlySub, true, false);
        }

        TimeSpan onlySmart = smartRuleDelay!.Value;
        return (onlySmart < TimeSpan.Zero ? TimeSpan.Zero : onlySmart, false, true);
    }

    internal static async Task RunPingLoopAsync(TimeSpan interval, Func<bool> enabled,
        Func<CancellationToken, Task<bool>> tick, CancellationToken token, bool immediate = false, bool once = false)
    {
        var next = immediate ? TimeSpan.Zero : interval;
        int startupRetries = immediate ? 3 : 0;
        var retry = interval < TimeSpan.FromSeconds(30) ? interval : TimeSpan.FromSeconds(30);
        try
        {
            while (enabled())
            {
                await Task.Delay(next, token).ConfigureAwait(false);
                if (!enabled()) break;
                try
                {
                    if (await tick(token).ConfigureAwait(false))
                    {
                        if (once) return;
                        startupRetries = 0;
                        next = interval;
                    }
                    else if (startupRetries > 0)
                    {
                        // The core can still own the settings lock on its first tick.
                        startupRetries--;
                        next = TimeSpan.FromMilliseconds(350);
                    }
                    else if (once) return;
                    else next = retry;
                }
                catch (Exception) when (!token.IsCancellationRequested)
                {
                    if (once) return;
                    startupRetries = 0;
                    next = retry;
                }
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { }
    }

    internal static async Task<int?[]?> MeasureAsync(IReadOnlyList<ServerNode> targets,
        Func<bool> superseded, Func<string,CancellationToken,Task<int?>> measure, CancellationToken token)
    {
        var results = new int?[targets.Count];
        await Parallel.ForEachAsync(Enumerable.Range(0, targets.Count),
            new ParallelOptions { MaxDegreeOfParallelism = 6, CancellationToken = token },
            async (index, ct) =>
            {
                if (superseded()) return;
                results[index] = await measure(targets[index].Name, ct).ConfigureAwait(false);
            }).ConfigureAwait(false);
        return superseded() ? null : results;
    }
}
