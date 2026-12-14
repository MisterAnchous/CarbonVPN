using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal static class BackgroundChecks
{
    // Re-evaluate the due date after a manual refresh or a clock change. Once overdue,
    // a failed attempt must back off rather than immediately queueing another request.
    internal static TimeSpan SubscriptionDelay(DateTimeOffset now, DateTimeOffset? updated,
        TimeSpan interval, TimeSpan checkPeriod, bool first)
    {
        if (updated.HasValue && now - updated.Value < interval)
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
        Func<CancellationToken, Task<bool>> tick, CancellationToken token)
    {
        var next = interval;
        var retry = interval < TimeSpan.FromSeconds(30) ? interval : TimeSpan.FromSeconds(30);
        try
        {
            while (enabled())
            {
                await Task.Delay(next, token).ConfigureAwait(false);
                if (!enabled()) break;
                try
                {
                    next = await tick(token).ConfigureAwait(false) ? interval : retry;
                }
                catch (Exception) when (!token.IsCancellationRequested)
                {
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
