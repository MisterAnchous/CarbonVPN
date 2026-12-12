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
