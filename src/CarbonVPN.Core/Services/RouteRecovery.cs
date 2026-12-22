namespace CarbonVPN.Core.Services;

// A separate cursor and clock per selector. A failed batch advances through
// the original country before opening the search to other eligible exits.
internal sealed class RouteRecovery(RecoveryRoute route)
{
    internal const int BatchSize = 3;
    internal const int RetryMs = 2000;
    internal RecoveryRoute Route { get; private set; } = route;
    internal string State { get; private set; } = route.Initial == null ? "empty" : "checking";
    internal bool Pending { get; set; }
    internal long NextAttempt { get; private set; }
    internal bool Exhausted => _cursor >= Route.Eligible.Length;
    private int _cursor;

    internal void Update(RecoveryRoute next)
    {
        if (!Route.SameSelection(next))
        {
            _cursor = 0;
            Pending = false;
            State = next.Initial == null ? "empty" : "checking";
            NextAttempt = 0;
        }
        else if (!Route.SameStandbys(next)) _cursor = 0;
        Route = next;
    }

    // A worker advances its own cursor. Only the scheduler publishes results,
    // after comparing the policy, node instances and network generation.
    internal RouteRecovery BeginAttempt() => (RouteRecovery)MemberwiseClone();

    internal int WaitMilliseconds(long now, int maximum) =>
        Route.Initial == null || !Pending && State == "verified" ? maximum :
            (int)Math.Clamp(NextAttempt - now, 0, maximum);

    internal bool Due(long now, bool force) => Route.Initial != null &&
        (force || (now >= NextAttempt && (Pending || State != "verified")));

    internal void Complete(string state, long now)
    {
        Pending = false;
        State = state;
        NextAttempt = now + (state == "verified" ? 5000 : RetryMs);
        if (state == "verified") _cursor = 0;
    }

    internal void Request()
    {
        if (Route.Initial == null) return;
        State = "checking";
        Pending = true;
        NextAttempt = 0;
    }

    internal string[] Batch(string current, int size = BatchSize)
    {
        var pool = Route.Eligible;
        List<string> batch = [];
        if (_cursor >= pool.Length) _cursor = 0;
        while (_cursor < pool.Length && batch.Count < size)
        {
            var n = pool[_cursor++];
            if (n.Name != current) batch.Add(n.Name);
        }
        return [.. batch];
    }

    internal Task<string?> FindAsync(string current, Func<string, CancellationToken, Task<bool>> probe,
        CancellationToken ct) => FindAsync(current, probe, ct, static (stop, ms) => stop.CancelAfter(ms));

    // Keep the production timer and allow tests to deliver its expiration without racing the OS scheduler.
    internal async Task<string?> FindAsync(string current, Func<string, CancellationToken, Task<bool>> probe,
        CancellationToken ct, Action<CancellationTokenSource, int> schedule)
    {
        var batch = Batch(current);
        // Never contact a foreign standby while an in-country replacement
        // works. The entire attempt, including both tiers, is still bounded.
        int split = Array.FindIndex(batch, name =>
            !Route.Eligible.First(n => n.Name == name).CountryCode.Equals(Route.Country, StringComparison.OrdinalIgnoreCase));
        if (split <= 0) return await ProbeBatchAsync(batch).ConfigureAwait(false);
        return await ProbeBatchAsync(batch[..split]).ConfigureAwait(false) ??
            await ProbeBatchAsync(batch[split..]).ConfigureAwait(false);

        async Task<string?> ProbeBatchAsync(string[] names)
        {
            ct.ThrowIfCancellationRequested();
            using var batchStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
            bool[] passed = new bool[names.Length];
            int settling = 0;
            async Task CheckAsync(string name, int index)
            {
                if (batchStop.IsCancellationRequested) return;
                try
                {
                    if (!await probe(name, batchStop.Token).ConfigureAwait(false)) return;
                    // A completed HTTP response can resume here after the window
                    // has expired, even when the transport accepted cancellation.
                    if (batchStop.IsCancellationRequested) return;
                    passed[index] = true;
                    // Prefer earlier candidates on a near-tie, using the same
                    // tolerance as automatic country selection. The first
                    // candidate can win outright without waiting.
                    if (index == 0) await batchStop.CancelAsync().ConfigureAwait(false);
                    else if (Interlocked.Exchange(ref settling, 1) == 0)
                        schedule(batchStop, MihomoConfigGenerator.SelectionToleranceMs);
                }
                catch (OperationCanceledException) when (batchStop.IsCancellationRequested) { }
            }
            // Observe all tasks, but don't wait out a dead standby's two timeouts
            // after a peer in the same tier already verified the exit.
            await Task.WhenAll(names.Select(CheckAsync)).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            int winner = Array.IndexOf(passed, true);
            return winner < 0 ? null : names[winner];
        }
    }

    internal static async Task SwitchAsync(string previous, string replacement,
        Func<string, CancellationToken, Task> set, Func<CancellationToken, Task<string>> read,
        Func<CancellationToken, Task<bool>> verify, Func<Task> onRollbackFailure, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (previous == replacement || replacement is "REJECT" or "DIRECT" ||
            await read(ct).ConfigureAwait(false) != previous) throw new InvalidOperationException();
        try
        {
            await set(replacement, ct).ConfigureAwait(false);
            if (await read(ct).ConfigureAwait(false) != replacement ||
                !await verify(ct).ConfigureAwait(false) ||
                await read(ct).ConfigureAwait(false) != replacement) throw new InvalidOperationException();
            ct.ThrowIfCancellationRequested();
        }
        catch
        {
            // A cancelled or timed-out PUT may already have reached the core.
            using var rollback = new CancellationTokenSource(TimeSpan.FromSeconds(4));
            try
            {
                await set(previous, rollback.Token).ConfigureAwait(false);
                if (await read(rollback.Token).ConfigureAwait(false) != previous) throw new InvalidOperationException();
            }
            catch { await onRollbackFailure().ConfigureAwait(false); }
            throw;
        }
    }
}
