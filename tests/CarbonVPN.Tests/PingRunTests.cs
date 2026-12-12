using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class PingRunTests
{
    [Theory]
    [InlineData(663)]
    [InlineData(1000)]
    public async Task StreamsAndBoundsWorkersWithoutWaitingForSlowestNode(int count)
    {
        var names = Enumerable.Range(0, count).Select(i => i.ToString()).ToArray();
        int concurrent = 0, peak = 0, commits = 0;
        var slow = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var first = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var events = new List<PingProgress>();
        var run = new PingRun("first", names, progress =>
        {
            events.Add(progress);
            if (progress.Done > 0) first.TrySetResult();
        });
        async Task<int?> Measure(string name, CancellationToken token)
        {
            int active = Interlocked.Increment(ref concurrent);
            lock (slow) peak = Math.Max(peak, active);
            try
            {
                if (name == "0") await slow.Task.WaitAsync(token);
                else await Task.Delay(3, token);
                return int.Parse(name) % 17 == 0 ? null : 42;
            }
            finally { Interlocked.Decrement(ref concurrent); }
        }
        var task = run.ExecuteAsync(_ => Task.FromResult<Func<string, CancellationToken, Task<int?>>>(Measure), _ => commits++);
        await first.Task.WaitAsync(TimeSpan.FromSeconds(4));
        Assert.False(task.IsCompleted);
        Assert.InRange(run.Status().Done, 1, count - 1);
        Assert.True(run.Join("0") != null);
        Assert.Null(run.Join("unknown"));
        slow.SetResult();
        await task;
        Assert.Equal(1, commits);
        Assert.InRange(peak, 2, 10);
        Assert.Equal(count, events.SelectMany(e => e.Results).Select(r => r.Name).Distinct().Count());
        Assert.Equal(count, events.Sum(e => e.Results.Length));
        Assert.All(events, e => Assert.Null(e.Targets));
        Assert.True(events.Count < count / 2);
        Assert.Equal("finished", events.Last().Phase);
        Assert.Equal(count - (count + 16) / 17, events.Last().Answered);
        Assert.Equal(count, run.Status().Results.Length);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CancelDuringPreparationOrRequests(bool prepare)
    {
        var run = new PingRun("stop", Enumerable.Range(0, 1000).Select(i => i.ToString()).ToArray(), _ => { });
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int requested = 0;
        var task = run.ExecuteAsync(async ct =>
        {
            if (prepare)
            {
                started.SetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }
            return async (_, token) =>
            {
                Interlocked.Increment(ref requested);
                started.TrySetResult();
                await Task.Delay(Timeout.Infinite, token);
                return 1;
            };
        }, _ => { });
        await started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        run.Cancel("stop");
        await task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.InRange(requested, 0, prepare ? 0 : 10);
        Assert.Equal("cancelled", run.Status().Phase);
        Assert.Equal(0, run.Status().Done);
        Assert.Empty(run.Status().Active);
    }

    [Fact]
    public async Task DeadlineIsNotUserCancellation()
    {
        var run = new PingRun("timeout", ["one", "two"], _ => { });
        await run.ExecuteAsync(_ => Task.FromResult<Func<string, CancellationToken, Task<int?>>>(
            async (_, token) => { await Task.Delay(Timeout.Infinite, token); return 42; }), _ => { }, timeoutMs: 25);
        Assert.Equal(2, run.Status().Done);
        Assert.Equal(0, run.Status().Answered);
        Assert.Equal("finished", run.Status().Phase);
    }
}
