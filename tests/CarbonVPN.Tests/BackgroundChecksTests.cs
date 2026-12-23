using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class BackgroundChecksTests
{
    [Theory]
    [InlineData(1)]
    [InlineData(3)]
    [InlineData(6)]
    [InlineData(12)]
    [InlineData(24)]
    [InlineData(48)]
    public void SubscriptionWakesAtDeadlineEvenWhenRefreshedBetweenChecks(int hours)
    {
        var now = DateTimeOffset.UtcNow;
        var interval = TimeSpan.FromHours(hours);
        var poll = TimeSpan.FromMinutes(15);
        var last = now - interval + TimeSpan.FromMinutes(4);
        Assert.Equal(TimeSpan.FromMinutes(4), BackgroundChecks.SubscriptionDelay(now, last, interval, poll, false));
        Assert.Equal(poll, BackgroundChecks.SubscriptionDelay(now, now, interval, poll, false));
        Assert.Equal(poll, BackgroundChecks.SubscriptionDelay(now, now - interval, interval, poll, false));
        Assert.Equal(TimeSpan.FromSeconds(15), BackgroundChecks.SubscriptionDelay(now, now - interval, interval, poll, true));
    }

    [Fact]
    public async Task StandalonePingStopsRetryingIfStartupRemainsBusy()
    {
        int ticks = 0;
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await BackgroundChecks.RunPingLoopAsync(TimeSpan.FromMinutes(20), () => true, _ =>
        {
            ticks++;
            return Task.FromResult(false);
        }, cts.Token, immediate: true, once: true);
        Assert.False(cts.IsCancellationRequested);
        Assert.Equal(4, ticks);
    }

    [Fact]
    public async Task CancellingLaunchPingStopsAnInFlightCheckWithoutRetry()
    {
        using var cts = new CancellationTokenSource();
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int ticks = 0;
        var loop = BackgroundChecks.RunPingLoopAsync(TimeSpan.FromMinutes(20), () => true, async token =>
        {
            ticks++;
            started.TrySetResult();
            await Task.Delay(Timeout.Infinite, token);
            return true;
        }, cts.Token, immediate: true, once: true);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cts.Cancel();
        await loop.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(1, ticks);
    }

    [Fact]
    public async Task AutomatedPingRetriesBusyPeriodAndMeasuresFilteredCatalog()
    {
        var nodes = Enumerable.Range(0, 663).Select(i => new ServerNode { Name = $"Node {i}" }).ToList();
        // Keep the 43-target concurrency stress case independent of the standby budget.
        ServerNode[] targets = [nodes[111], nodes[220], nodes[450], .. nodes.Take(40)];
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        int ticks = 0, calls = 0, inflight = 0, peak = 0;
        int?[]? results = null;
        await BackgroundChecks.RunPingLoopAsync(TimeSpan.FromMilliseconds(10), () => results is null, async ct =>
        {
            ticks++;
            results = await BackgroundChecks.MeasureAsync(targets, () => ticks == 1, async (name, token) =>
            {
                Interlocked.Increment(ref calls);
                int active = Interlocked.Increment(ref inflight);
                lock (nodes) peak = Math.Max(peak, active);
                await Task.Delay(2, token);
                Interlocked.Decrement(ref inflight);
                return name == "Node 220" ? null : 36;
            }, ct);
            return results != null;
        }, cts.Token);
        Assert.Equal(2, ticks);
        Assert.Equal(43, calls);
        Assert.InRange(peak, 1, 6);
        Assert.NotNull(results);
        Assert.Equal(36, results[0]);
        Assert.Null(results[1]);
        Assert.Equal(36, results[2]);
    }

    [Fact]
    public async Task InFlightAutoPingYieldsWhenManualRunStarts()
    {
        var nodes = Enumerable.Range(0, 60).Select(i => new ServerNode { Name = $"Node {i}" }).ToArray();
        int calls = 0;
        var result = await BackgroundChecks.MeasureAsync(nodes, () => Volatile.Read(ref calls) > 0,
            (_, _) => { Interlocked.Increment(ref calls); return Task.FromResult<int?>(21); }, default);
        Assert.Null(result);
        Assert.InRange(calls, 1, 6);
    }

    [Fact]
    public void PublicMetadataReflectsSubscriptionWithoutProxyOptions()
    {
        var (nodes, _, _) = SubscriptionService.ParseSubscriptionYaml("""
            proxies:
              - {name: Germany, type: vless, server: example.invalid, port: 443, tls: true, network: grpc, reality-opts: {public-key: private-value}}
              - {name: Japan, type: hysteria2, server: example.invalid, port: 443, password: private-value}
              - {name: Spain, type: vless, server: example.invalid, port: 443, network: private-value}
            """);
        var data = nodes.Select(ServerNodeDto.FromNode).ToList();
        Assert.Equal("gRPC", data[0].Transport);
        Assert.Equal("REALITY", data[0].Security);
        Assert.Equal("QUIC", data[1].Transport);
        Assert.Equal("TLS", data[1].Security);
        Assert.Null(data[2].Transport);
        Assert.Null(data[2].Security);
        Assert.All(data, node => Assert.Equal("YAML", node.SourceFormat));
        Assert.DoesNotContain("private-value", JsonSerializer.Serialize(data));
        var uri = SubscriptionService.ParseSubscriptionYaml("vless://11111111-2222-3333-4444-555555555555@example.invalid:443?security=tls&type=tcp#Sample");
        Assert.Equal("URI", ServerNodeDto.FromNode(Assert.Single(uri.Nodes)).SourceFormat);
    }
}
