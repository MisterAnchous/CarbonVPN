extern alias guard;
using System.Net;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class SmartRuleTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-Lists-").FullName;
    public void Dispose() => Directory.Delete(_root, recursive: true);

    private sealed class Handler(Func<HttpRequestMessage, Task<string>> answer) : HttpMessageHandler
    {
        internal int Calls;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Interlocked.Increment(ref Calls);
            return new(HttpStatusCode.OK) { Content = new StringContent(await answer(request)) };
        }
    }

    private static string Body(bool ru) => (ru ? "+.ru\n+.xn--p1ai" : "+.doubleclick.net\nads.example.ru") +
        "\n" + string.Join('\n', Enumerable.Range(0, 110).Select(i => $"site{i}.example.org"));

    [Fact]
    public async Task ValidatedCacheSurvivesOfflineAndRejectsDamage()
    {
        var source = new SmartRuleSource(_root, true);
        var cfg = new AppConfig();
        Assert.Null(source.Load());
        Assert.False(source.Due(cfg));
        cfg.RuDirectEnabled = true;
        Assert.True(source.Due(cfg));
        using var client = new HttpClient(new Handler(req =>
        {
            Assert.Equal("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ru.list", req.RequestUri!.AbsoluteUri);
            return Task.FromResult(Body(true) + "\n+.ru");
        }));
        var list = await source.DownloadAsync(default, client);
        Assert.Equal(112, list.Domains.Length);
        source.Save(list);
        source.Set(cfg, source.Load());
        Assert.False(source.Due(cfg));
        Assert.Equal(list.Domains, source.Get(cfg)!.Domains);
        source.Save(list with { UpdatedAt = DateTimeOffset.UtcNow.AddDays(-2) });
        source.Set(cfg, source.Load());
        Assert.True(source.Due(cfg));
        using var offline = new HttpClient(new Handler(_ => throw new HttpRequestException()));
        await Assert.ThrowsAsync<HttpRequestException>(() => source.DownloadAsync(default, offline));
        Assert.Equal(list.Domains, source.Load()!.Domains);
        var path = Assert.Single(Directory.GetFiles(Path.Combine(_root, "rules")));
        File.AppendAllText(path, "\nchanged.invalid");
        Assert.Null(source.Load());
    }

    [Theory]
    [InlineData("<html>error</html>")]
    [InlineData("+.com")]
    [InlineData("+.*")]
    [InlineData("example.org,DIRECT")]
    [InlineData("127.0.0.1")]
    [InlineData("site.invalid\n  path: file")]
    [InlineData(" ")]
    [InlineData("")]
    public async Task InvalidResponseCannotBecomeProvider(string extra)
    {
        var source = new SmartRuleSource(_root, true);
        using var http = new HttpClient(new Handler(_ => Task.FromResult(extra == "" ? "+.ru" : Body(true) + "\n" + extra)));
        await Assert.ThrowsAsync<InvalidDataException>(() => source.DownloadAsync(default, http));
        Assert.Null(source.Load());
    }

    [Fact]
    public async Task LimitsAndCategoryAreEnforced()
    {
        var source = new SmartRuleSource(_root, false);
        foreach (string body in new[] { Body(true), Body(false) + new string('\n', SmartRuleSource.MaxBytes) })
        {
            using var http = new HttpClient(new Handler(_ => Task.FromResult(body)));
            await Assert.ThrowsAsync<InvalidDataException>(() => source.DownloadAsync(default, http));
        }
    }

    [Fact]
    public async Task FailedRefreshKeepsPreviousDateAndDomains()
    {
        var source = new SmartRuleSource(_root, true);
        using var success = new HttpClient(new Handler(_ => Task.FromResult(Body(true))));
        var old = (await source.DownloadAsync(default, success)) with { UpdatedAt = DateTimeOffset.UtcNow.AddDays(-4) };
        source.Save(old);
        using var failed = new HttpClient(new Handler(_ => Task.FromResult("<html>outage</html>")));
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, SmartRuleClient = failed };
        await app.InitializeAsync();
        await app.SetSmartRuleAsync("ruDirect", true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (!app.GetSnapshot().RuDirect.UpdateFailed) await Task.Delay(20, timeout.Token);
        Assert.Equal(old.UpdatedAt, app.GetSnapshot().RuDirect.UpdatedAt);
        Assert.Equal(old.Domains, source.Load()!.Domains);
    }

    [Fact]
    public async Task MissingListDoesNotBlockOrOverwriteAnotherRule()
    {
        var pending = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var handler = new Handler(req => req.RequestUri!.AbsolutePath.Contains("ads")
            ? pending.Task : throw new HttpRequestException());
        using var http = new HttpClient(handler);
        using var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true, SmartRuleClient = http };
        await app.InitializeAsync();
        Assert.Equal(0, handler.Calls);
        await Assert.ThrowsAsync<ArgumentException>(() => app.SetSmartRuleAsync("unknown", true));
        await app.SetSmartRuleAsync("adBlock", true);
        await app.SetSmartRuleAsync("ruDirect", true);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
        while (!app.GetSnapshot().RuDirect.UpdateFailed || !app.GetSnapshot().AdBlock.Updating)
            await Task.Delay(20, timeout.Token);
        Assert.Null(app.GetSnapshot().RuDirect.UpdatedAt);
        await app.SetSmartRuleAsync("adBlock", false);
        pending.SetResult(Body(false));
        await app.SetSmartRuleAsync("adBlock", true);
        while (app.GetSnapshot().AdBlock.UpdatedAt == null || app.GetSnapshot().AdBlock.Updating)
            await Task.Delay(20, timeout.Token);
        var cfg = new ConfigStore(_root).Load();
        Assert.True(cfg.AdBlockEnabled && cfg.RuDirectEnabled);
        var backup = SettingsBackup.Capture(cfg, "amethyst");
        string path = Path.Combine(_root, "copy.carbonbackup");
        backup.Write(path);
        var restored = new AppConfig();
        SettingsBackup.Read(path).Apply(restored, []);
        Assert.True(restored.AdBlockEnabled && restored.RuDirectEnabled);
        Assert.DoesNotContain("doubleclick", File.ReadAllText(path) + JsonSerializer.Serialize(app.GetSnapshot()));
    }
}
