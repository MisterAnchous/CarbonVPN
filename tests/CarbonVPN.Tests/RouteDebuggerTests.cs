extern alias guard;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using G = guard::CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class RouteDebuggerTests
{
    private static AppConfig Profile() => new()
    {
        MainVpnEnabled = false,
        ApiSecret = new string('a', 64),
        Tunnels =
        [
            new() { Id = "a", ProcessPaths = [@"C:\Program Files\A\sample.exe"], RouteMode = TunnelRouteMode.Direct },
            new() { Id = "b", ProcessPaths = [@"D:\Apps\sample.exe"], RouteMode = TunnelRouteMode.Block },
            new() { Id = "broad", Domains = ["example.org"], IpCidrs = ["203.0.113.0/24", "2001:db8::/32"], RouteMode = TunnelRouteMode.Block },
            new() { Id = "later", Domains = ["example.org", "child.example.org"], Processes = ["sample.exe"],
                IpCidrs = ["203.0.113.128/25"], RouteMode = TunnelRouteMode.Direct }
        ]
    };

    private static RouteAnalyzer Analyze(AppConfig cfg) => new(MihomoConfigGenerator.Generate(cfg, [], false).Plan);

    [Fact]
    public async Task LiteralPathWorksInBothSchemasAndRealCore()
    {
        var cfg = Profile();
        var generated = MihomoConfigGenerator.Generate(cfg, [], false);
        Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? client), client);
        Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? guardError), guardError);
        var dir = Directory.CreateTempSubdirectory("CarbonPaths-");
        try { await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, dir.FullName); }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(@"\\server\share\x.exe")]
    [InlineData(@"C:\..\app.exe")]
    [InlineData(@"C:\bad,REJECT\app.exe")]
    [InlineData(@"C:\app*.exe")]
    [InlineData(@"C:\app:other.exe")]
    [InlineData(@"C:relative.exe")]
    [InlineData(@"C:\app.dll")]
    public void PathValidationRejectsNonLiteralInputs(string path)
    {
        Assert.Empty(CoreConfigSchema.NormalizeProcessPath(path));
        Assert.False(CoreConfigSchema.ValidateRule($"PROCESS-PATH,{path},TUNNEL_x", null, null, out _));
    }

    [Theory]
    [InlineData(@"c:\program files\a\Sample.exe", "child.example.org", "a", "DIRECT")]
    [InlineData(@"D:\Apps\sample.exe", "site.net", "b", "REJECT")]
    [InlineData(@"C:\C\sample.exe", "site.net", "later", "DIRECT")]
    [InlineData(@"C:\x.exe", "child.example.org", "broad", "REJECT")]
    [InlineData(@"C:\x.exe", "203.0.113.130", "broad", "REJECT")]
    [InlineData(@"C:\x.exe", "2001:db8::2", "broad", "REJECT")]
    [InlineData(@"C:\x.exe", "notexample.org", null, "DIRECT")]
    public void FirstMatch(string path, string host, string? id, string target)
    {
        var config = Profile();
        var query = new RouteQuery(ProcessPath: path, Host: host);
        if (host.Contains(':'))
        {
            config.Ipv6Enabled = false;
            var disabled = Analyze(config).Predict(query);
            Assert.Equal("REJECT", disabled.Target);
            Assert.Equal("System", disabled.Source);
            Assert.Null(disabled.TunnelId);
            config.Ipv6Enabled = true;
        }
        var p = Analyze(config).Predict(query);
        Assert.Equal(id, p.TunnelId);
        Assert.Equal(target, p.Target);
        Assert.True(p.Priority > 0);
    }

    [Fact]
    public void PresetPriorityConflictsMissingDataAndChromeCondition()
    {
        var cfg = Profile();
        cfg.GeminiCalibrationEnabled = true;
        cfg.Tunnels.Last().Domains.Add("gemini.google.com");
        var analyzer = Analyze(cfg);
        var conflicts = analyzer.Conflicts();
        Assert.Contains(conflicts, c => c.Reason == "duplicate" && c.Condition == "example.org");
        Assert.Contains(conflicts, c => c.Reason == "shadow" && c.Condition == "child.example.org");
        Assert.Contains(conflicts, c => c.Reason == "shadow" && c.Condition == "203.0.113.128/25");
        Assert.Contains(conflicts, c => c.Reason == "overlap" && c.Condition == "sample.exe");
        Assert.Contains(conflicts, c => c.Reason == "preset" && c.Source == "Gemini");
        Assert.Equal("Gemini", analyzer.Predict(new(Host: "gemini.google.com")).Source);
        Assert.Equal("PROCESS-PATH", Analyze(Profile()).Predict(new("sample.exe", Host: "x.test")).Missing);
        var chrome = new RouteQuery("chrome.exe", Host: "other.net", DestinationIp: "192.0.2.2",
            Network: "UDP", DestinationPort: "443");
        Assert.Equal("Local", analyzer.Predict(chrome).Source);
        Assert.Equal("Default", analyzer.Predict(chrome with { Network = "TCP" }).Source);
        Assert.Equal("NETWORK", analyzer.Predict(chrome with { Network = "" }).Missing);
        Assert.Equal("System", analyzer.Predict(chrome with { Host = "127.0.0.1" }).Source);
    }

    [Fact]
    public void CompetingProcessAndSiteRulesAreReportedForTheSameQuery()
    {
        var conflicts = new List<RouteConflict>();
        var winner = Analyze(Profile()).Predict(new("sample.exe", Host: "example.org"), conflicts);
        Assert.Equal("broad", winner.TunnelId);
        Assert.Equal("reasonBlock", winner.Reason);
        Assert.Contains(conflicts, c => c.Condition == "sample.exe" && c.Reason == "competing");
    }

    [Fact]
    public async Task PreviewAndUndoAreScopedToOneProfileAndPreserveFavorites()
    {
        var dir = Directory.CreateTempSubdirectory("CarbonUndo-");
        try
        {
            var store = new ConfigStore(dir.FullName);
            store.Save(Profile());
            using var app = new VpnController(dir.FullName, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            var bytes = File.ReadAllBytes(store.ConfigPath);
            var query = new RouteQuery(ProcessPath: @"D:\Apps\sample.exe");
            var assignment = new RouteAssignment("", "", "a", ProcessPath: query.ProcessPath);
            var preview = await app.AnalyzeRouteAsync(query, assignment: assignment);
            Assert.Equal("a", preview.Prediction!.TunnelId);
            Assert.Equal(bytes, File.ReadAllBytes(store.ConfigPath));
            Assert.False(app.GetSnapshot().CanUndoRoute);
            await app.ReassignRadarItemAsync("", "", "a", processPath: query.ProcessPath);
            Assert.True(app.GetSnapshot().CanUndoRoute);
            await app.SetTunnelFavoriteAsync("b", true);
            Assert.Equal("b", (await app.AnalyzeRouteAsync(query, undo: true)).Prediction!.TunnelId);
            var restored = await app.UndoRouteAsync();
            Assert.True(restored.Tunnels.Single(t => t.Id == "b").IsFavorite);
            Assert.Equal("b", Analyze(store.Load()).Predict(query).TunnelId);
            Assert.False(restored.CanUndoRoute);
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.UndoRouteAsync());
        }
        finally { dir.Delete(true); }
    }
}
