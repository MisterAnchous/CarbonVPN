using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class VpsTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("VpsWizard-");
    private static readonly string Key = "SHA256:" + new string('A', 43);
    private const string Address = "192.0.2.15";
    public void Dispose() => _root.Delete(true);

    private sealed class FakeHost : IVpsHost
    {
        internal readonly List<string> Calls = [];
        internal bool Existing, FailCommit, FailRollback, Drop;
        internal byte[]? Password;
        public Task<string> FingerprintAsync(VpsEndpoint endpoint, CancellationToken ct)
        {
            Calls.Add("key");
            return Task.FromResult(Key);
        }

        public Task<VpsInspection> InspectAsync(VpsEndpoint endpoint, string verified, byte[] password, CancellationToken ct)
        {
            Calls.Add("inspect");
            Password = password;
            Assert.Equal(Key, verified);
            Assert.True(password.Length > 0);
            return Task.FromResult(new VpsInspection(Existing, 500, 3000));
        }

        public Task<int> DeployAsync(byte[]? config, CancellationToken ct)
        {
            Calls.Add("install");
            Assert.Equal(Existing, config == null);
            if (Drop) throw new IOException();
            return Task.FromResult(35);
        }

        public Task FinishAsync(VpsOperation operation, CancellationToken ct)
        {
            Calls.Add(operation.ToString());
            if (FailCommit && operation == VpsOperation.Commit || FailRollback && operation == VpsOperation.Rollback)
                throw new IOException();
            if (operation == VpsOperation.Commit) Existing = true;
            return Task.CompletedTask;
        }

        public void Dispose() { }
    }

    private static VpsChange KeyRequest() =>
        new() { Action = "fingerprint", Address = Address, Port = 2200, Country = "RU", Confirm = true };
    private static VpsChange Next(string action, string? token) => new() { Action = action, Token = token, Confirm = true };
    private static async Task<VpsResult> Inspect(VpnController app)
    {
        var key = await app.VpsAsync(KeyRequest());
        Assert.Equal("fingerprint", key.State);
        var ready = await app.VpsAsync(new()
            { Action = "inspect", Token = key.Token, Password = "unit-password", Fingerprint = Key, Confirm = true });
        Assert.Equal("ready", ready.State);
        return ready;
    }

    private VpnController Create(FakeHost host, bool vless = true, bool quic = true, bool udp = true) =>
        new(_root.FullName, TestPaths.ResolveRuntimeDir())
        {
            IsSelfTestMode = true, TestVps = () => host,
            TestVpsProbe = (node, _) => Task.FromResult(new ExitResult(node.Protocol == "vless" ? vless : quic, udp))
        };

    [Fact]
    public void DatagramCheckRequiresACompleteAnswerMatchingTheOriginalRequest()
    {
        var query = Convert.FromHexString("123401000001000000000000076578616D706C6503636F6D0000010001");
        var answer = Convert.FromHexString("123481800001000100000000076578616D706C6503636F6D0000010001C00C000100010000003C0004C0000201");
        Assert.True(IsolatedExit.IsDnsAnswer(query, answer));
        Assert.True(IsolatedExit.IsDnsAnswer(query, [.. answer[..query.Length], .. query[12..^4], .. answer[(query.Length + 2)..]]));
        for (int length = 0; length < answer.Length; length++)
            Assert.False(IsolatedExit.IsDnsAnswer(query, answer[..length]));
        foreach (var index in new[] { 0, 3, 5, 7, 13, 30, 32, 34, 40 })
        {
            var bad = answer.ToArray();
            bad[index] ^= 1;
            Assert.False(IsolatedExit.IsDnsAnswer(query, bad));
        }
        answer[7] = 2;
        Assert.False(IsolatedExit.IsDnsAnswer(query, answer));
        Assert.True(IsolatedExit.IsDnsAnswer(query, [.. answer, .. answer[query.Length..]]));
        answer[2] |= 2;
        Assert.False(IsolatedExit.IsDnsAnswer(query, [.. answer, .. answer[query.Length..]]));
    }

    [Fact]
    public async Task FingerprintMismatchNeverSubmitsPasswordOrRunsInspection()
    {
        var host = new FakeHost();
        using var app = Create(host);
        await app.InitializeAsync();
        var key = await app.VpsAsync(KeyRequest());
        var request = JsonSerializer.Deserialize<VpsChange>("""
            {"Action":"inspect","Password":"dummy","Fingerprint":"wrong","Confirm":true,"Token":"TOKEN"}
            """.Replace("TOKEN", key.Token))!;
        Assert.True(request.HasPassword);
        Assert.DoesNotContain("dummy", JsonSerializer.Serialize(request));
        Assert.Equal("mismatch", (await app.VpsAsync(request)).State);
        Assert.False(request.HasPassword);
        Assert.Equal(["key"], host.Calls);
        Assert.Throws<VpsException>(() => SshVpsHost.Command(VpsOperation.Deploy, "bad;input", new string('f', 32)));
        Assert.DoesNotContain("dummy", SshVpsHost.Command(VpsOperation.Deploy, new string('a', 32), new string('f', 32)));
    }

    [Theory]
    [InlineData("127.0.0.1",22)]
    [InlineData("169.254.169.254",22)]
    [InlineData("10.2.3.4",22)]
    [InlineData("invalid;command",22)]
    [InlineData("192.0.2.1",0)]
    [InlineData("192.0.2.1",443)]
    public void OnlyOnePublicLiteralAndValidSshPort(string host, int port) =>
        Assert.Throws<VpsException>(() => VpsEndpoint.Parse(host, port, "RU"));

    [Theory]
    [InlineData(true, true, true, 2)]
    [InlineData(true, true, false, 1)]
    [InlineData(false, true, true, 1)]
    [InlineData(true, false, true, 1)]
    [InlineData(false, false, false, 0)]
    public async Task OnlyVerifiedProfilesEnterReviewedCatalog(bool tcp, bool quic, bool udp, int count)
    {
        var host = new FakeHost();
        using var app = Create(host, tcp, quic, udp);
        await app.InitializeAsync();
        var ready = await Inspect(app);
        Assert.All(host.Password!, b => Assert.Equal(0, b));
        Assert.Equal(["key", "inspect"], host.Calls);
        bool testing = false;
        var preview = await app.VpsAsync(Next("install", ready.Token), onTesting: () => testing = true);
        Assert.True(testing);
        Assert.Empty(app.GetSnapshot().Servers);
        Assert.Equal(count == 0 ? "probe" : "preview", preview.State);
        Assert.Equal(count, preview.Count);
        if (count == 0)
        {
            Assert.True(preview.ServerRestored);
            Assert.Equal("Rollback", host.Calls.Last());
            return;
        }

        var saved = await app.VpsAsync(Next("save", preview.Token));
        Assert.Equal("saved", saved.State);
        Assert.Contains(app.GetSnapshot().Servers, s => s.IsPersonalServer && s.Id == saved.ServerId);
        Assert.Equal("Commit", host.Calls.Last());
        Assert.Equal(count, app.GetSnapshot().Servers.Count);
        Assert.All(app.GetSnapshot().Servers, n => Assert.True(n.IsPersonalServer));
        using var again = Create(host);
        await again.InitializeAsync();
        Assert.Equal(count, again.GetSnapshot().Servers.Count);
        Assert.All(again.GetSnapshot().Servers, n => Assert.True(n.IsPersonalServer));
        Assert.All(again.GetSnapshot().Servers, n => Assert.Equal(udp, n.CarriesUdp));
        Assert.DoesNotContain("unit-password", File.ReadAllText(new ConfigStore(_root.FullName).ConfigPath));
        if (count == 2)
        {
            var update = await Inspect(again);
            Assert.True(update.Existing);
            var upgraded = await again.VpsAsync(Next("update", update.Token));
            Assert.Equal("preview", upgraded.State);
            Assert.Equal("saved", (await again.VpsAsync(Next("save", upgraded.Token))).State);
            var remove = await Inspect(again);
            Assert.Equal("removed", (await again.VpsAsync(Next("remove", remove.Token))).State);
            Assert.Equal("Remove", host.Calls.Last());
            Assert.Equal(count, again.GetSnapshot().Servers.Count);
        }
    }

    [Theory]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    [InlineData(false, true, true)]
    [InlineData(false, false, false)]
    public async Task CancellationSshLossOrCommitFailureAreSeparateFromClientRollback(bool drop, bool commit, bool rollback)
    {
        var host = new FakeHost { Drop = drop, FailCommit = commit, FailRollback = rollback };
        using var app = Create(host);
        await app.InitializeAsync();
        var ready = await Inspect(app);
        var value = await app.VpsAsync(Next("install", ready.Token));
        if (!drop)
        {
            Assert.Equal("preview", value.State);
            value = await app.VpsAsync(Next(commit ? "save" : "cancel", value.Token));
        }
        Assert.Equal(!rollback, value.ServerRestored);
        Assert.Equal("Rollback", host.Calls.Last());
        if (commit) Assert.True(value.ClientRestored);
        Assert.Empty(app.GetSnapshot().Servers);
        using var again = Create(host);
        await again.InitializeAsync();
        Assert.Empty(again.GetSnapshot().Servers);
    }

    [Theory]
    [InlineData("en", "ru")]
    [InlineData("ru", "en")]
    [InlineData("zh-CN", "en")]
    public async Task StaleReviewAndWriteConflictLeaveTheEarlierCatalogIntact(string initialLanguage, string changedLanguage)
    {
        var store = new ConfigStore(_root.FullName, () => initialLanguage);
        Assert.Equal(initialLanguage, store.Load().Language);
        var host = new FakeHost();
        using var app = Create(host);
        await app.InitializeAsync();
        await app.ManageSubscriptionAsync(new("add", Source:
            "proxies:\n  - {name: Germany, type: socks5, server: 127.0.0.2, port: 34567}"));
        var ready = await Inspect(app);
        var value = await app.VpsAsync(Next("install", ready.Token));
        Assert.Equal("preview", value.State);
        var edited = store.Load();
        Assert.Equal(initialLanguage, edited.Language);
        Assert.NotEqual(edited.Language, changedLanguage);
        edited.Language = changedLanguage;
        store.Save(edited);
        Assert.Equal(changedLanguage, store.Load().Language);
        var result = await app.VpsAsync(Next("save", value.Token));
        Assert.Equal("write", result.State);
        Assert.True(result.ClientRestored);
        Assert.True(result.ServerRestored);
        Assert.Single(app.GetSnapshot().Servers);
        Assert.Equal(changedLanguage, store.Load().Language);
    }

    [Fact]
    public async Task ProfilesArePinnedAndTransportFallbackDoesNotRequireProviderRules()
    {
        using var pack = VpsPackage.Generate(Address, "RU");
        using var server = JsonDocument.Parse(pack.ServerConfig);
        var reality = server.RootElement.GetProperty("inbounds")[0].GetProperty("tls").GetProperty("reality");
        string yaml = pack.ClientYaml(true, true);
        Assert.DoesNotContain(reality.GetProperty("private_key").GetString()!, yaml);
        Assert.DoesNotContain("PRIVATE KEY", yaml);
        var nodes = SubscriptionService.ParseSubscriptionYaml(yaml).Nodes;
        Assert.Equal(2, nodes.Count);
        var hy = nodes.Single(n => n.Protocol == "hysteria2");
        var tcp = nodes.Single(n => n.Protocol == "vless");
        Assert.Equal(64, hy.RawProxy["fingerprint"]!.ToString()!.Length);
        Assert.True(tcp.RawProxy.ContainsKey("reality-opts"));
        Assert.Equal("RU", tcp.CountryCode);
        var config = new AppConfig
        {
            MainPinnedServer = hy.Name, MainSelectionMode = "PinnedServer", ProviderRulesEnabled = false,
            Tunnels = [new() { Id = "game", Enabled = true, RouteMode = TunnelRouteMode.PinnedServer,
                TargetKey = hy.Name, Processes = ["game.exe"] }]
        };
        Assert.Null(RecoveryRoute.Create(config, nodes));
        foreach (var n in nodes) n.IsPersonalServer = true;
        var generated = MihomoConfigGenerator.Generate(config, nodes, enableTun: false);
        Assert.Equal(2, generated.RecoveryRoutes.Length);
        Assert.All(generated.RecoveryRoutes, r => Assert.Equal([hy.Name, tcp.Name], r.Options()));
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), generated.Yaml, _root.FullName);
    }
}
