extern alias guard;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class WireGuardAndChainTests : IDisposable
{
    private readonly string _root = Directory.CreateTempSubdirectory("CarbonVPN-15-").FullName;
    public void Dispose() => Directory.Delete(_root, recursive: true);

    private static string Key() => Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
    private static string Conf(string secret) => $"""
        # synthetic
        [Interface]
        PrivateKey = {secret}
        Address = 172.16.0.2/32, fd00::2/128
        MTU = 1280
        DNS = 1.1.1.1, 1.0.0.1
        [Peer]
        PublicKey = {Key()}
        PresharedKey = {Key()}
        Endpoint = [2001:db8::1]:2408
        AllowedIPs = 0.0.0.0/0, ::/0
        Reserved = 1, 2, 255
        PersistentKeepalive = 25
        """;

    [Fact]
    public void Base64WireGuardProfilePreservesTheSinglePeer()
    {
        var parsed = SubscriptionPipeline.Default.Parse(Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(Conf(Key()))));
        Assert.True(parsed.Format.WasBase64Encoded);
        var node = Assert.Single(parsed.Nodes);
        Assert.Equal("wireguard", node.Protocol);
        Assert.Equal(2408, node.Port);
    }

    private static string Masque(string network)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return $"""
            proxies:
              - name: WARP
                type: masque
                server: 192.0.2.2
                port: 443
                ip: 172.16.0.2/32
                network: {network}
                private-key: {Convert.ToBase64String(key.ExportECPrivateKey())}
                public-key: {Convert.ToBase64String(key.ExportSubjectPublicKeyInfo())}
            """;
    }

    private static CatalogEntry Entry(string body) =>
        SubscriptionCatalog.Create(new(), new("", body), SubscriptionPipeline.Default.Parse(body).Nodes, new());

    private static CatalogEntry Proxy(string type = "socks5", int port = 1080) =>
        Entry($"proxies:\n  - {{name: Berlin, type: {type}, server: 127.0.0.2, port: {port}}}");

    private static UserChain Chain(ServerNode a, ServerNode b) =>
        new($"cvpn-{b.ProviderId}-chain-{Guid.NewGuid():N}", a.Name, b.Name);

    private static AppConfig Config(string? pinned = null) => new()
    {
        MainVpnEnabled = true, MainSelectionMode = "PinnedServer", MainPinnedServer = pinned,
        AutoPingEnabled = false, ApiSecret = Guid.NewGuid().ToString("N"),
        ApiPort = CoreSessionService.GetFreeLoopbackPort(true),
        MixedPort = CoreSessionService.GetFreeLoopbackPort(true),
        ProbePort = CoreSessionService.GetFreeLoopbackPort(true)
    };

    private async Task Validate(AppConfig cfg, List<ServerNode> nodes)
    {
        var yaml = MihomoConfigGenerator.Generate(cfg, nodes, false).Yaml;
        Assert.True(CoreYamlValidator.Validate(yaml, cfg.ApiPort, cfg.ApiSecret, out var error), error);
        Assert.True(guard::CarbonVPN.Protection.CoreYamlValidator.Validate(yaml, cfg.ApiPort, cfg.ApiSecret, out error), error);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(TestPaths.ResolveMihomoExe(), yaml, _root);
    }

    [Fact]
    public async Task FilePreviewAndDpapiRoundTripDoNotExposeSecret()
    {
        string secret = Key();
        string text = Conf(secret);
        var qr = new QrImport();
        var preview = qr.StageLocalConfig(text, "WARP");
        Assert.True(preview.IsLocal);
        Assert.Contains("WireGuard", preview.Description);
        Assert.DoesNotContain(secret, JsonSerializer.Serialize(preview));
        var catalog = new SubscriptionCatalog(_root);
        var staged = catalog.Stage(Entry(qr.Resolve(preview.Token)));
        Assert.Null(staged.Source!.PendingBody);
        var stored = catalog.Load(staged.Profile);
        var node = Assert.Single(stored.Nodes);
        Assert.True(node.RawProxy["private-key"] as string == secret);
        Assert.Equal("2001:db8::1", node.Server);
        Assert.Equal(true, node.RawProxy["remote-dns-resolve"]);
        Assert.Equal(25, node.RawProxy["persistent-keepalive"]);
        Assert.Equal([1, 2, 255], Assert.IsType<List<object?>>(node.RawProxy["reserved"]));
        Assert.DoesNotContain(secret, JsonSerializer.Serialize(ServerNodeDto.FromNode(node)));
        Assert.All(Directory.GetFiles(_root, "*", SearchOption.AllDirectories),
            path => Assert.DoesNotContain(secret, Encoding.UTF8.GetString(File.ReadAllBytes(path))));
        await Validate(Config(node.Name), [node]);
    }

    [Theory]
    [InlineData("PrivateKey", "bad")]
    [InlineData("PublicKey", "bad")]
    [InlineData("PresharedKey", "bad")]
    [InlineData("Address", "172.16.0.2/33")]
    [InlineData("Address", "example.invalid")]
    [InlineData("Reserved", "1,2")]
    [InlineData("Reserved", "1,2,256")]
    [InlineData("Endpoint", "[2001:db8::1]")]
    [InlineData("Endpoint", "example.invalid:65536")]
    [InlineData("AllowedIPs", "10.0.0.0/33")]
    [InlineData("MTU", "1")]
    [InlineData("DNS", "bad")]
    public void InvalidConfRejected(string field, string invalid)
    {
        string body = Conf(Key());
        string line = body.Split('\n').Single(l => l.StartsWith(field));
        Assert.Empty(SubscriptionPipeline.Default.Parse(body.Replace(line, field + " = " + invalid)).Nodes);
        Assert.Empty(SubscriptionPipeline.Default.Parse(body.Replace(line, line + "\n" + line)).Nodes);
        Assert.Empty(SubscriptionPipeline.Default.Parse(body + "\n[Peer]").Nodes);
        Assert.Empty(SubscriptionPipeline.Default.Parse(body + "\nPostUp = ignored").Nodes);
    }

    [Fact]
    public void WireGuardYamlChecksTransportKeyMaterialAndRequiredFields()
    {
        string body = $"""
            name: WARP
            type: wireguard
            server: example.invalid
            port: 2408
            ip: 172.16.0.2
            private-key: {Key()}
            public-key: {Key()}
            reserved: [1, 2, 3]
            """;
        Assert.Single(Entry(body).Nodes);
        Assert.Empty(Entry(body + "\nnetwork: tcp").Nodes);
        Assert.Empty(Entry(body.Replace("[1, 2, 3]", "[1, 2]")).Nodes);
        Assert.Empty(Entry(body.Replace("private-key:", "private-key: invalid")).Nodes);
        Assert.Empty(Entry(body.Replace("ip: 172.16.0.2", "")).Nodes);
        Assert.Empty(Entry(Conf(Convert.ToBase64String(new byte[32]))).Nodes);
    }

    [Fact]
    public async Task RestrictedAllowedIpsAreNeverWidened()
    {
        var node = Assert.Single(Entry(Conf(Key()).Replace("0.0.0.0/0, ::/0", "10.0.0.0/8, fd00::/64")).Nodes);
        var peer = Assert.IsType<Dictionary<string, object?>>(Assert.Single(Assert.IsType<List<object?>>(node.RawProxy["peers"])));
        Assert.Equal(["10.0.0.0/8", "fd00::/64"], Assert.IsType<List<string>>(peer["allowed-ips"]));
        Assert.True(UserChains.Eligible(node));
        await Validate(Config(node.Name), [node]);
    }

    [Theory]
    [InlineData("h2")]
    [InlineData("h3")]
    [InlineData("quic")]
    [InlineData("h3-l4proxy")]
    public async Task MasqueTransportAndKeys(string network)
    {
        string text = Masque(network);
        var standalone = string.Join('\n', text.Split('\n').Skip(1).Select(l => l.TrimStart(' ', '-')));
        Assert.Equal("masque", Assert.Single(Entry(standalone).Nodes).Protocol);
        var node = Assert.Single(Entry(text).Nodes);
        Assert.Equal(network != "h2", UserChains.RequiresUdp(node));
        Assert.Equal(network != "h3-l4proxy", ServerNodeDto.FromNode(node).CarriesUdp);
        await Validate(Config(node.Name), [node]);
        Assert.Empty(Entry(text.Replace("network: " + network, "network: bogus")).Nodes);
        Assert.Empty(Entry(text.Replace("172.16.0.2/32", "fd00::1/128")).Nodes);
        foreach (var field in new[] { "private-key", "public-key" })
        {
            string line = text.Split('\n').Single(l => l.TrimStart().StartsWith(field));
            Assert.Empty(Entry(text.Replace(line, "")).Nodes);
            Assert.Empty(Entry(text.Replace(line, "    " + field + ": " + Key())).Nodes);
        }
    }

    [Fact]
    public async Task StrictTwoHopPlanPreservesOriginalAndFailsClosedWithDns()
    {
        var first = Proxy().Nodes.Single();
        var last = Entry(Conf(Key())).Nodes.Single();
        var chain = Chain(first, last);
        var cfg = Config(chain.Id);
        cfg.UserChains = [chain];
        cfg.Tunnels = [new() { Id = "app", Name = "App", Enabled = true, AlwaysOn = false,
            Domains = ["app.invalid"], RouteMode = TunnelRouteMode.PinnedServer, TargetKey = chain.Id }];
        List<ServerNode> nodes = [first, last];
        UserChains.Expand(nodes, cfg.UserChains);
        Assert.Equal(3, nodes.Count);
        Assert.Equal(first.Name, nodes[2].RawProxy["dialer-proxy"]);
        Assert.DoesNotContain("dialer-proxy", last.RawProxy.Keys);
        Assert.Equal(last.ProviderId, nodes[2].ProviderId);
        Assert.Equal(2, NodeCatalog.BuildCountries(nodes).Sum(c => c.NodeCount));
        Assert.False(UserChains.Compatible(nodes[2], first));
        Assert.False(UserChains.Compatible(first, first));
        Assert.False(UserChains.Compatible(Proxy("http").Nodes.Single(), last));
        Assert.True(UserChains.Compatible(Proxy("http").Nodes.Single(), Entry(Masque("h2")).Nodes.Single()));
        var imported = Entry("proxies:\n - {name: A, type: socks5, server: 127.0.0.2, port: 80}\n - {name: B, type: socks5, server: 127.0.0.3, port: 81, dialer-proxy: A}");
        Assert.False(UserChains.Compatible(first, imported.Nodes[1]));
        await Validate(cfg, nodes);
        var backup = SettingsBackup.Capture(cfg, "amethyst");
        Assert.Equal(chain, Assert.Single(SettingsBackup.ReadBytes(backup.SerializeToUtf8Bytes()).UserChains!));
        foreach (bool on in new[] { true, false })
        {
            cfg.MainVpnEnabled = on;
            foreach (var remaining in new List<ServerNode>[] { [first], [last], [last, first] })
            {
                UserChains.Expand(remaining, cfg.UserChains);
                string expected = remaining.Count == 3 ? chain.Id : "REJECT";
                var gen = MihomoConfigGenerator.Generate(cfg, remaining, false);
                Assert.Equal(on ? expected : "DIRECT", gen.ActiveMainNode);
                var rule = gen.Plan.Rules.Single(r => r.Value == "app.invalid");
                Assert.Equal(expected, rule.Target);
                Assert.Equal("REJECT", rule.Fallback);
                Assert.NotEmpty(rule.Dns!);
                if (expected == "REJECT") Assert.Equal(["rcode://refused"], rule.Dns!);
                else Assert.All(rule.Dns!, d => Assert.EndsWith("#TUNNEL_app", d));
            }
        }
    }

    [Fact]
    public async Task EncryptedCatalogRestoresChainAndHotReloadBlocksLostHop()
    {
        var config = Config();
        var store = new ConfigStore(_root);
        store.Save(config);
        using var hop = new TcpListener(IPAddress.Parse("127.0.0.2"), 0);
        hop.Start();
        int port = ((IPEndPoint)hop.LocalEndpoint).Port;
        string first = $"proxies:\n  - {{name: Berlin, type: http, server: 127.0.0.2, port: {port}}}";
        string last = "proxies:\n  - {name: Tokyo, type: socks5, server: 127.0.0.3, port: 18081, udp: true}";
        UserChain chain;
        using (var app = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true })
        {
            await app.InitializeAsync();
            var a = Assert.Single((await app.ManageSubscriptionAsync(new("add", Source: first))).Servers);
            var b = (await app.ManageSubscriptionAsync(new("add", Source: last))).Servers.Single(n => n.Name == "Tokyo");
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.ChangeChainAsync(null, a.Id, a.Id));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.ChangeChainAsync(null, a.Id, "missing"));
            var snapshot = await app.ChangeChainAsync(null, a.Id, b.Id);
            chain = Assert.Single(snapshot.UserChains);
            Assert.Equal("Berlin → Tokyo", snapshot.Servers.Single(n => n.Id == chain.Id).Name);
            await app.SelectMainCountryAsync(b.CountryCode, chain.Id);
        }

        using var restored = new VpnController(_root, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
        await restored.InitializeAsync();
        Assert.Equal(chain, Assert.Single(restored.GetSnapshot().UserChains));
        Assert.True((await restored.StartCoreAsync(bypassForeignCheck: true)).CoreRunning);
        using var api = new MihomoApiClient(restored.ActiveApiPort!.Value, restored.ActiveApiSecret!);
        Assert.Equal(chain.Id, (await api.GetProxiesAsync())["MAIN-VPN"].Now);
        Assert.Equal(MihomoProcessSupervisor.RequiredVersion, await api.GetVersionAsync());
        var route = await api.ReadMainAsync(true, default);
        Assert.Equal(chain.Id, route.Id);
        Assert.Equal(chain.FirstId, route.FirstHop);
        Assert.Equal("127.0.0.2", Assert.Single(route.Addresses));

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ct = timeout.Token;
        using TcpClient local = new();
        await local.ConnectAsync(IPAddress.Loopback, config.MixedPort, ct);
        var input = local.GetStream();
        await input.WriteAsync("CONNECT 192.0.2.10:80 HTTP/1.1\r\nHost: 192.0.2.10:80\r\n\r\n"u8.ToArray(), ct);
        using var response = new StreamReader(input);
        Assert.Contains("200", await response.ReadLineAsync(ct));
        while (await response.ReadLineAsync(ct) is { Length: > 0 }) { }
        await input.WriteAsync("hello"u8.ToArray(), ct);
        while (true)
        {
            using var connection = await hop.AcceptTcpClientAsync(ct);
            var stream = connection.GetStream();
            using var reader = new StreamReader(stream);
            if (await reader.ReadLineAsync(ct) != "CONNECT 127.0.0.3:18081 HTTP/1.1") continue;
            while (await reader.ReadLineAsync(ct) is { Length: > 0 }) { }
            await stream.WriteAsync("HTTP/1.1 200 OK\r\n\r\n"u8.ToArray(), ct);
            // Simulate the exit on the same connection. No packets leave loopback.
            var hello = new byte[3];
            await stream.ReadExactlyAsync(hello, ct);
            Assert.Equal(new byte[] { 5, 1, 0 }, hello);
            await stream.WriteAsync(new byte[] { 5, 0 }, ct);
            var target = new byte[10];
            await stream.ReadExactlyAsync(target, ct);
            Assert.Equal(new byte[] { 5, 1, 0, 1, 192, 0, 2, 10, 0, 80 }, target);
            await stream.WriteAsync(new byte[] { 5, 0, 0, 1, 127, 0, 0, 3, 0, 80 }, ct);
            var data = new byte[5];
            await stream.ReadExactlyAsync(data, ct);
            await stream.WriteAsync(data, ct);
            await input.ReadExactlyAsync(data, ct);
            Assert.Equal("hello", Encoding.ASCII.GetString(data));
            Assert.Contains(await restored.GetRadarAsync(ct), item => item.CurrentChain.Contains("Berlin → Tokyo"));
            var traffic = await api.ReadTrafficAsync(ct);
            Assert.Contains(traffic.Rows, r => r.Provider == chain.ExitId[5..37] && r.Upload >= 5 && r.Download >= 5);
            Assert.DoesNotContain(traffic.Rows, r => r.Provider == chain.FirstId[5..37]);
            break;
        }
        hop.Stop();
        using var trap = new TcpListener(IPAddress.Parse("127.0.0.7"), 0);
        trap.Start();
        Assert.Null(await api.MeasureDelayAsync(chain.Id, $"http://{trap.LocalEndpoint}/", 1200, ct));
        Assert.False(trap.Pending());
        string profile = chain.FirstId[5..37];
        await restored.ManageSubscriptionAsync(new("edit", profile, Enabled: false));
        Assert.Equal("REJECT", (await api.GetProxiesAsync())["MAIN-VPN"].Now);
        await restored.ManageSubscriptionAsync(new("edit", profile, Enabled: true));
        Assert.Equal(chain.Id, (await api.GetProxiesAsync())["MAIN-VPN"].Now);
        await restored.ChangeChainAsync(chain.Id, "", "");
        Assert.Equal("REJECT", (await api.GetProxiesAsync())["MAIN-VPN"].Now);
        await restored.StopCoreAsync();
    }

    [Fact]
    public async Task GuardDoesNotAuthorizeAnImportedCrossProfileEdgeOrAnUnselectedExit()
    {
        var entry = Proxy().Nodes.Single();
        var last = Proxy(port: 1881).Nodes.Single();
        var chain = Chain(entry, last);
        List<ServerNode> nodes = [entry, last];
        UserChains.Expand(nodes, [chain]);
        var calls = new List<GuardMode>();
        GuardMonitor Monitor(string? pinned) => new(51, nodes.ToDictionary(n => n.Name),
            (_, _) => Task.FromResult(new MihomoApiClient.MainRoute(last.Name, [], entry.Name)),
            (_, _) => Task.FromResult(true),
            (request, _) => { calls.Add(request.Mode); return Task.FromResult(45L); }, pinned);
        Assert.False(await Monitor(chain.Id).CheckAsync(default));
        last.RawProxy["dialer-proxy"] = entry.Name;
        Assert.False(await Monitor(null).CheckAsync(default));
        Assert.Equal([GuardMode.Lock, GuardMode.Lock], calls);
    }

    [Fact]
    public async Task GuardRequiresExactFirstAndExitEvenAcrossChanges()
    {
        var first = Proxy().Nodes.Single();
        var last = Entry(Conf(Key())).Nodes.Single();
        var other = Proxy().Nodes.Single();
        var chain = Chain(first, last);
        List<ServerNode> nodes = [first, last, other];
        UserChains.Expand(nodes, [chain]);
        var catalog = nodes.ToDictionary(n => n.Name);
        var calls = new List<GuardRequest>();
        string entryId = first.Name, exitId = chain.Id;
        bool healthy = true;
        Action? switchDuringProbe = null;
        var monitor = new GuardMonitor(51, catalog,
            (_, _) => Task.FromResult(new MihomoApiClient.MainRoute(exitId, [], entryId)),
            (id, _) =>
            {
                Assert.Equal(chain.Id, id);
                switchDuringProbe?.Invoke();
                return Task.FromResult(healthy);
            },
            (request, _) => { calls.Add(request); return Task.FromResult(45L); }, chain.Id);
        Assert.True(await monitor.CheckAsync(default));
        Assert.Equal(first.Port, calls.First().Port);
        Assert.Equal(GuardMode.Connected, calls.Last().Mode);
        foreach (Action change in new Action[] { () => entryId = other.Name, () => exitId = last.Name,
                     () => healthy = false, () => entryId = chain.Id })
        {
            switchDuringProbe = change;
            Assert.False(await monitor.CheckAsync(default));
            Assert.Equal(GuardMode.Lock, calls.Last().Mode);
            switchDuringProbe = null;
            Assert.False(await monitor.CheckAsync(default));
            entryId = first.Name;
            exitId = chain.Id;
            healthy = true;
            Assert.True(await monitor.CheckAsync(default));
        }
        catalog.Remove(last.Name);
        Assert.False(await monitor.CheckAsync(default));
        Assert.Equal(GuardMode.Lock, calls.Last().Mode);
    }
}
