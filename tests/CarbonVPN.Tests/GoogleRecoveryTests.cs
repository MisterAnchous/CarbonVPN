extern alias guard;
using System.Diagnostics;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Xunit;
using Xunit.Abstractions;
using G = guard::CarbonVPN.Protection;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class GoogleRecoveryTests(ITestOutputHelper log)
{
    private const string Login = "www.googleapis.com";
    private const string Main = "Germany #1", Backup = "Germany #2", Other = "Germany #3";
    private static readonly GoogleService Code = GoogleService.Code, Web = GoogleService.Web;
    private static readonly string Helper = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        @"Programs\Antigravity\resources\bin\language_server.exe");
    private static readonly GeminiProbeResult Ok = new(GeminiProbeVerdict.Clean, 200, ElapsedMs: 120);
    private static readonly GeminiProbeResult Timeout = new(GeminiProbeVerdict.NetworkError, Detail: "timeout");

    private const string GeminiApp = "<meta name=\"application-name\" content=\"Gemini\"><script>var app='BardChatUi'</script>";
    private sealed class VoiceEndpoint(int major) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            Assert.Equal(HttpMethod.Head, request.Method);
            Assert.Equal("https://aicode.googleapis.com/", request.RequestUri?.AbsoluteUri);
            Assert.Equal(System.Net.HttpVersion.Version20, request.Version);
            Assert.Equal(HttpVersionPolicy.RequestVersionExact, request.VersionPolicy);
            Assert.Null(request.Content);
            Assert.Null(request.Headers.Authorization);
            Assert.False(request.Headers.Contains("Cookie"));
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.Unauthorized)
                { Version = new Version(major, 0) });
        }
    }

    [Theory]
    [InlineData(2, GeminiProbeVerdict.Clean)]
    [InlineData(1, GeminiProbeVerdict.NetworkError)]
    public async Task VoiceChecksHttp2TransportWithoutAudioOrCredentials(int major, GeminiProbeVerdict expected)
    {
        using var client = new HttpClient(new VoiceEndpoint(major));
        var result = await MihomoGeminiNodeProber.CheckEndpointAsync(client, Code.Companion, TimeSpan.FromSeconds(2), default);
        Assert.Equal(expected, result?.Verdict);
    }

    [Fact]
    public void ReusedVoiceStreamNeedsNewUploadAndTwoSamplesWithoutAReply()
    {
        var item = new GoogleRecovery(Code);
        long now = Environment.TickCount64;
        var socket = new MihomoConnectionItem
        {
            Id = "123", Chains = [Main, Code.Gate], Upload = 500, Download = 1024,
            Metadata = new() { Network = "tcp", Host = Code.Companion, DestinationPort = "443" }
        };
        Assert.Equal(Code.Host, item.Due([socket], null, now));
        Assert.Null(item.Due([socket], null, now + 5000));
        Assert.Null(item.Due([socket], null, now + 7000));
        Assert.False(item.Stalled(socket, Main));
        socket.Upload += 512;
        Assert.Null(item.Due([socket], null, now + 9000));
        Assert.False(item.Stalled(socket, Main));
        Assert.Equal(Code.Companion, item.Due([socket], null, now + 11000));
        Assert.True(item.Stalled(socket, Main));
        socket.Download++;
        Assert.False(item.Stalled(socket, Main));
    }

    [Fact]
    public async Task SignedInRegionRejectionFindsNextBatchEvenWithoutAStandby()
    {
        var item = new GoogleRecovery(Web);
        var checkedHosts = new System.Collections.Concurrent.ConcurrentBag<string>();
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            Assert.NotEqual(Main, node);
            if (node == Other) checkedHosts.Add(host);
            return Task.FromResult<GeminiProbeResult?>(node == Other ? Ok : Timeout);
        }
        string[] candidates = [Main, Backup, "another", Other];
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, candidates, Probe, default, regionRejected: true));
        Assert.Equal(2, item.Checked);
        Assert.Equal("recovering", item.Snapshot(Main).State);
        Assert.Equal(Other, await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, candidates, Probe, default));
        Assert.Equal(Web.Hosts.Order(), checkedHosts.Order());
    }

    private sealed class PublicPages(string app, string geo, int geoStatus = 200) : HttpMessageHandler
    {
        internal int Calls;
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            bool web = Calls++ == 0;
            Assert.Equal(HttpMethod.Get, request.Method);
            Assert.Equal(web ? "https://gemini.google.com/app" : "https://www.google.com/", request.RequestUri?.AbsoluteUri);
            Assert.False(request.Headers.Contains("Cookie"));
            Assert.Null(request.Headers.Authorization);
            return Task.FromResult(new HttpResponseMessage((System.Net.HttpStatusCode)(web ? 200 : geoStatus))
            {
                Content = new StringContent(web ? app : geo, System.Text.Encoding.UTF8, "text/html")
            });
        }
    }

    [Theory]
    [InlineData(GeminiApp, "{\"MgUcDb\":\"RU\"}", 200, GeminiProbeVerdict.GeoBlocked, 2)]
    [InlineData(GeminiApp, "{\"MgUcDb\":\"DE\",\"B4pZbd\":\"RU\"}", 200, GeminiProbeVerdict.GeoBlocked, 2)]
    [InlineData(GeminiApp, "{\"MgUcDb\":\"DE\"}", 200, GeminiProbeVerdict.Clean, 2)]
    [InlineData(GeminiApp, "Consent required", 200, GeminiProbeVerdict.Inconclusive, 2)]
    [InlineData(GeminiApp, "{\"MgUcDb\":\"ZZ\"}", 200, GeminiProbeVerdict.Inconclusive, 2)]
    [InlineData(GeminiApp, "Sign in", 302, GeminiProbeVerdict.Inconclusive, 2)]
    [InlineData(GeminiApp + "<script>{\"MgUcDb\":\"RU\"}</script>", "", 200, GeminiProbeVerdict.GeoBlocked, 1)]
    [InlineData(GeminiApp, "Retry later", 429, GeminiProbeVerdict.Inconclusive, 2)]
    [InlineData("Sign in", "", 200, GeminiProbeVerdict.Inconclusive, 1)]
    [InlineData("<div>Gemini пока недоступна в вашем регионе. (1060)</div>", "", 200, GeminiProbeVerdict.GeoBlocked, 1)]
    [InlineData(GeminiApp + "<script>Gemini пока недоступна в вашем регионе. (1060)</script>",
        "{\"B4pZbd\":\"DE\"}", 200, GeminiProbeVerdict.Clean, 2)]
    public async Task AppShellAloneCannotConfirmTheExitRegion(string app, string geo, int status,
        GeminiProbeVerdict verdict, int calls)
    {
        var pages = new PublicPages(app, new string(' ', 196 * 1024) + geo, status);
        using var client = new HttpClient(pages);
        var result = await MihomoGeminiNodeProber.CheckEndpointAsync(client, Web.Host, TimeSpan.FromSeconds(4), default);
        Assert.Equal(verdict, result?.Verdict);
        Assert.Equal(calls, pages.Calls);
        if (status == 429) Assert.Equal(status, result?.StatusCode);
    }

    [Fact]
    public async Task QuicKeepsTheGeminiRegionCheckActiveWithoutImplyingATcpStall()
    {
        var item = new GoogleRecovery(Web);
        long start = Environment.TickCount64;
        var quic = new MihomoConnectionItem
        {
            Id = "web-quic", Chains = [Main, Web.Gate], Upload = 500,
            Metadata = new() { Network = "udp", Host = Web.Host, DestinationPort = "443" }
        };
        Assert.Equal(Web.Host, item.Due([], null, start));
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup],
            (_, _, _) => Task.FromResult<GeminiProbeResult?>(Ok), default));
        Assert.Null(item.Due([quic], null, start + 5000));
        Assert.Null(item.Due([quic], null, start + 8000));
        Assert.False(item.Stalled(quic, Main));
        Assert.Null(item.Due([], null, start + 60_000));
        Assert.Equal(Web.Host, item.Due([quic], null, start + 60_000));
    }

    [Fact]
    public async Task UnknownRegionMustNotShowReadyEvenWhenStandbyIsVerified()
    {
        var item = new GoogleRecovery(Web);
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken ct) =>
            Task.FromResult<GeminiProbeResult?>(node == Main && host == Web.Host
                ? new(GeminiProbeVerdict.Inconclusive, 200) : Ok);
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup], Probe, default));
        var snapshot = item.Snapshot(Main);
        Assert.Equal("access", snapshot.State);
        Assert.Equal(Backup, snapshot.Standby);
    }

    [Fact]
    public async Task AReportedExitIsNotOfferedAgainAsAMainRouteOrBackup()
    {
        var item = new GoogleRecovery(Web);
        bool broken = false;
        var seen = new HashSet<string>();
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken ct)
        {
            seen.Add(node);
            return Task.FromResult<GeminiProbeResult?>(broken && node == Backup ? Timeout : Ok);
        }
        string[] candidates = [Main, Backup, Other];
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, candidates, Probe, default));
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
        Assert.Equal(Backup, await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, candidates, Probe, default, Backup));
        item.Switched(Backup, Web.Host, Environment.TickCount64 - 180_000, Main);
        seen.Clear();
        Assert.Equal(Backup, await item.ChooseAsync(Main, Backup, Web.Host, Web.Hosts, candidates, Probe, default));
        Assert.Equal(Other, item.Snapshot(Backup).Standby);
        broken = true;
        Assert.Equal(Other, await item.ChooseAsync(Main, Backup, Web.Host, Web.Hosts, candidates, Probe, default));
        Assert.DoesNotContain(Main, seen);
        item.Switched(Other, Web.Host, Environment.TickCount64, Backup);
        seen.Clear();
        Assert.Equal(Other, await item.ChooseAsync(Main, Other, Web.Host, Web.Hosts, candidates, Probe, default));
        Assert.Equal("empty", item.Snapshot(Other).State);
        Assert.Equal([Other], seen);
    }

    [Theory]
    [InlineData(false, "unchanged")]
    [InlineData(true, "limited")]
    public async Task UserSwitchRechecksAccessAndRejectsChangedOrThrottledStandby(bool limited, string state)
    {
        var item = new GoogleRecovery(Web);
        int calls = 0;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken ct)
        {
            calls++;
            return Task.FromResult<GeminiProbeResult?>(new(GeminiProbeVerdict.Inconclusive, 429));
        }
        string[] candidates = limited ? [Backup] : [Other];
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, candidates, Probe, default, Backup));
        Assert.Equal(limited ? 1 : 0, calls);
        Assert.Equal(state, item.Snapshot(Main).State);
        Assert.Null(item.Snapshot(Main).Standby);
    }

    private static AppConfig Config() => new()
    {
        MainVpnEnabled = true, MainSelectionMode = "PinnedServer", MainPinnedServer = Main,
        GeminiCalibrationEnabled = true, Google = new(Web: Other, Code: Backup, Main: Main),
        ChromeCompatibilityEnabled = false, ApiPort = 28956, ApiSecret = Guid.NewGuid().ToString("N")
    };

    private static GeneratedMihomoConfig Generate(AppConfig config)
    {
        var nodes = new[] { Main, Backup, Other }.Select(name => new ServerNode
        {
            CountryCode = "DE", Name = name, Protocol = "socks5", Server = "127.0.0.2", Port = 7890,
            RawProxy = new() { ["type"] = "socks5", ["name"] = name, ["server"] = "127.0.0.2",
                ["port"] = 7890, ["udp"] = true }
        }).ToList();
        return MihomoConfigGenerator.Generate(config, nodes, enableTun: false);
    }

    [Fact]
    public void ExplicitPolicyOnCountryLookupCannotBeBypassedByPrivateListener()
    {
        var config = Config();
        Assert.True(VpnController.GoogleProbeAllowed(Generate(config).Plan, Web.Host, Web.Gate));
        config.Tunnels = [new() { Id = "custom", Domains = ["www.google.com"], RouteMode = TunnelRouteMode.MainVpn }];
        var plan = Generate(config).Plan;
        Assert.False(VpnController.GoogleProbeAllowed(plan, Web.Host, Web.Gate));
        Assert.True(VpnController.GoogleProbeAllowed(plan, Code.Host, Code.Gate));
    }

    [Fact]
    public async Task LoginAndModelTrafficFollowCodeOnlyForAntigravity()
    {
        var cfg = Config();
        var generated = Generate(cfg);
        var analyzer = new RouteAnalyzer(generated.Plan);
        foreach (string host in new[] { Login, "oauth2.googleapis.com", "generativelanguage.googleapis.com", "jetski-webchannel.googleapis.com" })
        {
            var request = new RouteQuery("language_server.exe", Helper, host, Network: "tcp", DestinationPort: "443");
            Assert.Equal(Backup, analyzer.Predict(request).Target);
            Assert.Equal(Backup, analyzer.Predict(request with { ProcessName = "Antigravity.exe", ProcessPath = "" }).Target);
            Assert.Equal(Main, analyzer.Predict(request with { ProcessPath = @"C:\Other\language_server.exe" }).Target);
            Assert.Equal(Main, analyzer.Predict(request with { ProcessPath = "", ProcessName = "chrome.exe" }).Target);
            Assert.Equal(Main, analyzer.Predict(request with { DestinationPort = "8443" }).Target);
            Assert.Equal(Main, analyzer.Predict(request with { Host = "sub." + host }).Target);
            Assert.False(generated.Plan.DnsPolicy.ContainsKey(host));
        }
        Assert.Equal(Main, analyzer.Predict(new(ProcessPath: Helper, Host: "drive.googleapis.com", DestinationPort: "443")).Target);
        Assert.True(CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? error), error);
        Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, cfg.ApiPort, cfg.ApiSecret, out string? guardError), guardError);
        var dir = Directory.CreateTempSubdirectory("GoogleRules-");
        try
        {
            await MihomoConfigGenerator.ValidateWithMihomoAsync(Path.Combine(TestPaths.ResolveRuntimeDir(), "mihomo.exe"),
                generated.Yaml, dir.FullName);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void GuardAndClientRequireExactAppApiAndHttpsPort()
    {
        HashSet<string> allowed = [Code.Gate, Web.Gate, "MAIN-VPN"];
        string rule = $"AND,((DOMAIN,{Login}),(DST-PORT,443),(PROCESS-PATH,{Helper})),{Code.Gate}";
        string byName = rule.Replace($"PROCESS-PATH,{Helper}", "PROCESS-NAME,Antigravity.exe");
        string chrome = $"AND,((DOMAIN,{Web.Host}),(DST-PORT,443),(PROCESS-NAME,chrome.exe),(NETWORK,UDP)),{Web.Gate}";
        foreach (var valid in new[] { rule, byName, rule.Replace(Code.Gate, "REJECT"), chrome })
        {
            Assert.True(CoreConfigSchema.ValidateRule(valid, allowed, null, out _));
            Assert.True(G.CoreConfigSchema.ValidateRule(valid, allowed, null, out _));
        }
        foreach (var invalid in new[]
        {
            rule.Replace(Code.Gate, "DIRECT"), rule.Replace(Code.Gate, Web.Gate),
            rule.Replace(Code.Gate, "MAIN-VPN"), rule.Replace("443", "8443"),
            rule.Replace(Login, "other.googleapis.com"), rule.Replace("DOMAIN,", "DOMAIN-SUFFIX,"),
            rule.Replace(Helper, @"C:\Other\language_server.exe"),
            rule.Replace(Helper, @"C:\..\Antigravity\resources\bin\language_server.exe"),
            rule.Replace("language_server", "another"), byName.Replace("Antigravity.exe", "language_server.exe"),
            byName.Replace("Antigravity.exe", "Antigravity.exe),(NETWORK,UDP"),
            chrome.Replace(Web.Gate, "DIRECT"), chrome.Replace(Web.Gate, Code.Gate),
            chrome.Replace(Web.Host, Login), chrome.Replace("UDP", "TCP"), chrome.Replace("chrome.exe", "other.exe")
        })
        {
            Assert.False(CoreConfigSchema.ValidateRule(invalid, allowed, null, out _));
            Assert.False(G.CoreConfigSchema.ValidateRule(invalid, allowed, null, out _));
        }
        Assert.False(G.CoreConfigSchema.ValidateRule(rule, new HashSet<string> { Web.Gate }, null, out _));
    }

    [Fact]
    public void ChromeQuicAndExplicitRulesHaveConsistentPriority()
    {
        var cfg = Config();
        var request = new RouteQuery("chrome.exe", Host: Web.Host, Network: "udp", DestinationPort: "443");
        RoutePrediction Predict(RouteQuery q) => new RouteAnalyzer(Generate(cfg).Plan).Predict(q);
        Assert.Equal(Other, Predict(request).Target);
        Assert.Equal(Main, Predict(request with { Host = "elsewhere.example" }).Target);
        // The narrow exception must not expose other Chrome QUIC sessions
        // to lower-priority direct rules, even with other features enabled.
        cfg.RuDirectEnabled = true;
        cfg.SmartLists.RuDirect = new(["elsewhere.example"], DateTimeOffset.UtcNow);
        Assert.Equal(Main, Predict(request with { Host = "elsewhere.example" }).Target);
        Assert.Equal("DIRECT", Predict(request with { Host = "elsewhere.example", Network = "tcp" }).Target);
        Assert.Equal(Other, Predict(request with { Host = Web.Companion }).Target);
        Assert.Equal(Main, Predict(request with { Host = "sub." + Web.Host }).Target);
        Assert.Equal(Backup, Predict(request with { Host = Code.Host }).Target);
        cfg.ChromeCompatibilityEnabled = true;
        Assert.Equal("REJECT", Predict(request).Target);
        Assert.Equal(Other, Predict(request with { Network = "tcp" }).Target);
        cfg.Tunnels = [new() { Id = "explicit", Domains = [Login, Web.Host], RouteMode = TunnelRouteMode.MainVpn }];
        Assert.Equal("explicit", Predict(request).TunnelId);
        Assert.Equal("explicit", Predict(request with { ProcessPath = Helper, Host = Login, Network = "tcp" }).TunnelId);
        cfg.Tunnels.Clear();
        cfg.GeminiCalibrationEnabled = false;
        cfg.ChromeCompatibilityEnabled = false;
        Assert.Equal(Main, Predict(request).Target);
        Assert.Equal(Main, Predict(request with { ProcessPath = Helper, Host = Login, Network = "tcp" }).Target);
    }

    [Fact]
    public async Task HealthyPrimaryDoesNotMaskBrokenLoginOrAssets()
    {
        foreach (var (service, required) in new[] { (Code, Login), (Code, Code.Companion), (Web, Web.Companion) })
        {
            var item = new GoogleRecovery(service);
            int failures = 0;
            Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
            {
                if (host == required && node == Main)
                {
                    Interlocked.Increment(ref failures);
                    return Task.FromResult<GeminiProbeResult?>(Timeout);
                }
                return Task.FromResult<GeminiProbeResult?>(node == Backup && host == service.Host ? Timeout : Ok);
            }
            Assert.True(item.Needs(required));
            Assert.Equal(Other, await item.ChooseAsync(Main, null, service.Host, [service.Host, required],
                [Backup, Other], Probe, default));
            Assert.Equal(2, failures);
        }
    }

    [Fact]
    public async Task RecoveredAssetsDoNotConfirmAnUnknownGeminiRegion()
    {
        var item = new GoogleRecovery(Web);
        int assets = 0;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token) =>
            Task.FromResult<GeminiProbeResult?>(node != Main ? Ok : host == Web.Host
                ? new(GeminiProbeVerdict.Inconclusive, 200) : ++assets == 1 ? Timeout : Ok);

        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup], Probe, default));
        Assert.Equal(2, assets);
        Assert.Equal("access", item.Snapshot(Main).State);
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
    }

    [Theory]
    [InlineData("transient")]
    [InlineData("stalled")]
    [InlineData("late")]
    public async Task RecoveryOfOneEndpointCannotMaskAnOngoingDictationFailure(string scenario)
    {
        var item = new GoogleRecovery(Code);
        string[] hosts = [Code.Host, Code.Companion, Login];
        string[] candidates = scenario == "late" ? [Backup, "unavailable", Other] : [Other];
        int failuresBeforeRecovery = scenario switch { "late" => 2, "transient" => 1, _ => 0 };
        int primary = 0, voice = 0;
        var checkedHosts = new HashSet<string>();
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (node == Other) checkedHosts.Add(host);
            if (node != Main) return Task.FromResult<GeminiProbeResult?>(node == Other ? Ok : Timeout);
            if (host == Code.Companion) voice++;
            bool failed = host == Code.Companion || host == Code.Host && ++primary <= failuresBeforeRecovery;
            return Task.FromResult<GeminiProbeResult?>(failed ? Timeout : Ok);
        }

        long start = Environment.TickCount64;
        Assert.Equal(Code.Host, item.Due([], null, start));
        if (scenario == "stalled")
        {
            var socket = new MihomoConnectionItem
            {
                Id = "123", Chains = [Main, Code.Gate], Upload = 500,
                Metadata = new() { Network = "tcp", Host = Code.Host, DestinationPort = "443" }
            };
            Assert.Null(item.Due([socket], null, start + 4000));
            Assert.Equal(Code.Host, item.Due([socket], null, start + 6000));
        }
        if (scenario == "late")
        {
            Assert.Null(await item.ChooseAsync(Main, null, Code.Host, hosts, candidates, Probe, default));
            Assert.True(item.Searching);
            Assert.Equal(Code.Host, item.Due([], null, start + 5000));
            voice = 0;
        }

        Assert.Equal(Other, await item.ChooseAsync(Main, null, Code.Host, hosts, candidates, Probe, default));
        Assert.Equal(2, voice);
        Assert.Equal(Code.Companion, item.DecisionHost);
        Assert.Equal(hosts.Order(), checkedHosts.Order());
    }

    [Fact]
    public async Task RecoveredRouteKeepsItsExitWhenAReplacementArrivesLate()
    {
        var item = new GoogleRecovery(Code);
        string[] hosts = [Code.Host, Code.Companion, Login];
        string[] candidates = [Backup, "unavailable", Other];
        bool recovered = false;
        var checkedHosts = new HashSet<string>();
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (node == Main && recovered) checkedHosts.Add(host);
            return Task.FromResult<GeminiProbeResult?>(node == Other || node == Main && recovered ? Ok : Timeout);
        }

        Assert.Null(await item.ChooseAsync(Main, null, Code.Host, hosts, candidates, Probe, default));
        Assert.True(item.Searching);
        recovered = true;
        Assert.Null(await item.ChooseAsync(Main, null, Code.Host, hosts, candidates, Probe, default));
        Assert.Equal(hosts.Order(), checkedHosts.Order());
        Assert.False(item.Searching);
        Assert.False(item.Unavailable);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task AnInconclusiveRegionInAPairedCheckCannotBeShownAsReady(int unknown)
    {
        var item = new GoogleRecovery(Web);
        var socket = new MihomoConnectionItem
        {
            Id = "123", Chains = [Main, Web.Gate], Upload = 500,
            Metadata = new() { Network = "tcp", Host = Web.Host, DestinationPort = "443" }
        };
        long start = Environment.TickCount64;
        Assert.Equal(Web.Host, item.Due([socket], null, start));
        Assert.Equal(Web.Host, item.Due([socket], null, start + 5000));
        int calls = 0;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token) =>
            Task.FromResult<GeminiProbeResult?>(node == Main && host == Web.Host && ++calls == unknown
                ? new(GeminiProbeVerdict.Inconclusive, 200) : Ok);

        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup], Probe, default));
        Assert.Equal(2, calls);
        Assert.Equal("access", item.Snapshot(Main).State);
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
    }

    [Fact]
    public async Task NewlyUsedEndpointRechecksStandbyOnceWithoutRestartingTheScanEveryPoll()
    {
        var item = new GoogleRecovery(Code);
        long start = Environment.TickCount64;
        int checks = 0;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (host == "oauth2.googleapis.com" && node == Backup)
            {
                checks++;
                return Task.FromResult<GeminiProbeResult?>(Timeout);
            }
            return Task.FromResult<GeminiProbeResult?>(Ok);
        }
        Assert.Equal(Code.Host, item.Due([], null, start));
        Assert.Null(await item.ChooseAsync(Main, null, Code.Host, [Code.Host, Login], [Backup], Probe, default));
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
        var request = new MihomoConnectionItem
        {
            Id = "123", Chains = [Main, Code.Gate], Upload = 500, Download = 1024,
            Metadata = new() { Network = "tcp", Host = "oauth2.googleapis.com", DestinationPort = "443" }
        };
        Assert.Null(item.Due([request], null, start + 2000));
        Assert.NotNull(item.Due([], null, start + 4000));
        Assert.Null(await item.ChooseAsync(Main, null, Code.Host, [Code.Host, Login, "oauth2.googleapis.com"],
            [Backup, Other], Probe, default));
        Assert.Equal(1, checks);
        Assert.Equal(Other, item.Snapshot(Main).Standby);
        Assert.Null(item.Due([request], null, start + 8000));
    }

    [Fact]
    public async Task OneTransientFailureDoesNotSwitchAndCancellationDoesNotAcceptAStaleWinner()
    {
        int attempts = 0;
        var item = new GoogleRecovery(Web);
        Task<GeminiProbeResult?> Transient(string node, string host, CancellationToken token) =>
            Task.FromResult<GeminiProbeResult?>(node == Main && host == Web.Host && ++attempts == 1 ? Timeout : Ok);
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup], Transient, default));
        Assert.Equal(2, attempts);
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        Task<GeminiProbeResult?> Replaced(string node, string host, CancellationToken token)
        {
            if (node == Main) return Task.FromResult<GeminiProbeResult?>(Timeout);
            limit.Cancel();
            return Task.FromResult<GeminiProbeResult?>(Ok);
        }
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup], Replaced, limit.Token));
        Assert.Equal(0, item.Checked);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RepeatedStallChecksTheAffectedHostInParallelAndDrainsOnlyUnansweredTraffic(bool earlyHint)
    {
        var item = new GoogleRecovery(Code);
        var now = Environment.TickCount64;
        var socket = new MihomoConnectionItem
        {
            Id = "123", Chains = [Main, Code.Gate], Upload = 500,
            Metadata = new() { Network = "tcp", Host = Code.Companion, DestinationPort = "443" }
        };
        Assert.Equal(Code.Host, item.Due([], null, now));
        Assert.True(item.Needs(Code.Companion));
        Assert.False(item.Needs("oauth2.googleapis.com"));
        socket.Chains.Add(MihomoConfigGenerator.GetProbeSelectGroupName(2));
        Assert.Null(item.Due([socket], null, now + 2000));
        Assert.True(item.Needs(Code.Companion));
        Assert.False(item.Needs("oauth2.googleapis.com"));
        socket.Chains.RemoveAt(2);
        Assert.Null(item.Due([socket], null, now + 4000, hinted: earlyHint));
        Assert.False(item.Stalled(socket, Main));
        Assert.True(item.Needs(Code.Companion));
        Assert.Equal(Code.Companion, item.Due([socket], null, now + 6000));
        int failures = 0;
        var bothStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (node != Main) return Ok;
            Assert.Equal(Code.Companion, host);
            if (Interlocked.Increment(ref failures) == 2) bothStarted.TrySetResult();
            await bothStarted.Task.WaitAsync(token);
            return Timeout;
        }
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        Assert.Equal(Backup, await item.ChooseAsync(Main, null, Code.Companion, [Code.Host, Code.Companion, Login],
            [Backup], Probe, limit.Token));
        Assert.Equal(2, failures);
        Assert.True(item.Stalled(socket, Main));
        Assert.False(item.Stalled(socket, Other));
        socket.Download++;
        Assert.False(item.Stalled(socket, Main));
        socket.Download = 0;
        item.Switched(Backup, Code.Companion, now + 6000);
        Assert.False(item.Stalled(socket, Main));
        Assert.Null(item.Due([socket], Backup, now + 8000));
    }

    [Theory]
    [InlineData(1499, 1499, 100, false)]
    [InlineData(2000, 100, 100, false)]
    [InlineData(2000, 2000, 1001, false)]
    [InlineData(2000, 2000, 1000, true)]
    public async Task SlownessRequiresThreeConsistentWins(int initial, int second, int alternate, bool switchExpected)
    {
        var item = new GoogleRecovery(Web);
        int checks = 0;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            int ms = node != Main ? alternate : host != Web.Host ? 100 :
                ++checks == 2 ? second : initial;
            return Task.FromResult<GeminiProbeResult?>(Ok with { ElapsedMs = ms });
        }
        Assert.Equal(switchExpected ? Backup : null, await item.ChooseAsync(Main, null, Web.Host, Web.Hosts,
            [Backup], Probe, default));
        if (switchExpected) Assert.Equal(3, checks);
        Assert.False(item.Unavailable);
    }

    [Theory]
    [InlineData(429, "limited")]
    [InlineData(503, "retry")]
    public async Task DoNotScanOrRotateOnServiceErrors(int status, string state)
    {
        var item = new GoogleRecovery(Web);
        long now = Environment.TickCount64;
        Assert.Equal(Web.Host, item.Due([], null, now));
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            Assert.Equal(Main, node);
            return Task.FromResult<GeminiProbeResult?>(host == Web.Host
                ? new(GeminiProbeVerdict.Inconclusive, status) : Ok);
        }
        Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup, Other], Probe, default));
        Assert.Equal(state, item.Snapshot(Main).State);
        Assert.Null(item.Due([], null, now + 30_000));
        Assert.Null(item.Due([], null, now + 31_000, hinted: true));
    }

    [Fact]
    public async Task AThrottledConfirmationStopsParallelAndSlowChecks()
    {
        foreach (bool stalled in new[] { false, true })
        {
            var item = new GoogleRecovery(Web);
            long start = Environment.TickCount64;
            var socket = new MihomoConnectionItem
            {
                Id = "123", Chains = [Main, Web.Gate], Upload = 500,
                Metadata = new() { Network = "tcp", Host = Web.Host, DestinationPort = "443" }
            };
            Assert.Equal(Web.Host, item.Due([], null, start));
            if (stalled)
            {
                Assert.Null(item.Due([socket], null, start + 4000));
                Assert.Equal(Web.Host, item.Due([socket], null, start + 6000));
            }
            int current = 0, others = 0;
            Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
            {
                if (host != Web.Host) return Task.FromResult<GeminiProbeResult?>(Ok);
                if (node != Main) { others++; return Task.FromResult<GeminiProbeResult?>(Ok); }
                return Task.FromResult<GeminiProbeResult?>(++current == 1
                    ? Ok with { ElapsedMs = 1800 } : new(GeminiProbeVerdict.Inconclusive, 429));
            }
            Assert.Null(await item.ChooseAsync(Main, null, Web.Host, Web.Hosts, [Backup], Probe, default));
            Assert.Equal(2, current);
            Assert.Equal(stalled ? 0 : 2, others);
            Assert.Equal("limited", item.Snapshot(Main).State);
            Assert.Null(item.Due([], null, start + 30_000, hinted: true));
        }
    }

    [Fact]
    public async Task ShortFailureWakesOnlyOneCheckAfterCooldownAndDoesNotForceSelection()
    {
        var item = new GoogleRecovery(Code);
        long start = Environment.TickCount64;
        int checks = 0;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (node == Main && host == Login) checks++;
            return Task.FromResult<GeminiProbeResult?>(Ok);
        }
        Assert.Equal(Code.Host, item.Due([], null, start));
        Assert.Null(await item.ChooseAsync(Main, null, Code.Host, [Code.Host, Login], [Backup], Probe, default));
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
        Assert.Null(item.Due([], null, start + 500, hinted: true));
        Assert.Null(item.Due([], null, start + 3000, hinted: true));
        Assert.Equal(Code.Host, item.Due([], null, start + 4000));
        Assert.Null(await item.ChooseAsync(Main, null, Code.Host, [Code.Host, Login], [Backup], Probe, default));
        Assert.Equal(2, checks);
        Assert.Null(item.Due([], null, start + 9000));
        Assert.Equal(Backup, item.Snapshot(Main).Standby);
    }

    [Fact]
    public async Task AVerifiedExitDoesNotWaitForAnUnresponsiveSibling()
    {
        var item = new GoogleRecovery(Code);
        var cancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (node == Main) return Timeout;
            if (node == Backup)
            {
                try { await Task.Delay(-1, token); }
                finally { cancelled.TrySetResult(); }
            }
            return Ok;
        }
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var chosen = await item.ChooseAsync(Main, null, Code.Host, [Code.Host, Login], [Backup, Other], Probe, limit.Token);
        Assert.Equal(Other, chosen);
        Assert.True(cancelled.Task.IsCompletedSuccessfully);
        Assert.Equal(1, item.Checked);
    }

    private static async Task<string?> AppEchoAsync(DirectoryInfo root, int port, string executable, CancellationToken ct)
    {
        var folder = root.CreateSubdirectory("echo-" + executable);
        foreach (var file in Directory.GetFiles(AppContext.BaseDirectory, "CarbonVPN.RouteProbe.*"))
            File.Copy(file, Path.Combine(folder.FullName, file.EndsWith(".exe") ? executable : Path.GetFileName(file)));
        using var probe = Process.Start(new ProcessStartInfo(Path.Combine(folder.FullName, executable))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            ArgumentList = { port.ToString(), "--check-api" }
        })!;
        await probe.WaitForExitAsync(ct);
        Assert.Equal(0, probe.ExitCode);
        return await probe.StandardOutput.ReadLineAsync(ct);
    }

    private static VpnController CreateController(DirectoryInfo root,
        Func<string, string, CancellationToken, Task<GeminiProbeResult?>> probe,
        params (string Name, int Port)[] exits)
    {
        static int Port() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);
        var seed = Path.Combine(root.FullName, "seed.yaml");
        File.WriteAllText(seed, "proxies:\n" + string.Join('\n', exits.Select(exit =>
            $"  - {{name: \"{exit.Name}\", type: socks5, server: 127.0.0.2, port: {exit.Port}, udp: true}}")));
        var store = new ConfigStore(root.FullName);
        var cfg = store.Load();
        cfg.MainVpnEnabled = cfg.GeminiCalibrationEnabled = true;
        cfg.MainPinnedServer = Main;
        cfg.MainSelectionMode = "PinnedServer";
        cfg.AutoPingEnabled = cfg.ChromeCompatibilityEnabled = false;
        cfg.MixedPort = Port(); cfg.ApiPort = Port(); cfg.ProbePort = Port();
        store.Save(cfg);
        return new VpnController(root.FullName, TestPaths.ResolveRuntimeDir(), seed)
        {
            IsSelfTestMode = true, ForeignVpnForTests = new(), GoogleProbeForTests = probe,
            RecoveryProbeForTests = (_, _) => Task.FromResult(true)
        };
    }

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public async Task RegionChangeReopensAnsweredGeminiConnectionsOnlyAfterVerification(bool manual, bool rollback)
    {
        using var a = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var b = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        a.Start(); b.Start();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("GeminiRegion-");
        var start = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var confirming = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var finish = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        int blocks = 0, checks = 0;
        async Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (host != Web.Host) return Ok;
            if (node == Web.Gate)
            {
                confirming.TrySetResult();
                await finish.Task.WaitAsync(token);
                return rollback ? Timeout : Ok;
            }
            if (node == Backup) Interlocked.Increment(ref checks);
            if (!manual && node == Main)
            {
                await start.Task.WaitAsync(token);
                Interlocked.Increment(ref blocks);
                return new(GeminiProbeVerdict.GeoBlocked, 200, "RU");
            }
            return Ok;
        }
        try
        {
            using var app = CreateController(root, Probe, (Main, a.Port), (Backup, b.Port));
            await app.InitializeAsync(ct);
            var started = await app.StartCoreAsync(ct: ct);
            Assert.True(started.IsSelfTestMode && started.CoreRunning);
            using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
            try
            {
                using var chat = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Web.Host, 443);
                using var ide = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Code.Host, 443);
                using var other = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "www.google.com", 443);
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(chat));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(ide));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(other));
                if (manual)
                {
                    while (app.GetSnapshot().GeminiCalibration.WebCheck?.Standby != Backup) await Task.Delay(20, ct);
                    Assert.Equal(1, app.GetSnapshot().GeminiCalibration.ReserveCount);
                    await app.SwitchGeminiServerAsync(ct);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => app.SwitchGeminiServerAsync(ct));
                }
                else start.TrySetResult();
                await confirming.Task.WaitAsync(ct);
                Assert.Equal(manual ? 0 : 2, blocks);
                Assert.Equal(manual ? 2 : 1, checks);
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(chat));
                finish.TrySetResult();
                string expected = rollback ? Main : Backup;
                while (app.GetSnapshot().GeminiCalibration.WebCheck?.ActiveNode != expected) await Task.Delay(20, ct);
                Assert.Equal(0, app.GetSnapshot().GeminiCalibration.ReserveCount);
                if (rollback) Assert.Equal("unchanged", app.GetSnapshot().GeminiCalibration.WebCheck?.State);
                var live = await api.GetSelectorTargetsAsync(ct);
                Assert.Equal(expected, RoutingEngine.ResolveLiveSelector(Web.Gate, live));
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector(Code.Gate, live));
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector("MAIN-VPN", live));
                if (rollback) Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(chat));
                else await LoopbackExit.AssertClientClosedAsync(chat);
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(ide));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(other));
                using var fresh = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Web.Host, 443);
                Assert.Equal(rollback ? "A:PING" : "B:PING", await LoopbackExit.TaggedEchoAsync(fresh));
                if (!rollback)
                {
                    await app.SetGeminiCalibrationSettingsAsync(false, ct);
                    await Assert.ThrowsAsync<InvalidOperationException>(() => app.SwitchGeminiServerAsync(ct));
                    await LoopbackExit.AssertClientClosedAsync(fresh);
                    Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(other));
                }
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ResetRetiresAnsweredGoogleReserveEvenIfTheExitIsStillInTheCatalog(bool networkChange)
    {
        using var a = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var b = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        using var c = new LoopbackExit.TaggedFakeSocks5Proxy("C");
        a.Start(); b.Start(); c.Start();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(25));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("GoogleReset-");
        try
        {
            bool switched = false;
            using var app = CreateController(root,
                (node, _, _) => Task.FromResult<GeminiProbeResult?>(node == Other && !Volatile.Read(ref switched) ? Timeout : Ok),
                (Main, a.Port), (Backup, b.Port), (Other, c.Port));
            await app.InitializeAsync(ct);
            var started = await app.StartCoreAsync(ct: ct);
            Assert.True(started.IsSelfTestMode && started.CoreRunning);
            try
            {
                using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
                while (app.GetSnapshot().GeminiCalibration.WebCheck?.Standby != Backup)
                    await Task.Delay(20, ct);
                await app.SwitchGeminiServerAsync(ct);
                while (app.GetSnapshot().GeminiCalibration.WebCheck?.ActiveNode != Backup)
                    await Task.Delay(20, ct);
                using var reserve = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Web.Host, 443);
                using var other = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "www.google.com", 443);
                Assert.Equal("B:PING", await LoopbackExit.TaggedEchoAsync(reserve));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(other));
                Volatile.Write(ref switched, true);
                if (networkChange) app.NetworkResumed();
                else await app.SelectMainCountryAsync("DE", Other, ct);
                string expected = networkChange ? Main : Other;
                while (RoutingEngine.ResolveLiveSelector(Web.Gate, await api.GetSelectorTargetsAsync(ct)) != expected)
                    await Task.Delay(20, ct);
                await LoopbackExit.AssertClientClosedAsync(reserve);
                if (networkChange) Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(other));
                else await LoopbackExit.AssertClientClosedAsync(other);
                using var fresh = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Web.Host, 443);
                Assert.Equal(networkChange ? "A:PING" : "C:PING", await LoopbackExit.TaggedEchoAsync(fresh));
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task ShortFailureWakesCodeWithoutAnActiveConnection(bool failedDial, bool voice)
    {
        using var a = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var b = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        a.Start(); b.Start();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("GoogleClosed-");
        int failures = 0;
        string target = voice ? Code.Companion : Code.Host;
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if ((a.Fail || a.AbortRequest) && node == Main && host == target)
            {
                Interlocked.Increment(ref failures);
                return Task.FromResult<GeminiProbeResult?>(Timeout);
            }
            return Task.FromResult<GeminiProbeResult?>(Ok);
        }
        try
        {
            using var app = CreateController(root, Probe, (Main, a.Port), (Backup, b.Port));
            await app.InitializeAsync(ct);
            var started = await app.StartCoreAsync(ct: ct);
            Assert.True(started.IsSelfTestMode && started.CoreRunning);
            using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
            try
            {
                while (app.GetSnapshot().GeminiCalibration.CodeCheck?.Standby != Backup)
                    await Task.Delay(20, ct);
                a.Fail = failedDial;
                a.AbortRequest = !failedDial;
                int before = a.Accepted;
                var elapsed = Stopwatch.StartNew();
                using (var socket = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, target, 443))
                {
                    await socket.GetStream().WriteAsync("PING"u8.ToArray(), ct);
                    // A failed dial can still be retrying before a tracker even exists.
                    // In the other case the peer accepts SOCKS and aborts the first request.
                    while (a.Accepted == before) await Task.Delay(10, ct);
                    if (!failedDial) await LoopbackExit.AssertClientClosedAsync(socket);
                }
                while ((await api.GetConnectionsAsync(ct)).Connections.Any(c => c.Chains.Contains(Code.Gate)))
                    await Task.Delay(10, ct);
                Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(1));
                Assert.Equal(Main, app.GetSnapshot().GeminiCalibration.CodeCheck?.ActiveNode);
                while (app.GetSnapshot().GeminiCalibration.CodeCheck?.ActiveNode != Backup)
                    await Task.Delay(20, ct);
                log.WriteLine($"Closed request to verified standby (ms) {elapsed.ElapsedMilliseconds}");
                // Includes the four-second startup cooldown, one two-second tick and selector verification.
                Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(8));
                Assert.Equal(2, failures);
                var live = await api.GetSelectorTargetsAsync(ct);
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector("MAIN-VPN", live));
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector(Web.Gate, live));
                Assert.Equal(Backup, RoutingEngine.ResolveLiveSelector(Code.Gate, live));
                using var fresh = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, target, 443);
                Assert.Equal("B:PING", await LoopbackExit.TaggedEchoAsync(fresh));
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task SilentTlsUsesOneTimeoutWindowAndLeavesAnsweredSessionsOpen()
    {
        using var a = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var b = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        a.Start(); b.Start();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("GoogleStall-");
        MihomoGeminiNodeProber? actual = null;
        var observed = new System.Collections.Concurrent.ConcurrentQueue<GeminiProbeResult?>();
        async Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            // Only the failing service uses real TLS, through the local silent SOCKS relay.
            // Other endpoints, including the backup's positive responses, are fixtures.
            if (!a.Silent || node != Main || host != Code.Host) return Ok;
            var result = await actual!.ProbeTargetAsync(node, host, token);
            observed.Enqueue(result);
            return result;
        }
        try
        {
            using var app = CreateController(root, Probe, (Main, a.Port), (Backup, b.Port));
            await app.InitializeAsync(ct);
            var started = await app.StartCoreAsync(ct: ct);
            Assert.True(started.IsSelfTestMode && started.CoreRunning);
            using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
            using var prober = new MihomoGeminiNodeProber(api, app.ActiveProbePorts.Skip(2).Take(2).ToArray(), 2);
            actual = prober;
            try
            {
                while (app.GetSnapshot().GeminiCalibration.CodeCheck?.Standby != Backup)
                    await Task.Delay(20, ct);
                using var answered = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Code.Host, 443);
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(answered));
                using var hung = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Code.Host, 443);
                a.Silent = true;
                var elapsed = Stopwatch.StartNew();
                await hung.GetStream().WriteAsync("PING"u8.ToArray(), ct);
                while (app.GetSnapshot().GeminiCalibration.CodeCheck?.ActiveNode != Backup)
                    await Task.Delay(25, ct);
                // Two socket snapshots (~4 seconds), a single 3.5 second TLS
                // window and 2.5 seconds of scheduling/selector headroom.
                log.WriteLine($"From first unanswered write to verified standby (ms) {elapsed.ElapsedMilliseconds}");
                Assert.True(elapsed.Elapsed < TimeSpan.FromSeconds(10));
                Assert.Equal(2, observed.Count);
                Assert.All(observed, x => Assert.Equal("timeout", x?.Detail));
                a.Silent = false;
                await LoopbackExit.AssertClientClosedAsync(hung);
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(answered));
                using var fresh = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Code.Host, 443);
                Assert.Equal("B:PING", await LoopbackExit.TaggedEchoAsync(fresh));
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector(Web.Gate, await api.GetSelectorTargetsAsync(ct)));
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IndependentGatesPreserveTrafficEvenOnFailedPostCheck(bool rollback)
    {
        using var a = new LoopbackExit.TaggedFakeSocks5Proxy("A");
        using var b = new LoopbackExit.TaggedFakeSocks5Proxy("B");
        using var c = new LoopbackExit.TaggedFakeSocks5Proxy("C");
        a.Start(); b.Start(); c.Start();
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var ct = limit.Token;
        var root = Directory.CreateTempSubdirectory("GoogleGates-");
        static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);
        var startCode = Signal();
        var startWeb = Signal();
        var codePost = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var finishCode = Signal();
        var webPost = Signal();
        var companionProbes = new System.Collections.Concurrent.ConcurrentBag<string>();
        async Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            if (node == Code.Gate)
            {
                codePost.TrySetResult(host);
                await finishCode.Task.WaitAsync(token);
                return rollback ? Timeout : Ok;
            }
            if (node == Web.Gate) { webPost.TrySetResult(); return Ok; }
            if (Web.Hosts.Contains(host))
            {
                await startWeb.Task.WaitAsync(token);
                return node == Other || node == Main && host == Web.Host ? Ok : Timeout;
            }
            await startCode.Task.WaitAsync(token);
            if (host == Code.Companion) companionProbes.Add(node);
            return node == Backup || node == Main && host != Login ? Ok : Timeout;
        }
        try
        {
            using var app = CreateController(root, Probe, (Main, a.Port), (Backup, b.Port), (Other, c.Port));
            await app.InitializeAsync(ct);
            try
            {
                var started = await app.StartCoreAsync(ct: ct);
                Assert.True(started.CoreRunning);
                using var api = new MihomoApiClient(app.ActiveApiPort!.Value, app.ActiveApiSecret!);
                var before = await api.GetRulesAsync(ct);
                Assert.Contains(before, r => r.Proxy == Code.Gate && r.Payload.Contains(Login));
                using var otherApp = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, "unrelated.invalid", 443);
                using var healthy = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Code.Host, 443);
                using var udp = new LoopbackExit.TaggedUdp();
                await udp.OpenAsync(started.MixedPort, ct);
                Assert.Equal("A", await udp.EchoAsync(77, ct));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(otherApp));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(healthy));
                var watch = Stopwatch.StartNew();
                startCode.TrySetResult();
                Assert.Equal(Login, await codePost.Task.WaitAsync(TimeSpan.FromSeconds(5), ct));
                log.WriteLine($"Code reached its gate with Web still blocked after {watch.ElapsedMilliseconds} ms");
                Assert.False(webPost.Task.IsCompleted);
                Assert.Equal(Backup, RoutingEngine.ResolveLiveSelector(Code.Gate, await api.GetSelectorTargetsAsync(ct)));
                if (!rollback) finishCode.TrySetResult();
                startWeb.TrySetResult();
                await webPost.Task.WaitAsync(TimeSpan.FromSeconds(5), ct);
                while (app.GetSnapshot().GeminiCalibration.WebCheck?.ActiveNode != Other) await Task.Delay(20, ct);
                finishCode.TrySetResult();
                while (app.GetSnapshot().GeminiCalibration.CodeCheck?.ActiveNode != (rollback ? Main : Backup))
                    await Task.Delay(20, ct);
                var live = await api.GetSelectorTargetsAsync(ct);
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector("MAIN-VPN", live));
                Assert.Equal(Other, RoutingEngine.ResolveLiveSelector(Web.Gate, live));
                Assert.Equal(rollback ? Main : Backup, RoutingEngine.ResolveLiveSelector(Code.Gate, live));
                Assert.Contains(Main, companionProbes);
                Assert.Contains(Backup, companionProbes);
                Assert.Equal(before, await api.GetRulesAsync(ct));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(healthy));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(otherApp));
                Assert.Equal("A", await udp.EchoAsync(77, ct));
                using var code = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Code.Host, 443);
                using var web = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Web.Host, 443);
                using var login = await LoopbackExit.OpenHttpConnectTunnelAsync(started.MixedPort, Login, 443);
                Assert.Equal(rollback ? "A:PING" : "B:PING", await LoopbackExit.TaggedEchoAsync(code));
                Assert.Equal("C:PING", await LoopbackExit.TaggedEchoAsync(web));
                Assert.Equal("A:PING", await LoopbackExit.TaggedEchoAsync(login));
                Assert.Equal(rollback ? "A:PING" : "B:PING", await AppEchoAsync(root, started.MixedPort, "Antigravity.exe", ct));
                Assert.Equal("A:PING", await AppEchoAsync(root, started.MixedPort, "language_server.exe", ct));
                // A TLS attempt against the plain echo exit must fail, but only
                // the dedicated Code listener should be reselected for it.
                string first = await api.SelectorAsync("PROBE-SELECT", ct);
                using var prober = new MihomoGeminiNodeProber(api, app.ActiveProbePorts.Skip(2).Take(2).ToArray(),
                    2, TimeSpan.FromSeconds(1));
                int accepted = b.Accepted;
                var test = await prober.ProbeTargetAsync(Backup, Login, ct);
                Assert.Equal(GeminiProbeVerdict.NetworkError, test?.Verdict);
                Assert.True(b.Accepted > accepted);
                Assert.Equal(Backup, await api.SelectorAsync("PROBE-SELECT-2", ct));
                Assert.Equal(first, await api.SelectorAsync("PROBE-SELECT", ct));
                await app.SetChromeCompatibilityAsync(true, ct);
                var compatible = await api.GetRulesAsync(ct);
                Assert.DoesNotContain(compatible, r => r.Proxy == Web.Gate && r.Payload.Contains("chrome.exe"));
                Assert.Equal("REJECT", await api.SelectorAsync(MihomoConfigGenerator.ChromeUdpGroup, ct));
                await app.SetChromeCompatibilityAsync(false, ct);
                Assert.Equal(before, await api.GetRulesAsync(ct));
                await app.SetGeminiCalibrationSettingsAsync(false, ct);
                live = await api.GetSelectorTargetsAsync(ct);
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector(Web.Gate, live));
                Assert.Equal(Main, RoutingEngine.ResolveLiveSelector(Code.Gate, live));
            }
            finally { await app.StopCoreAsync(); }
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task SignedIn1060WithStaleStandbySearchesOtherCandidatesImmediately()
    {
        var item = new GoogleRecovery(Web);
        var probed = new List<string>();
        Task<GeminiProbeResult?> Probe(string node, string host, CancellationToken token)
        {
            probed.Add(node);
            if (node == Backup)
                return Task.FromResult<GeminiProbeResult?>(new(GeminiProbeVerdict.GeoBlocked, 200));
            return Task.FromResult<GeminiProbeResult?>(node == Other ? Ok : Timeout);
        }

        string[] candidates = [Main, Backup, Other];
        // User has a stale Standby (Backup) and clicks "1060 region rejected" while on Main.
        // Backup fails verification, so ChooseAsync must immediately search remaining candidates and pick Other
        // without deferring 60 seconds or re-probing Main/Backup in FindReplacement.
        string? chosen = await item.ChooseAsync(
            Main, null, Web.Host, Web.Hosts, candidates, Probe, default,
            requestedStandby: Backup, regionRejected: true);

        Assert.Equal(Other, chosen);
        Assert.DoesNotContain(Main, probed);
        Assert.Equal(1, probed.Count(n => n == Backup));
    }
}
