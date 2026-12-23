extern alias guard;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using Store = guard::CarbonVPN.Guard.ZapretStore;
using Xunit;

namespace CarbonVPN.Tests;

[Collection("ClashLoopback")]
public sealed class ZapretTests
{
    private sealed class Fake : IZapretBackend
    {
        public int Mode;
        public bool Installed = true, Failed, Wait;
        public int Starts, FailStartMode, Stops;
        public bool IgnoreStop;
        public TaskCompletionSource? HoldStatus;
        public Exception? StatusError;
        public TaskCompletionSource Testing = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public Task<(bool, int)> CommandAsync(CoreCommand command, int mode, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            if (command is CoreCommand.ZapretStop or CoreCommand.ZapretRemove)
            {
                Stops++;
                if (IgnoreStop) return Task.FromResult((Installed, Mode));
            }
            switch (command)
            {
                case CoreCommand.ZapretStart when Installed && ZapretBundle.ValidMode(mode):
                    if (mode == FailStartMode) throw new IOException();
                    Mode = mode;
                    Starts++;
                    break;
                case CoreCommand.ZapretStop: Mode = 0; break;
                case CoreCommand.ZapretRemove: Mode = 0; Installed = false; break;
                case CoreCommand.ZapretStatus:
                    if (StatusError != null) throw StatusError;
                    if (HoldStatus != null)
                    {
                        Testing.TrySetResult();
                        return WaitStatus(ct);
                    }
                    break;
                default: throw new InvalidOperationException();
            }
            return Task.FromResult((Installed, Mode));
        }

        private async Task<(bool, int)> WaitStatus(CancellationToken ct)
        {
            await HoldStatus!.Task.WaitAsync(ct);
            return (Installed, Mode);
        }

        public Exception? InstallError;
        public int? InstallPort;
        public int? CheckPort;
        public HttpClient? Probe;
        public Task InstallAsync(int? mixedPort, CancellationToken ct)
        {
            InstallPort = mixedPort;
            if (InstallError != null) throw InstallError;
            Installed = true;
            return Task.CompletedTask;
        }

        public async Task<(bool?, bool?)> TestAsync(int mode, int? mixedPort, CancellationToken ct)
        {
            CheckPort = mixedPort;
            Testing.TrySetResult();
            if (Wait) await Task.Delay(-1, ct);
            if (Probe != null) return await ZapretAccess.CheckSitesAsync(mode, Probe, ct);
            bool success = !Failed && (mode & 4) != 0;
            return ((mode & 1) != 0 ? success : null, (mode & 2) != 0 ? success : null);
        }
    }

    private sealed class DownloadHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            var response = respond(request);
            response.RequestMessage = request;
            return Task.FromResult(response);
        }
    }

    [Theory]
    [InlineData("disable")]
    [InlineData("remove")]
    public async Task UnconfirmedStopRevokesRoutesBlocksResumeAndRemainsRetryable(string action)
    {
        var folder = Directory.CreateTempSubdirectory("ZapretStop-");
        try
        {
            var service = new Fake { IgnoreStop = true };
            using (var client = Create(folder, service))
            {
                await client.InitializeAsync();
                Assert.Equal(3, (await client.ChangeZapretAsync(new("enable", 3, true))).Zapret!.Running);
                var result = (await client.ChangeZapretAsync(new(action))).Zapret!;
                Assert.Equal("stopFailed", result.State);
                Assert.Equal(3, service.Mode);
                Assert.Equal(3, result.Preference);
                Assert.Equal(action, result.PendingAction);
                Assert.Equal(0, result.Running);
                var saved = new ConfigStore(folder.FullName).Load();
                Assert.Equal(action, saved.ZapretPendingAction);
                Assert.Equal(0, ZapretAccess.EffectiveMode(saved, 3));
            }
            var restart = new Fake();
            using var next = Create(folder, restart);
            await next.InitializeAsync();
            Assert.Equal(action, next.GetSnapshot().Zapret!.PendingAction);
            await next.ChangeZapretAsync(new("enable", 3, true));
            Assert.Equal(0, restart.Starts);
            var done = (await next.ChangeZapretAsync(new(action))).Zapret!;
            Assert.Null(done.PendingAction);
            Assert.Equal(0, done.Preference);
            Assert.Equal(1, restart.Stops);
            Assert.Equal(action != "remove", restart.Installed);
            Assert.Null(new ConfigStore(folder.FullName).Load().ZapretPendingAction);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public async Task StatusDuringEnableAndNarrowedModeAndTimeoutTellTheTruth()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretOverlap-");
        try
        {
            var service = new Fake { HoldStatus = new(TaskCreationOptions.RunContinuationsAsynchronously) };
            using var client = Create(folder, service);
            await client.InitializeAsync();
            var switching = client.ChangeZapretAsync(new("enable", 3, true));
            await service.Testing.Task.WaitAsync(TimeSpan.FromSeconds(3));
            Assert.Equal("checking", (await client.ChangeZapretAsync(new("status"))).Zapret!.State);
            service.HoldStatus.SetResult();
            Assert.Equal(3, (await switching).Zapret!.Running);
            await client.SaveTunnelAsync(new TunnelRule { Id = "private", Name = "Private", Enabled = true,
                RouteMode = TunnelRouteMode.Block, Domains = ["discord.com"] });
            var result = (await client.ChangeZapretAsync(new("status"))).Zapret!;
            Assert.Equal("running", result.State);
            Assert.Equal(2, result.Conflicts);
            Assert.Equal(1, result.Running);
            Assert.Equal(1, service.Mode);
            service.StatusError = new TimeoutException();
            var lost = (await client.ChangeZapretAsync(new("status"))).Zapret!;
            Assert.Equal("serviceFailed", lost.State);
            Assert.Equal(0, lost.Running);
            Assert.Equal(0, service.Mode);
            Assert.Equal(2, service.Stops);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(" Discord.exe ", false)]
    [InlineData("C:/some/subfolder/Discord.exe", false)]
    [InlineData(@" C:\Games\DISCORD.EXE  ", true)]
    public void NormalizedProcessRulesAlwaysTakePrecedence(string value, bool path)
    {
        var config = new AppConfig
        {
            Tunnels = [new TunnelRule { Enabled = true, RouteMode = TunnelRouteMode.Block,
                Processes = path ? [] : [value], ProcessPaths = path ? [value] : [] }]
        };
        Assert.Equal(2, ZapretAccess.Conflicts(config));
        Assert.Equal(1, ZapretAccess.EffectiveMode(config, 3));
    }

    [Fact]
    public void UplinksExcludeNonHardwareAndDeduplicateBeforeTheLimit()
    {
        var rows = new (int, bool)[] { (88, false), (-1, true), (0, true), (1, true) };
        var indexes = guard::CarbonVPN.Guard.CoreHost.UplinkIndexes(rows.Concat(
            Enumerable.Range(1, 50).Select(i => (i, true))));
        Assert.Equal(Enumerable.Range(1, 32), indexes);
        Assert.Empty(guard::CarbonVPN.Guard.CoreHost.UplinkIndexes([(77, false)]));
    }

    [Fact]
    public async Task ServiceRejectsUnknownJsonFieldsOnTheWire()
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes("""{"version":1,"command":5,"unknown":true}""");
        using var wire = new MemoryStream();
        wire.Write(BitConverter.GetBytes(bytes.Length));
        wire.Write(bytes);
        wire.Position = 0;
        await Assert.ThrowsAsync<JsonException>(() => guard::CarbonVPN.Protection.CoreProtocol.ReadRequestAsync(
            wire, CoreProtocol.MaxRequestBytes, default));
    }

    [Theory]
    [InlineData("http://github.com/download", false)]
    [InlineData("https://example.invalid/", false)]
    [InlineData("https://github.com:3456/download", false)]
    [InlineData("https://name@github.com/download", false)]
    [InlineData("https://objects.githubusercontent.com/item", true)]
    [InlineData("/asset", true)]
    public async Task ChecksEachDownloadTargetBeforeSending(string location, bool allowed)
    {
        int calls = 0;
        using var client = new HttpClient(new DownloadHandler(_ =>
        {
            if (++calls == 1) return new HttpResponseMessage(HttpStatusCode.Redirect)
            {
                Headers = { Location = new Uri(location, UriKind.RelativeOrAbsolute) }
            };
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([5]) };
        }));
        var fetch = ZapretAccess.FetchAsync(client, ZapretBundle.Archive, 50, default);
        if (!allowed) await Assert.ThrowsAsync<InvalidDataException>(() => fetch);
        else { using var data = await fetch; Assert.Equal(5, data.ReadByte()); }
        Assert.Equal(allowed ? 2 : 1, calls);
    }

    [Fact]
    public async Task InvalidLengthIsRejectedBeforeAllocation()
    {
        using var client = new HttpClient(new DownloadHandler(_ =>
        {
            var reply = new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent([5]) };
            Assert.True(reply.Content.Headers.TryAddWithoutValidation("Content-Length", "-1"));
            return reply;
        }));
        await Assert.ThrowsAsync<InvalidDataException>(() => ZapretAccess.FetchAsync(client, ZapretBundle.Archive, 50, default));
    }

    [Fact]
    public void StatusPayloadHasNoCatalogOrConsent()
    {
        var change = JsonSerializer.Deserialize<ZapretChange>(
            """{"action":"status","mode":0,"confirmDirect":false}""", JsonSerializerOptions.Web);
        Assert.Equal(new ZapretChange("status"), change);
        Assert.False(change!.ConfirmDirect);
    }

    [Fact]
    public async Task ComponentBytesRoundTripAndCannotBeMistakenForStatus()
    {
        byte[] bytes = [0, 1, 2, 255];
        using var wire = new MemoryStream();
        await CoreProtocol.WriteMessageAsync(wire, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.ZapretInstall,
            FileBytes: bytes), CoreProtocol.MaxRequestBytes, default);
        wire.Position = 0;
        var request = await guard::CarbonVPN.Protection.CoreProtocol.ReadRequestAsync(wire, CoreProtocol.MaxRequestBytes, default);
        Assert.Equal(bytes, request.FileBytes);
        Assert.False(guard::CarbonVPN.Protection.ZapretBundle.ValidRequest(request));
    }

    [Theory]
    [InlineData("ZapretStatus", 0)]
    [InlineData("ZapretStop", 0)]
    [InlineData("ZapretRemove", 0)]
    [InlineData("ZapretStart", 3)]
    public async Task ControlCommandsSurviveTheRealClientAndGuardSerializers(string name, int mode)
    {
        var command = Enum.Parse<CoreCommand>(name);
        using var wire = new MemoryStream();
        await CoreProtocol.WriteMessageAsync(wire, new CoreIpcRequest(CoreProtocol.Version, command, ZapretMode: mode),
            CoreProtocol.MaxRequestBytes, default);
        wire.Position = 0;
        var request = await guard::CarbonVPN.Protection.CoreProtocol.ReadRequestAsync(wire, CoreProtocol.MaxRequestBytes, default);
        Assert.Equal(new guard::CarbonVPN.Protection.CoreIpcRequest(CoreProtocol.Version,
            (guard::CarbonVPN.Protection.CoreCommand)command, ZapretMode: mode), request);
        Assert.True(guard::CarbonVPN.Protection.ZapretBundle.ValidRequest(request));
        Assert.False(guard::CarbonVPN.Protection.ZapretBundle.ValidRequest(request with { FileBytes = [] }));
        Assert.False(guard::CarbonVPN.Protection.ZapretBundle.ValidRequest(request with { FileBytes = [1] }));
        wire.SetLength(0);
        await guard::CarbonVPN.Protection.CoreProtocol.WriteMessageAsync(wire,
            new guard::CarbonVPN.Protection.CoreIpcResponse(true), CoreProtocol.MaxResponseBytes, default);
        wire.Position = 0;
        var reply = await CoreProtocol.ReadResponseAsync(wire, CoreProtocol.MaxResponseBytes, default);
        Assert.True(reply.Ok);
        Assert.False(reply.ZapretInstalled);
    }

    [Fact]
    public async Task StatusKeepsTheServiceReasonAndRecoversWithoutInstalling()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretStatus-");
        try
        {
            var service = new Fake { Installed = false };
            using var controller = Create(folder, service);
            await controller.InitializeAsync();
            foreach (var (failure, state) in new (Exception, string)[]
            {
                (new ZapretServiceException("INVALID_COMMAND"), "serviceVersion"),
                (new ZapretServiceException("BUSY"), "filesBusy"),
                (new ZapretServiceException("COMPONENT_DENIED"), "writeDenied"),
                (new TimeoutException(), "serviceFailed")
            })
            {
                service.StatusError = failure;
                var view = (await controller.ChangeZapretAsync(new("status"))).Zapret!;
                Assert.Equal(state, view.State);
                Assert.False(view.Installed);
                Assert.Equal(0, view.Running);
            }
            service.StatusError = null;
            Assert.Equal("off", (await controller.ChangeZapretAsync(new("status"))).Zapret!.State);
            Assert.False(service.Installed);
            Assert.Equal(0, service.Starts);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BrokenReleaseUsesOnlyPinnedUpstreamAndRejectsBadComponent(bool networkError)
    {
        int calls = 0;
        using var http = new HttpClient(new DownloadHandler(request =>
        {
            if (++calls == 1)
            {
                Assert.Equal(ZapretBundle.Archive, request.RequestUri!.AbsoluteUri);
                if (networkError) throw new HttpRequestException();
                return new(HttpStatusCode.OK) { Content = new ByteArrayContent(new byte[ZapretBundle.ArchiveSize]) };
            }
            Assert.Equal("https://raw.githubusercontent.com/bol-van/zapret-win-bundle/" +
                "12ca9245f2bac518ad412268e1387698f12e89d5/zapret-winws/winws2.exe", request.RequestUri!.AbsoluteUri);
            return new(HttpStatusCode.OK) { Content = new ByteArrayContent([1, 2, 3]) };
        }));
        await Assert.ThrowsAsync<InvalidDataException>(() => ZapretAccess.DownloadAsync(http, default));
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task FallbackRetriesOnceAndRejectsOversizedResponseBeforeReading()
    {
        int calls = 0;
        using var http = new HttpClient(new DownloadHandler(_ =>
        {
            if (++calls == 1) throw new HttpRequestException();
            var content = new ByteArrayContent([]);
            content.Headers.ContentLength = ZapretBundle.MaxFile + 1;
            return new(HttpStatusCode.OK) { Content = content };
        }));
        await Assert.ThrowsAsync<InvalidDataException>(() => ZapretAccess.DownloadFilesAsync(http, default));
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task CancelDoesNotStartFallback()
    {
        using var stop = new CancellationTokenSource();
        int calls = 0;
        using var http = new HttpClient(new DownloadHandler(_ =>
        {
            ++calls;
            stop.Cancel();
            throw new OperationCanceledException(stop.Token);
        }));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => ZapretAccess.DownloadAsync(http, stop.Token));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task InstallationErrorsAreNotReportedAsCorruptArchives()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretErrors-");
        try
        {
            var service = new Fake { Installed = false };
            using var controller = Create(folder, service);
            await controller.InitializeAsync();
            foreach (var (error, expected) in new (Exception, string)[]
            {
                (new InvalidDataException(), "installFailed"),
                (new ZapretServiceException("COMPONENT_CHANGED"), "filesChanged"),
                (new ZapretServiceException("COMPONENT_DENIED"), "writeDenied"),
                (new ZapretServiceException("COMPONENT_WRITE"), "writeFailed"),
                (new ZapretServiceException("COMPONENT_RESTORE"), "restoreFailed"),
                (new ZapretServiceException("INVALID_COMMAND"), "serviceVersion"),
                (new IOException(), "serviceFailed"),
                (new ZapretVerificationException(new InvalidDataException()), "verifyFailed"),
                (new HttpRequestException(), "downloadFailed")
            })
            {
                service.InstallError = error;
                var state = (await controller.ChangeZapretAsync(new("install"))).Zapret!;
                Assert.Equal(expected, state.State);
                Assert.False(state.Installed);
            }
            service.InstallError = null;
            Assert.True((await controller.ChangeZapretAsync(new("install"))).Zapret!.Installed);
            service.InstallError = new InvalidOperationException("Unexpected repeat download");
            Assert.Equal("ready", (await controller.ChangeZapretAsync(new("install"))).Zapret!.State);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public async Task DiscordAutoRetriesWhenOnlyUpdaterResetsAndRollsBackOnFailure()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretDiscord-");
        try
        {
            var service = new Fake();
            bool allowAlternate = true;
            using var probe = new HttpClient(new DownloadHandler(request =>
            {
                var uri = request.RequestUri!;
                Assert.Equal("https", uri.Scheme);
                if (uri.Host == "discord.com")
                {
                    Assert.Equal("/api/v10/gateway", uri.PathAndQuery);
                    return new(HttpStatusCode.OK);
                }
                Assert.Equal("updates.discord.com", uri.Host);
                Assert.Equal("/distributions/app/manifests/latest?channel=stable&platform=win&arch=x64", uri.PathAndQuery);
                if (service.Mode == 2) throw new HttpRequestException("Connection reset");
                return new(allowAlternate ? HttpStatusCode.OK : HttpStatusCode.Forbidden);
            }));
            service.Probe = probe;
            using var client = Create(folder, service);
            await client.InitializeAsync();
            var selected = (await client.ChangeZapretAsync(new("auto", 2, true))).Zapret!;
            Assert.Equal(6, selected.Running);
            Assert.True(selected.VoiceReachable);
            Assert.Null(selected.VideoReachable);
            await client.ChangeZapretAsync(new("disable"));
            allowAlternate = false;
            var failed = (await client.ChangeZapretAsync(new("auto", 2, true))).Zapret!;
            Assert.Equal("noMatch", failed.State);
            Assert.Equal(0, failed.Preference);
            Assert.Equal(0, service.Mode);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(1, 3)]
    [InlineData(3, 3)]
    [InlineData(3, 4)]
    public async Task YouTubeAutoTriesIndependentFallbacksAndRestoresTheWinner(int selected, int winner)
    {
        var folder = Directory.CreateTempSubdirectory("ZapretVideo-");
        try
        {
            var service = new Fake();
            int voiceChoice = winner == 3 ? 0 : 4;
            using var probe = new HttpClient(new DownloadHandler(request =>
            {
                if (request.RequestUri!.Host != "www.youtube.com")
                {
                    Assert.Equal(3, selected);
                    return new((service.Mode & 4) == voiceChoice ? HttpStatusCode.OK : HttpStatusCode.Forbidden);
                }
                if (service.Starts < winner) throw new HttpRequestException("TLS reset");
                return new(HttpStatusCode.NoContent);
            }));
            service.Probe = probe;
            int saved;
            using (var client = Create(folder, service))
            {
                await client.InitializeAsync();
                var result = (await client.ChangeZapretAsync(new("auto", selected, true))).Zapret!;
                Assert.Equal("running", result.State);
                Assert.True(result.VideoReachable);
                Assert.Equal(winner, service.Starts);
                Assert.Equal(selected, result.Running & 3);
                if (selected == 3) Assert.True(result.VoiceReachable);
                saved = service.Mode;
                var args = ZapretBundle.Arguments(saved, [5]);
                Assert.Contains(winner == 3 ? "--lua-desync=multisplit:pos=1:seqovl=680:seqovl_pattern=fake_default_tls"
                    : "--lua-desync=fake:blob=fake_default_tls:tcp_md5:repeats=3", args);
            }
            var restart = new Fake();
            using var next = Create(folder, restart);
            await next.InitializeAsync();
            Assert.Equal(saved, restart.Mode);
            restart.Failed = true;
            var failed = (await next.ChangeZapretAsync(new("auto", selected, true))).Zapret!;
            Assert.Equal("noMatch", failed.State);
            Assert.Equal(saved, restart.Mode);
            await next.ChangeZapretAsync(new("disable"));
            Assert.Equal(0, new ConfigStore(folder.FullName).Load().ZapretVideoProfile);
            Assert.Equal(0, restart.Mode);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task YouTubeProbeConfirmsAvailabilityBeforeRollback(bool validImage)
    {
        int calls = 0;
        using var http = new HttpClient(new DownloadHandler(request =>
        {
            calls++;
            Assert.Equal("www.youtube.com", request.RequestUri!.Host);
            if (request.RequestUri.AbsolutePath == "/generate_204")
            {
                Assert.Equal(HttpVersion.Version20, request.Version);
                throw new HttpRequestException();
            }
            Assert.Equal(HttpVersion.Version11, request.Version);
            Assert.Equal("/favicon.ico", request.RequestUri.AbsolutePath);
            var response = new HttpResponseMessage(HttpStatusCode.OK);
            response.Content.Headers.ContentType = new(validImage ? "image/x-icon" : "text/html");
            return response;
        }));
        Assert.Equal(validImage, (await ZapretAccess.CheckSitesAsync(1, http, default)).Video);
        Assert.Equal(2, calls);
    }

    [Fact]
    public async Task DiscordProbeRequiresGatewayAndSkipsUnselectedSites()
    {
        var hosts = new List<string>();
        using var http = new HttpClient(new DownloadHandler(request =>
        {
            string host = request.RequestUri!.Host;
            hosts.Add(host);
            return new(host switch
            {
                "www.youtube.com" => HttpStatusCode.NoContent,
                "updates.discord.com" => HttpStatusCode.OK,
                _ => HttpStatusCode.Redirect
            });
        }));
        var video = await ZapretAccess.CheckSitesAsync(1, http, default);
        Assert.True(video.Video);
        Assert.Null(video.Voice);
        Assert.Equal(["www.youtube.com"], hosts);
        var both = await ZapretAccess.CheckSitesAsync(3, http, default);
        Assert.True(both.Video);
        Assert.False(both.Voice);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ZapretAccess.CheckSitesAsync(2, http, new CancellationToken(true)));
    }

    [Fact]
    public void AlternateDiscordTlsIsLimitedToSelectedHostsAndKeepsVideoStrategy()
    {
        const string alternate = "--lua-desync=multisplit:pos=1:seqovl=680:seqovl_pattern=fake_default_tls";
        Assert.DoesNotContain(alternate, ZapretBundle.Arguments(2, [5]));
        Assert.DoesNotContain(alternate, ZapretBundle.Arguments(5, [5]));
        Assert.Contains(alternate, ZapretBundle.Arguments(6, [5]));
        int mode = 7 | (8 << (ZapretBundle.VideoHosts.Length + 1));
        var args = ZapretBundle.Arguments(mode, [5]);
        int index = args.IndexOf(alternate);
        Assert.True(index >= 3);
        Assert.Equal("--filter-tcp=443", args[index - 3]);
        Assert.Equal("--hostlist-domains=" + string.Join(',', ZapretBundle.Hosts(mode & ~1)), args[index - 2]);
        Assert.Equal("--payload=tls_client_hello", args[index - 1]);
        Assert.DoesNotContain("discord.gg", string.Join(" ", args));
        Assert.Contains("--hostlist-domains=" + string.Join(',', ZapretBundle.VideoHosts), args);
        Assert.Contains("--lua-desync=multidisorder:pos=2", args);
        Assert.Contains("--wf-raw-filter=(ifIdx == 5)", args);
    }

    [Theory]
    [InlineData(ZapretBundle.VideoOverlap)]
    [InlineData(ZapretBundle.VideoCombined)]
    public void VideoFallbackRespectsExclusionsAndCannotChangeVoiceOrExpandConsent(int profile)
    {
        const int excluded = 8 << 1; // youtu.be
        int mode = 7 | profile | excluded;
        Assert.True(ZapretBundle.ValidMode(mode));
        Assert.False(ZapretBundle.ValidMode(2 | profile));
        Assert.False(ZapretBundle.ValidMode(1 | ZapretBundle.VideoProfileMask));
        Assert.False(ZapretBundle.ValidMode(mode | (1 << 17)));
        Assert.False(ZapretBundle.ValidMode(mode | 8));
        Assert.False(ZapretBundle.ValidMode(-1));
        var args = ZapretBundle.Arguments(mode, [5]);
        Assert.DoesNotContain("youtu.be", string.Join(" ", args));
        int discord = args.IndexOf("--hostlist-domains=" + string.Join(',', ZapretBundle.VoiceHosts));
        Assert.True(discord > 0);
        Assert.Equal("--lua-desync=multisplit:pos=1:seqovl=680:seqovl_pattern=fake_default_tls", args[discord + 2]);
        Assert.Equal("--new", args[discord + 3]);
        Assert.Equal(6 | excluded, ZapretAccess.EffectiveMode(new AppConfig(), mode, ZapretBundle.Video));
        Assert.Equal(0, ZapretAccess.EffectiveMode(new AppConfig { GuardEnabled = true }, mode));
    }

    [Fact]
    public void ServiceAcceptsOnlyKnownFileDigestsAndFixedModes()
    {
        var request = new CoreIpcRequest(CoreProtocol.Version, CoreCommand.ZapretStart, ZapretMode: 3);
        Assert.True(ZapretBundle.ValidRequest(request));
        Assert.False(ZapretBundle.ValidRequest(request with { Yaml = "arbitrary" }));
        Assert.False(ZapretBundle.ValidRequest(request with { Component = -1 }));
        Assert.False(ZapretBundle.ValidRequest(request with { ZapretMode = 8 }));
        Assert.False(ZapretBundle.ValidRequest(request with { ZapretMode = 11 }));
        Assert.False(ZapretBundle.ValidRequest(request with { Command = (CoreCommand)6,
            ZapretMode = 0, FileBytes = new byte[30] }));
        Assert.False(ZapretBundle.Matches(-1, [1]));
        Assert.False(ZapretBundle.Matches(999, [1]));
        Assert.Throws<ArgumentOutOfRangeException>(() => ZapretBundle.Arguments(3, []));
        var args = string.Join(" ", ZapretBundle.Arguments(1, [5]));
        Assert.DoesNotContain("discord", args, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("ifIdx == 5", args);
        Assert.DoesNotContain("youtube", string.Join(" ", ZapretBundle.Arguments(2, [1])));
    }

    [Fact]
    public void RemoveRejectsUnexpectedContentsBeforeDeletingAndSweepsOnlyOwnedStages()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretStore-");
        try
        {
            string root = folder.CreateSubdirectory("zapret-1").FullName;
            string file = Path.Combine(root, ZapretBundle.Files[0].Name);
            File.WriteAllText(file, "previous");
            var unexpected = Directory.CreateDirectory(Path.Combine(root, "unrelated"));
            Assert.Equal("COMPONENT_CHANGED", Store.Remove(root).ErrorCode);
            Assert.Equal("previous", File.ReadAllText(file));
            unexpected.Delete();
            var stage = Directory.CreateDirectory(root + "." + Guid.NewGuid().ToString("N") + ".new");
            File.WriteAllText(Path.Combine(stage.FullName, Guid.NewGuid().ToString("N") + ".part"), "incomplete");
            var other = Directory.CreateDirectory(root + ".foreign.old");
            var removed = Store.Remove(root);
            Assert.True(removed.Ok);
            Assert.False(Directory.Exists(root));
            Assert.False(Directory.Exists(stage.FullName));
            Assert.True(Directory.Exists(other.FullName));
            Assert.True(Store.Remove(root).Ok);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, false)]
    public void DirectorySwitchRestoresTheWholePreviousBundleOnMoveOrVerificationFailure(bool staged, bool pass)
    {
        var folder = Directory.CreateTempSubdirectory("ZapretSwap-");
        try
        {
            string root = folder.CreateSubdirectory("zapret-version").FullName;
            string file = ZapretBundle.Files[0].Name;
            File.WriteAllText(Path.Combine(root, file), "old");
            string stage = root + "." + Guid.NewGuid().ToString("N") + ".new";
            if (staged)
            {
                Directory.CreateDirectory(stage);
                File.WriteAllText(Path.Combine(stage, file), "new");
            }
            var result = Store.Replace(root, stage, path => pass && File.ReadAllText(Path.Combine(path, file)) == "new");
            Assert.Equal(pass, result.Ok);
            Assert.Equal(pass ? "new" : "old", File.ReadAllText(Path.Combine(root, file)));
            Assert.Empty(folder.EnumerateDirectories("*.old"));
            Assert.Equal("BUSY", Store.Failure(new IOException("locked", unchecked((int)0x80070005)), moving: true).ErrorCode);
            Assert.Equal("COMPONENT_DENIED", Store.Failure(new UnauthorizedAccessException()).ErrorCode);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public void WholePackageRejectsBadSizeAndTamperingBeforeDiskAccess()
    {
        int length = ZapretBundle.PayloadLength;
        Assert.True(length * 4 / 3 + 1024 < CoreProtocol.MaxRequestBytes);
        foreach (int n in new[] { 0, length - 1, length, length + 1 })
        {
            byte[] data = new byte[n];
            var request = new CoreIpcRequest(CoreProtocol.Version, CoreCommand.ZapretInstall, FileBytes: data);
            Assert.False(ZapretBundle.ValidRequest(request));
            var result = guard::CarbonVPN.Guard.ZapretStore.Install("unused", data,
                _ => throw new InvalidOperationException("Unexpected file operation"));
            Assert.False(result.Ok);
            Assert.Equal("COMPONENT_REQUEST", result.ErrorCode);
        }
    }

    [Fact]
    public async Task LostAcknowledgementChecksDiskBeforeRetrying()
    {
        var calls = new List<CoreCommand>();
        await ZapretAccess.CommitAsync((command, _) =>
        {
            calls.Add(command);
            if (command == CoreCommand.ZapretInstall) throw new EndOfStreamException();
            return Task.FromResult(new CoreIpcResponse(true, ZapretInstalled: true));
        }, default);
        Assert.Equal(new[] { CoreCommand.ZapretInstall, CoreCommand.ZapretStatus }, calls);
    }

    [Fact]
    public async Task IncompleteInstallRetriesOnceAndDoesNotReportSuccess()
    {
        int writes = 0;
        await Assert.ThrowsAsync<IOException>(() => ZapretAccess.CommitAsync((command, _) =>
        {
            if (command == CoreCommand.ZapretInstall)
            {
                ++writes;
                throw new IOException();
            }
            return Task.FromResult(new CoreIpcResponse(true, ZapretInstalled: false));
        }, default));
        Assert.Equal(2, writes);
        var rejected = await Assert.ThrowsAsync<ZapretServiceException>(() =>
            ZapretAccess.CommitAsync((_, _) => Task.FromResult(new CoreIpcResponse(true)), default));
        Assert.Equal("installFailed", rejected.State);
    }

    [Fact]
    public async Task TemporaryFileLockGetsOneRetry()
    {
        int writes = 0;
        await ZapretAccess.CommitAsync((_, _) => ++writes == 1
            ? throw new ZapretServiceException("BUSY")
            : Task.FromResult(new CoreIpcResponse(true, ZapretInstalled: true)), default);
        Assert.Equal(2, writes);
    }

    [Fact]
    public void SignedListNarrowsScopeRejectsInvalidUpdatesAndPreventsReplayAfterRollback()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var trust = ReleaseTrustStore.FromKeys([new("unit-primary", "primary", key.ExportSubjectPublicKeyInfoPem())]);
        string Sign(int revision, string host = "youtu.be", string version = ZapretBundle.Version)
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(
                new ZapretCatalog.Preset("CarbonVPN-zapret/1", revision, version, [host], true));
            return JsonSerializer.Serialize(new { KeyId = "unit-primary", Payload = Convert.ToBase64String(bytes),
                Signature = Convert.ToBase64String(key.SignData(bytes, HashAlgorithmName.SHA256)) });
        }
        var first = Sign(1);
        Assert.Equal(1, ZapretCatalog.Verify("\uFEFF" + first, trust).Revision);
        Assert.Throws<InvalidDataException>(() => ZapretCatalog.Verify(new string('界', 3000), trust));
        Assert.Throws<InvalidDataException>(() => ZapretCatalog.BuiltIn.Import(first));
        var catalog = ZapretCatalog.BuiltIn.Import(first, trust).Import(Sign(2), trust);
        int mode = ZapretCatalog.Verify(first, trust).Select(3, true);
        Assert.True(ZapretBundle.ValidMode(mode));
        Assert.Equal(7, mode & 7);
        Assert.DoesNotContain("youtu.be", ZapretBundle.Hosts(mode));
        Assert.Throws<InvalidDataException>(() => catalog.Import(Sign(3, "unrelated.invalid"), trust));
        Assert.Throws<InvalidDataException>(() => catalog.Import(Sign(3, "youtube.com"), trust));
        Assert.Throws<InvalidDataException>(() => catalog.Import(Sign(3, version: "future"), trust));
        var obsolete = new ZapretCatalog(Sign(2, version: "earlier"), null, 2, false);
        Assert.Throws<InvalidDataException>(() => obsolete.Import(Sign(2), trust));
        var updated = obsolete.Import(Sign(3), trust);
        Assert.Equal(3, updated.HighestRevision);
        Assert.Null(updated.Previous);
        Assert.Null(updated.Rollback(trust).Current);
        var damaged = new ZapretCatalog("{}", null, 4, false);
        Assert.Throws<InvalidDataException>(() => damaged.Import(Sign(4), trust));
        Assert.Null(damaged.Import(Sign(5), trust).Previous);
        var old = catalog.Rollback(trust);
        Assert.Equal(first, old.Current);
        Assert.Throws<InvalidDataException>(() => old.Import(Sign(2), trust));
        Assert.Throws<InvalidOperationException>(() => old.Rollback(trust));
    }

    [Fact]
    public async Task BrokenListOnStartupNeverActivatesADirectException()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretList-");
        try
        {
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.ZapretPreference = 1;
            cfg.ZapretCatalog = new ZapretCatalog("not valid", null, 2, true);
            store.Save(cfg);
            var backend = new Fake();
            using var client = Create(folder, backend);
            await client.InitializeAsync();
            var status = client.GetSnapshot().Zapret;
            Assert.NotNull(status);
            Assert.Equal("catalogFailed", status.State);
            Assert.Equal(0, status.Running);
            Assert.Equal(0, backend.Mode);
            Assert.Equal(0, (await client.ChangeZapretAsync(new("disable"))).Zapret!.Preference);
            var restored = await client.ChangeZapretAsync(new("rollback"));
            Assert.NotNull(restored.Zapret);
            Assert.Equal("updated", restored.Zapret.State);
            Assert.Equal(0, restored.Zapret.Running);
            Assert.Equal(2, store.Load().ZapretCatalog!.HighestRevision);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public void GuardAndTunnelRulesTakePrecedenceWithoutTouchingOtherServices()
    {
        var node = new ServerNode
        {
            CountryCode = "DE", Name = "vpn", Protocol = "socks5", Server = "127.0.0.1", Port = 7890,
            RawProxy = new() { ["type"] = "socks5", ["name"] = "vpn", ["server"] = "127.0.0.1", ["port"] = 7890 }
        };
        var cfg = new AppConfig
        {
            RunningZapret = 3, MainPinnedServer = "vpn", MainSelectionMode = "PinnedServer",
            Tunnels = [new() { Id = "chat", Domains = ["chatgpt.com"], RouteMode = TunnelRouteMode.MainVpn }]
        };
        RouteAnalyzer Routes() => new(MihomoConfigGenerator.Generate(cfg, [node], enableTun: false).Plan);
        var routes = Routes();
        Assert.Equal("Zapret", routes.Predict(new(Host: "video.googlevideo.com")).Source);
        Assert.Equal("DIRECT", routes.Predict(new(ProcessName: "Discord.exe")).Target);
        Assert.Equal("chat", routes.Predict(new(Host: "chatgpt.com")).TunnelId);
        Assert.NotEqual("DIRECT", routes.Predict(new(Host: "other.example")).Target);
        cfg.Tunnels.Add(new() { Id = "private", Processes = ["discord.exe"], Domains = ["voice.discord.media"],
            RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "missing", KillSwitch = true });
        Assert.Equal(1, ZapretAccess.EffectiveMode(cfg, 3));
        Assert.Equal("REJECT", Routes().Predict(new(ProcessName: "Discord.exe")).Target);
        Assert.NotEqual("DIRECT", Routes().Predict(new(Host: "discord.com")).Target);
        cfg.GuardEnabled = true;
        Assert.Equal(0, ZapretAccess.EffectiveMode(cfg, 3));
        Assert.DoesNotContain(MihomoConfigGenerator.Generate(cfg, [node], enableTun: false).Plan.Rules,
            r => r.Feature == RouteChange.Zapret);
        Assert.DoesNotContain("zapret", System.Text.Encoding.UTF8.GetString(
            SettingsBackup.Capture(new AppConfig { RunningZapret = 3, ZapretPreference = 3, ZapretVideoProfile = 2,
                ZapretCatalog = ZapretCatalog.BuiltIn }, "carbon").SerializeToUtf8Bytes()), StringComparison.OrdinalIgnoreCase);
    }

    private static VpnController Create(DirectoryInfo folder, Fake fake, string? seed = null) =>
        new(folder.FullName, TestPaths.ResolveRuntimeDir(), seed) { IsSelfTestMode = true, TestZapret = fake };

    [Fact]
    public async Task NoSubscriptionRequiredAutomaticChoiceRestoresLastGoodAndHonorsCancellation()
    {
        var folder = Directory.CreateTempSubdirectory("Zapret-");
        try
        {
            var fake = new Fake { Installed = false };
            using (var client = Create(folder, fake))
            {
                await client.InitializeAsync();
                Assert.Empty(client.GetSnapshot().Servers);
                await Assert.ThrowsAsync<ArgumentException>(() => client.ChangeZapretAsync(new("enable", 3)));
                Assert.True((await client.ChangeZapretAsync(new("install"))).Zapret!.Installed);
                var result = (await client.ChangeZapretAsync(new("auto", 3, true))).Zapret!;
                Assert.Equal(7, result.Running);
                Assert.Equal(2, fake.Starts);
                Assert.True(result.VideoReachable);
                fake.Failed = true;
                var restored = (await client.ChangeZapretAsync(new("auto", 1, true))).Zapret!;
                Assert.Equal("noMatch", restored.State);
                Assert.Equal(7, restored.Running);
                Assert.Equal(7, restored.Preference);
                fake.Wait = true;
                fake.Testing = new(TaskCreationOptions.RunContinuationsAsynchronously);
                var running = client.ChangeZapretAsync(new("auto", 2, true));
                await fake.Testing.Task.WaitAsync(TimeSpan.FromSeconds(3));
                await client.ChangeZapretAsync(new("cancel"));
                Assert.Equal("cancelled", (await running).Zapret!.State);
                Assert.Equal(7, fake.Mode);
                Assert.False(client.GetSnapshot().CoreRunning);
            }
            var restart = new Fake();
            using var next = Create(folder, restart);
            await next.InitializeAsync();
            Assert.Equal(7, restart.Mode);
            Assert.Equal(0, (await next.ChangeZapretAsync(new("disable"))).Zapret!.Preference);
            Assert.False((await next.ChangeZapretAsync(new("remove"))).Zapret!.Installed);
            Assert.Equal(0, restart.Mode);
            Assert.Equal(0, new ConfigStore(folder.FullName).Load().ZapretPreference);
        }
        finally { folder.Delete(true); }
    }

    private static string LocalSeed(DirectoryInfo folder)
    {
        string seed = Path.Combine(folder.FullName, "seed.yaml");
        File.WriteAllText(seed, "proxies:\n  - {name: Germany, type: socks5, server: 127.0.0.2, port: 34567}");
        return seed;
    }

    [Fact]
    public async Task StandaloneNeedsConsentForSavedTunnelAndStopsOnUnconfirmedHandoff()
    {
        var folder = Directory.CreateTempSubdirectory("ZapretHandoff-");
        try
        {
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.AutoPingEnabled = false;
            cfg.ZapretPreference = 1;
            cfg.Tunnels = [new() { Id = "video", Name = "Video", Domains = ["youtube.com"] },
                new() { Id = "blocked", Name = "Blocked", RouteMode = TunnelRouteMode.Block,
                    Processes = ["Discord.exe"] }];
            store.Save(cfg);
            var service = new Fake { IgnoreStop = true };
            using var client = Create(folder, service, LocalSeed(folder));
            await client.InitializeAsync();
            Assert.Equal(0, service.Starts);
            Assert.Equal(2, client.GetSnapshot().Zapret!.Conflicts);
            Assert.Equal("conflict", (await client.ChangeZapretAsync(new("enable", 2, true))).Zapret!.State);
            Assert.Equal(1, (await client.ChangeZapretAsync(new("enable", 1, true))).Zapret!.Running);
            await Assert.ThrowsAsync<ZapretServiceException>(() => client.StartCoreAsync(true));
            Assert.False(client.GetSnapshot().CoreRunning);
            Assert.Equal(0, client.GetSnapshot().Zapret!.Running);
            service.IgnoreStop = false;
            await client.ChangeZapretAsync(new("disable"));
            Assert.Equal(0, service.Mode);
        }
        finally { folder.Delete(true); }
    }

    [Theory]
    [InlineData(1, 0)]
    [InlineData(3, 6)]
    public async Task StandaloneYouTubeYieldsToItsSavedTunnelBeforeCoreStarts(int selected, int remaining)
    {
        var folder = Directory.CreateTempSubdirectory("ZapretStandalone-");
        try
        {
            var store = new ConfigStore(folder.FullName);
            var cfg = store.Load();
            cfg.AutoPingEnabled = cfg.MainVpnEnabled = false;
            cfg.Tunnels = [new() { Id = "video", Name = "Video", Domains = ["youtube.com"],
                RouteMode = TunnelRouteMode.PinnedServer, TargetKey = "Germany", KillSwitch = true }];
            store.Save(cfg);
            var service = new Fake();
            using var client = Create(folder, service, LocalSeed(folder));
            await client.InitializeAsync();
            Assert.Equal(0, client.GetSnapshot().Zapret!.Conflicts);
            var standalone = await client.ChangeZapretAsync(new("auto", selected, true));
            Assert.False(standalone.CoreRunning);
            Assert.True(standalone.Zapret!.VideoReachable);
            Assert.Equal(selected | 4, service.Mode);
            Assert.Null(service.CheckPort);
            try
            {
                var active = await client.StartCoreAsync(true);
                Assert.True(active.CoreRunning);
                Assert.Equal(1, active.Zapret!.Conflicts);
                Assert.Equal(remaining, active.Zapret.Running);
                Assert.Equal(remaining, service.Mode);
                using var api = new MihomoApiClient(client.ActiveApiPort!.Value, client.ActiveApiSecret!);
                var rules = await api.GetRulesAsync(CancellationToken.None);
                Assert.Contains(rules, r => r.Payload == "youtube.com" && r.Proxy != "DIRECT");
                Assert.DoesNotContain(rules, r => r.Payload == "youtube.com" && r.Proxy == "DIRECT");
                Assert.Equal("conflict", (await client.ChangeZapretAsync(new("enable", 1, true))).Zapret!.State);
            }
            finally { await client.StopCoreAsync(); }
            Assert.Equal(0, client.GetSnapshot().Zapret!.Conflicts);
            Assert.Equal(remaining, service.Mode);
            Assert.True(Assert.Single(store.Load().Tunnels, t => t.Id == "video").KillSwitch);
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public async Task ProcessExitRevokesOnlyItsExceptionsInRunningLoopbackCore()
    {
        static int Port()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
        var folder = Directory.CreateTempSubdirectory("ZapretCore-");
        try
        {
            ConfigStore store = new(folder.FullName);
            var cfg = store.Load();
            cfg.AutoPingEnabled = false;
            cfg.MixedPort = Port();
            cfg.ApiPort = Port();
            cfg.ProbePort = Port();
            cfg.MainPinnedServer = "Germany";
            cfg.MainSelectionMode = "PinnedServer";
            store.Save(cfg);
            var service = new Fake { Installed = false };
            using var controller = Create(folder, service, LocalSeed(folder));
            await controller.InitializeAsync();
            await controller.StartCoreAsync(true);
            try
            {
                using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
                var active = controller.GetSnapshot().MixedPort;
                Assert.InRange(active, 1, 65535);
                var installed = await controller.ChangeZapretAsync(new("install"));
                Assert.True(installed.Zapret!.Installed);
                Assert.Equal(active, service.InstallPort);
                var before = await api.GetRulesAsync(CancellationToken.None);
                var main = await api.SelectorAsync("MAIN-VPN", CancellationToken.None);
                var changed = await controller.ChangeZapretAsync(new("enable", 3, true));
                Assert.Equal("running", changed.Zapret!.State);
                Assert.Contains(await api.GetRulesAsync(CancellationToken.None), r => r.Payload == "youtube.com" && r.Proxy == "DIRECT");
                await controller.ChangeZapretAsync(new("test"));
                Assert.Equal(active, service.CheckPort);
                service.Mode = 0;
                var after = await controller.ChangeZapretAsync(new("status"));
                Assert.Equal("stopped", after.Zapret!.State);
                Assert.True(after.CoreRunning);
                Assert.Equal(main, await api.SelectorAsync("MAIN-VPN", CancellationToken.None));
                Assert.Equal(before, await api.GetRulesAsync(CancellationToken.None));

                await controller.ChangeZapretAsync(new("enable", 1, true));
                service.Failed = true;
                service.FailStartMode = 1;
                var failed = await controller.ChangeZapretAsync(new("auto", 2, true));
                Assert.Equal("rollbackFailed", failed.Zapret!.State);
                Assert.Equal(0, failed.Zapret.Running);
                Assert.Equal(0, service.Mode);
                Assert.Equal(1, failed.Zapret.Preference);
                Assert.True(failed.CoreRunning);
                Assert.Equal(main, await api.SelectorAsync("MAIN-VPN", CancellationToken.None));
                Assert.Equal(before, await api.GetRulesAsync(CancellationToken.None));
            }
            finally { await controller.StopCoreAsync(); }
        }
        finally { folder.Delete(true); }
    }

    [Fact]
    public void StoreFailurePreservesComponentDeniedForUnauthorizedAccessEvenWhenMoving()
    {
        Assert.Equal("COMPONENT_DENIED", Store.Failure(new UnauthorizedAccessException("ACL denied"), moving: true).ErrorCode);
        Assert.Equal("COMPONENT_DENIED", Store.Failure(new UnauthorizedAccessException("ACL denied"), moving: false).ErrorCode);
        Assert.Equal("BUSY", Store.Failure(new IOException("File in use", unchecked((int)0x80070005)), moving: true).ErrorCode);
        Assert.Equal("BUSY", Store.Failure(new IOException("Sharing violation", unchecked((int)0x80070020)), moving: false).ErrorCode);
    }
}
