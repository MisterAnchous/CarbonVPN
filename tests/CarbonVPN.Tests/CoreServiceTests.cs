extern alias guard;
using System.Diagnostics;
using System.IO.Pipes;
using System.Net;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Xml.Linq;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using CarbonVPN.Protection;
using guard::CarbonVPN.Guard;
using G = guard::CarbonVPN.Protection;
using Xunit;

namespace CarbonVPN.Tests;

// Fully isolated tests for the privileged Core Windows Service IPC architecture.
// Uses unique random pipe names, temp directories, and enableTun: false (zero real service/TUN/Program Files changes).
[Collection("ClashLoopback")]
public sealed class CoreServiceTests
{
    [Fact]
    public async Task EarlierServiceAndCoreCannotConfirmAnExitForThisClient()
    {
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        using var reply = new MemoryStream();
        await CoreProtocol.WriteMessageAsync(reply, new CoreIpcResponse(true, ProtocolVersion: 1),
            CoreProtocol.MaxResponseBytes, limit.Token);
        reply.Position = 0;
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            CoreProtocol.ReadResponseAsync(reply, CoreProtocol.MaxResponseBytes, limit.Token));

        int port = CoreSessionService.GetFreeLoopbackPort();
        using var http = new HttpListener();
        http.Prefixes.Add($"http://127.0.0.1:{port}/");
        http.Start();
        using var api = new MihomoApiClient(port, CoreSessionService.GenerateEphemeralApiSecret());
        string current = MihomoProcessSupervisor.RequiredVersion;
        foreach (var (version, listenersReady) in new (string, bool?)[]
            { ("v1.19.34-carbon.10", true), (current, null), (current, false), (current, true) })
        {
            var ready = MihomoProcessSupervisor.IsApiReadyAsync(api, limit.Token);
            var call = await http.GetContextAsync().WaitAsync(limit.Token);
            Assert.Equal("/version", call.Request.Url!.AbsolutePath);
            call.Response.Close(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(new { version, listenersReady }), false);
            if (version != current) await Assert.ThrowsAsync<InvalidDataException>(() => ready);
            else if (listenersReady == false)
                Assert.Equal(SocketError.AddressAlreadyInUse, (await Assert.ThrowsAsync<SocketException>(() => ready)).SocketErrorCode);
            else Assert.Equal(listenersReady == true, await ready);
        }
    }

    private const string SampleDeVlessUri =
        "vless://33333333-3333-3333-3333-333333333333@203.0.113.30:443?encryption=none&security=tls&sni=de.example.com&type=tcp#%F0%9F%87%A9%F0%9F%87%AA%20Germany%20Frankfurt";

    private const string SampleUsVlessUri =
        "vless://22222222-2222-2222-2222-222222222222@203.0.113.20:443?encryption=none&security=tls&sni=us.example.com&type=tcp#%F0%9F%87%BA%F0%9F%87%B8%20USA%20New%20York";

    private const string ValidSecret = "0123456789abcdef0123456789abcdef";

    private static int AllocateFreeLoopbackPort() => CoreSessionService.GetFreeLoopbackPort(requireUdp: true);

    private static string CreateTempDir(string prefix)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"cvpn_svc_{prefix}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void CleanupDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch
        {
            // Best-effort cleanup.
        }
    }

    private static GeneratedMihomoConfig GenerateSampleConfig(
        int apiPort,
        string secret,
        bool enableTun = false,
        bool guardEnabled = false,
        bool hotspotLte = false,
        bool geminiEnabled = false,
        string uri = SampleDeVlessUri)
    {
        var parsed = SubscriptionService.ParseSubscriptionYaml(uri);
        AppConfig cfg = new()
        {
            MainVpnEnabled = true,
            MainSelectionMode = "CountryAuto",
            MainCountryCode = "DE",
            ApiPort = apiPort,
            MixedPort = 0,
            ApiSecret = secret,
            GuardEnabled = guardEnabled,
            HotspotLteMode = hotspotLte,
            PreferredHotspotInterface = hotspotLte ? "Беспроводная сеть (LTE & USB)" : null,
            GeminiCalibrationEnabled = geminiEnabled,
            FaceitMoscowWhitelistEnabled = true
        };

        return MihomoConfigGenerator.Generate(
            cfg,
            parsed.Nodes,
            enableTun: enableTun,
            overrideMixedPort: 0,
            overrideApiPort: apiPort,
            preferredInterfaceIsUp: hotspotLte,
            overrideProbePorts: geminiEnabled ? [AllocateFreeLoopbackPort(), AllocateFreeLoopbackPort()] : []);
    }

    [Theory]
    [InlineData(false, false, false, false)]
    [InlineData(true, false, false, false)]
    [InlineData(true, true, true, true)]
    public void CoreYamlValidator_AcceptsAllRealGeneratedMihomoConfigs(
        bool enableTun,
        bool guardEnabled,
        bool hotspotLte,
        bool geminiEnabled)
    {
        int apiPort = 28756;
        // Include an all-numeric secret to verify quoted YAML scalar handling too.
        string secret = guardEnabled ? "12345678901234567890123456789012" : ValidSecret;
        GeneratedMihomoConfig generated = GenerateSampleConfig(
            apiPort,
            secret,
            enableTun,
            guardEnabled,
            hotspotLte,
            geminiEnabled,
            SampleDeVlessUri + "\n" + SampleUsVlessUri);

        Assert.True(CoreYamlValidator.Validate(generated.Yaml, apiPort, secret, out string? error), error);
        Assert.True(G.CoreYamlValidator.Validate(generated.Yaml, apiPort, secret, out string? guardError), guardError);
    }

    [Theory]
    [InlineData("external-ui: C:\\Windows\\Temp")]
    [InlineData("external-ui-url: https://evil.invalid/ui.zip")]
    [InlineData("external-controller-unix: /tmp/evil.sock")]
    [InlineData("external-controller-pipe: \\\\.\\pipe\\evil")]
    [InlineData("proxy-providers:\n  p:\n    path: ../../Windows/System32/evil.yaml")]
    [InlineData("rule-providers:\n  r:\n    path: ../../evil.yaml")]
    [InlineData("geox-url:\n  geoip: https://evil.invalid/geoip.dat")]
    [InlineData("tls:\n  certificate: C:\\Windows\\win.ini")]
    [InlineData("script:\n  code: console.log(1)")]
    [InlineData("\"external-ui\": C:\\Windows\\Temp")]
    [InlineData("---\nexternal-ui: C:\\Windows\\Temp")]
    [InlineData("%YAML 1.2\nexternal-controller: 127.0.0.1:28756")]
    public void CoreYamlValidator_RejectsForbiddenDirectivesAndSmuggling(string injectedLine)
    {
        GeneratedMihomoConfig valid = GenerateSampleConfig(28756, ValidSecret);
        string malicious = valid.Yaml + "\n" + injectedLine + "\n";

        Assert.False(CoreYamlValidator.Validate(malicious, 28756, ValidSecret, out string? error));
        Assert.False(string.IsNullOrWhiteSpace(error));
    }

    [Fact]
    public void CoreYamlValidator_RejectsTamperedControllerSecretBindLanTunDeviceGeoAndListeners()
    {
        GeneratedMihomoConfig valid = GenerateSampleConfig(28756, ValidSecret, enableTun: true, geminiEnabled: true);

        // Wrong external-controller port or wildcard bind
        string wrongController = valid.Yaml.Replace("127.0.0.1:28756", "0.0.0.0:28756", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(wrongController, 28756, ValidSecret, out _));

        // Secret mismatch
        Assert.False(CoreYamlValidator.Validate(valid.Yaml, 28756, "fedcba9876543210fedcba9876543210", out _));

        // Weak secret
        Assert.False(CoreYamlValidator.Validate(valid.Yaml, 28756, "short", out _));

        // Duplicate top-level key shadowing
        string duplicateSecret = valid.Yaml + $"\nsecret: {ValidSecret}\n";
        Assert.False(CoreYamlValidator.Validate(duplicateSecret, 28756, ValidSecret, out _));

        // geo-auto-update enabled
        string geoEnabled = valid.Yaml.Replace("geo-auto-update: false", "geo-auto-update: true", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(geoEnabled, 28756, ValidSecret, out _));

        // bind-address widened while allow-lan is false
        string wideBind = valid.Yaml.Replace("bind-address: 127.0.0.1", "bind-address: 0.0.0.0", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(wideBind, 28756, ValidSecret, out _));

        // Tampered TUN adapter name
        string foreignTun = valid.Yaml.Replace("device: CarbonVPN-TUN", "device: Rogue-TUN", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(foreignTun, 28756, ValidSecret, out _));

        // profile.store-selected enabled
        string storeSelected = valid.Yaml.Replace("store-selected: false", "store-selected: true", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(storeSelected, 28756, ValidSecret, out _));

        // Rogue listener binding or type
        string rogueListenerAddr = valid.Yaml.Replace("listen: 127.0.0.1", "listen: 0.0.0.0", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(rogueListenerAddr, 28756, ValidSecret, out _));

        string rogueListenerType = valid.Yaml.Replace("type: http", "type: tun", StringComparison.Ordinal);
        Assert.False(CoreYamlValidator.Validate(rogueListenerType, 28756, ValidSecret, out _));

        // NUL byte injection
        Assert.False(CoreYamlValidator.Validate(valid.Yaml + "\0", 28756, ValidSecret, out _));

        // Privileged port (< 1024)
        Assert.False(CoreYamlValidator.Validate(valid.Yaml, 80, ValidSecret, out _));
    }

    [Fact]
    public void PipeAndDirectorySecurity_DenyNetworkAndAnonymousAndRestrictCoreDirToAdminsAndSystem()
    {
        var networkSid = new SecurityIdentifier(WellKnownSidType.NetworkSid, null);
        var anonymousSid = new SecurityIdentifier(WellKnownSidType.AnonymousSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);

        // 1. Service pipe ACL
        PipeSecurity serviceAcl = G.CorePipeSecurity.CreateLocalSystemPipeSecurity();
        Assert.Equal(systemSid, serviceAcl.GetOwner(typeof(SecurityIdentifier)));
        Assert.True(serviceAcl.AreAccessRulesProtected);
        var svcRules = serviceAcl.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<PipeAccessRule>()
            .ToList();
        Assert.Contains(svcRules, r => r.IdentityReference.Equals(networkSid) && r.AccessControlType == AccessControlType.Deny);
        Assert.Contains(svcRules, r => r.IdentityReference.Equals(anonymousSid) && r.AccessControlType == AccessControlType.Deny);
        Assert.Contains(svcRules, r => r.IdentityReference.Equals(systemSid) && r.AccessControlType == AccessControlType.Allow && r.PipeAccessRights.HasFlag(PipeAccessRights.FullControl));
        Assert.Contains(svcRules, r => r.IdentityReference.Equals(adminsSid) && r.AccessControlType == AccessControlType.Allow && r.PipeAccessRights.HasFlag(PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions));
        Assert.Contains(svcRules, r => r.IdentityReference.Equals(authUsersSid) && r.AccessControlType == AccessControlType.Allow && r.PipeAccessRights.HasFlag(PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions));

        // 2. Portable single-parent pipe ACL excludes AuthenticatedUsers
        using WindowsIdentity me = WindowsIdentity.GetCurrent();
        PipeSecurity helperAcl = CorePipeSecurity.CreateServicePipeSecurity(allowAuthenticatedUsers: false, specificClientSid: me.User);
        Assert.Null(helperAcl.GetOwner(typeof(SecurityIdentifier)));
        var helperRules = helperAcl.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<PipeAccessRule>()
            .ToList();
        Assert.DoesNotContain(helperRules, r => r.IdentityReference.Equals(authUsersSid));
        Assert.Contains(helperRules, r => r.IdentityReference.Equals(me.User) && r.AccessControlType == AccessControlType.Allow);

        // 3. Protected ProgramData core directory ACL grants ZERO access to standard Users or AuthenticatedUsers
        DirectorySecurity dirAcl = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
        Assert.True(dirAcl.AreAccessRulesProtected);
        var dirRules = dirAcl.GetAccessRules(true, false, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .ToList();
        Assert.Equal(2, dirRules.Count);
        Assert.All(dirRules, r => Assert.True(r.IdentityReference.Equals(systemSid) || r.IdentityReference.Equals(adminsSid)));
        Assert.DoesNotContain(dirRules, r => r.IdentityReference.Equals(usersSid) || r.IdentityReference.Equals(authUsersSid));
    }

    [Fact]
    public async Task ServicePipe_ReadsServerSessionFromClientHandle_RejectsUserServer()
    {
        string name = $"CarbonVPN.Core.Identity.{Guid.NewGuid():N}";
        using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
            512, 512, CorePipeSecurity.CreateServicePipeSecurity());
        using var client = new NamedPipeClientStream(".", name,
            PipeAccessRights.ReadWrite | PipeAccessRights.ReadPermissions,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Identification, HandleInheritability.None);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Task.WhenAll(server.WaitForConnectionAsync(timeout.Token), client.ConnectAsync(timeout.Token));

        using var current = Process.GetCurrentProcess();
        Assert.NotNull(client.GetAccessControl().GetOwner(typeof(SecurityIdentifier)));
        Assert.True(CoreServiceClient.TryGetPipeServerIdentity(client, out uint pid, out uint sessionId));
        Assert.Equal((uint)current.Id, pid);
        Assert.Equal((uint)current.SessionId, sessionId);
        Assert.False(CoreServiceClient.VerifySystemServicePipe(client));
    }

    [Theory]
    [InlineData("CarbonVPN.Core.Helper.0123456789abcdef0123456789abcdef", true)]
    [InlineData("CarbonVPN.Core.Helper.0123456789ABCDEF0123456789abcdef", true)]
    [InlineData("CarbonVPN.Core.Helper.short", false)]
    [InlineData("CarbonVPN.Core.Helper.0123456789abcdef0123456789abcdez", false)]
    [InlineData("CarbonVPN.Core.v1", false)]
    [InlineData("", false)]
    public void HelperPipeNameValidation_EnforcesStrictPrefixAndHexNonce(string pipeName, bool expected)
    {
        Assert.Equal(expected, CoreProtocol.IsValidHelperPipeName(pipeName));
    }

    private static PipeSecurity TestPipeSecurity()
    {
        // Only SYSTEM has the right to create additional server instances
        // in production. In this private test pipe the test user is the server.
        var security = CorePipeSecurity.CreateServicePipeSecurity();
        using var identity = WindowsIdentity.GetCurrent();
        security.AddAccessRule(new PipeAccessRule(identity.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        return security;
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void IsolatingAnUntrustedDirectoryNeverDeletesItsContents(bool replacementFails)
    {
        var root = Directory.CreateTempSubdirectory("CarbonVPN-foreign-");
        try
        {
            string target = root.CreateSubdirectory("work").FullName;
            File.WriteAllText(Path.Combine(target, "foreign.data"), "keep");
            void Replace() => CorePipeSecurity.ReplaceUntrustedDirectory(target, "test", () =>
            {
                if (replacementFails) throw new IOException("unavailable");
                Directory.CreateDirectory(target);
            });
            if (replacementFails) Assert.Throws<IOException>(Replace);
            else Replace();
            string isolated = Assert.Single(root.GetDirectories("work.squatted.*")).FullName;
            Assert.Equal("keep", File.ReadAllText(Path.Combine(isolated, "foreign.data")));
            Assert.False(File.Exists(Path.Combine(target, "foreign.data")));
            Assert.Equal(!replacementFails, Directory.Exists(target));
        }
        finally { root.Delete(true); }
    }

    [Fact]
    public async Task CorePipeServer_AnIncompleteLocalRequestCannotBlockStatus()
    {
        string name = "CarbonVPN-test-" + Guid.NewGuid().ToString("N");
        using var host = new CoreHost(TestPaths.ResolveMihomoExe(), Path.Combine(Path.GetTempPath(), name), () => false,
            enforceProtectedAcl: false);
        using var server = new CorePipeServer(name, TestPipeSecurity(), host,
            _ => new CoreClientIdentity(Environment.ProcessId, 1, GuardProtocol.Client, "test"));
        server.Start();
        using var pending = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await pending.ConnectAsync(2000);
        var status = await CoreServiceClient.SendAsync(name, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status),
            pipe => CoreServiceClient.TryGetPipeServerPid(pipe, out uint id) && id == Environment.ProcessId);
        Assert.True(status.Ok);
        Assert.False(status.CoreRunning);
        Assert.True(pending.IsConnected);
        foreach (var request in new[]
        {
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, FileBytes: new byte[1024]),
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.StopCore, Component: 1),
            new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status, ZapretMode: 1),
            new CoreIpcRequest(CoreProtocol.Version, (CoreCommand)6)
        })
        {
            var rejected = await CoreServiceClient.SendAsync(name, request,
                pipe => CoreServiceClient.TryGetPipeServerPid(pipe, out uint id) && id == Environment.ProcessId);
            Assert.False(rejected.Ok);
            Assert.Equal("INVALID_COMMAND", rejected.ErrorCode);
        }
    }

    [Fact]
    public async Task RejectionSurvivesARequestLargerThanThePipeBufferWithoutExecutingIt()
    {
        string name = "CarbonVPN-test-" + Guid.NewGuid().ToString("N");
        using var host = new CoreHost(TestPaths.ResolveMihomoExe(), Path.Combine(Path.GetTempPath(), name), () => false,
            enforceProtectedAcl: false);
        int handled = 0;
        using var server = new CorePipeServer(name, TestPipeSecurity(), host,
            _ => throw new UnauthorizedAccessException(), (_, _) => Interlocked.Increment(ref handled));
        server.Start();

        // The client must finish writing the frame before reading the reply.
        // A server that consumes one byte then disconnects breaks that write.
        var request = new CoreIpcRequest(CoreProtocol.Version, CoreCommand.StartCore, new string('x', 128 * 1024));
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        var result = await CoreServiceClient.SendAsync(name, request,
            pipe => CoreServiceClient.TryGetPipeServerPid(pipe, out uint id) && id == Environment.ProcessId, timeout.Token);
        Assert.False(result.Ok);
        Assert.Equal("UNAUTHORIZED", result.ErrorCode);
        Assert.False(host.IsRunning);
        Assert.Equal(0, Volatile.Read(ref handled));
    }

    [Fact]
    public async Task CorePipeServer_RejectedIdlePeerCannotKeepTheOnlyListener()
    {
        string name = "CarbonVPN-test-" + Guid.NewGuid().ToString("N");
        using var host = new CoreHost(TestPaths.ResolveMihomoExe(), Path.Combine(Path.GetTempPath(), name), () => false,
            enforceProtectedAcl: false);
        int attempts = 0;
        using var server = new CorePipeServer(name, TestPipeSecurity(), host,
            _ => Interlocked.Increment(ref attempts) == 1
                ? throw new UnauthorizedAccessException()
                : new CoreClientIdentity(Environment.ProcessId, 1, GuardProtocol.Client, "test"),
            singleParent: true);
        server.Start();

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        using var idle = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await idle.ConnectAsync(2000, timeout.Token);
        var denied = await CoreProtocol.ReadResponseAsync(idle, CoreProtocol.MaxResponseBytes, timeout.Token);
        Assert.False(denied.Ok);
        Assert.Equal("UNAUTHORIZED", denied.ErrorCode);

        // Keep the first handle open without sending any bytes.
        var status = await CoreServiceClient.SendAsync(name, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status),
            pipe => CoreServiceClient.TryGetPipeServerPid(pipe, out uint id) && id == Environment.ProcessId, timeout.Token);
        Assert.True(status.Ok);
        Assert.False(status.CoreRunning);
        Assert.Equal(2, Volatile.Read(ref attempts));
    }

    [Fact]
    public void PortableHelperChecksTheExactProcessCreationTime()
    {
        using var self = Process.GetCurrentProcess();
        var started = self.StartTime.ToUniversalTime();
        Assert.Equal(self.Id, CorePipeServer.VerifyProcessIdentity(self.Id, Environment.ProcessPath!, started, false).ProcessId);
        Assert.Throws<UnauthorizedAccessException>(() =>
            CorePipeServer.VerifyProcessIdentity(self.Id, Environment.ProcessPath!, started.AddMilliseconds(10), false));
    }

    [Fact]
    public async Task CorePipeServer_EndToEndLifecycle_OwnershipSecurityHotReloadAndCleanup()
    {
        string workDir = CreateTempDir("e2e");
        string pipeName = $"CarbonVPN.Core.Test.{Guid.NewGuid():N}";
        int apiPort = AllocateFreeLoopbackPort();
        int currentPid = Environment.ProcessId;
        int simulatedClientPid = currentPid;
        bool allowClient = true;
        int stoppedCallbacks = 0;

        try
        {
            using var host = new CoreHost(
                TestPaths.ResolveMihomoExe(),
                workDir,
                isWfpGuardEnabled: () => false,
                onCoreStopped: () => Interlocked.Increment(ref stoppedCallbacks),
                enforceProtectedAcl: false,
                cleanupWorkDirOnDispose: false);

            using var server = new CorePipeServer(
                pipeName,
                TestPipeSecurity(),
                host,
                _ =>
                {
                    if (!allowClient) throw new UnauthorizedAccessException("Untrusted client");
                    return new CoreClientIdentity(simulatedClientPid, 1, GuardProtocol.Client, "S-1-5-21-test");
                });
            server.Start();

            bool VerifyLocalTestPipe(NamedPipeClientStream pipe) =>
                CoreServiceClient.TryGetPipeServerPid(pipe, out uint serverPid) && serverPid == (uint)currentPid;

            // 1. Unauthorized client is rejected before CoreHost is ever invoked
            allowClient = false;
            CoreIpcResponse unauth = await CoreServiceClient.SendAsync(
                pipeName,
                new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status),
                VerifyLocalTestPipe).WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(unauth.Ok);
            Assert.Equal("UNAUTHORIZED", unauth.ErrorCode);
            allowClient = true;

            // 2. Client-side server verifier rejects forged pipe BEFORE sending secrets
            await Assert.ThrowsAsync<UnauthorizedAccessException>(() =>
                CoreServiceClient.StartCoreAsync("external-ui: evil", apiPort, ValidSecret, pipeName, _ => false)
                    .WaitAsync(TimeSpan.FromSeconds(8)));

            // 3. Malicious YAML rejected by CoreHost over pipe without launching mihomo
            CoreIpcResponse badCfg = await CoreServiceClient.StartCoreAsync(
                "external-ui: C:\\Windows\\Temp\nexternal-controller: 127.0.0.1:" + apiPort + "\nsecret: " + ValidSecret,
                apiPort,
                ValidSecret,
                pipeName,
                VerifyLocalTestPipe).WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(badCfg.Ok);
            Assert.Equal("INVALID_CONFIG", badCfg.ErrorCode);
            Assert.False(host.IsRunning);

            // 4. Real start via MihomoProcessSupervisor.StartViaServiceAsync
            GeneratedMihomoConfig cfg1 = GenerateSampleConfig(apiPort, ValidSecret, enableTun: false);
            using var supervisor = new MihomoProcessSupervisor();
            await supervisor.StartViaServiceAsync(cfg1.Yaml, apiPort, ValidSecret, pipeName, VerifyLocalTestPipe)
                .WaitAsync(TimeSpan.FromSeconds(10));

            Assert.True(supervisor.IsRunning);
            Assert.True(supervisor.IsServiceManaged);
            Assert.NotNull(supervisor.ProcessId);
            Assert.True(host.IsManagedCoreForOwner(currentPid, supervisor.ProcessId!.Value));
            string configPath = Path.Combine(workDir, "config.yaml");
            Assert.True(File.Exists(configPath));

            string? version = await supervisor.ApiClient!.GetVersionAsync().WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(string.IsNullOrWhiteSpace(version));

            // A rejected replacement must leave the working instance, its
            // configuration and Guard lease alone.
            int original = supervisor.ProcessId.Value;
            var savedConfig = File.ReadAllBytes(configPath);
            var rejected = await CoreServiceClient.StartCoreAsync(
                "invalid: true", apiPort, ValidSecret, pipeName, VerifyLocalTestPipe);
            Assert.Equal("INVALID_CONFIG", rejected.ErrorCode);
            Assert.True(host.IsManagedCoreForOwner(currentPid, original));
            Assert.Equal(savedConfig, File.ReadAllBytes(configPath));
            Assert.Equal(0, Volatile.Read(ref stoppedCallbacks));
            Assert.Equal(version, await supervisor.ApiClient.GetVersionAsync().WaitAsync(TimeSpan.FromSeconds(8)));

            // 5. Another client PID cannot hijack, write config, or stop the active core
            simulatedClientPid = currentPid + 100_000;
            CoreIpcResponse busyResp = await CoreServiceClient.StartCoreAsync(cfg1.Yaml, apiPort, ValidSecret, pipeName, VerifyLocalTestPipe)
                .WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(busyResp.Ok);
            Assert.Equal("BUSY", busyResp.ErrorCode);

            CoreIpcResponse notOwnerWrite = await CoreServiceClient.WriteConfigAsync(cfg1.Yaml, apiPort, ValidSecret, pipeName, VerifyLocalTestPipe)
                .WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(notOwnerWrite.Ok);
            Assert.Equal("NOT_OWNER", notOwnerWrite.ErrorCode);

            CoreIpcResponse notOwnerStop = await CoreServiceClient.StopCoreAsync(pipeName, VerifyLocalTestPipe)
                .WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(notOwnerStop.Ok);
            Assert.Equal("NOT_OWNER", notOwnerStop.ErrorCode);

            // Status for non-owner hides PID & configPath
            CoreIpcResponse otherStatus = await CoreServiceClient.SendAsync(
                pipeName, new CoreIpcRequest(CoreProtocol.Version, CoreCommand.Status), VerifyLocalTestPipe)
                .WaitAsync(TimeSpan.FromSeconds(8));
            Assert.True(otherStatus.Ok);
            Assert.True(otherStatus.CoreRunning);
            Assert.False(otherStatus.OwnedByCaller);
            Assert.Equal(0, otherStatus.CorePid);
            Assert.Null(otherStatus.ConfigPath);

            // Refusing a stop must leave the session and API available for an owner retry.
            var api = supervisor.ApiClient;
            int? pid = supervisor.ProcessId;
            await Assert.ThrowsAsync<InvalidOperationException>(supervisor.StopAsync);
            Assert.True(supervisor.IsRunning);
            Assert.True(supervisor.IsServiceManaged);
            Assert.Equal(pid, supervisor.ProcessId);
            Assert.Same(api, supervisor.ApiClient);
            Assert.NotNull(await api!.GetVersionAsync());

            // 6. Owner hot-reloads config via IPC WriteConfig + PUT /configs
            simulatedClientPid = currentPid;
            GeneratedMihomoConfig cfg2 = GenerateSampleConfig(
                apiPort, ValidSecret, enableTun: false, uri: SampleDeVlessUri + "\n" + SampleUsVlessUri);
            await supervisor.HotReloadAsync(cfg2.Yaml, force: false).WaitAsync(TimeSpan.FromSeconds(8));
            var proxies = await supervisor.ApiClient!.GetProxiesAsync().WaitAsync(TimeSpan.FromSeconds(8));
            Assert.Contains("COUNTRY_US", proxies.Keys);

            // 7. Owner stops core -> mihomo exits, callback fires, config.yaml with secrets is deleted
            await supervisor.StopAsync().WaitAsync(TimeSpan.FromSeconds(8));
            Assert.False(supervisor.IsRunning);
            Assert.False(host.IsRunning);
            Assert.False(File.Exists(configPath));
            Assert.True(stoppedCallbacks >= 1);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public async Task VpnController_ServiceModeOverride_StartsHotReloadsAndStopsThroughPipe()
    {
        string dataDir = CreateTempDir("ctrl-data");
        string serviceWorkDir = CreateTempDir("ctrl-svc");
        string pipeName = $"CarbonVPN.Core.CtrlTest.{Guid.NewGuid():N}";
        int currentPid = Environment.ProcessId;

        try
        {
            var store = new ConfigStore(dataDir);
            AppConfig cfg = store.Load();
            cfg.ApiPort = AllocateFreeLoopbackPort();
            cfg.MixedPort = AllocateFreeLoopbackPort();
            cfg.ProbePort = AllocateFreeLoopbackPort();
            store.Save(cfg);

            using var host = new CoreHost(
                TestPaths.ResolveMihomoExe(),
                serviceWorkDir,
                isWfpGuardEnabled: () => false,
                enforceProtectedAcl: false,
                cleanupWorkDirOnDispose: false);

            int refusals = 0;
            using var server = new CorePipeServer(
                pipeName,
                TestPipeSecurity(),
                host,
                _ => new CoreClientIdentity(Interlocked.Exchange(ref refusals, 0) > 0 ? currentPid + 100_000 : currentPid,
                    1, GuardProtocol.Client, "S-1-5-21-test"));
            server.Start();

            using var controller = new VpnController(dataDir, TestPaths.ResolveRuntimeDir())
            {
                IsSelfTestMode = true, // keeps enableTun: false so no real TUN is created
                CoreServicePipeOverride = pipeName,
                CoreServiceVerifierOverride = pipe =>
                    CoreServiceClient.TryGetPipeServerPid(pipe, out uint pid) && pid == (uint)currentPid
            };

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            await controller.InitializeAsync(cts.Token);
            await controller.ManageSubscriptionAsync(new("add", Source: SampleDeVlessUri), cts.Token);

            AppStateSnapshot started = await controller.StartCoreAsync(bypassForeignCheck: true, cts.Token);
            Assert.True(started.CoreRunning);
            Assert.True(started.ServiceModeAvailable);
            Assert.True(host.IsRunning);
            Assert.True(File.Exists(Path.Combine(serviceWorkDir, "config.yaml")));

            // Adding second subscription triggers live hot-reload over Core IPC
            AppStateSnapshot reloaded = await controller.ManageSubscriptionAsync(new("add", Source: SampleUsVlessUri), cts.Token);
            Assert.True(reloaded.CoreRunning);
            Assert.Equal(2, reloaded.Servers.Count);

            using var api = new MihomoApiClient(controller.ActiveApiPort!.Value, controller.ActiveApiSecret!);
            var original = File.ReadAllBytes(store.ConfigPath);
            var main = (await api.GetSelectorTargetsAsync())["MAIN-VPN"];
            foreach (var change in new Func<Task>[]
            {
                () => controller.ToggleMainVpnAsync(false),
                () => controller.ToggleHotspotLteAsync(true, "test-adapter"),
            })
            {
                Interlocked.Exchange(ref refusals, 1);
                await Assert.ThrowsAsync<InvalidOperationException>(change);
                Assert.Equal(original, File.ReadAllBytes(store.ConfigPath));
                var state = controller.GetSnapshot();
                Assert.True(state.CoreRunning);
                Assert.True(state.MainVpnEnabled);
                Assert.False(state.HotspotLteMode);
                Assert.Equal(main, (await api.GetSelectorTargetsAsync())["MAIN-VPN"]);
                Assert.Equal(started.ConnectedSinceUtc, state.ConnectedSinceUtc);
            }

            Interlocked.Exchange(ref refusals, 1);
            await Assert.ThrowsAsync<InvalidOperationException>(() => controller.StopCoreAsync());
            var failed = controller.GetSnapshot();
            Assert.NotNull(failed.LastError);
            Assert.True(failed.CoreRunning);
            Assert.True(host.IsRunning);
            Assert.Equal(started.ConnectedSinceUtc, failed.ConnectedSinceUtc);
            AppStateSnapshot stopped = await controller.StopCoreAsync(cts.Token);
            Assert.False(stopped.CoreRunning);
            Assert.False(host.IsRunning);
            Assert.False(File.Exists(Path.Combine(serviceWorkDir, "config.yaml")));
        }
        finally
        {
            CleanupDir(dataDir);
            CleanupDir(serviceWorkDir);
        }
    }

    [Fact]
    public async Task CoreSupervisor_DetectsUnexpectedExitOfServiceManagedMihomo()
    {
        string workDir = CreateTempDir("unexpected-exit");
        string pipeName = $"CarbonVPN.Core.ExitTest.{Guid.NewGuid():N}";
        int apiPort = AllocateFreeLoopbackPort();
        int currentPid = Environment.ProcessId;

        try
        {
            using var host = new CoreHost(
                TestPaths.ResolveMihomoExe(),
                workDir,
                isWfpGuardEnabled: () => false,
                enforceProtectedAcl: false,
                cleanupWorkDirOnDispose: false);

            using var server = new CorePipeServer(
                pipeName,
                TestPipeSecurity(),
                host,
                _ => new CoreClientIdentity(currentPid, 1, GuardProtocol.Client, "S-1-5-21-test"));
            server.Start();

            bool VerifyLocalTestPipe(NamedPipeClientStream pipe) =>
                CoreServiceClient.TryGetPipeServerPid(pipe, out uint pid) && pid == (uint)currentPid;

            GeneratedMihomoConfig cfg = GenerateSampleConfig(apiPort, ValidSecret, enableTun: false);
            using var supervisor = new MihomoProcessSupervisor();
            var exitTcs = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
            supervisor.UnexpectedExit += (code, _) => exitTcs.TrySetResult(code);

            await supervisor.StartViaServiceAsync(cfg.Yaml, apiPort, ValidSecret, pipeName, VerifyLocalTestPipe);
            int corePid = supervisor.ProcessId!.Value;

            // Kill our own isolated test mihomo.exe process to simulate unexpected core crash
            using (Process coreProc = Process.GetProcessById(corePid))
            {
                coreProc.Kill(entireProcessTree: true);
                coreProc.WaitForExit(3000);
            }

            int observedExitCode = await exitTcs.Task.WaitAsync(TimeSpan.FromSeconds(6));
            Assert.NotEqual(0, observedExitCode);
            Assert.False(supervisor.IsRunning);
        }
        finally
        {
            CleanupDir(workDir);
        }
    }

    [Fact]
    public void AutostartService_ServiceModeHelpersAndPortableProtectionWork()
    {
        string exe = @"C:\Program Files\CarbonVPN\CarbonVPN.exe";
        Assert.Equal($"\"{exe}\" --start-on-launch --minimized", AutostartService.BuildRunCommandLine(exe, startMinimized: true));
        Assert.Equal($"\"{exe}\" --start-on-launch", AutostartService.BuildRunCommandLine(exe, startMinimized: false));

        string nonElevatedXml = AutostartService.BuildTaskXml(exe, startMinimized: true, elevated: false);
        XDocument doc = XDocument.Parse(nonElevatedXml);
        string? runLevel = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "RunLevel")?.Value;
        Assert.Equal("LeastPrivilege", runLevel);

        // Even with useServiceMode: true, user-writable portable paths must never bypass path validation.
        string tempDir = CreateTempDir("autostart-svc-lpe");
        try
        {
            string fakeExe = Path.Combine(tempDir, "CarbonVPN.exe");
            File.WriteAllBytes(fakeExe, [0x4D, 0x5A]);
            InvalidOperationException ex = Assert.Throws<InvalidOperationException>(
                () => AutostartService.SetAutostart(enabled: true, startMinimized: true, executablePath: fakeExe, useServiceMode: true));
            Assert.Equal(AutostartService.UnsafePathErrorMessage, ex.Message);
        }
        finally
        {
            CleanupDir(tempDir);
        }
    }

    [Fact]
    public void AppUpdateHelperScripts_EmbedPostElevationSha256CheckAndDeElevatedRelaunch()
    {
        const string hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        string installerScript = AppUpdateService.BuildInstallerHelperScript(
            @"C:\Users\Test\AppData\Local\CarbonVPN\updates\Setup.exe",
            @"C:\Program Files\CarbonVPN",
            parentPid: 999999,
            relaunchWithStartOnLaunch: true,
            workDir: @"C:\Users\Test\AppData\Local\CarbonVPN\updates",
            expectedSha256: hash);

        Assert.Contains(hash, installerScript, StringComparison.Ordinal);
        Assert.Contains("$actualHash = Get-CarbonHash $installerPath", installerScript, StringComparison.Ordinal);
        Assert.Contains("Start-CarbonDeElevated", installerScript, StringComparison.Ordinal);
        Assert.Contains("FindWindowSW", installerScript, StringComparison.Ordinal);

        string portableScript = AppUpdateService.BuildPortableHelperScript(
            @"C:\Users\Test\AppData\Local\CarbonVPN\updates\extracted",
            @"C:\Program Files\CarbonVPN",
            parentPid: 999999,
            relaunchWithStartOnLaunch: false,
            workDir: @"C:\Users\Test\AppData\Local\CarbonVPN\updates",
            archivePath: @"C:\Users\Test\AppData\Local\CarbonVPN\updates\CarbonVPN.zip",
            expectedSha256: hash);

        Assert.Contains(hash, portableScript, StringComparison.Ordinal);
        Assert.Contains("Archive SHA-256 verification failed", portableScript, StringComparison.Ordinal);
        Assert.Contains("Start-CarbonDeElevated", portableScript, StringComparison.Ordinal);
        Assert.Contains("'CarbonVPN.Guard.dll'", portableScript, StringComparison.Ordinal);
        Assert.DoesNotContain("'guard\\CarbonVPN.Guard.dll'", portableScript, StringComparison.Ordinal);
        // No artificial 600ms TOCTOU sleep after hash check, and no elevated UI fallback.
        Assert.DoesNotContain("Start-Sleep -Milliseconds 600", installerScript, StringComparison.Ordinal);
        Assert.Contains("Skipping elevated UI relaunch fallback", installerScript, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("tun: {enable: true, device: EvilTun}")]
    [InlineData("tun:\n  \"device\": EvilTun")]
    [InlineData("tun:\n  device : EvilTun")]
    [InlineData("tun:\n  enable: true\n  file-descriptor: 42")]
    [InlineData("profile: {store-selected: true}")]
    [InlineData("profile: {store-fake-ip: true}")]
    [InlineData("profile:\n  \"store-selected\": true")]
    [InlineData("listeners: [{name: evil, type: http, listen: 0.0.0.0, port: 80, proxy: MAIN-VPN}]")]
    [InlineData("listeners:\n  - name: evil\n    type: http\n    listen: 127.0.0.1\n    port: 80")]
    [InlineData("listeners:\n  - name: evil\n    type: http\n    port: 17891")]
    [InlineData("dns:\n  enable: true\n  listen: 0.0.0.0:53")]
    [InlineData("dns: {enable: true, listen: '0.0.0.0:53'}")]
    [InlineData("dns:\n  enable: true\n  use-system-hosts: true")]
    [InlineData("mode: direct")]
    [InlineData("mode: global")]
    [InlineData("external-controller-cors: {allow-origins: ['*'], allow-private-network: true}")]
    [InlineData("external-controller-cors:\n  allow-origins:\n    - https://evil.invalid\n  allow-private-network: false")]
    [InlineData("external-controller-cors:\n  allow-origins: []\n  allow-private-network: true")]
    [InlineData("proxy-groups:\n  - name: G\n    type: select\n    use:\n      - remote")]
    [InlineData("tun:\n  &a\n  enable: false\n  device: CarbonVPN-TUN")]
    [InlineData("<<:\n  external-ui: C:\\Windows\\Temp")]
    [InlineData("\"Secret\": 0123456789abcdef0123456789abcdef")]
    [InlineData("mixed-port: 80")]
    public void CoreYamlValidator_RejectsFlowSyntaxQuotedKeysDnsListenAndSmuggling(string overrideSection)
    {
        // Build a minimal valid config, replacing the top-level section being tested if already present.
        string topKey = overrideSection.Split([':', ' '], 2)[0].Trim('"');
        string baseYaml = $"""
            mixed-port: 28757
            allow-lan: false
            bind-address: 127.0.0.1
            mode: rule
            log-level: info
            ipv6: false
            find-process-mode: always
            external-controller: 127.0.0.1:28756
            external-controller-cors:
              allow-origins: []
              allow-private-network: false
            secret: {ValidSecret}
            geo-auto-update: false
            profile:
              store-selected: false
            tun:
              enable: false
              device: CarbonVPN-TUN
            dns:
              enable: true
              enhanced-mode: redir-host
              nameserver:
                - https://1.1.1.1/dns-query
            proxies:
              - name: test-node
                type: socks5
                server: 127.0.0.1
                port: 1080
            proxy-groups:
              - name: MAIN-VPN
                type: select
                proxies:
                  - test-node
            rules:
              - MATCH,MAIN-VPN
            """;

        Assert.True(CoreYamlValidator.Validate(baseYaml, 28756, ValidSecret, out string? baseErr), baseErr);
        Assert.True(G.CoreYamlValidator.Validate(baseYaml, 28756, ValidSecret, out string? guardBaseErr), guardBaseErr);

        string tampered = ReplaceTopLevelSection(baseYaml, topKey, overrideSection);
        Assert.False(CoreYamlValidator.Validate(tampered, 28756, ValidSecret, out string? coreErr), $"Core validator unexpectedly accepted:\n{tampered}");
        Assert.False(string.IsNullOrWhiteSpace(coreErr));
        Assert.False(G.CoreYamlValidator.Validate(tampered, 28756, ValidSecret, out string? guardErr), $"Guard validator unexpectedly accepted:\n{tampered}");
        Assert.False(string.IsNullOrWhiteSpace(guardErr));
    }

    private static string ReplaceTopLevelSection(string yaml, string sectionKey, string replacement)
    {
        var lines = yaml.Replace("\r\n", "\n").Split('\n');
        List<string> output = [];
        bool skipping = false;
        bool replaced = false;
        foreach (string line in lines)
        {
            if (line.Length > 0 && line[0] != ' ' && line[0] != '-')
            {
                if (skipping)
                {
                    skipping = false;
                }

                if (line.StartsWith(sectionKey + ":", StringComparison.Ordinal))
                {
                    skipping = true;
                    if (!replaced)
                    {
                        output.Add(replacement);
                        replaced = true;
                    }
                    continue;
                }
            }

            if (!skipping)
            {
                output.Add(line);
            }
        }

        if (!replaced)
        {
            output.Add(replacement);
        }

        return string.Join('\n', output);
    }

    [Fact]
    public void ProgramDataDirectoryTrust_RejectsSquattedOwnerInheritedOrUserWritableDacl()
    {
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var authUsersSid = new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null);

        // Trusted Admins/SYSTEM-only protected ACL passes.
        DirectorySecurity trusted = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
        Assert.True(CorePipeSecurity.IsProtectedDirectorySecurityTrusted(trusted, out string? reason), reason);

        // User-owned (squatted) directory is rejected even if DACL only lists Admins/SYSTEM.
        DirectorySecurity squattedOwner = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
        squattedOwner.SetOwner(usersSid);
        Assert.False(CorePipeSecurity.IsProtectedDirectorySecurityTrusted(squattedOwner, out _));

        // Inheriting DACL is rejected.
        DirectorySecurity inheriting = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
        inheriting.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
        Assert.False(CorePipeSecurity.IsProtectedDirectorySecurityTrusted(inheriting, out _));

        // Users or AuthenticatedUsers Allow ACE is rejected.
        foreach (SecurityIdentifier unpriv in new[] { usersSid, authUsersSid })
        {
            DirectorySecurity weak = CorePipeSecurity.CreateProtectedCoreDirectorySecurity();
            weak.AddAccessRule(new FileSystemAccessRule(unpriv, FileSystemRights.ReadAndExecute, AccessControlType.Allow));
            Assert.False(CorePipeSecurity.IsProtectedDirectorySecurityTrusted(weak, out _));
        }

        // Empty DACL is rejected.
        DirectorySecurity empty = new();
        empty.SetOwner(adminsSid);
        empty.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        Assert.False(CorePipeSecurity.IsProtectedDirectorySecurityTrusted(empty, out _));
    }

    [Fact]
    public async Task LiveCoreController_BlocksDangerousEndpointsAndCrossOriginBypass()
    {
        string workDir = CreateTempDir("controller-api");
        int apiPort = AllocateFreeLoopbackPort();
        try
        {
            GeneratedMihomoConfig cfg = GenerateSampleConfig(apiPort, ValidSecret, enableTun: false);
            using var supervisor = new MihomoProcessSupervisor();
            await supervisor.StartAsync(cfg.Yaml, workDir, TestPaths.ResolveMihomoExe(), apiPort, ValidSecret)
                .WaitAsync(TimeSpan.FromSeconds(10));

            using var http = new HttpClient(new SocketsHttpHandler { UseProxy = false })
            {
                BaseAddress = new Uri($"http://127.0.0.1:{apiPort}"),
                Timeout = TimeSpan.FromSeconds(5)
            };
            http.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", ValidSecret);

            // /upgrade, /restart, /storage, PATCH /configs, POST /configs/geo must all be blocked.
            using (var r = await http.PostAsync("/upgrade?force=true", null))
                Assert.True(r.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.Forbidden);
            using (var r = await http.PostAsync("/restart", null))
                Assert.True(r.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.Forbidden);
            using (var r = await http.PutAsync("/storage/k", new StringContent("{}", System.Text.Encoding.UTF8, "application/json")))
                Assert.True(r.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed or HttpStatusCode.Forbidden);
            using (var r = await http.PatchAsync("/configs", new StringContent("{\"mode\":\"direct\"}", System.Text.Encoding.UTF8, "application/json")))
                Assert.Equal(HttpStatusCode.MethodNotAllowed, r.StatusCode);
            using (var r = await http.PostAsync("/configs/geo", null))
                Assert.True(r.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed);

            // PUT /configs inline payload and foreign path must be forbidden (403).
            using (var r = await http.PutAsync("/configs", new StringContent("{\"payload\":\"mode: direct\"}", System.Text.Encoding.UTF8, "application/json")))
                Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
            string otherPath = Path.Combine(workDir, "evil.yaml");
            File.WriteAllText(otherPath, "mode: direct\n");
            using (var r = await http.PutAsync("/configs", new StringContent(System.Text.Json.JsonSerializer.Serialize(new { path = otherPath }), System.Text.Encoding.UTF8, "application/json")))
                Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);

            // Cross-origin Origin header and DNS-rebinding Host header must be forbidden (403) without CORS headers.
            using (var originReq = new HttpRequestMessage(HttpMethod.Get, "/version"))
            {
                originReq.Headers.Add("Origin", "https://evil.invalid");
                using var r = await http.SendAsync(originReq);
                Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
                Assert.False(r.Headers.Contains("Access-Control-Allow-Origin"));
                Assert.False(r.Headers.Contains("Access-Control-Allow-Private-Network"));
            }

            using (var hostReq = new HttpRequestMessage(HttpMethod.Get, "/version"))
            {
                hostReq.Headers.Host = $"evil.invalid:{apiPort}";
                using var r = await http.SendAsync(hostReq);
                Assert.Equal(HttpStatusCode.Forbidden, r.StatusCode);
            }

            await supervisor.StopAsync();
            // Local config.yaml with ephemeral secret is cleaned up on StopAsync.
            Assert.False(File.Exists(Path.Combine(workDir, "config.yaml")));
        }
        finally
        {
            CleanupDir(workDir);
        }
    }
}
