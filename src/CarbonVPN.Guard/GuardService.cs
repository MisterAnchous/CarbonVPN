using System.Diagnostics;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using CarbonVPN.Protection;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Ndis;
using Windows.Win32.NetworkManagement.IpHelper;

namespace CarbonVPN.Guard;

internal sealed record Lease(int Owner, int Core, ulong Luid, GuardMode Mode, long Token, long Issued)
{
    internal bool IsAlive(long now, bool ownerAlive, bool coreAlive, ulong currentInterface) =>
        now >= Issued && now - Issued < GuardProtocol.LeaseMs && ownerAlive && coreAlive && Luid == currentInterface;

    internal static Lease? Next(Lease? previous, GuardRequest request, int owner, ulong luid, long now)
    {
        if (owner <= 0 || !request.Valid || luid == 0 ||
            request.Mode is not (GuardMode.Resolve or GuardMode.Probe or GuardMode.Connected)) return null;
        // A delayed success from before sleep, expiry, adapter replacement or
        // a disconnect cannot reopen the filter. Every proof is single-use.
        if (request.Mode == GuardMode.Connected &&
            (previous is null || previous.Mode is not (GuardMode.Probe or GuardMode.Connected) ||
             previous.Owner != owner || previous.Core != request.ProcessId || previous.Token != request.Token ||
             !previous.IsAlive(now, true, true, luid))) return null;
        long token;
        do { token = BitConverter.ToInt64(RandomNumberGenerator.GetBytes(8)); } while (token == 0);
        return new(owner, request.ProcessId, luid, request.Mode, token, now);
    }
}

internal sealed class GuardService : ServiceBase
{
    private const int GuardPipeInstances = 4;
    private static readonly string LocalSystemSidValue =
        new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null).Value;

    private readonly CancellationTokenSource _stop = new();
    private bool _wfpActive;
    private CoreHost? _coreHost;
    private CorePipeServer? _coreServer;
    private GuardSession? _session;
    private Process? _owner, _core;
    private System.Threading.Timer? _timer;
    private Task? _server;

    internal GuardService()
    {
        ServiceName = GuardProtocol.Service;
        CanHandlePowerEvent = true;
        CanShutdown = true;
        AutoLog = false;
    }

    internal static bool RestoreBaseline(bool installed, bool requested, Action rebuild, Action<bool> sync)
    {
        // A missing cache value must not disable a legacy provider. A missing
        // provider must not silently cancel an explicit opt-in either.
        bool enabled = installed || requested;
        if (enabled) rebuild();
        sync(enabled);
        return enabled;
    }

    protected override void OnStart(string[] args)
    {
        CorePipeSecurity.EnsureProtectedDirectory(GuardProtocol.CoreWorkRoot, enforceSystemAcl: true);

        using var baseline = new FilteringEngine(false);
        _wfpActive = RestoreBaseline(baseline.Installed(), Program.GuardRequested(),
            () => baseline.SetBaseline(true), Program.WriteWfpGuardState);
        if (_wfpActive)
        {
            _session = new GuardSession(() => Environment.TickCount64, ReadNetwork,
                () => new(_server?.IsCompleted == false, _owner?.HasExited == false, _core?.HasExited == false),
                VerifyPeers, ReleasePeers, () => new FilteringEngine(true));
        }

        _coreHost = new CoreHost(
            GuardProtocol.Core,
            GuardProtocol.CoreWorkRoot,
            () => _wfpActive,
            onCoreStopped: () => _session?.Revoke(),
            enforceProtectedAcl: true,
            cleanupWorkDirOnDispose: false);

        _coreServer = new CorePipeServer(
            GuardProtocol.CorePipe,
            CorePipeSecurity.CreateLocalSystemPipeSecurity(),
            _coreHost,
            pipe => CorePipeServer.VerifyServiceClient(pipe, GuardProtocol.Client, requireTrustedInstall: true));
        _coreServer.Start();

        if (_wfpActive)
        {
            var acl = CorePipeSecurity.CreateLocalSystemPipeSecurity();
            var tasks = new Task[GuardPipeInstances];
            for (int i = 0; i < GuardPipeInstances; i++)
            {
                PipeOptions opts = PipeOptions.Asynchronous | (i == 0 ? PipeOptions.FirstPipeInstance : PipeOptions.None);
                var pipe = NamedPipeServerStreamAcl.Create(GuardProtocol.Pipe, PipeDirection.InOut, GuardPipeInstances,
                    PipeTransmissionMode.Byte, opts, 512, 512, acl);
                tasks[i] = ServeAsync(pipe, _stop.Token);
            }
            _server = Task.WhenAll(tasks);
            NetworkChange.NetworkAddressChanged += OnNetworkChange;
            NetworkChange.NetworkAvailabilityChanged += OnAvailabilityChange;
        }

        _timer = new System.Threading.Timer(Check, null, 250, 250);
    }

    private Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct) =>
        ServePipeLoopAsync(
            pipe,
            p => CorePipeServer.VerifyServiceClient(p, GuardProtocol.Client, requireTrustedInstall: true).ProcessId,
            _session!,
            ct);

    internal static async Task ServePipeLoopAsync(
        NamedPipeServerStream pipe,
        Func<NamedPipeServerStream, int> verifyClientPid,
        GuardSession session,
        CancellationToken ct)
    {
        using (pipe)
        {
            while (!ct.IsCancellationRequested)
            {
                int verifiedOwner = 0;
                try
                {
                    await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);

                    // Authenticate client identity BEFORE reading any bytes or mutating session state.
                    // An unauthorized process connecting, stalling, or disconnecting must never revoke an active VPN lease.
                    try
                    {
                        verifiedOwner = verifyClientPid(pipe);
                    }
                    catch (UnauthorizedAccessException)
                    {
                        continue;
                    }

                    if (verifiedOwner <= 0 || session.IsOwnedByAnotherLiveClient(verifiedOwner))
                    {
                        continue;
                    }

                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(1400);
                    var frame = new byte[GuardProtocol.FrameSize];
                    await pipe.ReadExactlyAsync(frame, timeout.Token).ConfigureAwait(false);
                    var request = GuardRequest.Decode(frame);
                    long token = session.Apply(verifiedOwner, request);
                    await pipe.WriteAsync(BitConverter.GetBytes(token), timeout.Token).ConfigureAwait(false);
                    await CorePipeServer.WaitForClientCloseAsync(pipe, timeout.Token).ConfigureAwait(false);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    if (verifiedOwner > 0)
                    {
                        session.RevokeForOwner(verifiedOwner);
                    }
                }
                catch (Exception) when (ct.IsCancellationRequested) { break; }
                finally
                {
                    try { pipe.Disconnect(); }
                    catch (Exception ex) when (ex is IOException or InvalidOperationException) { }
                }
            }
        }
    }

    private static Process Verified(int id, string expected, bool requireNonZeroSession, bool requireSystemUser = false)
    {
        var identity = CorePipeServer.VerifyProcessIdentity(id, expected, requireNonZeroSession: requireNonZeroSession);
        if (requireSystemUser &&
            (identity.SessionId != 0 || !string.Equals(identity.UserSid, LocalSystemSidValue, StringComparison.OrdinalIgnoreCase)))
        {
            throw new UnauthorizedAccessException();
        }
        var process = Process.GetProcessById(id);
        try
        {
            if (process.HasExited) throw new UnauthorizedAccessException();
            return process;
        }
        catch { process.Dispose(); throw; }
    }

    private static unsafe NetworkPath ReadNetwork()
    {
        var adapters = NetworkInterface.GetAllNetworkInterfaces();
        var tunnel = adapters.SingleOrDefault(n =>
            n.Name == GuardProtocol.Adapter && n.OperationalStatus == OperationalStatus.Up &&
            (int)n.NetworkInterfaceType == 53 && n.Description.StartsWith("Meta Tunnel", StringComparison.OrdinalIgnoreCase));
        if (tunnel == null || !Guid.TryParse(tunnel.Id, out Guid id)) return default;
        NET_LUID_LH luid;
        if (PInvoke.ConvertInterfaceGuidToLuid(&id, &luid) != 0) return default;

        var uplinks = new List<string>();
        var onLink = new List<string>();
        foreach (var adapter in adapters)
        {
            if (adapter == tunnel || adapter.OperationalStatus != OperationalStatus.Up ||
                adapter.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
            var properties = adapter.GetIPProperties();
            if (properties.UnicastAddresses.Count == 0) continue;
            onLink.Add(adapter.Id);
            // Different Wi-Fi networks can use the same private gateway IP.
            Guid networkId = default;
            if (adapter.NetworkInterfaceType == NetworkInterfaceType.Wireless80211)
            {
                if (!Guid.TryParse(adapter.Id, out var wifi)) return default;
                MIB_IF_ROW2 row = default;
                if (PInvoke.ConvertInterfaceGuidToLuid(&wifi, &row.InterfaceLuid) != 0 ||
                    PInvoke.GetIfEntry2(&row) != 0) return default;
                networkId = row.NetworkGuid;
                uplinks.Add($"{adapter.Id}/{networkId}");
            }
            foreach (var gateway in properties.GatewayAddresses)
                uplinks.Add($"{adapter.Id}/{networkId}/{gateway.Address}");
        }
        // A static on-link route need not have a default gateway.
        return NetworkPath.Create(luid.Value, uplinks.Count == 0 ? onLink : uplinks);
    }

    // Called only under the session lock. Keep the original process handles
    // for the whole lease so a recycled PID cannot inherit its proof.
    private void VerifyPeers(int client, GuardRequest request)
    {
        if (_owner is not null && _owner.Id != client)
        {
            throw new UnauthorizedAccessException();
        }
        _owner ??= Verified(client, GuardProtocol.Client, requireNonZeroSession: true);
        if (request.Mode == GuardMode.Lock) return;
        // WFP Guard permits only the service-managed LocalSystem mihomo.exe owned by this client.
        if (_coreHost?.IsManagedCoreForOwner(client, request.ProcessId) != true)
        {
            throw new UnauthorizedAccessException();
        }
        if (_core is not null && _core.Id != request.ProcessId)
        {
            _core.Dispose();
            _core = null;
        }
        _core ??= Verified(request.ProcessId, GuardProtocol.Core, requireNonZeroSession: false, requireSystemUser: true);
    }

    private void ReleasePeers()
    {
        _owner?.Dispose();
        _owner = null;
        _core?.Dispose();
        _core = null;
    }

    private void Check(object? _)
    {
        _session?.Check();
        try { _coreHost?.CheckHealth(); }
        catch { _session?.Revoke(); }
    }

    private void OnNetworkChange(object? sender, EventArgs e) => _session?.Check(networkChanged: true);

    private void OnAvailabilityChange(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable) _session?.Check(networkChanged: true);
        else _session?.Revoke();
    }

    protected override bool OnPowerEvent(PowerBroadcastStatus status)
    {
        _session?.Power(status);
        return true;
    }

    protected override void OnStop()
    {
        _session?.Stop();
        if (_wfpActive)
        {
            NetworkChange.NetworkAddressChanged -= OnNetworkChange;
            NetworkChange.NetworkAvailabilityChanged -= OnAvailabilityChange;
        }
        _stop.Cancel();
        _timer?.Dispose();
        _coreServer?.Dispose();
        _coreHost?.Dispose();
        try { _server?.Wait(1600); } catch (AggregateException) { }
    }

    protected override void OnShutdown() => OnStop();
}
