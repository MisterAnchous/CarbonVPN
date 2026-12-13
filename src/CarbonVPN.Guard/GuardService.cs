using System.Diagnostics;
using System.IO.Pipes;
using System.Net.NetworkInformation;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using CarbonVPN.Protection;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.NetworkManagement.Ndis;

namespace CarbonVPN.Guard;

internal sealed record Lease(int Owner, int Core, ulong Luid, GuardMode Mode, long Token, long Issued)
{
    internal bool IsAlive(long now, bool ownerAlive, bool coreAlive, ulong currentInterface) =>
        now >= Issued && now - Issued < GuardProtocol.LeaseMs && ownerAlive && coreAlive && Luid == currentInterface;

    internal static Lease? Next(Lease? previous, GuardRequest request, int owner, ulong luid, long now)
    {
        if (owner <= 0 || !request.Valid || request.Mode == GuardMode.Lock || luid == 0) return null;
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
    private readonly object _gate = new();
    private readonly CancellationTokenSource _stop = new();
    private FilteringEngine? _permits;
    private Lease? _lease;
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

    protected override void OnStart(string[] args)
    {
        using var baseline = new FilteringEngine(false);
        if (!baseline.Installed()) throw new InvalidOperationException();
        baseline.SetBaseline(true);
        var acl = new PipeSecurity();
        acl.SetAccessRuleProtection(true, false);
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
            PipeAccessRights.FullControl, AccessControlType.Deny));
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        acl.AddAccessRule(new(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.ReadWrite, AccessControlType.Allow));
        var pipe = NamedPipeServerStreamAcl.Create(GuardProtocol.Pipe, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance, 512, 512, acl);
        _server = ServeAsync(pipe, _stop.Token);
        _timer = new System.Threading.Timer(Check, null, 250, 250);
        NetworkChange.NetworkAddressChanged += OnNetworkChange;
    }

    private static unsafe int ClientId(NamedPipeServerStream pipe)
    {
        uint pid;
        if (!PInvoke.GetNamedPipeClientProcessId((HANDLE)pipe.SafePipeHandle.DangerousGetHandle(), &pid))
            throw new UnauthorizedAccessException();
        return checked((int)pid);
    }

    private async Task ServeAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        using (pipe)
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                    using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeout.CancelAfter(1400);
                    var frame = new byte[GuardProtocol.FrameSize];
                    await pipe.ReadExactlyAsync(frame, timeout.Token).ConfigureAwait(false);
                    int owner = ClientId(pipe);
                    var request = GuardRequest.Decode(frame);
                    long token = Apply(owner, request);
                    await pipe.WriteAsync(BitConverter.GetBytes(token), timeout.Token).ConfigureAwait(false);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    Revoke();
                }
                catch (Exception) when (ct.IsCancellationRequested) { break; }
                finally
                {
                    if (pipe.IsConnected) pipe.Disconnect();
                }
            }
        }
    }

    private static Process Verified(int id, string expected)
    {
        var process = Process.GetProcessById(id);
        try
        {
            if (process.HasExited || !GuardProtocol.MatchesPath(process.MainModule?.FileName, expected))
                throw new UnauthorizedAccessException();
            return process;
        }
        catch { process.Dispose(); throw; }
    }

    private static unsafe ulong Tunnel()
    {
        var adapter = NetworkInterface.GetAllNetworkInterfaces().SingleOrDefault(n =>
            n.Name == GuardProtocol.Adapter && n.OperationalStatus == OperationalStatus.Up &&
            (int)n.NetworkInterfaceType == 53 && n.Description.StartsWith("Meta Tunnel", StringComparison.OrdinalIgnoreCase));
        if (adapter == null || !Guid.TryParse(adapter.Id, out Guid id)) return 0;
        NET_LUID_LH luid;
        return PInvoke.ConvertInterfaceGuidToLuid(&id, &luid) == 0 ? luid.Value : 0;
    }

    private long Apply(int client, GuardRequest request)
    {
        lock (_gate)
        {
            _stop.Token.ThrowIfCancellationRequested();
            if (_owner?.Id != client || _owner.HasExited)
            {
                Revoke();
                _owner = Verified(client, GuardProtocol.Client);
            }
            if (request.Mode == GuardMode.Lock)
            {
                Revoke();
                return 1;
            }
            if (_core?.Id != request.ProcessId || _core.HasExited)
            {
                if (_core != null || _lease != null) { Revoke(); return 0; }
                _core = Verified(request.ProcessId, GuardProtocol.Core);
            }
            if (_owner.SessionId != _core.SessionId) throw new UnauthorizedAccessException();
            ulong luid = Tunnel();
            var next = Lease.Next(_lease, request, client, luid, Environment.TickCount64);
            if (next == null) { Revoke(); return 0; }
            _permits ??= new FilteringEngine(true);
            _permits.ReplacePermits(Policy.ForLease(request, luid));
            _lease = next;
            return next.Token;
        }
    }

    private int _tick;
    private void Check(object? _)
    {
        if (!Monitor.TryEnter(_gate)) return;
        try
        {
            if (_lease == null) return;
            ulong luid = ++_tick % 4 == 0 ? Tunnel() : _lease.Luid;
            if (_server?.IsCompleted != false ||
                !_lease.IsAlive(Environment.TickCount64, _owner?.HasExited == false, _core?.HasExited == false, luid))
                Revoke();
        }
        catch { Revoke(); }
        finally { Monitor.Exit(_gate); }
    }

    private void Revoke()
    {
        lock (_gate)
        {
            _permits?.Dispose();
            _permits = null;
            _lease = null;
            _owner?.Dispose();
            _owner = null;
            _core?.Dispose();
            _core = null;
        }
    }

    private void OnNetworkChange(object? sender, EventArgs e) => Revoke();

    protected override bool OnPowerEvent(PowerBroadcastStatus status)
    {
        if (status is PowerBroadcastStatus.Suspend or PowerBroadcastStatus.ResumeAutomatic or
            PowerBroadcastStatus.ResumeCritical or PowerBroadcastStatus.ResumeSuspend) Revoke();
        return true;
    }

    protected override void OnStop()
    {
        NetworkChange.NetworkAddressChanged -= OnNetworkChange;
        _stop.Cancel();
        _timer?.Dispose();
        Revoke();
        try { _server?.Wait(1600); } catch (AggregateException) { }
    }

    protected override void OnShutdown() => OnStop();
}
