using System.ServiceProcess;
using CarbonVPN.Protection;

namespace CarbonVPN.Guard;

// Interface identities and gateways, never SSIDs, DNS servers or DHCP timers.
// Different IP notifications can describe exactly the same path.
internal readonly record struct NetworkPath(ulong Luid, string Uplinks)
{
    internal static NetworkPath Create(ulong luid, IEnumerable<string> uplinks)
    {
        string links = string.Join('|', uplinks.Distinct(StringComparer.Ordinal).Order(StringComparer.Ordinal));
        return links.Length == 0 ? default : new(luid, links);
    }
}

internal readonly record struct GuardHealth(bool Serving, bool OwnerAlive, bool CoreAlive)
{
    internal bool Valid => Serving && OwnerAlive && CoreAlive;
    internal bool Supports(Lease lease, long now, ulong luid) =>
        Serving && lease.IsAlive(now, OwnerAlive, CoreAlive, luid);
}

internal interface IPermitSession : IDisposable
{
    void ReplacePermits(Rule[] rules);
}

// One per service lifetime. Serialize the pipe, watchdog and Windows callbacks.
// Only Apply can acquire permits. Events can never issue or extend a lease.
internal sealed class GuardSession(
    Func<long> clock, Func<NetworkPath> network, Func<GuardHealth> health,
    Action<int, GuardRequest> verify, Action releasePeers, Func<IPermitSession> open)
{
    private readonly object _gate = new();
    private Lease? _lease;
    private NetworkPath _path;
    private IPermitSession? _permits;
    private bool _suspended, _stopped;
    private long _lastNetworkCheck;

    internal bool IsOwnedByAnotherLiveClient(int client)
    {
        lock (_gate)
        {
            return _lease != null && _lease.Owner != client &&
                   health().Supports(_lease, clock(), _path.Luid);
        }
    }

    internal void RevokeForOwner(int client)
    {
        lock (_gate)
        {
            if (_lease != null && _lease.Owner == client)
                RevokeLocked();
        }
    }

    internal long Apply(int client, GuardRequest request)
    {
        lock (_gate)
        {
            if (_stopped || _suspended)
                return _lease != null && _lease.Owner == client ? RevokeLocked() : 0;

            // Never let another client revoke a live owner's active lease.
            if (_lease != null && _lease.Owner != client)
            {
                if (health().Supports(_lease, clock(), _path.Luid))
                    return 0;
                RevokeLocked();
            }

            try
            {
                if (!request.Valid)
                    return _lease != null && _lease.Owner == client ? RevokeLocked() : 0;

                verify(client, request);
                if (_lease != null && request.Mode != GuardMode.Lock && _lease.Core != request.ProcessId)
                {
                    RevokeLocked();
                    verify(client, request);
                }

                if (request.Mode == GuardMode.Lock)
                {
                    RevokeLocked();
                    return 1;
                }

                var path = network();
                long now = clock();
                if (path.Luid == 0 || !health().Valid) return RevokeLocked();
                bool samePath = path == _path;
                if (request.Mode == GuardMode.Validate)
                {
                    // A read-only preflight, not a second way to open or renew.
                    if (!samePath || _lease is not { Mode: GuardMode.Connected } ||
                        _lease.Token != request.Token || !_lease.IsAlive(now, true, true, path.Luid))
                        return RevokeLocked();
                    return 1;
                }

                var next = Lease.Next(samePath ? _lease : null, request, client, path.Luid, now);
                if (next == null) return RevokeLocked();
                _permits ??= open();
                _permits.ReplacePermits(Policy.ForLease(request, path.Luid));
                if (!health().Supports(next, clock(), path.Luid)) return RevokeLocked();
                _path = path;
                _lastNetworkCheck = now;
                _lease = next;
                return next.Token;
            }
            catch
            {
                RevokeLocked();
                throw;
            }
        }
    }

    internal void Check(bool networkChanged = false)
    {
        // Notifications must not be lost when a pipe transaction is in flight.
        // Overlapping timer ticks may skip one pass.
        if (networkChanged) Monitor.Enter(_gate);
        else if (!Monitor.TryEnter(_gate)) return;
        try
        {
            if (_lease == null) return;
            long now = clock();
            if (!health().Supports(_lease, now, _path.Luid))
            {
                RevokeLocked();
                return;
            }
            if (!networkChanged && now - _lastNetworkCheck < 1000) return;
            var current = network();
            _lastNetworkCheck = now;
            if (current != _path || !health().Supports(_lease, clock(), current.Luid))
                RevokeLocked();
        }
        catch { RevokeLocked(); }
        finally { Monitor.Exit(_gate); }
    }

    internal void Power(PowerBroadcastStatus status)
    {
        lock (_gate)
        {
            if (status == PowerBroadcastStatus.QuerySuspendFailed && !_suspended) return;
            if (status == PowerBroadcastStatus.Suspend) _suspended = true;
            else if (status is PowerBroadcastStatus.ResumeAutomatic or PowerBroadcastStatus.ResumeCritical
                     or PowerBroadcastStatus.ResumeSuspend or PowerBroadcastStatus.QuerySuspendFailed)
                _suspended = false;
            else return;
            RevokeLocked();
        }
    }

    internal void Stop()
    {
        lock (_gate)
        {
            _stopped = true;
            RevokeLocked();
        }
    }

    internal void Revoke()
    {
        lock (_gate) RevokeLocked();
    }

    private long RevokeLocked()
    {
        _lease = null;
        _path = default;
        var grants = _permits;
        _permits = null;
        try { grants?.Dispose(); }
        finally { releasePeers(); }
        return 0;
    }
}
