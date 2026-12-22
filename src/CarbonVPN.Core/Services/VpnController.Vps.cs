using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public sealed class VpsChange
{
    public required string Action { get; init; }
    public string? Token { get; init; }
    public string? Address { get; init; }
    public int Port { get; init; } = 22;
    public string? Country { get; init; }
    public string? Fingerprint { get; init; }
    public bool Confirm { get; init; }
    // Never return the password to the renderer or include it in ToString.
    public string? Password { private get; set; }
    internal bool HasPassword => Password != null;
    internal byte[] TakePassword()
    {
        try
        {
            if (Password is not { Length: >= 1 and <= 1024 } || Password.Contains('\0')) throw new VpsException("auth");
            return Encoding.UTF8.GetBytes(Password);
        }
        finally { Password = null; }
    }
}

public sealed record VpsResult(string State, string? Token = null, string? Fingerprint = null, bool Existing = false,
    int MemoryMb = 0, int FreeMb = 0, int ServiceMb = 0, bool? Tcp = null, bool? TcpUdp = null,
    bool? Quic = null, bool? QuicUdp = null, int Count = 0, bool? ClientRestored = null, bool? ServerRestored = null, string? ServerId = null);

public sealed partial class VpnController
{
    private sealed class VpsSession(IVpsHost host, VpsEndpoint endpoint) : IDisposable
    {
        internal readonly IVpsHost Host = host;
        internal readonly VpsEndpoint Endpoint = endpoint;
        internal readonly string Token = Guid.NewGuid().ToString("N");
        internal VpsResult View = new("fingerprint");
        internal ReviewedImport? Review;
        internal bool Staged;
        internal bool? ClientRestored;
        internal CancellationTokenSource? Expiry;
        public void Dispose()
        {
            BackgroundChecks.Cancel(Expiry);
            Expiry?.Dispose();
            Host.Dispose();
        }
    }

    private readonly SemaphoreSlim _vpsGate = new(1, 1);
    private CancellationTokenSource? _vpsAction;
    private VpsSession? _vps;
    internal Func<IVpsHost>? TestVps { get; init; }
    internal Func<ServerNode, CancellationToken, Task<ExitResult>>? TestVpsProbe { get; init; }

    public async Task<VpsResult> VpsAsync(VpsChange input, CancellationToken ct = default, Action? onTesting = null)
    {
        if (IsPreviewMode || IsSelfTestMode && (TestVps == null || TestVpsProbe == null)) return new("unavailable");
        if (input.Action == "cancel")
        {
            var pending = Volatile.Read(ref _vpsAction);
            BackgroundChecks.Cancel(pending);
            if (pending != null) return new("cancelling");
        }
        if (!await _vpsGate.WaitAsync(0, ct).ConfigureAwait(false)) return new("busy");
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(_lifecycleCts.Token, ct);
        limit.CancelAfter(TimeSpan.FromSeconds(input.Action is "install" or "update" ? 170 : 38));
        Volatile.Write(ref _vpsAction, limit);
        try
        {
            if (input.Action == "cancel") return await CloseVpsAsync("cancelled").ConfigureAwait(false);
            if (input.Action != "inspect" && (input.HasPassword || input.Fingerprint != null) ||
                input.Action != "fingerprint" && (input.Address != null || input.Country != null || input.Port != 22))
                return new("input");
            if (input.Action == "fingerprint")
            {
                if (_vps != null || input.Token != null || !input.Confirm) return new("input");
                var endpoint = VpsEndpoint.Parse(input.Address, input.Port, input.Country);
                _vps = new(IsSelfTestMode ? TestVps!() : new SshVpsHost(_baseDataDir), endpoint);
                string fingerprint = await _vps.Host.FingerprintAsync(endpoint, limit.Token).ConfigureAwait(false);
                _vps.View = new("fingerprint", _vps.Token, fingerprint);
            }
            else
            {
                if (_vps is not { } session || session.Token != input.Token) return new("expired");
                BackgroundChecks.Cancel(session.Expiry);
                if (!input.Confirm) throw new VpsException("input");
                switch (input.Action, session.View.State)
                {
                    case ("inspect", "fingerprint"):
                        if (!VpsEndpoint.Matches(input.Fingerprint, session.View.Fingerprint!))
                            throw new VpsException("mismatch");
                        byte[] bytes = input.TakePassword();
                        VpsInspection result;
                        try
                        {
                            result = await session.Host.InspectAsync(session.Endpoint, session.View.Fingerprint!, bytes, limit.Token)
                                .ConfigureAwait(false);
                        }
                        finally { CryptographicOperations.ZeroMemory(bytes); }
                        session.View = new("ready", session.Token, Existing: result.Existing,
                            MemoryMb: result.MemoryMb, FreeMb: result.FreeMb);
                        break;
                    case ("install", "ready") when !session.View.Existing:
                    case ("update", "ready") when session.View.Existing:
                        await DeployVpsAsync(session, limit.Token, onTesting).ConfigureAwait(false);
                        break;
                    case ("remove", "ready") when session.View.Existing:
                        if (UsesVps(session.Endpoint)) throw new VpsException("inUse");
                        await session.Host.FinishAsync(VpsOperation.Remove, limit.Token).ConfigureAwait(false);
                        return await CloseVpsAsync("removed").ConfigureAwait(false);
                    case ("save", "preview") when session.Staged:
                        await SaveVpsAsync(session, limit.Token).ConfigureAwait(false);
                        return await CloseVpsAsync("saved").ConfigureAwait(false);
                    default:
                        throw new VpsException("input");
                }
            }

            var active = _vps!;
            active.Expiry?.Dispose();
            active.Expiry = CancellationTokenSource.CreateLinkedTokenSource(_lifecycleCts.Token);
            _ = ExpireVpsAsync(active, active.Expiry.Token);
            return active.View;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            var error = ex is VpsException known ? known.Code : limit.IsCancellationRequested ? "cancelled" : "ssh";
            return await CloseVpsAsync(error).ConfigureAwait(false);
        }
        finally
        {
            input.Password = null;
            Volatile.Write(ref _vpsAction, null);
            _vpsGate.Release();
        }
    }

    private bool UsesVps(VpsEndpoint endpoint) => _core.IsRunning &&
        _subscriptions.Nodes.Any(n => n.Server == endpoint.Address);

    private async Task ExpireVpsAsync(VpsSession owner, CancellationToken ct)
    {
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(150), ct).ConfigureAwait(false);
            await _vpsGate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (_vps == owner && !ct.IsCancellationRequested) await CloseVpsAsync("expired").ConfigureAwait(false);
            }
            finally { _vpsGate.Release(); }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
    }

    private async Task<VpsResult> CloseVpsAsync(string state)
    {
        var session = _vps;
        _vps = null;
        if (session == null) return new(state);
        bool? restored = null;
        try
        {
            if (session.Staged)
            {
                using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
                try
                {
                    await session.Host.FinishAsync(VpsOperation.Rollback, limit.Token).ConfigureAwait(false);
                    restored = true;
                }
                catch { restored = false; }
            }
            return session.View with { State = state, Token = null, Fingerprint = null,
                ClientRestored = session.ClientRestored, ServerRestored = restored };
        }
        finally { session.Dispose(); }
    }

    private async Task ShutdownVpsAsync()
    {
        await _vpsGate.WaitAsync().ConfigureAwait(false);
        try { await CloseVpsAsync("cancelled").ConfigureAwait(false); }
        finally { _vpsGate.Release(); }
    }

    private async Task DeployVpsAsync(VpsSession session, CancellationToken ct, Action? onTesting)
    {
        var host = session.Endpoint;
        if (session.View.MemoryMb < 128 || session.View.FreeMb < 256) throw new VpsException("resources");
        if (session.View.Existing && UsesVps(host)) throw new VpsException("inUse");
        using var package = session.View.Existing ? null : VpsPackage.Generate(host.Address, host.Country);
        List<ServerNode> candidates;
        if (package == null)
        {
            candidates = _subscriptions.Profiles.Where(p => p.Source != null &&
                    p.Source.BodyHash == p.Profile.VerifiedVpsDigest && p.Nodes.All(n => n.Server == host.Address))
                .Select(p => p.Nodes).FirstOrDefault() ?? throw new VpsException("profile");
        }
        else
        {
            var full = await ReviewVpsAsync(package.ClientYaml(true, true), ct).ConfigureAwait(false);
            candidates = full.Entries[^1].Nodes;
            if (candidates.Count != 2 || !candidates.All(n => n.Server == host.Address && n.CountryCode == host.Country))
                throw new VpsException("profile");
        }
        if (candidates.Count is 0 or > 2 || candidates.Any(n => n.Protocol is not ("vless" or "hysteria2")))
            throw new VpsException("profile");

        session.Staged = true; // Includes loss of the acknowledgement after changing the VPS.
        int memory = await session.Host.DeployAsync(package?.ServerConfig, ct).ConfigureAwait(false);
        onTesting?.Invoke();
        var config = _config.CopyForSettings();
        var results = await Task.WhenAll(candidates.Select(async node =>
            (node.Protocol, Result: await (IsSelfTestMode ? TestVpsProbe!(node, ct) :
                IsolatedExit.CheckAsync(node, config, _core.MihomoExePath, _core.WorkDir, ct)).ConfigureAwait(false))))
            .ConfigureAwait(false);
        var tcp = results.FirstOrDefault(r => r.Protocol == "vless").Result;
        var quic = results.FirstOrDefault(r => r.Protocol == "hysteria2").Result;
        bool saveTcp = tcp?.Https == true, saveQuic = quic is { Https: true, Udp: true };
        int count = (saveTcp ? 1 : 0) + (saveQuic ? 1 : 0);
        session.View = session.View with { State = "preview", Tcp = tcp?.Https, TcpUdp = tcp?.Udp,
            Quic = quic?.Https, QuicUdp = quic?.Udp, Count = count, ServiceMb = memory };
        if (count == 0 || package == null && count != candidates.Count) throw new VpsException("probe");
        if (session.View.Existing)
            session.View = session.View with { ServerId = candidates.First().Name };
        if (package != null)
        {
            session.Review = await ReviewVpsAsync(package.ClientYaml(saveTcp, saveQuic, tcp?.Udp == true), ct)
                .ConfigureAwait(false);
            if (session.Review.Count != count) throw new VpsException("profile");
        }
    }

    private async Task<ReviewedImport> ReviewVpsAsync(string yaml, CancellationToken ct)
    {
        try
        {
            var review = await _subscriptions.ReviewAsync(new("add", Source: yaml, Title: "CarbonVPN VPS"), ct)
                .ConfigureAwait(false);
            if (review.Skipped != 0 || review.Entries.Length != review.Before.Length + 1)
                throw new VpsException("profile");
            return review;
        }
        catch (Exception) when (!ct.IsCancellationRequested) { throw new VpsException("profile"); }
    }

    private async Task SaveVpsAsync(VpsSession session, CancellationToken ct)
    {
        if (session.View.Existing)
        {
            await session.Host.FinishAsync(VpsOperation.Commit, ct).ConfigureAwait(false);
            session.Staged = false;
            return;
        }

        var review = session.Review ?? throw new VpsException("profile");
        await _subscriptions.ExecuteWithProfileLockAsync(async () =>
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (review.Expired || !ReferenceEquals(_subscriptions.Profiles, review.Before))
                    throw new VpsException("expired");
                var slot = review.Entries[^1];
                var hash = slot.Source?.BodyHash ?? throw new VpsException("profile");
                foreach (var node in slot.Nodes) node.IsPersonalServer = true;
                session.View = session.View with { ServerId = slot.Nodes.First().Name };
                review.Entries[^1] = slot with { Profile = slot.Profile with { VerifiedVpsDigest = hash } };
                var old = SubscriptionCoordinator.CopyConfig(_config);
                try { await _subscriptions.CommitCatalogAsync(review.Entries, true, ct).ConfigureAwait(false); }
                catch (Exception ex)
                {
                    session.ClientRestored = ReferenceEquals(_subscriptions.Profiles, review.Before) &&
                        ex is not SettingsRollbackException;
                    throw new VpsException("write");
                }
                try
                {
                    using var commit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    commit.CancelAfter(TimeSpan.FromSeconds(12));
                    await session.Host.FinishAsync(VpsOperation.Commit, commit.Token).ConfigureAwait(false);
                    session.Staged = false;
                }
                catch
                {
                    try
                    {
                        await _subscriptions.CommitCatalogAsync(review.Before, true, CancellationToken.None, old)
                            .ConfigureAwait(false);
                        session.ClientRestored = true;
                    }
                    catch { session.ClientRestored = false; }
                    throw new VpsException("commit");
                }
                _firstRun = false;
                RescheduleBackgroundMaintenance();
                return true;
            }
            finally { _opLock.Release(); NotifyStateChanged(); }
        }, ct).ConfigureAwait(false);
    }
}
