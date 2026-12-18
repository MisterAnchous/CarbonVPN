using System.Net.NetworkInformation;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private CancellationTokenSource? _recoveryCts;
    private Task? _recoveryTask;
    private RouteHealth[] _routeHealth = [];
    private RecoveryRoute[]? _publishedRecovery;
    private string? _verifiedRecoveryMain;
    private bool MainConfirmedForDisplay => IsPreviewMode || _routing.MainConfirmed &&
        (!_config.MainVpnEnabled || !_config.SimpleMode && !_routing.RecoveryRoutes.Any(r => r.Group == "MAIN-VPN") ||
         ReferenceEquals(_publishedRecovery, _routing.RecoveryRoutes) &&
         _verifiedRecoveryMain != null && _verifiedRecoveryMain == _routing.MainSelector);
    private readonly SemaphoreSlim _retryNow = new(0, 1);
    internal Func<string, CancellationToken, Task<bool>>? RecoveryProbeForTests { get; set; }
    internal Func<bool>? UplinkForTests { get; init; }
    private bool UplinkAvailable() => IsSelfTestMode ? UplinkForTests?.Invoke() ?? true : HotspotNetworkAdvisor.HasActiveUplink();

    public async Task<AppStateSnapshot> SetMainRecoveryAsync(RecoveryPolicy policy, CancellationToken ct = default)
    {
        if (!RecoveryPolicy.Valid(policy)) throw new ArgumentException(AppLocalization.T("recovery.invalid"));
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (!_config.MainRecovery.SameRules(policy))
            {
                var draft = _config.CopyForSettings();
                draft.MainRecovery = policy.Copy() with { Current = null };
                await ApplyMainSelectionAsync(draft, ct).ConfigureAwait(false);
            }
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private void WakeRecovery()
    {
        try { _retryNow.Release(); }
        catch (SemaphoreFullException) { } // At most one outstanding user/network request.
    }

    public AppStateSnapshot RetryRoutes()
    {
        if (Volatile.Read(ref _startupWake) is { } wake) WakeStartup(wake);
        else WakeRecovery();
        return GetSnapshot();
    }

    private void StartRecovery()
    {
        StopRecovery();
        if (IsPreviewMode || IsSelfTestMode && RecoveryProbeForTests == null || _core.ApiClient is not { } api) return;
        var session = CancellationTokenSource.CreateLinkedTokenSource(_lifecycleCts.Token);
        _recoveryCts = session;
        _recoveryTask = Task.Run(async () =>
        {
            using (session)
                await RecoveryLoopAsync(api, session.Token).ConfigureAwait(false);
        });
    }

    private void StopRecovery()
    {
        BackgroundChecks.Cancel(Interlocked.Exchange(ref _recoveryCts, null));
        RunInStateLock(() =>
        {
            _routeHealth = [];
            _publishedRecovery = null;
            _verifiedRecoveryMain = null;
        });
    }

    private async Task RecoveryLoopAsync(MihomoApiClient api, CancellationToken ct)
    {
        Dictionary<string, RouteRecovery> routes = new(StringComparer.Ordinal);
        RecoveryRoute[]? generation = null;
        string? verifyOnly = null;
        bool force = false;
        int offset = 0;
        long nextScheduleCheck = 0, nextUplinkCheck = 0;
        bool online = true;
        void AvailabilityChanged(object? sender, EventArgs e) => WakeRecovery();
        NetworkChange.NetworkAvailabilityChanged += AvailabilityChanged;
        NetworkChange.NetworkAddressChanged += AvailabilityChanged;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                try
                {
                    bool gemini;
                    IReadOnlyList<TunnelRule> tunnels;
                    await _opLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (!_core.IsRunning) return;
                        if (_core.ApiClient != api)
                        {
                            if (_core.ApiClient is not { } current) return;
                            api = current;
                            routes.Clear();
                            generation = null;
                        }
                        gemini = _config.GeminiCalibrationEnabled;
                        tunnels = _config.Tunnels;
                        string? check = _config.SimpleMode && _config.MainVpnEnabled && !_routing.MainBlocked &&
                            !_routing.RecoveryRoutes.Any(r => r.Group == "MAIN-VPN") ? _routing.MainSelector : null;
                        if (!ReferenceEquals(generation, _routing.RecoveryRoutes) || check != verifyOnly)
                        {
                            generation = _routing.RecoveryRoutes;
                            verifyOnly = check;
                            var updated = new Dictionary<string, RouteRecovery>(StringComparer.Ordinal);
                            IEnumerable<RecoveryRoute> monitored = check == null ? generation :
                                generation.Append(new RecoveryRoute("MAIN-VPN", new(), "", null, [], check));
                            foreach (var route in monitored)
                            {
                                if (!routes.TryGetValue(route.Group, out var item)) item = new(route);
                                else item.Update(route);
                                updated[route.Group] = item;
                            }
                            routes = updated;
                            PublishHealth(routes, generation, ct);
                        }
                    }
                    finally { _opLock.Release(); }

                    if (gemini || routes.Count > 0)
                    {
                        bool previouslyOnline = online;
                        if (force || Environment.TickCount64 >= nextUplinkCheck)
                        {
                            online = UplinkAvailable();
                            nextUplinkCheck = Environment.TickCount64 + (online ? 10000 : RouteRecovery.RetryMs);
                        }
                        if (!previouslyOnline && online) force = true;
                        string[] hints = online ? await api.ReadHealthAsync(ct).ConfigureAwait(false) : [];
                        if (online && gemini && (!previouslyOnline || hints.Contains(MihomoConfigGenerator.SmartGoogleAiGroupName)))
                            _gemini.RequestWatchdog();
                        foreach (var hint in hints)
                        {
                            var key = hint == MihomoConfigGenerator.ChromeUdpGroup ? "MAIN-VPN" : hint;
                            if (!routes.TryGetValue(key, out var route) && key.StartsWith("TUNNEL_", StringComparison.Ordinal) &&
                                tunnels.Any(t => t.Id == key[7..] && t.Enabled && t.RouteMode == TunnelRouteMode.MainVpn))
                                routes.TryGetValue("MAIN-VPN", out route);
                            if (route != null) route.Pending = true;
                        }
                        if (routes.TryGetValue("MAIN-VPN", out var main) && _guard.State is "locked" or "error")
                            main.Pending = true;
                        if (!online)
                        {
                            foreach (var item in routes.Values)
                                if (item.Route.Initial != null) item.Complete("offline", Environment.TickCount64);
                        }
                        else if (routes.Count > 0)
                        {
                            if (force)
                                foreach (var item in routes.Values) item.Request();
                            var order = routes.Values.ToArray();
                            var due = order.Skip(offset).Concat(order.Take(offset))
                                .Where(item => item.Due(Environment.TickCount64, false)).Take(2).ToArray();
                            if (due.Length > 0)
                            {
                                offset = (Array.IndexOf(order, due[^1]) + 1) % order.Length;
                                await Task.WhenAll(due.Select(item => RecoverAsync(item, api, ct))).ConfigureAwait(false);
                            }
                            // Wake the normal scheduler at most once a minute.
                            // It alone decides which enabled URLs are due.
                            if (Environment.TickCount64 >= nextScheduleCheck && routes.Values.Any(x => x.State == "empty") &&
                                _subscriptions.Profiles.Any(x => x.Scheduled))
                            {
                                nextScheduleCheck = Environment.TickCount64 + 60000;
                                RescheduleBackgroundMaintenance();
                            }
                        }
                    }
                    PublishHealth(routes, generation, ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    foreach (var item in routes.Values) item.Complete("failed", Environment.TickCount64);
                    PublishHealth(routes, generation, ct);
                }
                force = await _retryNow.WaitAsync(1000, ct).ConfigureAwait(false);
            }
        }
        catch (Exception) when (ct.IsCancellationRequested) { }
        finally
        {
            NetworkChange.NetworkAvailabilityChanged -= AvailabilityChanged;
            NetworkChange.NetworkAddressChanged -= AvailabilityChanged;
        }
    }

    private void PublishHealth(Dictionary<string, RouteRecovery> routes, RecoveryRoute[]? generation, CancellationToken ct)
    {
        if (generation == null || !ReferenceEquals(generation, _routing.RecoveryRoutes)) return;
        RouteHealth[] health = [.. routes.Values.Select(r => new RouteHealth(r.Route.Group, r.State, r.Route.Policy.Restricted))];
        string? verified = routes.GetValueOrDefault("MAIN-VPN") is { State: "verified" } main ? main.Route.Initial : null;
        if (RunInStateLock(() =>
        {
            if (ct.IsCancellationRequested || !ReferenceEquals(generation, _routing.RecoveryRoutes)) return false;
            if (ReferenceEquals(generation, _publishedRecovery) &&
                health.SequenceEqual(_routeHealth) && _verifiedRecoveryMain == verified) return false;
            _publishedRecovery = generation;
            _routeHealth = health;
            _verifiedRecoveryMain = verified;
            return true;
        })) NotifyStateChanged();
    }

    private async Task RecoverAsync(RouteRecovery item, MihomoApiClient api, CancellationToken ct)
    {
        RecoveryRoute route = item.Route;
        string group = route.Group;
        Func<string, CancellationToken, Task<bool>> probe = RecoveryProbeForTests ?? api.CheckRouteAsync;
        string state = "failed";
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            var token = timeout.Token;
            async Task<string> ReadTargetAsync()
            {
                if (route.VerifyOnly == null) return await api.SelectorAsync(group, token).ConfigureAwait(false);
                var live = await api.GetSelectorTargetsAsync(token).ConfigureAwait(false);
                return RoutingEngine.ResolveLiveSelector(group, live);
            }
            var current = await ReadTargetAsync().ConfigureAwait(false);
            if (current != route.Initial) return;
            if (await probe(group, token).ConfigureAwait(false))
            {
                if (await ReadTargetAsync().ConfigureAwait(false) == current) state = "verified";
                return;
            }
            if (route.VerifyOnly != null) return;
            state = "retrying";
            bool bootstrap = group == "MAIN-VPN" && _guard.IsMonitoring && _guard.State != "connected";
            string? replacement = bootstrap ? item.Batch(current, 1).FirstOrDefault() :
                await item.FindAsync(current, probe, token).ConfigureAwait(false);
            if (replacement == null)
            {
                if (item.Exhausted) state = "empty";
                return;
            }

            await _opLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                // A sibling may have switched in this batch. Accept a regenerated
                // route only if the selection, policy and node instances match.
                if (!_core.IsRunning || _core.ApiClient != api ||
                    !_routing.RecoveryRoutes.Any(route.SameStandbys)) return;
                await SwitchRecoveredAsync(route, api, current, replacement, probe, token).ConfigureAwait(false);
                item.Update(_routing.RecoveryRoutes.Single(r => r.Group == group));
                state = "verified";
            }
            finally { _opLock.Release(); }
        }
        catch (Exception) when (!ct.IsCancellationRequested) { state = "failed"; }
        finally { item.Complete(state, Environment.TickCount64); }
    }

    private async Task SwitchRecoveredAsync(RecoveryRoute route, MihomoApiClient api,
        string previous, string replacement, Func<string, CancellationToken, Task<bool>> probe, CancellationToken ct)
    {
        var next = _config.CopyForRoutes();
        string group = route.Group;
        var policy = route.Policy with { Current = replacement };
        if (group == "MAIN-VPN") next.MainRecovery = policy;
        else next.Tunnels.Single(t => t.Id == group[7..]).Recovery = policy;
        var generated = GenerateConfigForCurrentRuntime(next);
        if (generated.AllSelectorTargets(next.Tunnels).GetValueOrDefault(group) != replacement)
            throw new InvalidOperationException();
        bool monitor = group == "MAIN-VPN" && _guard.IsMonitoring;
        if (monitor) await _guard.StopAsync(required: true).ConfigureAwait(false);
        try
        {
            await RouteRecovery.SwitchAsync(previous, replacement,
                (target, token) => _core.SwitchSelectorAsync(group, target, token),
                token => api.SelectorAsync(group, token),
                token => monitor ? _guard.VerifyReplacementAsync(token) : probe(group, token),
                FailClosedAsync, ct).ConfigureAwait(false);
            RunInStateLock(() =>
            {
                if (group == "MAIN-VPN") _config.MainRecovery = policy;
                else _config.Tunnels.Single(t => t.Id == group[7..]).Recovery = policy;
                _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries);
            });
        }
        finally { if (monitor && _core.IsRunning) _guard.Start(); }
        await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
            .ConfigureAwait(false);
        _radar.NotifyRouteChanged();
        NotifyStateChanged();
        // Close only sockets still on the failed leaf. A sibling using the same
        // server, or a connection opened after the switch, must survive.
        try
        {
            var sockets = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
            foreach (var socket in sockets.Connections.Where(c => c.Chains.Contains(group) && c.Chains.Contains(previous)))
                await api.CloseConnectionAsync(socket.Id, ct).ConfigureAwait(false);
        }
        catch (Exception) when (!ct.IsCancellationRequested)
        {
            EmitToast("warning", AppLocalization.T("controller.routeCloseFailed"));
        }
    }
}
