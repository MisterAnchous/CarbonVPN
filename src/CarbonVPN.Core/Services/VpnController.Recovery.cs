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
        (_core.ActiveConnectionMode != ConnectionModes.SystemProxy || SystemProxyActive) &&
        (!_config.MainVpnEnabled ||
         ReferenceEquals(_publishedRecovery, _routing.RecoveryRoutes) &&
         _verifiedRecoveryMain != null && _verifiedRecoveryMain == _routing.MainSelector);
    private readonly SemaphoreSlim _retryNow = new(0, 1);
    internal Func<string, CancellationToken, Task<bool>>? RecoveryProbeForTests { get; set; }
    internal Func<bool>? UplinkForTests { get; init; }
    internal Func<CancellationToken, Task<string[]>>? HealthHintsForTests { get; init; }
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
                RecoveryRoute.ValidateMainChain(draft, _subscriptions.Nodes);
                await ApplyMainSelectionAsync(draft, ct).ConfigureAwait(false);
            }
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private string? TrayRecoveryIssue(bool running)
    {
        if (!running)
        {
            if (WaitingForNetwork) return "offline";
            return _lastError != null && _lastError == _crashMessage ? "core" : null;
        }
        if (_config.MainVpnEnabled && _routing.MainBlocked)
            return _subscriptions.MainAccessWithdrawn ? "access" : "empty";
        if (!ReferenceEquals(_publishedRecovery, _routing.RecoveryRoutes)) return null;
        var main = _routeHealth.FirstOrDefault(r => r.Group == "MAIN-VPN");
        if (main is { State: "empty" or "offline" or "retrying" or "failed" }) return main.State;
        if (_routeHealth.Any(r => r.Group != "MAIN-VPN" && r.State is "offline" or "retrying" or "empty" or "failed"))
            return "tunnel";
        return null;
    }

    private int _networkEpoch;
    private int _manualRetry;
    private CancellationTokenSource? _networkChecks;

    public void NetworkResumed()
    {
        RunInStateLock(() =>
        {
            Interlocked.Increment(ref _networkEpoch);
            _publishedRecovery = null;
            _verifiedRecoveryMain = null;
        });
        CancelAppMaintenance();
        RecheckPausedMaintenance();
        BackgroundChecks.Cancel(Volatile.Read(ref _networkChecks));
        WakeStartup(Volatile.Read(ref _startupWake));
        WakeRecovery();
    }

    private void WakeRecovery()
    {
        try { _retryNow.Release(); }
        catch (SemaphoreFullException) { } // At most one outstanding user/network request.
    }

    public AppStateSnapshot RetryRoutes()
    {
        if (Volatile.Read(ref _startupWake) is { } wake) WakeStartup(wake);
        else
        {
            Interlocked.Exchange(ref _manualRetry, 1);
            WakeRecovery();
        }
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
        int offset = 0, epoch = Volatile.Read(ref _networkEpoch);
        long nextUplinkCheck = 0, nextHints = 0, nextProxyCheck = 0;
        bool? proxyActive = null;
        bool online = true;
        Task<string[]?>? reading = null;
        CancellationTokenSource? googleSession = null;
        Task[] googleWork = [.. GoogleService.All.Select(_ => Task.CompletedTask)];
        GoogleRecovery[] google = [];
        HashSet<string> googleHints = new(StringComparer.Ordinal);
        int googleGeneration = -1;
        int googleEpoch = -1;
        long nextGoogle = 0;
        MihomoApiClient? hintSource = null;
        int hintEpoch = epoch;
        var workers = new Dictionary<string, (RouteRecovery Item, Task Work, int Epoch)>(StringComparer.Ordinal);
        var network = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Interlocked.Exchange(ref _networkChecks, network);
        async Task RunAttemptAsync(RouteRecovery worker, MihomoApiClient client, CancellationToken token)
        {
            try { await RecoverAsync(worker, client, token).ConfigureAwait(false); }
            catch (Exception) when (token.IsCancellationRequested) { }
        }
        async Task<string[]?> PollHealthAsync(MihomoApiClient client, CancellationToken token)
        {
            try { return await (HealthHintsForTests ?? client.ReadHealthAsync)(token).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidOperationException or
                OperationCanceledException or System.Text.Json.JsonException or InvalidDataException)
            {
                return null;
            }
        }
        void AvailabilityChanged(object? sender, EventArgs e) => NetworkResumed();
        NetworkChange.NetworkAvailabilityChanged += AvailabilityChanged;
        NetworkChange.NetworkAddressChanged += AvailabilityChanged;
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int delay = 1000;
                try
                {
                    if (_core.ActiveConnectionMode == ConnectionModes.SystemProxy && Environment.TickCount64 >= nextProxyCheck)
                    {
                        nextProxyCheck = Environment.TickCount64 + 1000;
                        bool applied = SystemProxyActive;
                        if (proxyActive != applied) NotifyStateChanged();
                        proxyActive = applied;
                    }
                    bool force = Interlocked.Exchange(ref _manualRetry, 0) != 0;
                    if (network.IsCancellationRequested || epoch != Volatile.Read(ref _networkEpoch))
                    {
                        epoch = Volatile.Read(ref _networkEpoch);
                        network.Cancel();
                        network.Dispose();
                        network = CancellationTokenSource.CreateLinkedTokenSource(ct);
                        Interlocked.Exchange(ref _networkChecks, network);
                        nextUplinkCheck = 0;
                        foreach (var route in routes.Values)
                            if (route.State == "verified") route.Request();
                    }
                    bool gemini, managed;
                    int routeGeneration;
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
                        managed = _config.ManagedGoogle;
                        routeGeneration = _routing.RouteGeneration;
                        tunnels = _config.Tunnels;
                        string? check = _config.MainVpnEnabled && !_routing.MainBlocked &&
                            !_routing.RecoveryRoutes.Any(r => r.Group == "MAIN-VPN") ? _routing.MainSelector : null;
                        if (!ReferenceEquals(generation, _routing.RecoveryRoutes) || check != verifyOnly)
                        {
                            generation = _routing.RecoveryRoutes;
                            verifyOnly = check;
                            var updated = new Dictionary<string, RouteRecovery>(StringComparer.Ordinal);
                            IEnumerable<RecoveryRoute> monitored = check == null ? generation :
                                generation.Append(new RecoveryRoute("MAIN-VPN", new(), "", null,
                                    [.. _subscriptions.Nodes.Where(n => n.Name == check)], check));
                            foreach (var route in monitored)
                            {
                                if (!routes.TryGetValue(route.Group, out var item)) item = new(route);
                                else item.Update(route);
                                updated[route.Group] = item;
                            }
                            routes = updated;
                        }
                        foreach (var (group, job) in workers.Where(w => w.Value.Work.IsCompleted).ToArray())
                        {
                            workers.Remove(group);
                            await job.Work.ConfigureAwait(false);
                            if (job.Epoch == epoch && epoch == Volatile.Read(ref _networkEpoch) &&
                                !network.IsCancellationRequested && routes.TryGetValue(group, out var current) &&
                                job.Item.Route.SameStandbys(current.Route))
                            {
                                routes[group] = job.Item;
                                if (group == "MAIN-VPN" && job.Item.State == "verified")
                                    RememberAutomaticExit(job.Item.Route);
                            }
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
                        // Hints only tell us what to verify. A slow or broken
                        // local API must not hold or reset the two-second clocks.
                        string[] hints = [];
                        if (reading is { IsCompleted: true })
                        {
                            var result = await reading.ConfigureAwait(false);
                            reading = null;
                            if (online && hintSource == api && hintEpoch == epoch)
                            {
                                if (result != null) hints = result;
                                else foreach (var route in routes.Values)
                                    if (route.State == "verified") route.Pending = true;
                            }
                        }
                        if (online && reading == null && Environment.TickCount64 >= nextHints)
                        {
                            nextHints = Environment.TickCount64 + 1000;
                            hintSource = api;
                            hintEpoch = epoch;
                            reading = PollHealthAsync(api, network.Token);
                            _ = reading.ContinueWith(task =>
                            {
                                if (task.IsCompletedSuccessfully && task.Result is { Length: > 0 }) WakeRecovery();
                            }, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                        }
                        if (!gemini || !managed || !online || !GoogleGuardReady)
                        {
                            googleGeneration = -1;
                            BackgroundChecks.Cancel(googleSession);
                        }
                        bool offline = !online;
                        if (_googleOffline != offline)
                        {
                            RunInStateLock(() => _googleOffline = offline);
                            if (gemini && managed) NotifyStateChanged();
                        }
                        if (gemini && managed && online && GoogleGuardReady &&
                            (!IsSelfTestMode || GoogleProbeForTests != null))
                        {
                            bool fresh = googleEpoch != epoch || googleGeneration != routeGeneration ||
                                googleSession is not { IsCancellationRequested: false };
                            if (fresh || Volatile.Read(ref _googleRequested) != 0 || !previouslyOnline)
                            {
                                BackgroundChecks.Cancel(googleSession);
                                if (googleWork.All(t => t.IsCompleted))
                                {
                                    googleSession?.Dispose();
                                    googleSession = CancellationTokenSource.CreateLinkedTokenSource(network.Token);
                                    Interlocked.Exchange(ref _googleCheck, googleSession);
                                    Interlocked.Exchange(ref _googleRequested, 0);
                                    google = [.. GoogleService.All.Select(service => new GoogleRecovery(service))];
                                    googleHints.Clear();
                                    googleEpoch = epoch;
                                    googleGeneration = routeGeneration;
                                    nextGoogle = 0;
                                }
                            }
                            if (googleSession is { IsCancellationRequested: false })
                            {
                                bool scheduled = Environment.TickCount64 >= nextGoogle;
                                Task<MihomoConnectionsSnapshot>? snapshot = null;
                                for (int i = 0; i < google.Length; i++)
                                {
                                    // Keep at most one wakeup per gate while its worker is busy.
                                    var gate = google[i].Service.Gate;
                                    if (hints.Contains(gate)) googleHints.Add(gate);
                                    if (!googleWork[i].IsCompleted) continue;
                                    bool hinted = googleHints.Remove(gate);
                                    if (!scheduled && !hinted && !(google[i].Service == GoogleService.Web &&
                                        Volatile.Read(ref _pendingGeminiSwitch) != null)) continue;
                                    snapshot ??= api.GetConnectionsAsync(googleSession.Token);
                                    googleWork[i] = CheckGoogleAsync(api, google[i], googleGeneration, snapshot, hinted, googleSession.Token);
                                }
                                if (scheduled && snapshot != null) nextGoogle = Environment.TickCount64 + 2000;
                            }
                        }
                        if (!managed && online && gemini && (!previouslyOnline || hints.Contains(MihomoConfigGenerator.SmartGoogleAiGroupName)))
                            _gemini.RequestWatchdog();
                        foreach (var hint in hints)
                        {
                            var key = hint == MihomoConfigGenerator.ChromeUdpGroup ||
                                managed && !gemini && GoogleService.All.Any(s => s.Gate == hint) ? "MAIN-VPN" : hint;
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
                            offset %= order.Length;
                            foreach (var item in order.Skip(offset).Concat(order.Take(offset)))
                            {
                                if (workers.Count >= 2) break;
                                if (workers.ContainsKey(item.Route.Group)) continue;
                                int wait = item.WaitMilliseconds(Environment.TickCount64, delay);
                                if (wait > 0) { delay = wait; continue; }
                                if (!item.Due(Environment.TickCount64, false)) continue;
                                // A health hint may trigger a replacement. Withdraw the old
                                // confirmation before the worker can change the live selector.
                                if (item.State == "verified")
                                {
                                    item.Request();
                                    PublishHealth(routes, generation, epoch, ct);
                                }
                                var worker = item.BeginAttempt();
                                Task work = RunAttemptAsync(worker, api, network.Token);
                                workers.Add(item.Route.Group, (worker, work, epoch));
                                _ = work.ContinueWith(_ => WakeRecovery(), CancellationToken.None,
                                    TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
                                offset = (Array.IndexOf(order, item) + 1) % order.Length;
                            }
                        }
                    }
                    PublishHealth(routes, generation, epoch, ct);
                }
                catch (Exception) when (!ct.IsCancellationRequested)
                {
                    foreach (var item in routes.Values)
                        if (item.Route.Initial != null && item.State is "checking" or "verified")
                            item.Complete("failed", Environment.TickCount64);
                    PublishHealth(routes, generation, epoch, ct);
                }
                await _retryNow.WaitAsync(delay, ct).ConfigureAwait(false);
            }
        }
        catch (Exception) when (ct.IsCancellationRequested) { }
        finally
        {
            NetworkChange.NetworkAvailabilityChanged -= AvailabilityChanged;
            NetworkChange.NetworkAddressChanged -= AvailabilityChanged;
            Interlocked.CompareExchange(ref _networkChecks, null, network);
            network.Cancel();
            await Task.WhenAll(workers.Values.Select(w => w.Work)).ConfigureAwait(false);
            await Task.WhenAll(googleWork).ConfigureAwait(false);
            Interlocked.CompareExchange(ref _googleCheck, null, googleSession);
            googleSession?.Dispose();
            if (reading != null) await reading.ConfigureAwait(false);
            network.Dispose();
        }
    }

    private void PublishHealth(Dictionary<string, RouteRecovery> routes, RecoveryRoute[]? generation, int epoch, CancellationToken ct)
    {
        if (generation == null || !ReferenceEquals(generation, _routing.RecoveryRoutes)) return;
        RouteHealth[] health = [.. routes.Values.Select(r => new RouteHealth(r.Route.Group, r.State, r.Route.Policy.Restricted))];
        string? verified = routes.GetValueOrDefault("MAIN-VPN") is { State: "verified" } main ? main.Route.Initial : null;
        if (RunInStateLock(() =>
        {
            if (ct.IsCancellationRequested || epoch != _networkEpoch || !ReferenceEquals(generation, _routing.RecoveryRoutes)) return false;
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
            if (current != route.Initial) { state = "checking"; return; }
            bool reached = await probe(group, token).ConfigureAwait(false);
            if (await ReadTargetAsync().ConfigureAwait(false) != current) { state = "checking"; return; }
            if (reached) { state = "verified"; return; }
            if (route.VerifyOnly != null) return;
            state = "retrying";
            bool bootstrap = group == "MAIN-VPN" && _guard.IsMonitoring && _guard.State != "connected";
            string? replacement = bootstrap ? item.Batch(current, 1).FirstOrDefault() :
                await item.FindAsync(current, probe, token).ConfigureAwait(false);
            // Exhausting the current batch does not mean the catalog is empty.
            // A temporary outage must keep retrying, without refreshing the URL.
            if (replacement == null) return;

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

    // Called with the operation lock after both selector reads and the probe
    // have confirmed this generation. A healthy first choice is as useful on
    // restart as a standby that won a failover.
    private void RememberAutomaticExit(RecoveryRoute route)
    {
        if (_awaitingUpdateAcceptance || !route.Policy.Enabled || route.Pin != null ||
            route.Initial is not { } target || !UserChains.IsLeaf(target) ||
            _config.LastVerifiedAutoServer == target) return;
        try { SaveSetting(cfg => cfg.LastVerifiedAutoServer = target); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // A restart hint is optional. Do not lose a verified working session.
            EmitToast("warning", AppLocalization.T("recovery.hintFailed"));
        }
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
        string? retired = null;
        try
        {
            await RouteRecovery.SwitchAsync(previous, replacement,
                (target, token) =>
                {
                    // A timed-out PUT can still admit TCP streams and UDP associations.
                    // Until verification succeeds, the temporary exit must be retired on rollback.
                    retired = replacement;
                    return _core.SwitchSelectorAsync(group, target, token);
                },
                token => api.SelectorAsync(group, token),
                token => monitor ? _guard.VerifyReplacementAsync(token) : probe(group, token),
                FailClosedAsync, ct).ConfigureAwait(false);
            retired = previous;
            RunInStateLock(() =>
            {
                if (group == "MAIN-VPN") _config.MainRecovery = policy;
                else _config.Tunnels.Single(t => t.Id == group[7..]).Recovery = policy;
                _routing.UpdateGeneratedStatus(generated, _config, _subscriptions.Nodes, _subscriptions.Countries);
            });
        }
        finally
        {
            if (monitor && _core.IsRunning) _guard.Start();
            if (retired != null && _core.IsRunning && _core.ApiClient == api)
            {
                // The network change that cancelled verification must not cancel
                // cleanup. Match both selectors so a sibling on this leaf survives.
                try
                {
                    await VerifySocketDrainAsync(sockets => [.. sockets
                        .Where(c => c.Chains.Contains(group) && c.Chains.Contains(retired))
                        .Select(c => c.Id)], CancellationToken.None).ConfigureAwait(false);
                }
                catch (Exception)
                {
                    EmitToast("warning", AppLocalization.T("controller.routeCloseFailed"));
                }
            }
        }
        await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries, ct)
            .ConfigureAwait(false);
        _radar.NotifyRouteChanged();
        NotifyStateChanged();
    }
}
