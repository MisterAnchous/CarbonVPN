using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Protection;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    internal Func<string, string, CancellationToken, Task<GeminiProbeResult?>>? GoogleProbeForTests { get; init; }
    private CancellationTokenSource? _googleCheck;
    private int _googleRequested;
    private sealed record GeminiSwitch(string From, string? To, int Generation, int Epoch);
    private GeminiSwitch? _pendingGeminiSwitch;
    private GoogleRoutes? _checkedGoogle;
    private GoogleRouteStatus? _webCheck, _codeCheck;
    private bool _googleOffline;
    private string? _webIssue, _codeIssue;
    private int _checkedGeneration;
    private DateTimeOffset? _googleCheckedAt;
    private bool GoogleGuardReady => !_config.GuardEnabled || _guard.IsMonitoring && _guard.State == "connected";

    private GeminiCalibrationStatus GoogleStatus()
    {
        bool enabled = _config.GeminiCalibrationEnabled;
        bool current = enabled && _core.IsRunning && GoogleGuardReady && _checkedGeneration == _routing.RouteGeneration &&
            ReferenceEquals(_checkedGoogle, _config.Google);
        var wait = !GoogleGuardReady || _googleOffline || _routing.MainBlocked || _routing.MainDirect;
        var pending = new GoogleRouteStatus(wait ? "waiting" : "checking");
        var web = current && !wait ? _webCheck ?? pending : pending;
        var code = current && !wait ? _codeCheck ?? pending : pending;
        var checks = new[] { web, code };
        bool running = enabled && _core.IsRunning;
        bool searching = running && checks.Any(s => s.State is "checking" or "recovering" or "seeking");
        string? issue = current && !wait ? _webIssue ?? _codeIssue : null;
        List<string> reserves = web.Standby is { } standby ? [standby] : [];
        return new()
        {
            Enabled = enabled,
            Status = searching ? "calibrating" : issue != null ? "error" :
                running && checks.All(s => s.State == "ready") ? "ready" : "idle",
            WebCheck = running ? web : null,
            CodeCheck = running ? code : null,
            ProbedCount = checks.Sum(s => s.Checked),
            TotalCandidates = checks.Sum(s => s.Total),
            ReserveNodes = reserves,
            ReserveCount = reserves.Count,
            LastError = issue,
            ActiveNode = running ? web.ActiveNode : null,
            LastCheckedAt = current ? _googleCheckedAt : null
        };
    }

    private void PublishGoogleCheck(GoogleRecovery item, GoogleRouteStatus status, int generation)
    {
        RunInStateLock(() =>
        {
            if (Volatile.Read(ref _googleRequested) != 0 || !_config.GeminiCalibrationEnabled ||
                item.Service == GoogleService.Web && _pendingGeminiSwitch != null ||
                generation != _routing.RouteGeneration) return;
            if (_checkedGeneration != generation)
            {
                _webCheck = _codeCheck = null;
                _webIssue = _codeIssue = null;
            }
            if (item.Service == GoogleService.Web) (_webCheck, _webIssue) = (status, GoogleIssue(item));
            else (_codeCheck, _codeIssue) = (status, GoogleIssue(item));
            _checkedGeneration = generation;
            _checkedGoogle = _config.Google;
            _googleCheckedAt = DateTimeOffset.UtcNow;
        });
        NotifyStateChanged();
    }

    private static string? GoogleIssue(GoogleRecovery item)
    {
        if (!item.Unavailable) return null;
        var name = item.Service == GoogleService.Web ? "Gemini" : "Antigravity";
        string reason = AppLocalization.T("googleCheck." + item.Failure);
        return AppLocalization.F(item.Total == 0 ? "googleCheck.empty" : "googleCheck.exhausted", name, reason, item.Checked);
    }

    private void RequestGoogleCheck()
    {
        RunInStateLock(() =>
        {
            _pendingGeminiSwitch = null;
            _webCheck = _codeCheck = null;
            _googleCheckedAt = null;
            _webIssue = _codeIssue = null;
            Interlocked.Exchange(ref _googleRequested, 1);
        });
        WakeRecovery();
    }

    // The browser's encrypted conversation is never inspected. A user can
    // report a region failure even while the next reserve is being sampled.
    // The IPC caller never chooses a target.
    public async Task<AppStateSnapshot> SwitchGeminiServerAsync(CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            RunInStateLock(() =>
            {
                if (!_config.ManagedGoogle || _pendingGeminiSwitch != null ||
                    GoogleStatus().WebCheck is not { ActiveNode: { } from } web ||
                    web.Standby == from || web.Standby == null && web.State is not ("seeking" or "checking"))
                    throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
                _pendingGeminiSwitch = new(from, web.Standby, _routing.RouteGeneration, Volatile.Read(ref _networkEpoch));
                _webCheck = new("checking");
            });
            WakeRecovery();
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    internal static bool GoogleProbeAllowed(RoutePlan plan, string host, string group)
    {
        if (plan.Count == 0) return false;
        var analyzer = new RouteAnalyzer(plan);
        bool Allowed(string process, string path)
        {
            var route = analyzer.Predict(new(process, path, host, Network: "tcp", DestinationPort: "443"));
            return route.Missing == null && plan.Rules[route.Priority - 1].Group == group && route.Target != "DIRECT";
        }
        if (group == GoogleService.Code.Gate && GoogleServiceRules.SharedHosts.Contains(host))
            return GoogleService.HelperPaths.All(path => Allowed(Path.GetFileName(path), path)) &&
                Allowed(GoogleServiceRules.Application, "");
        if (host == GoogleService.Web.Host)
        {
            // The private listener must never override an explicit policy on
            // the auxiliary country lookup. Normal Google traffic stays put.
            var lookup = analyzer.Predict(new("CarbonVPN.exe", Environment.ProcessPath ?? "",
                GeminiCalibrationService.RegionHost, Network: "tcp", DestinationPort: "443"));
            if (lookup.Missing != null || lookup.Kind != "MATCH") return false;
        }
        return Allowed("CarbonVPN.exe", Environment.ProcessPath ?? "");
    }

    // Called with the operation lock. The toggle is a profile setting. Exit
    // decisions are valid only for this controller session and never saved.
    private async Task<AppStateSnapshot> SetGoogleEnabledAsync(bool enabled, CancellationToken ct)
    {
        if (enabled && _subscriptions.Nodes.Count == 0 && string.IsNullOrWhiteSpace(_config.SubscriptionUrl))
            throw new InvalidOperationException(AppLocalization.T("gemini.addSubscriptionFirst"));
        if (enabled == _config.GeminiCalibrationEnabled) return EmitState();
        BackgroundChecks.Cancel(Volatile.Read(ref _googleCheck));
        var draft = _config.CopyForSettings();
        draft.GeminiCalibrationEnabled = enabled;
        draft.Google = new();
        await ApplyGoogleAsync(draft, null, ct).ConfigureAwait(false);
        Interlocked.Exchange(ref _pendingGeminiSwitch, null);
        if (enabled) RequestGoogleCheck();
        else if (_core.IsRunning)
            await RetireGoogleConnectionsAsync(c => GoogleService.All.Any(s =>
                c.Chains.Contains(s.Gate) && c.Chains.Contains(s.Reserve))).ConfigureAwait(false);
        return EmitState();
    }

    private async Task RetireGoogleConnectionsAsync(Func<MihomoConnectionItem, bool> obsolete)
    {
        try
        {
            await VerifySocketDrainAsync(list => [.. list.Where(c => c.Id.Length > 0 &&
                !c.Chains.Any(MihomoConfigGenerator.IsProbeSelectGroup) && obsolete(c))
                .Select(c => c.Id)], CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception)
        {
            EmitToast("warning", AppLocalization.T("controller.routeCloseFailed"));
        }
    }

    // Change only service selectors. Stage a replacement before exposing it,
    // disconnect it before restoring a hint. Roll back even a lost PUT reply.
    private async Task ApplyGoogleAsync(AppConfig draft, string? expectedMain, CancellationToken ct)
    {
        bool setting = draft.GeminiCalibrationEnabled != _config.GeminiCalibrationEnabled;
        var next = GenerateConfigForCurrentRuntime(draft);
        var before = _routing.GoogleSelectors;
        var after = next.GoogleSelectors;
        var api = _core.IsRunning ? _core.ApiClient ?? throw new InvalidOperationException() : null;
        List<string> attempted = [];
        async Task Verify(IReadOnlyDictionary<string, string> targets, CancellationToken token)
        {
            var live = await api!.GetSelectorTargetsAsync(token).ConfigureAwait(false);
            if (!_core.IsRunning || api != _core.ApiClient || targets.Count != 2 * GoogleService.All.Length ||
                targets.Any(pair => pair.Value != live.GetValueOrDefault(pair.Key)) ||
                live.GetValueOrDefault("MAIN-VPN") != next.ActiveMainNode || next.ActiveMainNode == "DIRECT" ||
                expectedMain != null && (!GoogleGuardReady ||
                    RoutingEngine.ResolveLiveSelector("MAIN-VPN", live) != expectedMain))
                throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
        }
        try
        {
            if (api != null)
            {
                await Verify(before, ct).ConfigureAwait(false);
                foreach (var (group, target) in after.OrderBy(pair => pair.Value == "MAIN-VPN" ? 0 : 1))
                {
                    if (before[group] == target) continue;
                    attempted.Add(group);
                    await _core.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
                    if (await api.SelectorAsync(group, ct).ConfigureAwait(false) != target)
                        throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
                }
                if (attempted.Count > 0) await Verify(after, ct).ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            if (setting) _configStore.SaveProfileJson(draft);
        }
        catch (Exception failure)
        {
            if (attempted.Count > 0)
            {
                using var rollback = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                try
                {
                    foreach (var group in attempted.AsEnumerable().Reverse())
                        await _core.SwitchSelectorAsync(group, before[group], rollback.Token).ConfigureAwait(false);
                    expectedMain = null;
                    await Verify(before, rollback.Token).ConfigureAwait(false);
                    await VerifySocketDrainAsync(sockets => [.. sockets.Where(c => GoogleService.All.Any(s =>
                        c.Chains.Contains(s.Gate) && c.Chains.Contains(s.Reserve) &&
                        after[s.Reserve] != "REJECT" && c.Chains.FirstOrDefault() == after[s.Reserve] &&
                        (before[s.Gate] != s.Reserve || before[s.Reserve] != after[s.Reserve]))).Select(c => c.Id)],
                        rollback.Token).ConfigureAwait(false);
                }
                catch (Exception restore)
                {
                    await FailClosedAsync().ConfigureAwait(false);
                    throw new InvalidOperationException(_lastError, new AggregateException(failure, restore));
                }
            }
            throw;
        }
        RunInStateLock(() =>
        {
            _config.Google = draft.Google;
            _config.GeminiCalibrationEnabled = draft.GeminiCalibrationEnabled;
            _routing.UpdateServiceRoutes(next, draft);
        });
    }

    // Both workers read one socket snapshot. Each owns two private listeners
    // so delays or selector changes in one service cannot block the other.
    private async Task CheckGoogleAsync(MihomoApiClient api, GoogleRecovery item, int generation,
        Task<MihomoConnectionsSnapshot> snapshot, bool hinted, CancellationToken network)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(network);
        limit.CancelAfter(TimeSpan.FromSeconds(30));
        var change = item.Service == GoogleService.Web ? Interlocked.Exchange(ref _pendingGeminiSwitch, null) : null;
        try
        {
            var sockets = await snapshot.ConfigureAwait(false);
            await CheckServiceAsync(sockets, limit.Token).ConfigureAwait(false);
        }
        catch (Exception) when (network.IsCancellationRequested || !_config.GeminiCalibrationEnabled) { }
        catch (Exception)
        {
            item.Defer();
            if (ReferenceEquals(api, _core.ApiClient) && !network.IsCancellationRequested)
                PublishGoogleCheck(item, new(change == null ? "retry" : "unchanged"), generation);
        }

        async Task CheckServiceAsync(MihomoConnectionsSnapshot sockets, CancellationToken ct)
        {
            var service = item.Service;
            int offset = service == GoogleService.Web ? 0 : 2;
            int epoch = Volatile.Read(ref _networkEpoch);
            GoogleRoutes routes;
            string[] hosts, candidates;
            string main, host;
            int[] ports;
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (Volatile.Read(ref _googleRequested) != 0 || !GoogleGuardReady || !_config.ManagedGoogle || !_config.GeminiCalibrationEnabled ||
                    _core.ApiClient != api || !_core.IsRunning || _routing.MainBlocked || _routing.MainDirect) return;
                if (_routing.RouteGeneration != generation) return;
                var plan = _routing.CurrentPlan;
                routes = _config.Google!;
                if (change?.Generation != generation || change.Epoch != epoch) change = null;
                if (change != null) host = service.Host;
                else if (item.Due(sockets.Connections, routes.Exit(service), Environment.TickCount64, hinted) is { } target)
                    host = target;
                else return;
                hosts = [.. service.Targets.Where(h => (h == host || item.Needs(h)) &&
                    GoogleProbeAllowed(plan, h, service.Gate))];
                var live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
                main = RoutingEngine.ResolveLiveSelector("MAIN-VPN", live);
                if (!_subscriptions.Nodes.Any(n => n.Name == main && GoogleRoutes.Eligible(n)))
                {
                    PublishGoogleCheck(item, new("policy"), generation);
                    return;
                }
                if (live.GetValueOrDefault("MAIN-VPN") != _routing.MainSelector ||
                    RoutingEngine.ResolveLiveSelector(service.Gate, live) != (routes.Exit(service) ?? main))
                    throw new InvalidOperationException();
                if (routes.Main != null && (routes.Main != main || routes.Epoch != Volatile.Read(ref _networkEpoch)))
                {
                    var reset = _config.CopyForSettings();
                    reset.Google = new();
                    await ApplyGoogleAsync(reset, main, ct).ConfigureAwait(false);
                    await RetireGoogleConnectionsAsync(c => GoogleService.All.Any(s =>
                        c.Chains.Contains(s.Gate) && c.Chains.Contains(s.Reserve))).ConfigureAwait(false);
                    RequestGoogleCheck();
                    return;
                }
                if (!hosts.Contains(host) || !hosts.Contains(service.Host) ||
                    !hosts.Contains(service.Companion) || !hosts.Contains(service.Required))
                {
                    PublishGoogleCheck(item, new("policy"), generation);
                    return;
                }
                var pool = RecoveryRoute.AutomaticServices(_config, _subscriptions.Nodes).Where(GoogleRoutes.Eligible).ToList();
                // Prefer distinct provider endpoints before trying another
                // protocol or alias for the same ingress. Keep every eligible fallback.
                var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var active = pool.FirstOrDefault(n => n.Name == (routes.Exit(service) ?? main));
                seen.Add(active?.Server ?? "");
                List<string> distinct = [], remaining = [];
                foreach (var node in GeminiCalibrationService.SelectCandidates(pool, _config.HotspotLteMode)
                    .OrderBy(n => service == GoogleService.Web && n.CountryCode == active?.CountryCode)
                    .ThenByDescending(n => n.Name == _config.GeminiCalibrationActiveNode))
                    (seen.Add(node.Server) ? distinct : remaining).Add(node.Name);
                candidates = [.. distinct, .. remaining];
                ports = [.. _core.ActiveProbePorts.Skip(offset).Take(2)];
            }
            finally { _opLock.Release(); }

            bool SameRoute(string? exit) => generation == _routing.RouteGeneration && _core.ApiClient == api && _core.IsRunning &&
                _config.ManagedGoogle && _config.GeminiCalibrationEnabled && _config.Google is { } current &&
                current.Exit(service) == exit && (current.Main == null || current.Main == main && current.Epoch == epoch);
            var previous = routes.Exit(service);
            bool Current() => SameRoute(previous) && epoch == Volatile.Read(ref _networkEpoch) &&
                Volatile.Read(ref _googleRequested) == 0 && GoogleGuardReady;
            using var prober = new MihomoGeminiNodeProber(api, ports, offset);
            Task<GeminiProbeResult?> Probe(string node, string destination, CancellationToken token)
            {
                token.ThrowIfCancellationRequested();
                if (!Current()) throw new OperationCanceledException(token);
                return (GoogleProbeForTests ?? prober.ProbeTargetAsync)(node, destination, token);
            }
            if (change?.From != (previous ?? main)) change = null;
            var choice = await item.ChooseAsync(main, previous, host, hosts, candidates, Probe, ct, change?.To,
                regionRejected: change != null).ConfigureAwait(false);
            host = item.DecisionHost;
            if (choice != previous)
            {
                await _opLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    if (!Current()) throw new OperationCanceledException(ct);
                    var draft = _config.CopyForSettings();
                    // The other service may already have committed its own exit.
                    draft.Google = _config.Google!.Set(service, choice) with
                    {
                        Main = main, Epoch = epoch
                    };
                    await ApplyGoogleAsync(draft, main, ct).ConfigureAwait(false);
                }
                finally { _opLock.Release(); }
            }

            // Check the actual gate via a private listener after switching.
            // Neither the system proxy nor the user's credentials are involved.
            var changed = choice != previous;
            bool passed = !changed;
            if (changed && SameRoute(choice) && GoogleGuardReady)
            {
                try
                {
                    var result = await (GoogleProbeForTests ?? prober.ProbeTargetAsync)(service.Gate, host, ct)
                        .ConfigureAwait(false);
                    passed = result?.Verdict == GeminiProbeVerdict.Clean;
                }
                catch (Exception) { passed = false; }
            }

            // Even a cancelled trial needs a verified rollback, unless a newer
            // plan already superseded it. Never overwrite another user's edit.
            await _opLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
            try
            {
                if (!SameRoute(choice)) return;
                if (!passed || ct.IsCancellationRequested || epoch != Volatile.Read(ref _networkEpoch) || !GoogleGuardReady ||
                    !await ConfirmGooglePathAsync(api, service, main, choice, ct).ConfigureAwait(false))
                {
                    if (changed)
                    {
                        var restore = _config.CopyForSettings();
                        restore.Google = _config.Google!.Set(service, previous);
                        try
                        {
                            await ApplyGoogleAsync(restore, null, CancellationToken.None).ConfigureAwait(false);
                            if (choice != null)
                                await VerifySocketDrainAsync(list => [.. list.Where(c => c.Chains.Contains(service.Gate) &&
                                    c.Chains.Contains(service.Reserve) && c.Chains.FirstOrDefault() == choice)
                                    .Select(c => c.Id)], CancellationToken.None).ConfigureAwait(false);
                        }
                        catch
                        {
                            if (_core.IsRunning) await FailClosedAsync().ConfigureAwait(false);
                            throw;
                        }
                        item.Rejected(host);
                    }
                    else item.Defer();
                    PublishGoogleCheck(item, new(change == null ? "retry" : "unchanged", previous ?? main), generation);
                    return;
                }
                if (changed)
                {
                    // A region rejection is a successful HTTPS response. Chrome
                    // can keep sending requests on the old HTTP/2 or QUIC path.
                    string old = previous ?? main;
                    bool reopen = service == GoogleService.Web && (change != null || item.Failure == "region");
                    await RetireGoogleConnectionsAsync(c => reopen
                        ? c.Chains.Contains(service.Gate) && c.Chains.FirstOrDefault() == old
                        : item.Stalled(c, old)).ConfigureAwait(false);
                    item.Switched(choice, host, Environment.TickCount64, change?.From);
                }
                if (Volatile.Read(ref _googleRequested) == 0)
                    PublishGoogleCheck(item, item.Snapshot(choice ?? main), generation);
            }
            finally { _opLock.Release(); }
        }
    }

    private static async Task<bool> ConfirmGooglePathAsync(MihomoApiClient api, GoogleService service,
        string main, string? backup, CancellationToken ct)
    {
        try
        {
            var live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
            return RoutingEngine.ResolveLiveSelector("MAIN-VPN", live) == main &&
                RoutingEngine.ResolveLiveSelector(service.Gate, live) == (backup ?? main);
        }
        catch (Exception) { return false; }
    }
}
