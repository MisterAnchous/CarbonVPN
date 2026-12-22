using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed record RouteAssignment(string ProcessName, string Host, string TargetTunnelId,
    TunnelRouteMode? RouteMode = null, string? TargetKey = null, string? NewTunnelName = null, string? ProcessPath = null,
    bool ExactDomains = false, string? ProfileId = null, RouteQuery? Context = null, bool ConfirmDirect = false);

public sealed record PriorityRow(string Id, int? First, int Count, string? Target, string? Dns);

public sealed partial class VpnController
{
    private readonly UiPreferencesStore _uiStore;
    private string[] _cardOrder;

    private IEnumerable<TunnelRule> Cards(IEnumerable<string> order)
    {
        var remaining = new Dictionary<string, TunnelRule>(StringComparer.OrdinalIgnoreCase);
        foreach (var tunnel in _config.Tunnels) remaining.TryAdd(tunnel.Id, tunnel);
        foreach (var id in order)
            if (!string.IsNullOrEmpty(id) && remaining.Remove(id, out var rule)) yield return rule;
        foreach (var rule in _config.Tunnels)
            if (remaining.ContainsKey(rule.Id)) yield return rule;
    }

    private void SaveCardOrder(IEnumerable<string> order)
    {
        string[] ids = [.. Cards(order).Select(t => t.Id)];
        _uiStore.Update(prefs => prefs with { TunnelOrder = ids });
        RunInStateLock(() => _cardOrder = ids);
    }

    public async Task<AppStateSnapshot> ReorderTunnelsAsync(IReadOnlyList<string> orderedTunnelIds, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            SaveCardOrder(orderedTunnelIds);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    public async Task<List<PriorityRow>> PreviewPriorityAsync(string[] ids, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var draft = _config.CopyForRoutes();
            RoutingEngine.ApplyReorderTunnels(draft, ids);
            var plan = GenerateConfigForCurrentRuntime(draft).Plan;
            var rows = plan.Rules.ToLookup(r => r.TunnelId);
            return draft.Tunnels.Select(t =>
            {
                var group = rows[t.Id];
                var first = group.FirstOrDefault();
                return new PriorityRow(t.Id, first?.Priority, group.Count(), first?.Target,
                    group.FirstOrDefault(r => r.Dns != null)?.DnsMode);
            }).ToList();
        }
        finally { _opLock.Release(); }
    }

    public Task<AppStateSnapshot> ApplyPriorityAsync(string[] ids, CancellationToken ct = default) =>
        EditRoutesAsync(draft =>
        {
            if (ids.SequenceEqual(draft.Tunnels.Select(t => t.Id))) return null;
            RoutingEngine.ApplyReorderTunnels(draft, ids);
            // Freeze the old display order before changing the legacy profile order.
            SaveCardOrder(_cardOrder);
            return new();
        }, ct);

    public Task<AppStateSnapshot> ChangeChainAsync(string? removeId, string firstId, string exitId, CancellationToken ct = default) =>
        _subscriptions.ChangeChainAsync(removeId, firstId, exitId, ct);

    public Task<AppStateSnapshot> SaveTunnelAsync(TunnelRule rule, CancellationToken ct = default, bool? confirmDirect = null) =>
        EditRoutesAsync(draft =>
        {
            var m = _routing.ApplySaveTunnel(draft, rule, _subscriptions.ResolveServerKey);
            if (confirmDirect == false && m.SavedRule.Enabled && !m.VisualFavoriteOnly)
            {
                var saved = m.SavedRule;
                bool mandatoryChain = !draft.MainVpnEnabled && saved.RouteMode == TunnelRouteMode.PinnedServer &&
                    UserChains.RequiresPinnedPath(draft, saved.TargetKey,
                        _subscriptions.Nodes.FirstOrDefault(n => n.Name == saved.TargetKey));
                if (saved.UsesDirect(draft.MainVpnEnabled, mandatoryChain))
                    throw new InvalidOperationException(AppLocalization.T("routing.confirmDirect"));
            }
            return new(m.VisualFavoriteOnly, AppLocalization.F("controller.tunnelSaved", m.SavedRule.Name));
        }, ct);

    public Task<AppStateSnapshot> SetTunnelFavoriteAsync(string id, bool isFavorite, CancellationToken ct = default) =>
        EditRoutesAsync(draft => RoutingEngine.ApplySetTunnelFavorite(draft, id, isFavorite) ? new(true) : null, ct);

    public Task<AppStateSnapshot> DeleteTunnelAsync(string id, CancellationToken ct = default) =>
        EditRoutesAsync(draft => _routing.ApplyDeleteTunnel(draft, id).RemovedRule is null ? null : new(), ct);

    public Task<AppStateSnapshot> ReassignRadarItemAsync(
        string processName, string host, string targetTunnelId, TunnelRouteMode? routeMode = null,
        string? targetKey = null, string? newTunnelName = null, CancellationToken ct = default, string? processPath = null) =>
        // This API also prepares rules for offline profiles with no servers loaded.
        // Interactive changes always use AssignRouteAsync and require a working prediction.
        EditRoutesAsync(draft =>
        {
            var target = ApplyAssignment(draft, new(processName, host, targetTunnelId, routeMode, targetKey, newTunnelName, processPath));
            return new(false, AppLocalization.F("controller.trafficReassigned", target.Name));
        }, ct);

    private TunnelRule ApplyAssignment(AppConfig draft, RouteAssignment edit)
    {
        if (edit.Context is { } query)
        {
            bool path = !string.IsNullOrWhiteSpace(edit.ProcessPath);
            bool process = !string.IsNullOrWhiteSpace(edit.ProcessName);
            bool site = !string.IsNullOrWhiteSpace(edit.Host);
            string exe = string.IsNullOrWhiteSpace(query.ProcessPath) ? query.ProcessName : Path.GetFileName(query.ProcessPath);
            if ((path ? 1 : 0) + (process ? 1 : 0) + (site ? 1 : 0) != 1 ||
                path && !string.Equals(edit.ProcessPath, query.ProcessPath, StringComparison.OrdinalIgnoreCase) ||
                process && !string.Equals(edit.ProcessName, exe, StringComparison.OrdinalIgnoreCase) ||
                site && !string.Equals(edit.Host, string.IsNullOrWhiteSpace(query.Host) ? query.DestinationIp : query.Host, StringComparison.OrdinalIgnoreCase) ||
                (edit.TargetTunnelId == "__new__" ? edit.RouteMode == null :
                    edit.RouteMode != null || edit.TargetKey != null || edit.ProfileId != null ||
                    !draft.Tunnels.Any(t => t.Id == edit.TargetTunnelId && t.Enabled && !t.IsHidden &&
                        (!site || System.Net.IPAddress.TryParse(edit.Host, out _) || edit.ExactDomains == t.ExactDomains))))
                throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
        }
        if (string.IsNullOrWhiteSpace(edit.TargetTunnelId) || edit.TargetTunnelId != "__new__" &&
            !draft.Tunnels.Any(t => t.Id.Equals(edit.TargetTunnelId, StringComparison.OrdinalIgnoreCase)))
            throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
        return _routing.ApplyReassignRadarItem(draft, edit.ProcessName, edit.Host, edit.TargetTunnelId,
            edit.RouteMode, edit.RouteMode == TunnelRouteMode.PinnedServer
                ? _subscriptions.ResolveServerKey(edit.TargetKey) : edit.TargetKey,
            edit.NewTunnelName, edit.ProcessPath, edit.ExactDomains, edit.ProfileId).Target;
    }

    private static bool Overridden(TunnelRule target, RoutePrediction result) =>
        result.TunnelId != target.Id || result.Target == "REJECT" && target.RouteMode != TunnelRouteMode.Block;

    public Task<AppStateSnapshot> AssignRouteAsync(RouteAssignment assignment, CancellationToken ct = default) =>
        EditRoutesAsync(draft =>
        {
            var query = assignment.Context ?? throw new ArgumentException(AppLocalization.T("routing.invalidTunnelId"));
            var target = ApplyAssignment(draft, assignment);
            var result = new RouteAnalyzer(GenerateConfigForCurrentRuntime(draft).Plan).Predict(query);
            if (Overridden(target, result))
                throw new InvalidOperationException(AppLocalization.T("routing.overridden"));
            if (result.Target == "DIRECT" && !assignment.ConfirmDirect)
                throw new InvalidOperationException(AppLocalization.T("routing.confirmDirect"));
            return new(false, AppLocalization.F("controller.trafficReassigned", target.Name));
        }, ct);

    private sealed record RouteEdit(bool Visual = false, string? Message = null, bool Undo = false);
    private List<TunnelRule>? _undoRules;
    private AppConfig? _undoProfile;
    private bool CanUndoRoute => _undoRules != null && ReferenceEquals(_undoProfile, _config);

    private void RestoreRoutes(AppConfig draft)
    {
        if (!CanUndoRoute) throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
        var favorites = draft.Tunnels.ToDictionary(t => t.Id, t => t.IsFavorite);
        draft.Tunnels = [.. _undoRules!.Select(t => t.Clone())];
        foreach (var t in draft.Tunnels)
            t.IsFavorite = favorites.GetValueOrDefault(t.Id, t.IsFavorite);
    }

    public Task<AppStateSnapshot> UndoRouteAsync(CancellationToken ct = default) =>
        EditRoutesAsync(draft =>
        {
            RestoreRoutes(draft);
            return new(Undo: true);
        }, ct);

    public async Task<RouteReport> AnalyzeRouteAsync(RouteQuery? query = null, TunnelRule? tunnel = null,
        string[]? ids = null, RouteAssignment? assignment = null, bool undo = false, CancellationToken ct = default)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var draft = _config.CopyForRoutes();
            TunnelRule? target = null;
            if (undo) RestoreRoutes(draft);
            else if (tunnel != null) target = _routing.ApplySaveTunnel(draft, tunnel, _subscriptions.ResolveServerKey).SavedRule;
            else if (ids != null) RoutingEngine.ApplyReorderTunnels(draft, ids);
            else if (assignment != null) target = ApplyAssignment(draft, assignment);

            var analyzer = new RouteAnalyzer(GenerateConfigForCurrentRuntime(draft).Plan);
            List<RouteImpact> affected = [];
            bool unavailable = false;
            bool preview = undo || tunnel != null || ids != null || assignment != null;
            var old = preview ? new RouteAnalyzer(GenerateConfigForCurrentRuntime().Plan) : null;
            if (old != null && _core.IsRunning && _core.ApiClient is { } api)
            {
                try
                {
                    var sample = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
                    affected = [.. old.Changes(analyzer, sample.Connections).Select(x => x.Impact)];
                }
                catch (Exception) when (!ct.IsCancellationRequested) { unavailable = true; }
            }
            var conflicts = analyzer.Conflicts();
            var prediction = query == null ? null : analyzer.Predict(query, conflicts);
            return new(prediction, conflicts, affected, unavailable, query == null ? null : old?.Predict(query),
                prediction != null && target != null && Overridden(target, prediction));
        }
        finally { _opLock.Release(); }
    }

    private async Task<AppStateSnapshot> EditRoutesAsync(Func<AppConfig, RouteEdit?> edit, CancellationToken ct)
    {
        await _opLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var draft = _config.CopyForRoutes();
            var change = edit(draft);
            if (change is null) return EmitState();

            if (change.Visual)
            {
                _configStore.SaveProfileJson(draft);
                RunInStateLock(() => _config.Tunnels = draft.Tunnels);
            }
            else
            {
                await CommitRoutesAsync(draft, change.Undo, ct).ConfigureAwait(false);
            }
            if (change.Message != null) EmitToast("success", change.Message);
            return EmitState();
        }
        finally { _opLock.Release(); }
    }

    private async Task CommitRoutesAsync(AppConfig draft, bool undo, CancellationToken ct,
        RouteChange kind = RouteChange.Tunnels)
    {
        var next = GenerateConfigForCurrentRuntime(draft);
        bool running = _core.IsRunning;
        var previous = running ? GenerateConfigForCurrentRuntime() : null;
        string[] affected = [];
        Dictionary<string, string>? verifiedSelectors = null;
        var oldRules = _config.Tunnels;
        bool saved = false;
        bool attempted = false;
        try
        {
            if (running && kind == RouteChange.Game)
            {
                var currentSockets = await _core.ApiClient!.GetConnectionsAsync(ct).ConfigureAwait(false);
                if (currentSockets.Connections.Any(IsGameFlow))
                    throw new InvalidOperationException();
            }
            else if (!running)
            {
                await MihomoConfigGenerator.ValidateWithMihomoAsync(_core.MihomoExePath, next.Yaml, _core.WorkDir, ct)
                    .ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            if (kind != RouteChange.Zapret)
            {
                _configStore.SaveProfileJson(draft, ct);
                saved = true;
            }
            if (running)
            {
                verifiedSelectors = await ReloadRoutesAsync(draft, next, async () =>
                {
                    var sockets = await _core.ApiClient!.GetConnectionsAsync(ct).ConfigureAwait(false);
                    if (kind == RouteChange.Game && sockets.Connections.Any(IsGameFlow))
                        throw new InvalidOperationException();
                    var old = new RouteAnalyzer(previous!.Plan);
                    affected = [.. old.Changes(new(next.Plan), sockets.Connections).Select(x => x.Id).Distinct()];
                    if (_guard.IsMonitoring) await _guard.StopAsync(required: true).ConfigureAwait(false);
                    attempted = true; // Includes ambiguous PUT failures and cancellation after writing YAML.
                }, ct).ConfigureAwait(false);
            }
        }
        catch (Exception error)
        {
            try
            {
                if (saved) _configStore.SaveProfileJson(_config);
                if (attempted)
                    await ReloadRoutesAsync(_config, previous!, null, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                if (_core.IsRunning) await FailClosedAsync().ConfigureAwait(false);
                throw new InvalidOperationException(_lastError);
            }
            if (running && attempted) _guard.Start();
            if (error is OperationCanceledException) throw;
            throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
        }

        RunInStateLock(() =>
        {
            if (kind == RouteChange.Zapret) _config.RunningZapret = draft.RunningZapret;
            else if (kind == RouteChange.Game)
            {
                _config.GameServer = draft.GameServer;
                _config.GameRegion = draft.GameRegion;
            }
            else
            {
                _undoProfile = _config;
                _undoRules = undo ? null : oldRules;
                _config.Tunnels = draft.Tunnels;
            }
            var prior = _routing.RecoveryRoutes;
            bool confirmed = kind == RouteChange.Tunnels && _config.MainVpnEnabled && MainConfirmedForDisplay;
            _routing.UpdateGeneratedStatus(next, _config, _subscriptions.Nodes, _subscriptions.Countries);
            if (verifiedSelectors != null)
            {
                // Publish the verified live selectors with the plan, without an intermediate disconnected state.
                _routing.ApplyLiveSelectors(verifiedSelectors, _config, _subscriptions.Nodes, _subscriptions.Countries);
                if (confirmed && _routing.MainConfirmed && _verifiedRecoveryMain == _routing.MainSelector)
                {
                    var main = prior.FirstOrDefault(r => r.Group == "MAIN-VPN");
                    var current = next.RecoveryRoutes.FirstOrDefault(r => r.Group == "MAIN-VPN");
                    // Without automatic failover both generations monitor the same live selector directly.
                    if (main == null ? current == null : current != null && main.SameSelection(current))
                    {
                        _routeHealth = [.. _routeHealth.Where(h => h.Group == "MAIN-VPN")];
                        _publishedRecovery = next.RecoveryRoutes;
                    }
                }
            }
        });
        if (!running) return;
        _guard.Start();
        _radar.NotifyRouteChanged();
        await CloseAffectedRoutesAsync(affected).ConfigureAwait(false);
    }

    // A socket may have appeared after the pre-reload sample. An acknowledged
    // DELETE alone is not proof that the old exit stopped carrying traffic.
    private Task VerifyStrictRoutesAsync(RoutePlan plan, CancellationToken ct) =>
        VerifySocketDrainAsync(new RouteAnalyzer(plan).Prohibited, ct);

    private async Task VerifySocketDrainAsync(Func<IEnumerable<MihomoConnectionItem>, string[]> obsolete, CancellationToken ct)
    {
        var api = _core.ApiClient ?? throw new InvalidOperationException();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromSeconds(4));
        var options = new ParallelOptions { CancellationToken = limit.Token, MaxDegreeOfParallelism = 4 };
        try
        {
            for (int pass = 0; pass <= 2; pass++)
            {
                var snapshot = await api.GetConnectionsAsync(limit.Token).ConfigureAwait(false);
                var prohibited = obsolete(snapshot.Connections);
                if (prohibited.Length == 0) return;
                if (pass == 2) break;
                await Parallel.ForEachAsync(prohibited, options, async (id, token) =>
                {
                    try { await api.CloseConnectionAsync(id, token).ConfigureAwait(false); }
                    catch (HttpRequestException) { /* Verify the outcome even if the reply was lost. */ }
                }).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new TimeoutException();
        }
        throw new InvalidOperationException();
    }

    private async Task CloseAffectedRoutesAsync(string[] affected)
    {
        if (affected.Length == 0) return;
        if (_core.ApiClient is not { } api) return;
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(4));
        bool failed = false;
        foreach (var id in affected)
        {
            try { await api.CloseConnectionAsync(id, limit.Token).ConfigureAwait(false); }
            catch
            {
                failed = true;
                if (limit.IsCancellationRequested) break;
            }
        }
        if (failed) EmitToast("warning", AppLocalization.T("controller.routeCloseFailed"));
    }

    private async Task<Dictionary<string, string>> ReloadRoutesAsync(AppConfig config, GeneratedMihomoConfig generated, Func<Task>? before,
        CancellationToken ct, bool? interfaceUp = null)
    {
        await _core.ValidateAndHotReloadAsync(generated, config, interfaceUp ?? false, interfaceUp.HasValue, false, before, ct).ConfigureAwait(false);
        return await VerifyLivePlanAsync(config, generated, syncSelectors: true, ct).ConfigureAwait(false);
    }

    private async Task<Dictionary<string, string>> VerifyLivePlanAsync(AppConfig config, GeneratedMihomoConfig generated, bool syncSelectors,
        CancellationToken ct)
    {
        var api = _core.ApiClient ?? throw new InvalidOperationException();
        var actual = await api.GetRulesAsync(ct).ConfigureAwait(false);
        if (!generated.Plan.MatchesLiveRules(actual)) throw new InvalidOperationException();
        var expected = generated.AllSelectorTargets(config.Tunnels);
        var live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
        bool switched = false;
        foreach (var (group, target) in expected)
        {
            if (live.GetValueOrDefault(group) == target) continue;
            if (!syncSelectors) throw new InvalidOperationException(AppLocalization.T("update.profilesChanged"));
            await _core.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
            switched = true;
        }
        if (switched) live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
        if (!_core.IsRunning || expected.Any(kv => live.GetValueOrDefault(kv.Key) != kv.Value))
            throw new InvalidOperationException();
        // Both committing and rolling back can leave streams on a temporary exit.
        if (generated.Plan.RequiresSocketCheck)
            await VerifyStrictRoutesAsync(generated.Plan, ct).ConfigureAwait(false);
        return live;
    }

    private async Task FailClosedAsync()
    {
        StopRecovery();
        // Rollback can also fail on an independent selector (including
        // Gemini). Revoke its lease before stopping an unconfirmed core.
        await _guard.StopAsync().ConfigureAwait(false);
        _core.RestoreSystemProxyBestEffort();
        _radar.StopPolling();
        _ping.StopAutoPingLoop();
        _gemini.OnCoreStoppedOrCrashed();
        try { await _core.StopCoreProcessAsync().ConfigureAwait(false); }
        finally
        {
            string message = AppLocalization.T("controller.rollbackRoutesFailed");
            RunInStateLock(() => _lastError = message);
            NotifyStateChanged();
            EmitToast("error", message);
        }
    }
}
