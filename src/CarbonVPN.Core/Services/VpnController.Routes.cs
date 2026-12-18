using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed record RouteAssignment(string ProcessName, string Host, string TargetTunnelId,
    TunnelRouteMode? RouteMode = null, string? TargetKey = null, string? NewTunnelName = null, string? ProcessPath = null);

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

    public Task<AppStateSnapshot> SaveTunnelAsync(TunnelRule rule, CancellationToken ct = default) =>
        EditRoutesAsync(draft =>
        {
            var m = _routing.ApplySaveTunnel(draft, rule, _subscriptions.ResolveServerKey);
            return new(m.VisualFavoriteOnly, AppLocalization.F("controller.tunnelSaved", m.SavedRule.Name));
        }, ct);

    public Task<AppStateSnapshot> SetTunnelFavoriteAsync(string id, bool isFavorite, CancellationToken ct = default) =>
        EditRoutesAsync(draft => RoutingEngine.ApplySetTunnelFavorite(draft, id, isFavorite) ? new(true) : null, ct);

    public Task<AppStateSnapshot> SetTunnelHiddenAsync(string id, bool isHidden, CancellationToken ct = default) =>
        EditRoutesAsync(draft =>
        {
            var m = _routing.ApplySetTunnelHidden(draft, id, isHidden);
            return !m.Changed ? null : new(!m.NeedsReload,
                AppLocalization.F(isHidden ? "controller.tunnelHidden" : "controller.tunnelRestored", m.Target!.Name));
        }, ct);

    public Task<AppStateSnapshot> DeleteTunnelAsync(string id, CancellationToken ct = default) =>
        EditRoutesAsync(draft => _routing.ApplyDeleteTunnel(draft, id).RemovedRule is null ? null : new(), ct);

    public Task<AppStateSnapshot> ReassignRadarItemAsync(
        string processName, string host, string targetTunnelId, TunnelRouteMode? routeMode = null,
        string? targetKey = null, string? newTunnelName = null, CancellationToken ct = default, string? processPath = null) =>
        EditRoutesAsync(draft =>
        {
            var m = _routing.ApplyReassignRadarItem(draft, processName, host, targetTunnelId, routeMode,
                routeMode == TunnelRouteMode.PinnedServer ? _subscriptions.ResolveServerKey(targetKey) : targetKey,
                newTunnelName, processPath);
            return new(false, AppLocalization.F("controller.trafficReassigned", m.Target.Name));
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
            if (undo) RestoreRoutes(draft);
            else if (tunnel != null) _routing.ApplySaveTunnel(draft, tunnel, _subscriptions.ResolveServerKey);
            else if (ids != null) RoutingEngine.ApplyReorderTunnels(draft, ids);
            else if (assignment != null)
                _routing.ApplyReassignRadarItem(draft, assignment.ProcessName, assignment.Host,
                    assignment.TargetTunnelId, assignment.RouteMode, assignment.RouteMode == TunnelRouteMode.PinnedServer
                        ? _subscriptions.ResolveServerKey(assignment.TargetKey) : assignment.TargetKey,
                    assignment.NewTunnelName, assignment.ProcessPath);

            var analyzer = new RouteAnalyzer(GenerateConfigForCurrentRuntime(draft).Plan);
            List<RouteImpact> affected = [];
            bool unavailable = false;
            bool preview = undo || tunnel != null || ids != null || assignment != null;
            if (preview && _core.IsRunning && _core.ApiClient is { } api)
            {
                var old = new RouteAnalyzer(GenerateConfigForCurrentRuntime().Plan);
                try
                {
                    var sample = await api.GetConnectionsAsync(ct).ConfigureAwait(false);
                    affected = [.. old.Changes(analyzer, sample.Connections).Select(x => x.Impact)];
                }
                catch (Exception) when (!ct.IsCancellationRequested) { unavailable = true; }
            }
            var conflicts = analyzer.Conflicts();
            var prediction = query == null ? null : analyzer.Predict(query, conflicts);
            return new(prediction, conflicts, affected, unavailable);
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
        var oldRules = _config.Tunnels;
        bool attempted = false;
        try
        {
            if (running)
            {
                await ReloadRoutesAsync(draft, next, async () =>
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
            else
            {
                await MihomoConfigGenerator.ValidateWithMihomoAsync(_core.MihomoExePath, next.Yaml, _core.WorkDir, ct)
                    .ConfigureAwait(false);
            }
            ct.ThrowIfCancellationRequested();
            if (kind != RouteChange.Zapret) _configStore.SaveProfileJson(draft);
        }
        catch (Exception error)
        {
            if (attempted)
            {
                try
                {
                    await ReloadRoutesAsync(_config, previous!, null, CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    await FailClosedAsync().ConfigureAwait(false);
                    throw new InvalidOperationException(_lastError);
                }
            }
            if (running) _guard.Start();
            if (error is OperationCanceledException) throw;
            throw new InvalidOperationException(AppLocalization.T("controller.routeEditFailed"));
        }

        RunInStateLock(() =>
        {
            if (kind == RouteChange.Zapret) _config.RunningZapret = draft.RunningZapret;
            else if (kind == RouteChange.Game) _config.GameServer = draft.GameServer;
            else
            {
                _undoProfile = _config;
                _undoRules = undo ? null : oldRules;
                _config.Tunnels = draft.Tunnels;
            }
            _routing.UpdateGeneratedStatus(next, _config, _subscriptions.Nodes, _subscriptions.Countries);
        });
        if (!running) return;
        _guard.Start();
        await _routing.RefreshActiveNodeFromApiAsync(_core, _config, _subscriptions.Nodes, _subscriptions.Countries,
            CancellationToken.None).ConfigureAwait(false);
        _radar.NotifyRouteChanged();
        await CloseAffectedRoutesAsync(affected).ConfigureAwait(false);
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

    private async Task ReloadRoutesAsync(AppConfig config, GeneratedMihomoConfig generated, Func<Task>? before,
        CancellationToken ct, bool? interfaceUp = null)
    {
        await _core.ValidateAndHotReloadAsync(generated, config, interfaceUp ?? false, interfaceUp.HasValue, false, before, ct).ConfigureAwait(false);
        var api = _core.ApiClient ?? throw new InvalidOperationException();
        var actual = await api.GetRulesAsync(ct).ConfigureAwait(false);
        var planned = generated.Plan.Rules;
        if (actual.Count != planned.Count) throw new InvalidOperationException();
        for (int i = 0; i < actual.Count; i++)
        {
            var rule = planned[i];
            if (actual[i].Proxy != rule.Group || rule.Editable &&
                !string.Equals(actual[i].Payload, rule.Value, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException();
        }
        var expected = generated.AllSelectorTargets(config.Tunnels);
        var live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
        bool switched = false;
        foreach (var (group, target) in expected)
        {
            if (live.GetValueOrDefault(group) == target) continue;
            await _core.SwitchSelectorAsync(group, target, ct).ConfigureAwait(false);
            switched = true;
        }
        if (switched) live = await api.GetSelectorTargetsAsync(ct).ConfigureAwait(false);
        if (!_core.IsRunning || expected.Any(kv => live.GetValueOrDefault(kv.Key) != kv.Value))
            throw new InvalidOperationException();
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
