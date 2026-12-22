using System.Diagnostics;
using System.Net;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private sealed record GameOffer(string Token, MihomoApiClient Api, CatalogEntry[] Catalog,
        string[] Passed, long Deadline);

    private readonly SemaphoreSlim _gameGate = new(1, 1);
    private CancellationTokenSource? _gameAction;
    private GameOffer? _offer;
    private long _lastReceived, _lastGameDownload;
    private volatile bool _gamePriorityActive, _gamePriorityFault;
    private Task? _priorityLoop;
    private MihomoApiClient? _priorityApi;
    internal Func<string, bool>? TestProcess { get; set; }
    internal Func<string, string[], CancellationToken, Task<int[][]>>? TestRegion { get; set; }

    private bool ProcessRunning(string name)
    {
        if (IsPreviewMode) return false;
        if (IsSelfTestMode) return TestProcess?.Invoke(name) == true;
        var found = Process.GetProcessesByName(name);
        try { return found.Length != 0; }
        finally { foreach (var p in found) p.Dispose(); }
    }

    private static bool IsGameFlow(MihomoConnectionItem row) =>
        GameRoutes.IsCs2(row.Metadata.Process) && row.Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase);

    private AppSpeedLimit[] ActiveSpeedLimits(AppSpeedLimit[] normal) =>
        GameRoutes.WithPriority(normal, _gamePriorityActive ? _config.GamePriority : null);

    private void StartGamePriority()
    {
        if (_config.GamePriority == null || IsPreviewMode || !_core.IsRunning ||
            _priorityLoop is { IsCompleted: false }) return;
        var ct = _lifecycleCts.Token;
        _priorityLoop = Task.Run(async () =>
        {
            try
            {
                while (!ct.IsCancellationRequested)
                {
                    bool running = ProcessRunning("cs2");
                    await _opLock.WaitAsync(ct).ConfigureAwait(false);
                    try
                    {
                        if (_config.GamePriority == null || !_core.IsRunning || _core.ApiClient is not { } api)
                        {
                            _gamePriorityActive = false;
                            _priorityApi = null;
                            _priorityLoop = null;
                            return;
                        }
                        if (_gamePriorityActive != running || _gamePriorityFault || api != _priorityApi)
                        {
                            bool prior = _gamePriorityFault;
                            try
                            {
                                using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
                                limit.CancelAfter(TimeSpan.FromSeconds(2));
                                await api.SetSpeedLimitsAsync(GameRoutes.WithPriority(_config.SpeedLimits,
                                    running ? _config.GamePriority : null), limit.Token).ConfigureAwait(false);
                                _priorityApi = api;
                                _gamePriorityActive = running;
                                if (!running) RecheckPausedMaintenance("game");
                                _gamePriorityFault = false;
                                NotifyStateChanged();
                            }
                            catch when (!ct.IsCancellationRequested)
                            {
                                _gamePriorityFault = true;
                                if (!prior) NotifyStateChanged();
                            }
                        }
                    }
                    finally { _opLock.Release(); }
                    await Task.Delay(TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
                }
            }
            catch (Exception) when (ct.IsCancellationRequested) { }
        });
    }

    private async Task<GameResult> SetGamePriorityAsync(AppSpeedLimit? value, CancellationToken ct)
    {
        if (!GameRoutes.ValidPriority(value)) return new("input");
        var api = _core.IsRunning ? _core.ApiClient : null;
        bool active = value != null && api != null && ProcessRunning("cs2");
        // Also check there will be room when the game starts.
        var limited = GameRoutes.WithPriority(_config.SpeedLimits, value);
        try
        {
            if (api != null)
                await api.SetSpeedLimitsAsync(active ? limited : _config.SpeedLimits, ct).ConfigureAwait(false);
            SaveSetting(config => config.GamePriority = value);
            _gamePriorityFault = false;
            _gamePriorityActive = active;
            _priorityApi = api;
        }
        catch
        {
            if (api != null)
            {
                try { await api.SetSpeedLimitsAsync(ActiveSpeedLimits(_config.SpeedLimits), CancellationToken.None).ConfigureAwait(false); }
                catch { _gamePriorityFault = true; return new("priorityFault"); }
            }
            throw;
        }
        StartGamePriority();
        NotifyStateChanged();
        return new("priority");
    }

    private async Task<GameStatus> InspectGameAsync(CancellationToken ct)
    {
        bool cs = ProcessRunning("cs2");
        bool voice = ProcessRunning("discord") || ProcessRunning("discordcanary") || ProcessRunning("discordptb");
        var api = _core.ApiClient;
        string? actual = null, primary = null;
        long download = 0, bytes = 0, talk = 0;
        bool game = false, talking = false;
        if (api != null && _core.IsRunning)
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(2));
            var flows = await api.GetConnectionsAsync(timeout.Token).ConfigureAwait(false);
            foreach (var row in flows.Connections)
            {
                if (IsGameFlow(row))
                {
                    game = true;
                    download += row.Download;
                    bytes += row.Upload + row.Download;
                    actual ??= row.Chains.FirstOrDefault(x => UserChains.IsLeaf(x) || x is "DIRECT" or "REJECT");
                }
                else if (GameRoutes.IsVoice(row.Metadata.Process) && row.Metadata.Network.Equals("udp", StringComparison.OrdinalIgnoreCase))
                {
                    talking = true;
                    talk += row.Download + row.Upload;
                }
            }
            if (_config.MainVpnEnabled && !_routing.MainBlocked)
                try { primary = (await api.ReadMainAsync(false, timeout.Token).ConfigureAwait(false)).Id; }
                catch when (!ct.IsCancellationRequested) { }
        }
        var allowed = GameRoutes.Eligible(_config, _subscriptions.Nodes);
        string? issue = IsPreviewMode || IsSelfTestMode && TestRegion == null ? "preview" :
            _subscriptions.Nodes.Count == 0 ? "empty" :
            GameRoutes.HasOwnRule(_config) ? "conflict" :
            UserChains.MainRequiresHop(_config, _subscriptions.Nodes) ? "chain" :
            IsSystemProxyMode ? "tun" :
            api == null || !_core.IsRunning || !_config.MainVpnEnabled || _routing.MainBlocked ? "start" :
            game ? "playing" :
            _config.GuardEnabled && _guard.State != "connected" ? "guard" :
            allowed.Length == 0 ? "noUdp" : null;
        long now = Environment.TickCount64;
        if (!game || download != _lastGameDownload || _lastReceived == 0) _lastReceived = now;
        _lastGameDownload = download;
        return new(cs, voice, game, talking, game && now - _lastReceived >= 6000, actual, issue,
            [.. allowed.Select(n => n.Name)], primary, _gamePriorityActive && _core.IsRunning, _gamePriorityFault, bytes, talk,
            allowed.ToDictionary(n => n.Name, n => GameRoutes.Area(n.CountryCode), StringComparer.Ordinal));
    }

    public async Task<GameResult> GameAsync(GameChange request, CancellationToken ct = default)
    {
        if (request.Action == "cancel")
        {
            BackgroundChecks.Cancel(Volatile.Read(ref _gameAction));
            return new("cancelled");
        }
        if (!await _gameGate.WaitAsync(0, ct).ConfigureAwait(false)) return new("busy");
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct, _lifecycleCts.Token);
        bool select = request.Action is "auto" or "manual";
        bool testing = request.Action == "measure" || select;
        limit.CancelAfter(TimeSpan.FromSeconds(testing ? 18 : 12));
        var token = limit.Token;
        if (testing) Volatile.Write(ref _gameAction, limit);
        try
        {
            if (request.Action is "history" or "record" or "undo" or "clear")
            {
                if (request.Action == "record" && (request.Match == null || !request.Match.Valid ||
                    UserChains.IsLeaf(request.Match.Route) && !_subscriptions.Nodes.Any(n => n.Name == request.Match.Route)))
                    return new("input");
                var journal = await Task.Run(() => new GameHistory(_baseDataDir).Update(request.Region ?? "",
                    request.Loaded, request.Action == "record" ? request.Match : null,
                    request.Action == "clear", request.Action == "undo"), token).ConfigureAwait(false);
                return new("history", History: journal);
            }
            MihomoApiClient core;
            GameStatus status;
            CatalogEntry[] before;
            await _opLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (request.Action == "priority") return await SetGamePriorityAsync(request.Priority, token).ConfigureAwait(false);
                status = await InspectGameAsync(token).ConfigureAwait(false);
                if (request.Action == "status") return new("status", status);
                if (request.Action == "reset" || request.Action == "apply")
                {
                    if (status.Playing) return new("playing");
                    if (request.Action == "apply")
                    {
                        if (status.Issue != null) return new(status.Issue);
                        if (_offer is not { } offer || request.Server == null || request.Token != offer.Token ||
                            Environment.TickCount64 > offer.Deadline || _core.ApiClient != offer.Api ||
                            !ReferenceEquals(offer.Catalog, _subscriptions.Profiles) ||
                            !offer.Passed.Contains(request.Server) || !status.Eligible.Contains(request.Server))
                            return new("expired");
                    }
                    var draft = _config.CopyForSettings();
                    draft.GameServer = request.Action == "reset" ? null : request.Server;
                    draft.GameRegion = null;
                    if (draft.GameServer != null && GameRoutes.Target(draft, _subscriptions.Nodes) != draft.GameServer)
                        return new("conflict");
                    if (_core.IsRunning)
                        await CommitRoutesAsync(draft, false, token, RouteChange.Game).ConfigureAwait(false);
                    else SaveSetting(c => { c.GameServer = draft.GameServer; c.GameRegion = null; });
                    _offer = null;
                    NotifyStateChanged();
                    return new(request.Action == "apply" ? "applied" : "reset");
                }
                if (select)
                {
                    if (status.Issue != null) return new(status.Issue);
                    if (request.Servers != null || request.Token != null) return new("input");
                    var allowed = GameRoutes.Eligible(_config, _subscriptions.Nodes);
                    if (request.Action == "manual")
                    {
                        var chosen = allowed.FirstOrDefault(n => n.Name == request.Server);
                        if (chosen == null || request.Region != null) return new("input");
                        request = request with { Region = GameRoutes.Area(chosen.CountryCode), Servers = [chosen.Name] };
                    }
                    else
                    {
                        if (request.Server != null || request.Region is not ("eu" or "na" or "sa" or "as" or "oc" or "other"))
                            return new("input");
                        var choices = GameRoutes.Shortlist(allowed, request.Region, _config.GameServer ?? status.Primary);
                        if (choices.Length == 0) return new("none");
                        request = request with { Servers = [.. choices.Select(n => n.Name)] };
                    }
                }
                if (!testing || !select && !GameRoutes.Region(request.Region) || request.Servers is not { Length: >= 1 and <= 4 } ids ||
                    ids.Distinct().Count() != ids.Length || ids.Any(id => !status.Eligible.Contains(id))) return new("input");
                if (status.Issue != null) return new(status.Issue);
                core = _core.ApiClient!;
                before = _subscriptions.Profiles;
                _offer = null;
            }
            finally { _opLock.Release(); }

            // Do not block Stop, Guard or subscription changes while measuring.
            var probe = select ? GameRoutes.Probe(request.Region!) : request.Region!;
            var samples = await (IsSelfTestMode ? TestRegion!(probe, request.Servers!, token) :
                core.GameSamplesAsync(probe, request.Servers!, token)).ConfigureAwait(false);
            await _opLock.WaitAsync(token).ConfigureAwait(false);
            try
            {
                if (!_core.IsRunning || core != _core.ApiClient || !ReferenceEquals(_subscriptions.Profiles, before))
                    return new("expired");
                var current = await InspectGameAsync(token).ConfigureAwait(false);
                if (current.Issue != null) return new(current.Issue);
                if (request.Servers!.Any(id => !current.Eligible.Contains(id))) return new("expired");
                var scores = GameScore.Rank([.. request.Servers!.Zip(samples, GameScore.Calculate)],
                    _config.GameServer ?? current.Primary);
                if (select)
                {
                    if (samples.Length != request.Servers.Length || scores.Length == 0 || scores[0].Replies < 5)
                        return new("unreachable", current);
                    var chosen = scores[0];
                    var draft = _config.CopyForSettings();
                    draft.GameServer = chosen.Server;
                    draft.GameRegion = request.Action == "auto" ? request.Region : null;
                    if (GameRoutes.Target(draft, _subscriptions.Nodes) != chosen.Server) return new("expired");
                    token.ThrowIfCancellationRequested();
                    await CommitRoutesAsync(draft, false, token, RouteChange.Game).ConfigureAwait(false);
                    NotifyStateChanged();
                    return new("applied", current);
                }
                _offer = new(Guid.NewGuid().ToString("N"), core, before,
                    [.. scores.Where(s => s.Replies >= 5).Select(s => s.Server)], Environment.TickCount64 + 180000);
                return new("measured", current, _offer.Token, scores);
            }
            finally { _opLock.Release(); }
        }
        catch (HttpRequestException ex) when (ex.StatusCode == HttpStatusCode.TooManyRequests) { return new("cooldown"); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new(limit.IsCancellationRequested ? "cancelled" : "failed"); }
        finally
        {
            if (testing) Volatile.Write(ref _gameAction, null);
            _gameGate.Release();
        }
    }
}
