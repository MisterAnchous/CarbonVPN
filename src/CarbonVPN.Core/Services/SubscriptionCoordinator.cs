using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class SubscriptionCoordinatorHost
{
    public required Func<bool> IsPreviewMode { get; init; }
    public required Func<bool> IsSelfTestMode { get; init; }
    public required Func<bool> IsDisposed { get; init; }
    public required Func<bool> IsCoreRunning { get; init; }
    public required Func<int?> GetRunningMixedPort { get; init; }
    public required Func<string> GetMihomoExePath { get; init; }
    public required Func<AppConfig> GetConfig { get; init; }
    public required Action<AppConfig> SetConfig { get; init; }
    public required Action<AppConfig> SaveConfig { get; init; }
    public required Func<CancellationToken, Task> AcquireOpLockAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Func<CancellationToken, Task> OnBeforeReloadAsync { get; init; }
    public required Func<AppConfig, AppConfig, IReadOnlyList<ServerNode>, CancellationToken, Task> OnReloadCommittedAsync { get; init; }
    public required Func<Task> OnRollbackReloadAsync { get; init; }
    public required Func<string?> GetLastError { get; init; }
    public required Action<string?> SetLastError { get; init; }
    public required Func<AppStateSnapshot> GetSnapshot { get; init; }
    public required Func<AppStateSnapshot> EmitState { get; init; }
    public Action? NotifyStateChanged { get; init; }
    public Action? OnScheduleChanged { get; init; }
    public Action<Action>? RunInStateLock { get; init; }
}

/// <summary>
/// Manages the multi-profile subscription catalog, legacy DPAPI migration,
/// parallel refresh and validation, atomic commit with rollback, and background auto-update loop.
/// </summary>
internal sealed class SubscriptionCoordinator : IDisposable
{
    public const int DefaultAutoUpdateIntervalHours = 12;
    public const int MinAutoUpdateIntervalHours = 1;
    public const int MaxAutoUpdateIntervalHours = 168;
    private static readonly TimeSpan AutoUpdateCheckInterval = TimeSpan.FromMinutes(15);

    private readonly string _baseDataDir;
    private readonly SubscriptionCatalog _catalog;
    private readonly SubscriptionService _subscriptionService;
    private readonly HwidPrivacyStore _hwidStore;
    private readonly SubscriptionCoordinatorHost _host;
    // A caller-supplied seed is an unmanaged test/preview catalog.
    private readonly bool _hasSeed;
    private readonly SemaphoreSlim _profileLock = new(1, 1);
    private readonly object _autoSubUpdateLoopLock = new();

    private volatile SubscriptionCheck? _lastCheck;
    internal SubscriptionCheck? LastCheck => _lastCheck;
    private volatile CatalogEntry[] _profiles = [];
    private volatile List<ServerNode> _nodes = [];
    private volatile List<CountrySummary> _countries = [];
    private CancellationTokenSource? _autoSubUpdateCts;
    private Task? _autoSubUpdateTask;
    private volatile bool _disposed;

    public SubscriptionCoordinator(
        string baseDataDir,
        string? seedSubscriptionFile,
        SubscriptionCoordinatorHost host)
    {
        _baseDataDir = baseDataDir;
        _subscriptionService = new SubscriptionService(baseDataDir, seedSubscriptionFile);
        _catalog = new SubscriptionCatalog(baseDataDir);
        _hwidStore = new HwidPrivacyStore(baseDataDir);
        _hasSeed = !string.IsNullOrWhiteSpace(seedSubscriptionFile);
        _host = host;
    }

    public CatalogEntry[] Profiles => _profiles;
    public List<ServerNode> Nodes => _nodes;
    public List<CountrySummary> Countries => _countries;
    public TimeSpan? AutoUpdateCheckIntervalOverride { get; set; }
    public bool HasEnabledProfilesWithUrl => _profiles.Any(e => e.Profile.Enabled && e.Source?.Url.Length > 0);
    public bool HasEnabledProfilesWithNodes => _profiles.Any(e => e.Profile.Enabled && e.Nodes.Count > 0);
    public bool HasScheduledProfiles => _profiles.Any(e => e.Scheduled);

    internal TimeSpan EffectiveAutoUpdateCheckInterval =>
        AutoUpdateCheckIntervalOverride is { } ov && ov > TimeSpan.Zero
            ? ov
            : AutoUpdateCheckInterval;

    public TimeSpan? ComputeNextAutoUpdateDelay(DateTimeOffset now, bool first)
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() ||
            (_host.IsSelfTestMode() && AutoUpdateCheckIntervalOverride == null) ||
            !_host.GetConfig().AutoUpdateSubscriptionEnabled)
        {
            return null;
        }

        CatalogEntry[] scheduled = [.. _profiles.Where(e => e.Scheduled)];
        if (scheduled.Length == 0)
        {
            return null;
        }

        TimeSpan checkInterval = EffectiveAutoUpdateCheckInterval;
        TimeSpan minDelay = TimeSpan.MaxValue;
        foreach (CatalogEntry entry in scheduled)
        {
            TimeSpan delay = BackgroundChecks.SubscriptionDelay(
                now,
                entry.Profile.Meta.UpdatedAt,
                TimeSpan.FromHours(entry.Profile.IntervalHours),
                checkInterval,
                first);
            if (delay < minDelay)
            {
                minDelay = delay;
            }
        }

        return minDelay == TimeSpan.MaxValue ? null : minDelay;
    }

    public async Task<bool> RunScheduledAutoUpdateIfDueAsync(CancellationToken ct)
    {
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() || !_profiles.Any(e => e.IsDue(DateTimeOffset.UtcNow)))
        {
            return false;
        }

        return await ManageSubscriptionCoreAsync(new("scheduled"), emitFullSnapshot: false, ct).ConfigureAwait(false);
    }

    public async Task RefreshFromTrayAsync(CancellationToken ct = default)
    {
        await ManageSubscriptionCoreAsync(new("refresh"), emitFullSnapshot: false, ct).ConfigureAwait(false);
    }

    public void LoadCatalog(ConfigStore configStore)
    {
        AppConfig config = _host.GetConfig();
        if (config.Profiles is not null)
        {
            _profiles = [.. config.Profiles.Select(_catalog.Load)];
            if (_profiles.Any(p => p.Profile.HwidMode == SubscriptionHwidModes.Pseudonym))
                _hwidStore.EnsureBackup();
        }
        else
        {
            var legacy = _subscriptionService.LoadCached(config.CachedMeta, config.SubscriptionUrl);
            if (_host.IsPreviewMode() || _hasSeed || (config.SubscriptionUrl.Length == 0 && legacy.Nodes.Count == 0))
            {
                _nodes = legacy.Nodes;
                _countries = NodeCatalog.BuildCountries(_nodes);
                config.CachedMeta = legacy.Meta;
                return;
            }

            var profile = new SubscriptionProfile
            {
                AutoUpdate = config.AutoUpdateSubscriptionEnabled,
                IntervalHours = config.AutoUpdateSubscriptionIntervalHours,
                HwidMode = config.HideDeviceHwid ? SubscriptionHwidModes.Private : SubscriptionHwidModes.Legacy
            };
            var body = File.Exists(_subscriptionService.CachePath)
                ? File.ReadAllText(_subscriptionService.CachePath, Encoding.UTF8) : "";
            var entry = _catalog.Stage(SubscriptionCatalog.Create(profile, new(config.SubscriptionUrl, body),
                legacy.Nodes, legacy.Meta));
            if (_catalog.Load(entry.Profile).Source == null)
                throw new InvalidDataException(AppLocalization.T("sub.migrationCheckFailed"));

            SubscriptionCatalog.BindReferences(config, name => SubscriptionCatalog.Key(profile.Id, name));
            _profiles = [entry];
            BindCatalog(config, _profiles);
            configStore.Save(config);
            // Do not remove the old files until the new revision can be decrypted
            // and its manifest has committed. No seed files are ever removed.
            foreach (var path in new[] { configStore.SubscriptionDataPath, _subscriptionService.CachePath })
            {
                try { File.Delete(path); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }

        BindCatalog(config, _profiles);
        _nodes = ActiveNodes(_profiles);
        UserChains.Expand(_nodes, config.UserChains);
        _countries = NodeCatalog.BuildCountries(_nodes);
    }

    public void RebuildCountries() => _countries = NodeCatalog.BuildCountries(_nodes);

    public void RebuildCountries(IReadOnlyList<ServerNode> catalog) =>
        _countries = NodeCatalog.BuildCountries(catalog);

    public string NodeLabel(string? id, Func<string?, string> humanizeTargetName)
    {
        var node = _nodes.FirstOrDefault(n => n.Name == id);
        if (node == null) return id?.StartsWith("cvpn-", StringComparison.Ordinal) == true
            ? AppLocalization.T("sub.serverUnavailable") : humanizeTargetName(id);
        var profile = _profiles.FirstOrDefault(p => p.Profile.Id == node.ProviderId);
        return _profiles.Length > 1 && profile != null ? $"{node.DisplayName} · {ProviderTitles()[profile.Profile.Id]}" : node.DisplayName;
    }

    public Dictionary<string, string> ProviderTitles()
    {
        Dictionary<string, string> result = [];
        HashSet<string> used = new(StringComparer.OrdinalIgnoreCase);
        foreach (var e in _profiles)
        {
            string title = e.Profile.Title.Trim();
            string candidate = title;
            int suffix = 1;
            while (!used.Add(candidate)) candidate = $"{title} · {++suffix}";
            result[e.Profile.Id] = candidate;
        }
        return result;
    }

    public List<ServerNodeDto> CatalogServers(Dictionary<string, string> providers)
    {
        Dictionary<string, NodeCompatibilityOverride>? overrides = _host.GetConfig().NodeCompatibilityOverrides;
        IEnumerable<ServerNode> ordered = _nodes;
        if (_host.GetConfig().UserChains.Count > 0)
            ordered = _nodes.Where(n => n.Chain != null).Concat(_nodes.Where(n => n.Chain == null));
        var servers = ordered.Select(n =>
        {
            NodeCompatibilityOverride? ov = null;
            overrides?.TryGetValue(n.Name, out ov);
            var dto = ServerNodeDto.FromNode(n, ov);
            if (n.Chain != null) dto.Section = AppLocalization.T("chain.section");
            return dto;
        }).ToList();
        if (providers.Count > 1)
            foreach (var server in servers) server.ProviderTitle = providers.GetValueOrDefault(server.ProviderId);
        return servers;
    }

    public List<SubscriptionView> BuildSubscriptionViews(Dictionary<string, string> providers) =>
        [.. _profiles.Select(e => e.View with { Title = providers[e.Profile.Id] })];

    public SubscriptionMeta CurrentSubscription(string? activeMainNode, Dictionary<string, string> providers)
    {
        AppConfig config = _host.GetConfig();
        if (_profiles.Length == 0) return config.CachedMeta ?? new SubscriptionMeta { NodeCount = _nodes.Count };
        var id = _nodes.FirstOrDefault(n => n.Name == activeMainNode)?.ProviderId;
        var entry = _profiles.FirstOrDefault(e => e.Profile.Id == id && e.Profile.Enabled)
            ?? _profiles.FirstOrDefault(e => e.Profile.Enabled && e.Source != null) ?? _profiles[0];
        if (entry.StorageStatus != null && entry.Source == null) return entry.Profile.Meta;
        if (!entry.Profile.Enabled || entry.Source == null)
            return new SubscriptionMeta { Title = entry.Source == null ? AppLocalization.T("sub.linkRequired") : AppLocalization.T("sub.disabledTitle") };
        return entry.Profile.Meta with { Title = providers[entry.Profile.Id] };
    }

    // Older commands may pass a display label. Resolve only unambiguous
    // labels. A stale key must never attach to a different provider.
    public string? ResolveServerKey(string? value)
    {
        if (string.IsNullOrEmpty(value) || value is "DIRECT" or "REJECT" ||
            value.StartsWith("cvpn-", StringComparison.Ordinal)) return value;
        var matches = _nodes.Where(n => n.DisplayName == value).Take(2).ToList();
        return matches.Count switch
        {
            0 => value,
            1 => matches[0].Name,
            _ => throw new InvalidOperationException(AppLocalization.T("sub.specifyForServer"))
        };
    }

    public async Task EnsureNodesLoadedForStartAsync(CancellationToken ct)
    {
        if (_nodes.Count > 0)
        {
            return;
        }

        if (_profiles.Any(e => e.Profile.Enabled && e.StorageStatus == "locked"))
        {
            var reopened = await ReopenLocalAsync(_profiles, null, ct).ConfigureAwait(false);
            if (reopened.Any(e => e.Profile.Enabled && e.Nodes.Count > 0))
            {
                await CommitCatalogAsync(reopened, true, ct).ConfigureAwait(false);
                return;
            }
        }

        if (HasEnabledProfilesWithUrl)
        {
            var (fresh, reload) = await RefreshEntriesAsync(_profiles, null, false, hwidConsent: null, ct).ConfigureAwait(false);
            await CommitCatalogAsync(fresh, reload, ct).ConfigureAwait(false);
            if (_nodes.Count == 0) throw new InvalidOperationException(AppLocalization.T("sub.loadFailed"));
        }

        if (_nodes.Count == 0)
        {
            throw new InvalidOperationException(AppLocalization.T("sub.emptyListHint"));
        }
    }

    public async Task<T> ExecuteWithProfileLockAsync<T>(Func<Task<T>> action, CancellationToken ct)
    {
        await _profileLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            return await action().ConfigureAwait(false);
        }
        finally
        {
            _profileLock.Release();
        }
    }

    // Call while holding _opLock. A reload is skipped for quota, title and
    // schedule-only changes. Failed changes leave the last good catalog intact.
    public async Task CommitCatalogAsync(CatalogEntry[] candidates, bool reload, CancellationToken ct,
        AppConfig? restored = null)
    {
        var before = _profiles;
        var oldConfig = _host.GetConfig();
        var oldNodes = _nodes;
        var proposed = restored ?? CopyConfig(oldConfig);
        proposed.GuardEnabled = oldConfig.GuardEnabled;
        proposed.SmartLists = oldConfig.SmartLists;
        var next = candidates.ToArray();
        var nodes = ActiveNodes(next);
        UserChains.Expand(nodes, proposed.UserChains);
        if (_host.IsCoreRunning() && nodes.Count == 0)
            throw new InvalidOperationException(AppLocalization.T("sub.cannotDisableLastRunning"));
        bool applied = false;
        List<CatalogEntry> staged = [];
        try
        {
            for (int i = 0; i < next.Length; i++)
            {
                var candidate = next[i];
                if (candidate.Source?.PendingBody != null &&
                    !before.Any(old => old.Profile.Id == candidate.Profile.Id && old.Source == candidate.Source))
                {
                    next[i] = _catalog.Stage(candidate);
                    staged.Add(next[i]);
                }
            }
            // An explicit replacement or removal supersedes any offer for that slot.
            proposed.RecoveryCandidates?.RemoveAll(p => next.Any(e =>
                e.Profile.Revision == p.Revision || e.Profile.Id == p.Id && e.Profile.Revision != null) ||
                before.Any(e => e.Profile.Id == p.Id) && next.All(e => e.Profile.Id != p.Id));
            if (proposed.RecoveryCandidates is { Count: 0 }) proposed.RecoveryCandidates = null;
            BindCatalog(proposed, next);
            if (before.Length == 0 && oldNodes.Count == 0 && nodes.Count > 0 && restored is null &&
                string.Equals(proposed.MainSelectionMode, "CountryAuto", StringComparison.OrdinalIgnoreCase) &&
                string.IsNullOrWhiteSpace(proposed.MainPinnedServer))
            {
                var availableCountries = NodeCatalog.BuildCountries(nodes);
                if (availableCountries.Count > 0 &&
                    !availableCountries.Any(c => string.Equals(c.CountryCode, proposed.MainCountryCode, StringComparison.OrdinalIgnoreCase)))
                {
                    proposed.MainCountryCode = availableCountries[0].CountryCode;
                }
            }
            if (reload)
            {
                await _host.OnBeforeReloadAsync(ct).ConfigureAwait(false);
                var pings = oldNodes.ToDictionary(n => n.Name, n => n.PingMs, StringComparer.Ordinal);
                foreach (var n in nodes) n.PingMs ??= pings.GetValueOrDefault(n.Name);
                if (!nodes.Any(n => n.Name == proposed.GeminiCalibrationActiveNode)) proposed.GeminiCalibrationActiveNode = null;
            }

            ct.ThrowIfCancellationRequested();
            Action applyState = () =>
            {
                _host.SetConfig(proposed);
                _profiles = next;
                if (reload)
                {
                    _nodes = nodes;
                    _countries = NodeCatalog.BuildCountries(nodes);
                }
            };
            if (_host.RunInStateLock is { } runLocked)
            {
                runLocked(applyState);
            }
            else
            {
                applyState();
            }

            if (reload)
            {
                applied = true;
                await _host.OnReloadCommittedAsync(oldConfig, proposed, nodes, ct).ConfigureAwait(false);
            }
            _host.SaveConfig(proposed);
            _host.SetLastError(null);
        }
        catch (Exception failure)
        {
            Action rollbackState = () =>
            {
                _profiles = before;
                _host.SetConfig(oldConfig);
                _nodes = oldNodes;
                _countries = NodeCatalog.BuildCountries(oldNodes);
            };
            if (_host.RunInStateLock is { } runLocked)
            {
                runLocked(rollbackState);
            }
            else
            {
                rollbackState();
            }
            _catalog.Retire(staged, before);
            if (applied)
            {
                await _host.OnRollbackReloadAsync().ConfigureAwait(false);
            }
            if (failure is ConfigConflictException or SettingsRollbackException or OperationCanceledException) throw;
            throw new InvalidOperationException(_host.GetLastError() ?? AppLocalization.T("sub.applyFailedKeptPrevious"), failure);
        }
        _catalog.Retire(before, next);
    }

    internal async Task<AppStateSnapshot> ChangeChainAsync(string? removeId, string firstId, string exitId, CancellationToken ct)
    {
        await _profileLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
            try
            {
                var draft = CopyConfig(_host.GetConfig());
                if (removeId != null)
                {
                    if (draft.UserChains.RemoveAll(c => c.Id == removeId) == 0)
                        throw new InvalidOperationException(AppLocalization.T("chain.invalid"));
                    draft.FavoriteServers.Remove(removeId);
                    draft.NodeCompatibilityOverrides?.Remove(removeId);
                }
                else
                {
                    var first = _nodes.Find(n => n.Name == firstId);
                    var exit = _nodes.Find(n => n.Name == exitId);
                    if (first == null || exit == null || draft.UserChains.Count >= 128 ||
                        draft.UserChains.Any(c => c.FirstId == firstId && c.ExitId == exitId) ||
                        !UserChains.Compatible(first, exit))
                        throw new InvalidOperationException(AppLocalization.T("chain.invalid"));
                    draft.UserChains.Add(new($"cvpn-{exit.ProviderId}-chain-{Guid.NewGuid():N}", firstId, exitId));
                }
                await CommitCatalogAsync(_profiles, true, ct, draft).ConfigureAwait(false);
                return _host.EmitState();
            }
            finally { _host.ReleaseOpLock(); }
        }
        finally { _profileLock.Release(); }
    }

    // Retain the validated response only for the lifetime of the review. Confirmation
    // must not fetch a different response or overwrite an intervening catalog change.
    internal Task<ReviewedImport> ReviewAsync(SubscriptionChange change, CancellationToken ct) =>
        ExecuteWithProfileLockAsync(async () =>
        {
            var before = _profiles;
            var entries = await ChangeEntriesAsync(before, new("add", Source: change.Source,
                Title: change.Title, HwidConsent: change.HwidConsent, PartialMode: change.PartialMode, RenewHwid: change.RenewHwid), ct)
                .ConfigureAwait(false);
            return new ReviewedImport(before, entries);
        }, ct);

    internal Task<AppStateSnapshot> AcceptAsync(ReviewedImport review, CancellationToken ct) =>
        ExecuteWithProfileLockAsync(async () =>
        {
            await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
            try
            {
                if (!ReferenceEquals(review.Before, _profiles) || review.Expired)
                    throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
                await CommitCatalogAsync(review.Entries, true, ct).ConfigureAwait(false);
                if (!_host.IsPreviewMode()) StartAutoUpdateLoop();
            }
            finally { _host.ReleaseOpLock(); }
            return _host.EmitState();
        }, ct);

    public async Task<AppStateSnapshot> ManageSubscriptionAsync(SubscriptionChange change,
        CancellationToken ct = default)
    {
        bool changed = await ManageSubscriptionCoreAsync(change, emitFullSnapshot: true, ct).ConfigureAwait(false);
        return changed ? _host.EmitState() : _host.GetSnapshot();
    }

    private async Task<bool> ManageSubscriptionCoreAsync(
        SubscriptionChange change,
        bool emitFullSnapshot,
        CancellationToken ct)
    {
        bool automatic = change.Action == "scheduled";
        await _profileLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = _profiles;
            if (change.Action is "recoverLocal" or "dismissRecovery")
            {
                await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
                try
                {
                    if (!ReferenceEquals(current, _profiles))
                        throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
                    var draft = CopyConfig(_host.GetConfig());
                    if (draft.RecoveryCandidates is not { Count: > 0 } hints)
                        throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
                    var restored = change.Action == "recoverLocal"
                        ? await Task.Run(() => RestoreDisabled(current, hints, ct), ct).ConfigureAwait(false)
                        : current;
                    // Committing recovered slots removes just their hints. A busy
                    // or damaged file can be retried without losing the other slots.
                    if (change.Action == "dismissRecovery") draft.RecoveryCandidates = null;
                    await CommitCatalogAsync(restored, false, ct, draft).ConfigureAwait(false);
                    return true;
                }
                finally { _host.ReleaseOpLock(); }
            }
            if (change.Action == "link")
            {
                var slot = current.SingleOrDefault(e => e.Profile.Id == change.Id && e.Source == null && e.Profile.Revision == null);
                var target = current.SingleOrDefault(e => e.Profile.Id == change.MatchId && e.Source != null);
                if (slot == null || target == null) throw new InvalidOperationException(AppLocalization.T("sub.selectAvailable"));
                await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
                try
                {
                    var config = CopyConfig(_host.GetConfig());
                    var prefix = "cvpn-" + slot.Profile.Id + "-";
                    SubscriptionCatalog.BindReferences(config, key => key.StartsWith(prefix, StringComparison.Ordinal)
                        ? "cvpn-" + target.Profile.Id + "-" + key[prefix.Length..] : key);
                    await CommitCatalogAsync([.. current.Where(e => e != slot)], true, ct, config).ConfigureAwait(false);
                    if (!emitFullSnapshot)
                    {
                        (_host.NotifyStateChanged ?? (() => _host.EmitState()))();
                    }
                    return true;
                }
                finally { _host.ReleaseOpLock(); }
            }
            CatalogEntry[] candidates;
            bool reload;
            if (change.Action == "retryLocal")
            {
                candidates = await ReopenLocalAsync(current, change.Id, ct).ConfigureAwait(false);
                reload = candidates.Where((p, i) => p.Profile.Enabled && p.Source != current[i].Source).Any();
            }
            else if (change.Action is "refresh" or "scheduled")
            {
                (candidates, reload) = await RefreshEntriesAsync(current, change.Id, automatic, change.HwidConsent, ct, change.RenewHwid).ConfigureAwait(false);
                if (ReferenceEquals(candidates, current)) return false;
            }
            else
            {
                candidates = await ChangeEntriesAsync(current, change, ct).ConfigureAwait(false);
                reload = change.Action != "edit" ||
                    !current.Select(e => e.Profile.Enabled).SequenceEqual(candidates.Select(e => e.Profile.Enabled)) ||
                    !current.Select(e => e.Profile.ApprovedRoutingFingerprint)
                        .SequenceEqual(candidates.Select(e => e.Profile.ApprovedRoutingFingerprint), StringComparer.Ordinal);
            }

            await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
            try
            {
                if (!ReferenceEquals(current, _profiles))
                    throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
                await CommitCatalogAsync(candidates, reload, ct).ConfigureAwait(false);
                if (!automatic && !_host.IsPreviewMode() && change.Action != "refresh") StartAutoUpdateLoop();
                if (!emitFullSnapshot)
                {
                    (_host.NotifyStateChanged ?? (() => _host.EmitState()))();
                }
                return true;
            }
            finally { _host.ReleaseOpLock(); }
        }
        finally { _profileLock.Release(); }
    }

    public Task<AppStateSnapshot> RefreshSubscriptionAsync(string? overrideUrl = null, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(overrideUrl))
            return ManageSubscriptionAsync(new("refresh"), ct);
        var first = _profiles.FirstOrDefault();
        return ManageSubscriptionAsync(new(first is null ? "add" : "replace", first?.Profile.Id, overrideUrl), ct);
    }

    public Task<AppStateSnapshot> SetSubscriptionUrlAsync(string url, CancellationToken ct = default) =>
        RefreshSubscriptionAsync(url, ct);

    public Task<AppStateSnapshot> SetAutoUpdateSubscriptionAsync(bool enabled, int? intervalHours = null,
        CancellationToken ct = default)
    {
        var first = _profiles.FirstOrDefault(e => e.Source?.Url.Length > 0) ??
            throw new InvalidOperationException(AppLocalization.T("sub.addFirst"));
        return ManageSubscriptionAsync(new("edit", first.Profile.Id, AutoUpdate: enabled, IntervalHours: intervalHours), ct);
    }

    public void StartAutoUpdateLoop()
    {
        if (_host.OnScheduleChanged is { } onScheduleChanged)
        {
            StopAutoUpdateLoop();
            onScheduleChanged();
            return;
        }

        StopAutoUpdateLoop();
        if (_disposed || _host.IsDisposed() || _host.IsPreviewMode() ||
            (_host.IsSelfTestMode() && AutoUpdateCheckIntervalOverride == null) ||
            !_host.GetConfig().AutoUpdateSubscriptionEnabled)
        {
            return;
        }

        CancellationTokenSource cts = new();
        CancellationToken token = cts.Token;
        TimeSpan checkInterval = AutoUpdateCheckIntervalOverride is { } ov && ov > TimeSpan.Zero
            ? ov
            : AutoUpdateCheckInterval;

        lock (_autoSubUpdateLoopLock)
        {
            if (_disposed || _host.IsDisposed())
            {
                cts.Dispose();
                return;
            }

            _autoSubUpdateCts = cts;
            _autoSubUpdateTask = Task.Run(async () =>
            {
                bool first = true;
                try
                {
                    while (!token.IsCancellationRequested)
                    {
                        var now = DateTimeOffset.UtcNow;
                        var delay = _profiles.Where(e => e.Scheduled)
                            .Select(e => BackgroundChecks.SubscriptionDelay(now, e.Profile.Meta.UpdatedAt,
                                TimeSpan.FromHours(e.Profile.IntervalHours), checkInterval, first))
                            .DefaultIfEmpty(checkInterval).Min();
                        first = false;
                        await Task.Delay(delay < TimeSpan.FromMilliseconds(1) ? TimeSpan.FromMilliseconds(1) : delay, token)
                            .ConfigureAwait(false);
                        if (_disposed || _host.IsDisposed() || !_host.GetConfig().AutoUpdateSubscriptionEnabled)
                        {
                            break;
                        }

                        try
                        {
                            await RunAutoUpdateTickAsync(token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (token.IsCancellationRequested)
                        {
                            break;
                        }
                        catch
                        {
                            // Background subscription auto-update must stay silent on transient network errors.
                        }
                    }
                }
                catch (OperationCanceledException)
                {
                    // Expected on stop or disable.
                }
            }, token);
        }
    }

    public void StopAutoUpdateLoop()
    {
        CancellationTokenSource? cts;
        Task? task;
        lock (_autoSubUpdateLoopLock)
        {
            cts = _autoSubUpdateCts;
            task = _autoSubUpdateTask;
            _autoSubUpdateCts = null;
            _autoSubUpdateTask = null;
        }

        if (cts is null)
        {
            return;
        }

        BackgroundChecks.StopLoop(cts, task);
    }

    public static int NormalizeAutoUpdateIntervalHours(int hours)
    {
        if (hours < MinAutoUpdateIntervalHours)
        {
            return DefaultAutoUpdateIntervalHours;
        }

        return Math.Min(hours, MaxAutoUpdateIntervalHours);
    }

    public static AppConfig CopyConfig(AppConfig original)
    {
        var copy = JsonSerializer.Deserialize<AppConfig>(JsonSerializer.SerializeToUtf8Bytes(original))
            ?? throw new InvalidDataException(AppLocalization.T("sub.readParamsFailed"));
        copy.Generation = original.Generation;
        copy.MainRecovery = original.MainRecovery.Copy();
        copy.RunningZapret = original.RunningZapret;
        for (int i = 0; i < copy.Tunnels.Count; ++i)
            copy.Tunnels[i].Recovery = original.Tunnels[i].Recovery.Copy();
        return copy;
    }

    public static string CleanAlias(string name)
    {
        if (name.Length > 80 || name.Any(char.IsControl) || name.Contains("://", StringComparison.Ordinal))
            throw new InvalidDataException(AppLocalization.T("sub.invalidTitle"));
        return name.Trim();
    }

    public static string ProfileError(Exception ex) => ex switch
    {
        SubscriptionAccessException denied => denied.Message,
        SubscriptionSizeLimitException sizeEx => sizeEx.Message,
        SubscriptionRedirectException redirEx => redirEx.Message,
        InvalidDataException dataEx when !string.IsNullOrWhiteSpace(dataEx.Message) &&
            dataEx.Message == AppLocalization.F("sub.allNodesIncompatible", ExtractIncompatibleCountHint(dataEx.Message)) => dataEx.Message,
        InvalidDataException => AppLocalization.T("sub.noValidServers"),
        OperationCanceledException => AppLocalization.T("sub.timeout"),
        _ when ex.InnerException is HttpRequestException { StatusCode: { } status } => AppLocalization.F("sub.httpError", (int)status),
        _ => AppLocalization.T("sub.fetchOrVerifyFailed")
    };

    private static int ExtractIncompatibleCountHint(string message)
    {
        foreach (string token in message.Split(' ', StringSplitOptions.RemoveEmptyEntries))
        {
            string digits = new(token.Where(char.IsAsciiDigit).ToArray());
            if (digits.Length > 0 && int.TryParse(digits, out int n) && n > 0) return n;
        }
        return 0;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        StopAutoUpdateLoop();
        _profileLock.Dispose();
    }

    private async Task RunAutoUpdateTickAsync(CancellationToken ct)
    {
        if (!_disposed && !_host.IsDisposed() && !_host.IsPreviewMode() && _profiles.Any(e => e.IsDue(DateTimeOffset.UtcNow)))
            await ManageSubscriptionAsync(new("scheduled"), ct).ConfigureAwait(false);
    }

    private static List<ServerNode> ActiveNodes(CatalogEntry[] entries) =>
        [.. entries.Where(e => e.Profile.Enabled).SelectMany(e => e.Nodes)];

    private static void BindCatalog(AppConfig cfg, CatalogEntry[] entries)
    {
        cfg.Profiles = [.. entries.Select(e => e.Profile)];
        var enabled = entries.Where(e => e.Profile.Enabled && e.Source != null).ToList();
        var primary = enabled.FirstOrDefault(e => e.Source!.Url.Length > 0) ?? enabled.FirstOrDefault();
        cfg.SubscriptionUrl = primary?.Source?.Url ?? "";
        cfg.SubscriptionHosts = [.. enabled.Select(e => e.Source!.Url)
            .Where(s => Uri.TryCreate(s, UriKind.Absolute, out _)).Select(s => new Uri(s).IdnHost)
            .Distinct(StringComparer.OrdinalIgnoreCase)];
        cfg.CachedMeta = primary?.Profile.Meta;
        cfg.AutoUpdateSubscriptionEnabled = entries.Any(e => e.Scheduled);
        cfg.AutoUpdateSubscriptionIntervalHours = primary?.Profile.IntervalHours ?? DefaultAutoUpdateIntervalHours;
    }

    private IReadOnlyDictionary<string, string>? ResolveIdentityHeaders(
        AppConfig config,
        SubscriptionProfile profile,
        string url,
        bool? hwidConsent,
        bool renewHwid,
        out string effectiveHwidMode,
        out string? effectiveHwidOrigin,
        out string? binding)
    {
        binding = null;
        string normalizedMode = SubscriptionHwidModes.Normalize(profile.HwidMode);
        string? origin = HwidPrivacyStore.NormalizeOrigin(url);

        if (config.HideDeviceHwid)
        {
            binding = profile.HwidBinding;
            effectiveHwidMode = normalizedMode;
            effectiveHwidOrigin = normalizedMode == SubscriptionHwidModes.Pseudonym ? profile.HwidOrigin : null;
            return null;
        }

        bool approved = normalizedMode == SubscriptionHwidModes.Pseudonym &&
            string.Equals(profile.HwidOrigin, origin, StringComparison.OrdinalIgnoreCase);
        if (origin != null && (hwidConsent == true || approved))
        {
            effectiveHwidMode = SubscriptionHwidModes.Pseudonym;
            effectiveHwidOrigin = origin;
            bool previousApproval = approved || _profiles.Any(p => p.Profile.HwidMode == SubscriptionHwidModes.Pseudonym);
            return _hwidStore.BuildPseudonymHeaders(origin, profile, previousApproval,
                renewHwid && hwidConsent == true, out binding);
        }

        if (normalizedMode == SubscriptionHwidModes.Legacy)
        {
            effectiveHwidMode = SubscriptionHwidModes.Legacy;
            effectiveHwidOrigin = null;
            return SubscriptionService.GetLegacyDeviceIdentityHeaders();
        }

        effectiveHwidMode = normalizedMode == SubscriptionHwidModes.Denied
            ? SubscriptionHwidModes.Denied
            : SubscriptionHwidModes.Private;
        effectiveHwidOrigin = null;
        return null;
    }

    private async Task<CatalogEntry> FetchProfileAsync(
        SubscriptionProfile profile, string source, bool changing, bool? hwidConsent, CancellationToken ct,
        bool includePartial, bool interactiveConfirmPartial, bool renewHwid)
    {
        SubscriptionRequestTrace trace = new();
        var result = SubscriptionCheckResult.Failed;
        SubscriptionIssue? issue = null;
        bool requested = hwidConsent == true && !renewHwid;
        try
        {
            var entry = await ReadProfileAsync(profile, source, changing, hwidConsent, ct, trace,
                includePartial, interactiveConfirmPartial, renewHwid).ConfigureAwait(false);
            await ValidateProfileAsync(entry, ct).ConfigureAwait(false);
            result = SubscriptionCheckResult.Validated;
            return entry;
        }
        catch (SubscriptionAccessException ex)
        {
            issue = ex.Issue;
            requested |= ex.Issue is SubscriptionIssue.HWID_CONSENT_REQUIRED or SubscriptionIssue.HWID_REJECTED
                or SubscriptionIssue.HWID_REDIRECT;
            if (issue == SubscriptionIssue.HWID_CONSENT_REQUIRED)
            {
                if (_host.GetConfig().HideDeviceHwid) issue = SubscriptionIssue.HWID_BLOCKED;
                else if (profile.HwidMode == SubscriptionHwidModes.Denied) issue = SubscriptionIssue.HWID_DECLINED;
            }
            throw;
        }
        catch (SubscriptionPartialConfirmRequiredException) { result = SubscriptionCheckResult.Review; throw; }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            result = SubscriptionCheckResult.Cancelled;
            throw;
        }
        catch (Exception ex) when (SubscriptionAccess.FinalFailure(
            ex is InvalidOperationException ? ex.InnerException : ex) is { } failure)
        {
            issue = failure;
            if (failure == SubscriptionIssue.SUBSCRIPTION_TIMEOUT) result = SubscriptionCheckResult.Timeout;
            throw new SubscriptionAccessException(failure);
        }
        finally
        {
            _lastCheck = new SubscriptionCheck(result, issue, trace.StatusCode, requested, trace.IdentitySent, trace.CrossOrigin);
        }
    }

    private async Task<CatalogEntry> ReadProfileAsync(
        SubscriptionProfile profile,
        string source,
        bool changing,
        bool? hwidConsent,
        CancellationToken ct,
        SubscriptionRequestTrace trace,
        bool includePartial,
        bool interactiveConfirmPartial,
        bool renewHwid)
    {
        var input = SubscriptionCatalog.Inspect(source);
        if (input.Local)
        {
            NormalizedSubscription parsed = SubscriptionPipeline.Default.Parse(input.Source, includePartial: includePartial);
            SubscriptionImportReport safeReport = parsed.ToSafeReport();
            if (interactiveConfirmPartial && parsed.EffectivePartialCandidates.Count > 0 && !includePartial)
            {
                throw new SubscriptionPartialConfirmRequiredException(
                    AppLocalization.T("sub.partialConfirmRequired"),
                    safeReport);
            }

            if (parsed.Nodes.Count == 0)
            {
                if (safeReport.IncompatibleNodes > 0)
                {
                    throw new InvalidDataException(AppLocalization.F("sub.allNodesIncompatible", safeReport.IncompatibleNodes));
                }
                throw new InvalidDataException();
            }

            var meta = new SubscriptionMeta
            {
                Title = !string.IsNullOrWhiteSpace(parsed.DocumentMeta.Title)
                    ? parsed.DocumentMeta.Title
                    : AppLocalization.T("sub.localServerTitle"),
                UpdatedAt = DateTimeOffset.UtcNow,
                ImportReport = safeReport
            };
            SubscriptionProfile localProfile = profile with
            {
                HwidMode = SubscriptionHwidModes.Private,
                HwidOrigin = null,
                HwidBinding = null,
                AllowPartialNodes = includePartial && safeReport.PartialNodes > 0
            };
            return SubscriptionCatalog.Create(
                localProfile,
                new SourcePayload("", input.Source, parsed.DocumentMeta.InlineRoutingHeader),
                parsed.Nodes,
                meta);
        }

        AppConfig config = _host.GetConfig();
        if (hwidConsent == true && config.HideDeviceHwid)
        {
            throw new SubscriptionAccessException(SubscriptionIssue.HWID_BLOCKED);
        }

        IReadOnlyDictionary<string, string>? identityHeaders = ResolveIdentityHeaders(
            config,
            profile,
            input.Source,
            hwidConsent,
            renewHwid,
            out string effectiveHwidMode,
            out string? effectiveHwidOrigin,
            out string? binding);

        var (body, rawRoutingHeader, sub) = await SubscriptionService.DownloadDetailedAsync(
            input.Source,
            _host.GetRunningMixedPort(),
            changing ? null : profile.Meta,
            fetcher: null,
            identityHeaders: identityHeaders,
            regionalDnsPreset: config.RegionalDnsPreset,
            ct: ct,
            includePartial: includePartial, trace: trace).ConfigureAwait(false);

        if (interactiveConfirmPartial && !includePartial && sub.Meta.ImportReport is { PartialNodes: > 0 } remoteReport)
        {
            throw new SubscriptionPartialConfirmRequiredException(
                AppLocalization.T("sub.partialConfirmRequired"),
                remoteReport);
        }

        if (sub.Nodes.Count == 0)
        {
            if (sub.Meta.ImportReport is { IncompatibleNodes: > 0 } errRep)
            {
                throw new InvalidDataException(AppLocalization.F("sub.allNodesIncompatible", errRep.IncompatibleNodes));
            }
            throw new InvalidDataException();
        }
        sub.Meta.HwidConsentNeeded = false;
        SubscriptionProfile effectiveProfile = profile with
        {
            IntervalHours = changing && sub.Meta.SuggestedUpdateIntervalHours is { } suggestedHours
                ? NormalizeAutoUpdateIntervalHours(suggestedHours)
                : profile.IntervalHours,
            HwidMode = effectiveHwidMode,
            HwidOrigin = effectiveHwidOrigin,
            HwidBinding = binding,
            AllowPartialNodes = includePartial && (sub.Meta.ImportReport?.PartialNodes ?? 0) > 0
        };
        return SubscriptionCatalog.Create(
            effectiveProfile,
            new SourcePayload(input.Source, body, rawRoutingHeader),
            sub.Nodes,
            sub.Meta);
    }

    // Validate each response independently, so an invalid proxy cannot poison
    // refresh-all. This uses a no-TUN validation process, never the running core.
    private async Task ValidateProfileAsync(CatalogEntry entry, CancellationToken ct)
    {
        AppConfig config = _host.GetConfig();
        var probe = new AppConfig
        {
            ApiSecret = Guid.NewGuid().ToString("N"),
            ProviderRulesEnabled = config.ProviderRulesEnabled,
            TlsFragmentEnabled = config.TlsFragmentEnabled,
            TlsFragmentPreset = config.TlsFragmentPreset,
            TlsFragmentLength = config.TlsFragmentLength,
            TlsFragmentInterval = config.TlsFragmentInterval,
            EchEnabled = config.EchEnabled,
            EchQueryServerName = config.EchQueryServerName,
            EchConfig = config.EchConfig,
            SmuxEnabled = config.SmuxEnabled,
            SmuxProtocol = config.SmuxProtocol,
            SmuxMaxConnections = config.SmuxMaxConnections,
            SmuxPadding = config.SmuxPadding,
            SmuxOnlyTcp = config.SmuxOnlyTcp,
            NodeCompatibilityOverrides = config.NodeCompatibilityOverrides is { Count: > 0 }
                ? new(config.NodeCompatibilityOverrides, StringComparer.Ordinal)
                : new(StringComparer.Ordinal),
            MainCountryCode = entry.Nodes.FirstOrDefault()?.CountryCode ?? "DE"
        };
        var cfg = MihomoConfigGenerator.Generate(probe, entry.Nodes, enableTun: false);
        string dir = Path.Combine(_baseDataDir, "validate");
        Directory.CreateDirectory(dir);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(_host.GetMihomoExePath(), cfg.Yaml, dir, ct)
            .ConfigureAwait(false);
    }

    private CatalogEntry[] RestoreDisabled(CatalogEntry[] current, List<RecoveryCandidate> hints, CancellationToken ct)
    {
        var result = current.ToList();
        string? failure = null;
        bool anyRestored = false;
        foreach (var hint in hints)
        {
            ct.ThrowIfCancellationRequested();
            int slot = result.FindIndex(p => p.Profile.Id == hint.Id);
            if (slot >= 0 && result[slot].Profile.Revision != null ||
                result.Any(p => p.Profile.Revision == hint.Revision)) continue;
            var recovered = _catalog.Load(new SubscriptionProfile
            {
                Id = hint.Id, Revision = hint.Revision, Enabled = false,
                HwidMode = SubscriptionHwidModes.Private,
                Alias = slot >= 0 ? result[slot].Profile.Alias : ""
            });
            if (recovered.Source == null)
            {
                failure ??= recovered.Profile.Meta.LastError ?? AppLocalization.T("sub.storage.invalid");
                continue;
            }
            if (result.Any(e => e.Source != null && (recovered.Source.Url.Length == 0
                ? e.Source == recovered.Source : e.Source.Url == recovered.Source.Url)))
            {
                failure ??= AppLocalization.T("sub.duplicateUrl");
                continue;
            }
            if (slot >= 0) result[slot] = recovered;
            else result.Add(recovered);
            anyRestored = true;
        }
        if (!anyRestored && failure != null) throw new InvalidDataException(failure);
        return [.. result];
    }

    private Task<CatalogEntry[]> ReopenLocalAsync(CatalogEntry[] current, string? id, CancellationToken ct) =>
        Task.Run(() =>
        {
            var result = current.ToArray();
            bool found = false;
            for (int i = 0; i < current.Length; i++)
            {
                ct.ThrowIfCancellationRequested();
                var entry = current[i];
                if (entry.Profile.Revision == null || entry.Source != null ||
                    (id == null ? !entry.Profile.Enabled : entry.Profile.Id != id)) continue;
                found = true;
                result[i] = _catalog.Load(entry.Profile);
            }
            if (!found) throw new InvalidOperationException(AppLocalization.T("sub.noneToRefresh"));
            return result;
        }, ct);

    private async Task<(CatalogEntry[] Entries, bool Reload)> RefreshEntriesAsync(
        CatalogEntry[] original, string? id, bool dueOnly, bool? hwidConsent, CancellationToken ct,
        bool renewHwid = false)
    {
        var result = original.ToArray();
        var now = DateTimeOffset.UtcNow;
        var selected = Enumerable.Range(0, original.Length).Where(i =>
        {
            var entry = original[i];
            bool retryLocal = !dueOnly && entry.Source == null && entry.Profile.Revision != null;
            return (retryLocal || entry.Source?.Url.Length > 0) && (id == null ? entry.Profile.Enabled : entry.Profile.Id == id)
                && (!dueOnly || entry.IsDue(now));
        }).ToArray();
        if (selected.Length == 0)
        {
            if (dueOnly) return (original, false);
            throw new InvalidOperationException(AppLocalization.T("sub.noneToRefresh"));
        }

        bool interactiveSingle = !dueOnly && id != null;
        if (interactiveSingle && hwidConsent == false)
        {
            int idx = selected[0];
            CatalogEntry old = original[idx];
            result[idx] = old with
            {
                Profile = old.Profile with
                {
                    HwidMode = SubscriptionHwidModes.Denied,
                    HwidOrigin = null,
                    HwidBinding = null,
                    Meta = old.Profile.Meta with
                    {
                        HwidConsentNeeded = false,
                        AccessIssue = nameof(SubscriptionIssue.HWID_DECLINED),
                        DeviceLimitReached = false,
                        LastError = AppLocalization.T("sub.hwidDeclined")
                    }
                }
            };
            return (result, false);
        }

        AppConfig config = _host.GetConfig();
        await Parallel.ForEachAsync(selected, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = 3 },
            async (index, token) =>
            {
                var old = original[index];
                // An unavailable payload has no URL to fetch. A refresh first
                // reopens that exact local revision and never contacts a panel.
                if (old.Source == null)
                {
                    result[index] = _catalog.Load(old.Profile);
                    return;
                }
                try
                {
                    var updated = await FetchProfileAsync(
                        old.Profile,
                        old.Source!.Url,
                        changing: false,
                        hwidConsent: interactiveSingle ? hwidConsent : null,
                        token,
                        includePartial: old.Profile.AllowPartialNodes,
                        interactiveConfirmPartial: false,
                        renewHwid: interactiveSingle && renewHwid).ConfigureAwait(false);
                    result[index] = updated.Source == old.Source ? old with { Profile = updated.Profile } : updated;
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (SubscriptionHwidConsentRequiredException hwidEx)
                {
                    bool alreadyDenied = string.Equals(old.Profile.HwidMode, SubscriptionHwidModes.Denied, StringComparison.OrdinalIgnoreCase);
                    bool renewal = hwidEx.Issue == SubscriptionIssue.HWID_RENEW_REQUIRED;
                    if (interactiveSingle && !config.HideDeviceHwid && !alreadyDenied &&
                        (hwidConsent is null || renewal && !renewHwid))
                    {
                        throw new SubscriptionHwidConsentRequiredException(
                            hwidEx.Message,
                            hwidEx.Origin,
                            old.Profile.Id,
                            hwidEx.PartialMeta, renewal);
                    }

                    var issue = config.HideDeviceHwid ? SubscriptionIssue.HWID_BLOCKED
                        : alreadyDenied ? SubscriptionIssue.HWID_DECLINED : hwidEx.Issue;
                    SubscriptionMeta merged = old.Profile.Meta with
                    {
                        AccessIssue = issue.ToString(),
                        DeviceLimitReached = false,
                        HwidActive = true,
                        HwidConsentNeeded = !config.HideDeviceHwid && !alreadyDenied,
                        DeviceLimit = hwidEx.PartialMeta.DeviceLimit ?? old.Profile.Meta.DeviceLimit,
                        ActiveDevices = hwidEx.PartialMeta.ActiveDevices ?? old.Profile.Meta.ActiveDevices,
                        ProviderWebPageUrl = hwidEx.PartialMeta.ProviderWebPageUrl ?? old.Profile.Meta.ProviderWebPageUrl,
                        SupportUrl = hwidEx.PartialMeta.SupportUrl ?? old.Profile.Meta.SupportUrl,
                        RenewLabel = hwidEx.PartialMeta.RenewLabel ?? old.Profile.Meta.RenewLabel,
                        LastError = SubscriptionAccessException.Describe(issue)
                    };
                    result[index] = old with { Profile = old.Profile with { Meta = merged } };
                }
                catch (SubscriptionDeviceLimitException devEx)
                {
                    SubscriptionMeta merged = old.Profile.Meta with
                    {
                        AccessIssue = devEx.Issue.ToString(),
                        DeviceLimitReached = true,
                        HwidConsentNeeded = false,
                        DeviceLimit = devEx.PartialMeta.DeviceLimit ?? old.Profile.Meta.DeviceLimit,
                        ActiveDevices = devEx.PartialMeta.ActiveDevices ?? old.Profile.Meta.ActiveDevices,
                        ProviderWebPageUrl = devEx.PartialMeta.ProviderWebPageUrl ?? old.Profile.Meta.ProviderWebPageUrl,
                        SupportUrl = devEx.PartialMeta.SupportUrl ?? old.Profile.Meta.SupportUrl,
                        RenewLabel = devEx.PartialMeta.RenewLabel ?? old.Profile.Meta.RenewLabel,
                        LastError = devEx.Message
                    };
                    result[index] = old with { Profile = old.Profile with { Meta = merged } };
                }
                catch (Exception ex)
                {
                    // Never propagate an exception containing a raw URL or YAML.
                    SubscriptionMeta failed = old.Profile.Meta with
                    {
                        AccessIssue = (ex as SubscriptionAccessException)?.Issue.ToString(),
                        HwidConsentNeeded = false,
                        DeviceLimitReached = false,
                        LastError = ProfileError(ex)
                    };
                    result[index] = old with { Profile = old.Profile with { Meta = failed } };
                }
            }).ConfigureAwait(false);
        return (result, selected.Any(i => original[i].Profile.Enabled && result[i].Source != original[i].Source));
    }

    private async Task<CatalogEntry[]> ChangeEntriesAsync(CatalogEntry[] existing, SubscriptionChange change, CancellationToken ct)
    {
        var entry = existing.FirstOrDefault(e => e.Profile.Id == change.Id);
        if (change.Action != "add" && entry == null) throw new InvalidOperationException(AppLocalization.T("sub.notFound"));
        if (change.Action == "remove") return [.. existing.Where(e => e != entry)];

        var profile = entry?.Profile ?? new SubscriptionProfile { HwidMode = SubscriptionHwidModes.Private };
        profile = profile with
        {
            Alias = change.Title == null ? profile.Alias : CleanAlias(change.Title),
            Enabled = change.Enabled ?? profile.Enabled,
            AutoUpdate = change.AutoUpdate ?? profile.AutoUpdate,
            IntervalHours = NormalizeAutoUpdateIntervalHours(change.IntervalHours ?? profile.IntervalHours)
        };

        CatalogEntry updated;
        if (change.Action is "add" or "replace")
        {
            if (change.HwidConsent == false)
                throw new SubscriptionAccessException(SubscriptionIssue.HWID_DECLINED);

            var input = SubscriptionCatalog.Inspect(change.Source ?? "");
            string? localHash = input.Local ? SourcePayload.ComputeBodyHash(input.Source) : null;
            if (existing.Any(e => e != entry && (input.Local
                ? e.Source is { Url: "" } localSrc && string.Equals(localSrc.BodyHash, localHash, StringComparison.Ordinal)
                : string.Equals(e.Source?.Url, input.Source, StringComparison.Ordinal))))
                throw new InvalidOperationException(AppLocalization.T("sub.duplicateUrl"));

            // New or replaced sources start in private mode and require fresh consent for HWID, routing, and partial nodes.
            string? partialMode = change.PartialMode?.Trim().ToLowerInvariant();
            if (partialMode is not (null or "" or "include" or "compatible-only"))
                throw new InvalidOperationException(AppLocalization.T("sub.unknownAction"));
            bool includePartial = partialMode == "include";
            bool interactiveConfirmPartial = string.IsNullOrEmpty(partialMode);

            profile = profile with
            {
                HwidMode = SubscriptionHwidModes.Private,
                HwidOrigin = null,
                HwidBinding = null,
                ApprovedRoutingFingerprint = null,
                AllowPartialNodes = includePartial
            };

            try
            {
                updated = await FetchProfileAsync(
                    profile,
                    input.Source,
                    changing: true,
                    change.HwidConsent,
                    ct,
                    includePartial: includePartial,
                    interactiveConfirmPartial: interactiveConfirmPartial,
                    renewHwid: change.RenewHwid).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (SubscriptionPartialConfirmRequiredException) { throw; }
            catch (SubscriptionHwidConsentRequiredException hwidEx)
            {
                if (_host.GetConfig().HideDeviceHwid)
                    throw new SubscriptionAccessException(SubscriptionIssue.HWID_BLOCKED);
                if (hwidEx.Issue == SubscriptionIssue.HWID_RENEW_REQUIRED && !change.RenewHwid) throw;
                if (change.HwidConsent == true)
                    throw new SubscriptionAccessException(SubscriptionIssue.HWID_REJECTED);
                throw new SubscriptionHwidConsentRequiredException(hwidEx.Message, hwidEx.Origin, entry?.Profile.Id, hwidEx.PartialMeta);
            }
            catch (SubscriptionAccessException) { throw; }
            catch (Exception ex) { throw new InvalidOperationException(ProfileError(ex)); }
        }
        else if (change.Action == "edit" && entry != null)
        {
            if (change.HwidMode is not null)
            {
                string requestedHwidMode = change.HwidMode.Trim().ToLowerInvariant();
                if (requestedHwidMode is not (SubscriptionHwidModes.Private or SubscriptionHwidModes.Denied))
                    throw new InvalidOperationException(AppLocalization.T("sub.unknownAction"));
                bool clearHwidError = profile.Meta.AccessIssue?.StartsWith("HWID_", StringComparison.Ordinal) == true ||
                    profile.Meta.LastError == AppLocalization.T("sub.hwidDeclined") ||
                    profile.Meta.LastError == AppLocalization.T("sub.hwidRequiredHint");
                profile = profile with
                {
                    HwidMode = requestedHwidMode,
                    HwidOrigin = null,
                    HwidBinding = null,
                    Meta = profile.Meta with
                    {
                        HwidConsentNeeded = false,
                        AccessIssue = clearHwidError ? null : profile.Meta.AccessIssue,
                        LastError = clearHwidError ? null : profile.Meta.LastError
                    }
                };
            }

            bool routingApprovalChanged = false;
            if (change.ApproveRoutingFingerprint is not null)
            {
                string requestedFp = change.ApproveRoutingFingerprint.Trim();
                if (requestedFp.Length == 0)
                {
                    routingApprovalChanged = profile.ApprovedRoutingFingerprint is not null;
                    profile = profile with { ApprovedRoutingFingerprint = null };
                }
                else
                {
                    ProviderRoutingOffer? offer = entry.Profile.Meta.RoutingOffer;
                    if (offer is null || !string.Equals(offer.Fingerprint, requestedFp, StringComparison.Ordinal))
                        throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
                    routingApprovalChanged = !string.Equals(profile.ApprovedRoutingFingerprint, requestedFp, StringComparison.Ordinal);
                    profile = profile with { ApprovedRoutingFingerprint = requestedFp };
                }
            }

            profile = profile with { AutoUpdate = profile.AutoUpdate && entry.Source?.Url.Length > 0 };
            if (routingApprovalChanged && entry.Profile.Revision is not null)
            {
                string? preservedError = profile.Meta.LastError;
                CatalogEntry reloaded = _catalog.Load(profile);
                if (reloaded.Source is null)
                    throw new InvalidOperationException(AppLocalization.T("sub.openSavedFailed"));
                updated = reloaded with
                {
                    Profile = reloaded.Profile with
                    {
                        Meta = reloaded.Profile.Meta with { LastError = preservedError }
                    }
                };
                if (updated.Profile.Enabled && updated.Nodes.Count > 0 && updated.Profile.ApprovedRoutingFingerprint is not null)
                {
                    await ValidateProfileAsync(updated, ct).ConfigureAwait(false);
                }
            }
            else
            {
                updated = entry with { Profile = profile };
            }
        }
        else throw new ArgumentException(AppLocalization.T("sub.unknownAction"));

        return entry == null ? [.. existing, updated] : [.. existing.Select(e => e == entry ? updated : e)];
    }
}
