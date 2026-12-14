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
    private readonly SubscriptionCoordinatorHost _host;
    // A caller-supplied seed is an unmanaged test/preview catalog.
    private readonly bool _hasSeed;
    private readonly SemaphoreSlim _profileLock = new(1, 1);
    private readonly object _autoSubUpdateLoopLock = new();

    private CatalogEntry[] _profiles = [];
    private List<ServerNode> _nodes = [];
    private List<CountrySummary> _countries = [];
    private CancellationTokenSource? _autoSubUpdateCts;
    private Task? _autoSubUpdateTask;
    private bool _disposed;

    public SubscriptionCoordinator(
        string baseDataDir,
        string? seedSubscriptionFile,
        SubscriptionCoordinatorHost host)
    {
        _baseDataDir = baseDataDir;
        _subscriptionService = new SubscriptionService(baseDataDir, seedSubscriptionFile);
        _catalog = new SubscriptionCatalog(baseDataDir);
        _hasSeed = !string.IsNullOrWhiteSpace(seedSubscriptionFile);
        _host = host;
    }

    public CatalogEntry[] Profiles => _profiles;
    public List<ServerNode> Nodes => _nodes;
    public List<CountrySummary> Countries => _countries;
    public TimeSpan? AutoUpdateCheckIntervalOverride { get; set; }
    public bool HasEnabledProfilesWithUrl => _profiles.Any(e => e.Profile.Enabled && e.Source?.Url.Length > 0);
    public bool HasEnabledProfilesWithNodes => _profiles.Any(e => e.Profile.Enabled && e.Nodes.Count > 0);

    public void LoadCatalog(ConfigStore configStore)
    {
        AppConfig config = _host.GetConfig();
        if (config.Profiles is not null)
        {
            _profiles = [.. config.Profiles.Select(_catalog.Load)];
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
                IntervalHours = config.AutoUpdateSubscriptionIntervalHours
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
        var servers = _nodes.Select(ServerNodeDto.FromNode).ToList();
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

        if (HasEnabledProfilesWithUrl)
        {
            var (fresh, reload) = await RefreshEntriesAsync(_profiles, null, false, ct).ConfigureAwait(false);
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
        if (_host.IsCoreRunning() && nodes.Count == 0)
            throw new InvalidOperationException(AppLocalization.T("sub.cannotDisableLastRunning"));
        bool applied = false;
        try
        {
            for (int i = 0; i < next.Length; i++)
            {
                var candidate = next[i];
                if (candidate.Source != null && !before.Any(old => old.Profile.Id == candidate.Profile.Id && old.Source == candidate.Source))
                    next[i] = _catalog.Stage(candidate);
            }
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
            _host.SetConfig(proposed);
            _profiles = next;
            if (reload)
            {
                _nodes = nodes;
                _countries = NodeCatalog.BuildCountries(nodes);
                applied = true;
                await _host.OnReloadCommittedAsync(oldConfig, proposed, nodes, ct).ConfigureAwait(false);
            }
            _host.SaveConfig(proposed);
            _host.SetLastError(null);
        }
        catch
        {
            _profiles = before;
            _host.SetConfig(oldConfig);
            _nodes = oldNodes;
            _countries = NodeCatalog.BuildCountries(oldNodes);
            _catalog.Retire(next, before);
            if (applied)
            {
                await _host.OnRollbackReloadAsync().ConfigureAwait(false);
            }
            throw new InvalidOperationException(_host.GetLastError() ?? AppLocalization.T("sub.applyFailedKeptPrevious"));
        }
        _catalog.Retire(before, next);
    }

    public async Task<AppStateSnapshot> ManageSubscriptionAsync(SubscriptionChange change,
        CancellationToken ct = default)
    {
        bool automatic = change.Action == "scheduled";
        await _profileLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var current = _profiles;
            if (change.Action == "link")
            {
                var slot = current.SingleOrDefault(e => e.Profile.Id == change.Id && e.Source == null);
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
                    return _host.EmitState();
                }
                finally { _host.ReleaseOpLock(); }
            }
            CatalogEntry[] candidates;
            bool reload;
            if (change.Action is "refresh" or "scheduled")
            {
                (candidates, reload) = await RefreshEntriesAsync(current, change.Id, automatic, ct).ConfigureAwait(false);
                if (ReferenceEquals(candidates, current)) return _host.GetSnapshot();
            }
            else
            {
                candidates = await ChangeEntriesAsync(current, change, ct).ConfigureAwait(false);
                reload = change.Action != "edit" ||
                    !current.Select(e => e.Profile.Enabled).SequenceEqual(candidates.Select(e => e.Profile.Enabled));
            }

            await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
            try
            {
                if (!ReferenceEquals(current, _profiles))
                    throw new InvalidOperationException(AppLocalization.T("sub.listChangedRetry"));
                await CommitCatalogAsync(candidates, reload, ct).ConfigureAwait(false);
                if (!automatic && !_host.IsPreviewMode() && change.Action != "refresh") StartAutoUpdateLoop();
                return _host.EmitState();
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

        try
        {
            cts.Cancel();
            task?.Wait(TimeSpan.FromSeconds(2));
        }
        catch
        {
            // Ignore cancellation wait errors.
        }
        finally
        {
            cts.Dispose();
        }
    }

    public static int NormalizeAutoUpdateIntervalHours(int hours)
    {
        if (hours < MinAutoUpdateIntervalHours)
        {
            return DefaultAutoUpdateIntervalHours;
        }

        return Math.Min(hours, MaxAutoUpdateIntervalHours);
    }

    public static AppConfig CopyConfig(AppConfig original) =>
        JsonSerializer.Deserialize<AppConfig>(JsonSerializer.SerializeToUtf8Bytes(original))
            ?? throw new InvalidDataException(AppLocalization.T("sub.readParamsFailed"));

    public static string CleanAlias(string name)
    {
        if (name.Length > 80 || name.Any(char.IsControl) || name.Contains("://", StringComparison.Ordinal))
            throw new InvalidDataException(AppLocalization.T("sub.invalidTitle"));
        return name.Trim();
    }

    public static string ProfileError(Exception ex) => ex switch
    {
        SubscriptionDeviceLimitException devEx => devEx.Message,
        InvalidDataException => AppLocalization.T("sub.noValidServers"),
        OperationCanceledException => AppLocalization.T("sub.timeout"),
        _ when ex.InnerException is HttpRequestException { StatusCode: { } status } => AppLocalization.F("sub.httpError", (int)status),
        _ => AppLocalization.T("sub.fetchOrVerifyFailed")
    };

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

    private async Task<CatalogEntry> FetchProfileAsync(SubscriptionProfile profile, string source, bool changing,
        CancellationToken ct)
    {
        var input = SubscriptionCatalog.Inspect(source);
        if (input.Local)
        {
            var parsed = SubscriptionService.ParseSubscriptionYaml(input.Source);
            var meta = new SubscriptionMeta { Title = AppLocalization.T("sub.localServerTitle"), UpdatedAt = DateTimeOffset.UtcNow };
            return SubscriptionCatalog.Create(profile, new("", input.Source), parsed.Nodes, meta);
        }

        AppConfig config = _host.GetConfig();
        var (body, sub) = await SubscriptionService.DownloadAsync(
            input.Source,
            _host.GetRunningMixedPort(),
            changing ? null : profile.Meta,
            ct,
            sendDeviceIdentity: !config.HideDeviceHwid,
            regionalDnsPreset: config.RegionalDnsPreset).ConfigureAwait(false);
        if (sub.Nodes.Count == 0) throw new InvalidDataException();
        SubscriptionProfile effectiveProfile = changing && sub.Meta.SuggestedUpdateIntervalHours is { } suggestedHours
            ? profile with { IntervalHours = NormalizeAutoUpdateIntervalHours(suggestedHours) }
            : profile;
        return SubscriptionCatalog.Create(effectiveProfile, new(input.Source, body), sub.Nodes, sub.Meta);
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
            MainCountryCode = entry.Nodes.FirstOrDefault()?.CountryCode ?? "DE"
        };
        var cfg = MihomoConfigGenerator.Generate(probe, entry.Nodes, enableTun: false);
        string dir = Path.Combine(_baseDataDir, "validate");
        Directory.CreateDirectory(dir);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(_host.GetMihomoExePath(), cfg.Yaml, dir, ct)
            .ConfigureAwait(false);
    }

    private async Task<(CatalogEntry[] Entries, bool Reload)> RefreshEntriesAsync(
        CatalogEntry[] original, string? id, bool dueOnly, CancellationToken ct)
    {
        var result = original.ToArray();
        var now = DateTimeOffset.UtcNow;
        var selected = Enumerable.Range(0, original.Length).Where(i =>
        {
            var entry = original[i];
            return entry.Source?.Url.Length > 0 && (id == null ? entry.Profile.Enabled : entry.Profile.Id == id)
                && (!dueOnly || entry.IsDue(now));
        }).ToArray();
        if (selected.Length == 0)
        {
            if (dueOnly) return (original, false);
            throw new InvalidOperationException(AppLocalization.T("sub.noneToRefresh"));
        }

        await Parallel.ForEachAsync(selected, new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = 3 },
            async (index, token) =>
            {
                var old = original[index];
                try
                {
                    var updated = await FetchProfileAsync(old.Profile, old.Source!.Url, false, token).ConfigureAwait(false);
                    await ValidateProfileAsync(updated, token).ConfigureAwait(false);
                    result[index] = updated.Source == old.Source ? old with { Profile = updated.Profile } : updated;
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
                catch (SubscriptionDeviceLimitException devEx)
                {
                    SubscriptionMeta merged = old.Profile.Meta with
                    {
                        DeviceLimitReached = true,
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
                    result[index] = old with { Profile = old.Profile with { Meta = old.Profile.Meta with { LastError = ProfileError(ex) } } };
                }
            }).ConfigureAwait(false);
        return (result, selected.Any(i => original[i].Profile.Enabled && result[i].Source != original[i].Source));
    }

    private async Task<CatalogEntry[]> ChangeEntriesAsync(CatalogEntry[] existing, SubscriptionChange change, CancellationToken ct)
    {
        var entry = existing.FirstOrDefault(e => e.Profile.Id == change.Id);
        if (change.Action != "add" && entry == null) throw new InvalidOperationException(AppLocalization.T("sub.notFound"));
        if (change.Action == "remove") return [.. existing.Where(e => e != entry)];

        var profile = entry?.Profile ?? new SubscriptionProfile();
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
            var input = SubscriptionCatalog.Inspect(change.Source ?? "");
            if (existing.Any(e => e != entry && (input.Local ? e.Source?.Body : e.Source?.Url) == input.Source))
                throw new InvalidOperationException(AppLocalization.T("sub.duplicateUrl"));
            try
            {
                updated = await FetchProfileAsync(profile, input.Source, true, ct).ConfigureAwait(false);
                await ValidateProfileAsync(updated, ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex) { throw new InvalidOperationException(ProfileError(ex)); }
        }
        else if (change.Action == "edit" && entry != null)
        {
            updated = entry with { Profile = profile with { AutoUpdate = profile.AutoUpdate && entry.Source?.Url.Length > 0 } };
        }
        else throw new ArgumentException(AppLocalization.T("sub.unknownAction"));

        return entry == null ? [.. existing, updated] : [.. existing.Select(e => e == entry ? updated : e)];
    }
}
