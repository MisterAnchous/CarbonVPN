using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private readonly SubscriptionCatalog _catalog;
    private readonly SemaphoreSlim _profileLock = new(1, 1);
    private CatalogEntry[] _profiles = [];
    // A caller-supplied seed is an unmanaged test/preview catalog.
    private readonly bool _hasSeed;

    private void LoadCatalog()
    {
        if (_config.Profiles is not null)
        {
            _profiles = [.. _config.Profiles.Select(_catalog.Load)];
        }
        else
        {
            var legacy = _subscriptionService.LoadCached(_config.CachedMeta, _config.SubscriptionUrl);
            if (IsPreviewMode || _hasSeed || (_config.SubscriptionUrl.Length == 0 && legacy.Nodes.Count == 0))
            {
                _nodes = legacy.Nodes;
                _countries = NodeCatalog.BuildCountries(_nodes);
                _config.CachedMeta = legacy.Meta;
                return;
            }

            var profile = new SubscriptionProfile
            {
                AutoUpdate = _config.AutoUpdateSubscriptionEnabled,
                IntervalHours = _config.AutoUpdateSubscriptionIntervalHours
            };
            var body = File.Exists(_subscriptionService.CachePath)
                ? File.ReadAllText(_subscriptionService.CachePath, Encoding.UTF8) : "";
            var entry = _catalog.Stage(SubscriptionCatalog.Create(profile, new(_config.SubscriptionUrl, body),
                legacy.Nodes, legacy.Meta));
            if (_catalog.Load(entry.Profile).Source == null)
                throw new InvalidDataException("Не удалось проверить перенос подписки. Старый профиль сохранён.");

            SubscriptionCatalog.BindReferences(_config, name => SubscriptionCatalog.Key(profile.Id, name));
            _profiles = [entry];
            BindCatalog(_config, _profiles);
            _configStore.Save(_config);
            // Do not remove the old files until the new revision can be decrypted
            // and its manifest has committed. No seed files are ever removed.
            foreach (var path in new[] { _configStore.SubscriptionDataPath, _subscriptionService.CachePath })
            {
                try { File.Delete(path); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            }
        }

        BindCatalog(_config, _profiles);
        _nodes = ActiveNodes(_profiles);
        _countries = NodeCatalog.BuildCountries(_nodes);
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
        cfg.AutoUpdateSubscriptionIntervalHours = primary?.Profile.IntervalHours ?? DefaultAutoUpdateSubscriptionIntervalHours;
    }

    private string NodeLabel(string? id)
    {
        var node = _nodes.FirstOrDefault(n => n.Name == id);
        if (node == null) return id?.StartsWith("cvpn-", StringComparison.Ordinal) == true
            ? "Сервер недоступен" : HumanizeTargetName(id);
        var profile = _profiles.FirstOrDefault(p => p.Profile.Id == node.ProviderId);
        return _profiles.Length > 1 && profile != null ? $"{node.DisplayName} · {ProviderTitles()[profile.Profile.Id]}" : node.DisplayName;
    }

    private Dictionary<string, string> ProviderTitles()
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

    private List<ServerNodeDto> CatalogServers(Dictionary<string, string> providers)
    {
        var servers = _nodes.Select(ServerNodeDto.FromNode).ToList();
        if (providers.Count > 1)
            foreach (var server in servers) server.ProviderTitle = providers.GetValueOrDefault(server.ProviderId);
        return servers;
    }

    private SubscriptionMeta CurrentSubscription(Dictionary<string, string> providers)
    {
        if (_profiles.Length == 0) return _config.CachedMeta ?? new SubscriptionMeta { NodeCount = _nodes.Count };
        var id = _nodes.FirstOrDefault(n => n.Name == _activeMainNode)?.ProviderId;
        var entry = _profiles.FirstOrDefault(e => e.Profile.Id == id && e.Profile.Enabled)
            ?? _profiles.FirstOrDefault(e => e.Profile.Enabled && e.Source != null) ?? _profiles[0];
        if (!entry.Profile.Enabled || entry.Source == null)
            return new SubscriptionMeta { Title = entry.Source == null ? "Нужна ссылка" : "Подписки отключены" };
        return entry.Profile.Meta with { Title = providers[entry.Profile.Id] };
    }

    // Older commands may pass a display label. Resolve only unambiguous
    // labels. A stale key must never attach to a different provider.
    private string? ResolveServerKey(string? value)
    {
        if (string.IsNullOrEmpty(value) || value is "DIRECT" or "REJECT" ||
            value.StartsWith("cvpn-", StringComparison.Ordinal)) return value;
        var matches = _nodes.Where(n => n.DisplayName == value).Take(2).ToList();
        return matches.Count switch
        {
            0 => value,
            1 => matches[0].Name,
            _ => throw new InvalidOperationException("Уточните подписку для выбранного сервера.")
        };
    }

    private static string CleanAlias(string name)
    {
        if (name.Length > 80 || name.Any(char.IsControl) || name.Contains("://", StringComparison.Ordinal))
            throw new InvalidDataException("Введите название до 80 символов без ссылок.");
        return name.Trim();
    }

    private static string ProfileError(Exception ex) => ex switch
    {
        InvalidDataException => "В подписке нет подходящих серверов.",
        OperationCanceledException => "Сервер не ответил вовремя.",
        _ when ex.InnerException is HttpRequestException { StatusCode: { } status } => $"Сервер вернул HTTP {(int)status}.",
        _ => "Не удалось загрузить или проверить серверы. Проверьте ссылку и подключение."
    };

    private async Task<CatalogEntry> FetchProfileAsync(SubscriptionProfile profile, string source, bool changing,
        CancellationToken ct)
    {
        var input = SubscriptionCatalog.Inspect(source);
        if (input.Local)
        {
            var parsed = SubscriptionService.ParseSubscriptionYaml(input.Source);
            var meta = new SubscriptionMeta { Title = "Локальный сервер", UpdatedAt = DateTimeOffset.UtcNow };
            return SubscriptionCatalog.Create(profile, new("", input.Source), parsed.Nodes, meta);
        }

        var (body, sub) = await SubscriptionService.DownloadAsync(input.Source,
            _supervisor.IsRunning ? _config.MixedPort : null, changing ? null : profile.Meta, ct).ConfigureAwait(false);
        if (sub.Nodes.Count == 0) throw new InvalidDataException();
        return SubscriptionCatalog.Create(profile, new(input.Source, body), sub.Nodes, sub.Meta);
    }

    // Validate each response independently, so an invalid proxy cannot poison
    // refresh-all. This uses a no-TUN validation process, never the running core.
    private async Task ValidateProfileAsync(CatalogEntry entry, CancellationToken ct)
    {
        var probe = new AppConfig { ApiSecret = Guid.NewGuid().ToString("N") };
        var cfg = MihomoConfigGenerator.Generate(probe, entry.Nodes, enableTun: false);
        string dir = Path.Combine(_baseDataDir, "validate");
        Directory.CreateDirectory(dir);
        await MihomoConfigGenerator.ValidateWithMihomoAsync(Path.Combine(_runtimeDir, "mihomo.exe"), cfg.Yaml, dir, ct)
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
            throw new InvalidOperationException("Нет подписок для обновления.");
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
        if (change.Action != "add" && entry == null) throw new InvalidOperationException("Подписка не найдена.");
        if (change.Action == "remove") return [.. existing.Where(e => e != entry)];

        var profile = entry?.Profile ?? new SubscriptionProfile();
        profile = profile with
        {
            Alias = change.Title == null ? profile.Alias : CleanAlias(change.Title),
            Enabled = change.Enabled ?? profile.Enabled,
            AutoUpdate = change.AutoUpdate ?? profile.AutoUpdate,
            IntervalHours = NormalizeAutoUpdateSubscriptionIntervalHours(change.IntervalHours ?? profile.IntervalHours)
        };

        CatalogEntry updated;
        if (change.Action is "add" or "replace")
        {
            var input = SubscriptionCatalog.Inspect(change.Source ?? "");
            if (existing.Any(e => e != entry && (input.Local ? e.Source?.Body : e.Source?.Url) == input.Source))
                throw new InvalidOperationException("Эта ссылка уже добавлена.");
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
        else throw new ArgumentException("Неизвестное действие с подпиской.");

        return entry == null ? [.. existing, updated] : [.. existing.Select(e => e == entry ? updated : e)];
    }

    private static AppConfig CopyConfig(AppConfig original) =>
        JsonSerializer.Deserialize<AppConfig>(JsonSerializer.SerializeToUtf8Bytes(original))
            ?? throw new InvalidDataException("Не удалось прочитать параметры.");

    // Call while holding _opLock. A reload is skipped for quota, title and
    // schedule-only changes. Failed changes leave the last good catalog intact.
    private async Task CommitCatalogAsync(CatalogEntry[] candidates, bool reload, CancellationToken ct,
        AppConfig? restored = null)
    {
        var before = _profiles;
        var oldConfig = _config;
        var oldNodes = _nodes;
        var proposed = restored ?? CopyConfig(_config);
        proposed.GuardEnabled = oldConfig.GuardEnabled;
        var next = candidates.ToArray();
        var nodes = ActiveNodes(next);
        if (_supervisor.IsRunning && nodes.Count == 0)
            throw new InvalidOperationException("Сначала добавьте другую подписку или остановите ядро.");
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
            if (reload)
            {
                await EndPingAsync("Список серверов обновлён").ConfigureAwait(false);
                _pingRun = null;
                var pings = oldNodes.ToDictionary(n => n.Name, n => n.PingMs, StringComparer.Ordinal);
                foreach (var n in nodes) n.PingMs ??= pings.GetValueOrDefault(n.Name);
                _probeNodesSignature = string.Empty;
                await StopProbeSupervisorAsync().ConfigureAwait(false);
                if (!nodes.Any(n => n.Name == proposed.GeminiCalibrationActiveNode)) proposed.GeminiCalibrationActiveNode = null;
            }

            ct.ThrowIfCancellationRequested();
            _config = proposed;
            _profiles = next;
            if (reload)
            {
                _nodes = nodes;
                _countries = NodeCatalog.BuildCountries(nodes);
                applied = true;
                var generated = await RegenerateAndHotReloadIfRunningAsync(ct).ConfigureAwait(false);
                await CloseMainConnectionsBestEffortAsync(generated.AllSelectorTargets(proposed.Tunnels), ct).ConfigureAwait(false);
                _geminiCalibration.PruneUnavailableNodes(nodes);
            }
            _configStore.Save(proposed);
            _lastError = null;
        }
        catch
        {
            _profiles = before;
            _config = oldConfig;
            _nodes = oldNodes;
            _countries = NodeCatalog.BuildCountries(oldNodes);
            _catalog.Retire(next, before);
            if (applied)
            {
                try { await RegenerateAndHotReloadIfRunningAsync(CancellationToken.None).ConfigureAwait(false); }
                catch { _lastError = "Не удалось восстановить маршруты. Проверьте состояние ядра."; }
            }
            throw new InvalidOperationException(_lastError ?? "Не удалось применить изменения. Предыдущий профиль сохранён.");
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
                if (slot == null || target == null) throw new InvalidOperationException("Выберите доступную подписку.");
                await _opLock.WaitAsync(ct).ConfigureAwait(false);
                try
                {
                    var config = CopyConfig(_config);
                    var prefix = "cvpn-" + slot.Profile.Id + "-";
                    SubscriptionCatalog.BindReferences(config, key => key.StartsWith(prefix, StringComparison.Ordinal)
                        ? "cvpn-" + target.Profile.Id + "-" + key[prefix.Length..] : key);
                    await CommitCatalogAsync([.. current.Where(e => e != slot)], true, ct, config).ConfigureAwait(false);
                    return EmitState();
                }
                finally { _opLock.Release(); }
            }
            CatalogEntry[] candidates;
            bool reload;
            if (change.Action is "refresh" or "scheduled")
            {
                (candidates, reload) = await RefreshEntriesAsync(current, change.Id, automatic, ct).ConfigureAwait(false);
                if (ReferenceEquals(candidates, current)) return GetSnapshot();
            }
            else
            {
                candidates = await ChangeEntriesAsync(current, change, ct).ConfigureAwait(false);
                reload = change.Action != "edit" ||
                    !current.Select(e => e.Profile.Enabled).SequenceEqual(candidates.Select(e => e.Profile.Enabled));
            }

            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                if (!ReferenceEquals(current, _profiles))
                    throw new InvalidOperationException("Список изменился. Повторите действие.");
                await CommitCatalogAsync(candidates, reload, ct).ConfigureAwait(false);
                if (!automatic && !IsPreviewMode && change.Action != "refresh") StartAutoUpdateSubscriptionLoop();
                return EmitState();
            }
            finally { _opLock.Release(); }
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
            throw new InvalidOperationException("Сначала добавьте подписку.");
        return ManageSubscriptionAsync(new("edit", first.Profile.Id, AutoUpdate: enabled, IntervalHours: intervalHours), ct);
    }
}
