using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

internal sealed class SettingsBackupCoordinatorHost
{
    public required Func<AppConfig> GetConfig { get; init; }
    public required Func<bool> IsCoreEffectivelyRunning { get; init; }
    public required Func<CancellationToken, Task> AcquireOpLockAsync { get; init; }
    public required Action ReleaseOpLock { get; init; }
    public required Func<Dictionary<string, TunnelRuntimeStatus>> CloneRawTunnelStatuses { get; init; }
    public required Func<string, TunnelRuntimeStatus?> CloneRawTunnelStatus { get; init; }
    public required Func<TunnelRule, TunnelRuntimeStatus?, TunnelRule?, TunnelRuntimeStatus?, CancellationToken, Task> CloseTunnelConnectionsAsync { get; init; }
    public required Action OnPostRestoreSync { get; init; }
    public required Func<AppStateSnapshot> EmitState { get; init; }
}

/// <summary>
/// Coordinates .carbonbackup export, preview inspection, and atomic restore with single-step undo.
/// </summary>
internal sealed class SettingsBackupCoordinator
{
    private readonly string _baseDataDir;
    private readonly SubscriptionCoordinator _subscriptions;
    private readonly SettingsBackupCoordinatorHost _host;

    public SettingsBackupCoordinator(
        string baseDataDir,
        SubscriptionCoordinator subscriptions,
        SettingsBackupCoordinatorHost host)
    {
        _baseDataDir = baseDataDir;
        _subscriptions = subscriptions;
        _host = host;
    }

    public string UndoPath => Path.Combine(_baseDataDir, "previous.carbonbackup");
    public bool CanUndoRestore => File.Exists(UndoPath);

    public async Task<SettingsBackup> CaptureBackupAsync(CancellationToken ct = default)
    {
        await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
        try
        {
            var accent = new UiPreferencesStore(_baseDataDir).Read().Accent;
            return SettingsBackup.Capture(_host.GetConfig(), accent, _subscriptions.Profiles);
        }
        finally { _host.ReleaseOpLock(); }
    }

    public async Task ExportBackupAsync(string path)
    {
        if (!Path.GetExtension(path).Equals(".carbonbackup", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException(AppLocalization.T("backup.wrongExtension"));
        await _host.AcquireOpLockAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            var accent = new UiPreferencesStore(_baseDataDir).Read().Accent;
            var backup = SettingsBackup.Capture(_host.GetConfig(), accent, _subscriptions.Profiles);
            await Task.Run(() => backup.Write(path)).ConfigureAwait(false);
        }
        finally { _host.ReleaseOpLock(); }
    }

    public BackupSummary BuildSummary(SettingsBackup backup, bool undo, string source = "file")
    {
        AppConfig config = _host.GetConfig();
        CatalogEntry[] profiles = _subscriptions.Profiles;
        _ = CatalogIdentity.RestoreKeys(backup, profiles, out int unresolved);
        return new BackupSummary(
            backup.CreatedAt,
            backup.Tunnels.Length,
            config.Tunnels.Count,
            backup.Favorites.Length,
            backup.Profiles.Length,
            backup.Profiles.Count(slot => !profiles.Any(e => e.Source != null &&
                string.Equals(e.Profile.Id, slot.Id, StringComparison.OrdinalIgnoreCase))),
            backup.Accent,
            _host.IsCoreEffectivelyRunning(),
            undo,
            source,
            backup.Language is not null ? AppLanguages.Normalize(backup.Language) : null, unresolved,
            !undo && File.GetLastWriteTimeUtc(Path.Combine(_baseDataDir, "config.json")) > backup.CreatedAt.UtcDateTime);
    }

    public (SettingsBackup Backup, BackupSummary Summary) InspectBackup(string? path)
    {
        var b = SettingsBackup.Read(path ?? UndoPath);
        return (b, BuildSummary(b, undo: path == null, source: path == null ? "undo" : "file"));
    }

    public Task<AppStateSnapshot> RestoreBackupAsync(SettingsBackup backup, CancellationToken ct = default) =>
        _subscriptions.ExecuteWithProfileLockAsync(async () =>
        {
            await _host.AcquireOpLockAsync(ct).ConfigureAwait(false);
            try
            {
                var store = new UiPreferencesStore(_baseDataDir);
                var oldPrefs = store.Read();
                AppConfig currentConfig = _host.GetConfig();
                var proposed = SubscriptionCoordinator.CopyConfig(currentConfig);
                var entries = backup.Apply(proposed, _subscriptions.Profiles);
                var oldTunnels = currentConfig.Tunnels.Select(t => t.Clone()).ToList();
                var oldStatuses = _host.CloneRawTunnelStatuses();
                var previous = SettingsBackup.Capture(currentConfig, oldPrefs.Accent, _subscriptions.Profiles);
                using var undo = new PendingFile(UndoPath, previous.SerializeToUtf8Bytes());
                await _subscriptions.CommitCatalogAsync(entries, true, ct, proposed).ConfigureAwait(false);
                undo.Commit();
                try
                {
                    store.Update(prefs => prefs with { Accent = backup.Accent });
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Text.Json.JsonException)
                {
                    // Catalog restore already succeeded; do not roll back VPN profiles over a locked UI preference file.
                }

                AppConfig updatedConfig = _host.GetConfig();
                if (AppLanguages.TryNormalize(updatedConfig.Language, out string restoredLang))
                {
                    AppLocalization.SetDefaultLanguage(restoredLang);
                }
                foreach (var old in oldTunnels)
                {
                    var next = updatedConfig.Tunnels.FirstOrDefault(t => t.Id == old.Id);
                    await _host.CloseTunnelConnectionsAsync(
                        old,
                        oldStatuses.GetValueOrDefault(old.Id),
                        next,
                        _host.CloneRawTunnelStatus(old.Id),
                        CancellationToken.None).ConfigureAwait(false);
                }

                _host.OnPostRestoreSync();
                return _host.EmitState();
            }
            finally { _host.ReleaseOpLock(); }
        }, ct);
}
