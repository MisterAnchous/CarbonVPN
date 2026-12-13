using CarbonVPN.Core.Models;

namespace CarbonVPN.Core.Services;

public sealed partial class VpnController
{
    private string UndoPath => Path.Combine(_baseDataDir, "previous.carbonbackup");
    public bool CanUndoRestore => File.Exists(UndoPath);

    public async Task ExportBackupAsync(string path)
    {
        if (!Path.GetExtension(path).Equals(".carbonbackup", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Выберите файл с расширением .carbonbackup.");
        await _opLock.WaitAsync().ConfigureAwait(false);
        try
        {
            var accent = new UiPreferencesStore(_baseDataDir).Read().Accent;
            var backup = SettingsBackup.Capture(_config, accent);
            await Task.Run(() => backup.Write(path)).ConfigureAwait(false);
        }
        finally { _opLock.Release(); }
    }

    public (SettingsBackup Backup, BackupSummary Summary) InspectBackup(string? path)
    {
        var b = SettingsBackup.Read(path ?? UndoPath);
        var summary = new BackupSummary(b.CreatedAt, b.Tunnels.Length, _config.Tunnels.Count, b.Favorites.Length,
            b.Profiles.Length, b.Profiles.Count(slot => !_profiles.Any(e => e.Source != null && e.Profile.Id == slot.Id)),
            b.Accent, IsCoreEffectivelyRunning, path == null);
        return (b, summary);
    }

    public async Task<AppStateSnapshot> RestoreBackupAsync(SettingsBackup backup, CancellationToken ct = default)
    {
        await _profileLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await _opLock.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var store = new UiPreferencesStore(_baseDataDir);
                var oldPrefs = store.Read();
                var proposed = CopyConfig(_config);
                var entries = backup.Apply(proposed, _profiles);
                var oldTunnels = _config.Tunnels.Select(t => t.Clone()).ToList();
                var oldStatuses = CloneTunnelStatuses(_rawTunnelStatuses);
                var previous = SettingsBackup.Capture(_config, oldPrefs.Accent);
                previous.Write(UndoPath);
                store.Save(new(backup.Accent));
                try
                {
                    await CommitCatalogAsync(entries, true, ct, proposed).ConfigureAwait(false);
                }
                catch
                {
                    store.Save(oldPrefs);
                    throw;
                }
                foreach (var old in oldTunnels)
                {
                    var next = _config.Tunnels.FirstOrDefault(t => t.Id == old.Id);
                    await CloseTunnelConnectionsBestEffortAsync(old, oldStatuses.GetValueOrDefault(old.Id), next,
                        _rawTunnelStatuses.GetValueOrDefault(old.Id), CancellationToken.None).ConfigureAwait(false);
                }
                StartAutoPingLoop();
                StartAutoUpdateSubscriptionLoop();
                SyncGeminiWatchdogForCurrentConfig();
                if (_config.GeminiCalibrationEnabled && _supervisor.IsRunning && !IsSelfTestMode && NeedsInitialGeminiCalibration())
                    TriggerBackgroundGeminiCalibration();
                return EmitState();
            }
            finally { _opLock.Release(); }
        }
        finally { _profileLock.Release(); }
    }
}
