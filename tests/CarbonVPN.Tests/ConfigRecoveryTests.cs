using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class ConfigRecoveryTests : IDisposable
{
    private readonly DirectoryInfo _root = Directory.CreateTempSubdirectory("carbon-recovery-");
    private ConfigStore Store => new(_root.FullName, () => "en");
    private string BackupPath => Store.ConfigPath + ".bak";

    public void Dispose() => _root.Delete(true);

    private SubscriptionProfile SaveProfile()
    {
        var profile = new SubscriptionProfile { Revision = Guid.NewGuid().ToString("N") };
        var profiles = _root.CreateSubdirectory("profiles");
        File.WriteAllBytes(Path.Combine(profiles.FullName, profile.Revision + ".dat"), [1, 2, 3]);
        Store.Save(new AppConfig { Profiles = [profile], Language = "ru" });
        return profile;
    }

    [Theory]
    [InlineData("config.json")]
    [InlineData("config.json.bak")]
    [InlineData("config.json.sha256")]
    public void LockedFilePreservesBothCommittedCopiesAndCanRetry(string lockedFile)
    {
        var profile = SaveProfile();
        var before = File.ReadAllBytes(BackupPath);
        var config = Store.Load();
        config.Profiles!.Clear();
        using (File.Open(Path.Combine(_root.FullName, lockedFile), FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.True(Record.Exception(() => Store.Save(config)) is IOException or UnauthorizedAccessException);

        Assert.Equal(before, File.ReadAllBytes(Store.ConfigPath));
        Assert.Equal(before, File.ReadAllBytes(BackupPath));
        File.Delete(Store.ConfigPath);
        Assert.Equal(profile.Id, Assert.Single(Store.Load().Profiles!).Id);
        Store.Save(config);
        File.WriteAllText(Store.ConfigPath, "{");
        Assert.Empty(Store.Load().Profiles!);
        Assert.Empty(_root.GetFiles("*.tmp*"));
    }

    [Fact]
    public void LegacySingleSourceMayOmitProfilesAndUseNullLists()
    {
        File.WriteAllText(Store.ConfigPath,
            """{"profiles":null,"language":"ru","tunnels":null,"favoriteServers":null,"mainCountryCode":"NL"}""");
        var config = Store.Load();
        Assert.Null(config.Profiles);
        Assert.Equal("NL", config.MainCountryCode);
        Assert.Empty(config.Tunnels);
        Assert.Empty(config.FavoriteServers);
    }

    [Theory]
    [InlineData("subscription.dat", "")]
    [InlineData("subscription_cache.yaml", "broken")]
    [InlineData("subscription.dat", "crlf")]
    [InlineData("subscription_cache.yaml", "valid")]
    public void PartialIndexNeverReimportsLegacyFilesAndRepairsDamagedChecksum(string legacy, string checksum)
    {
        var profile = SaveProfile();
        string path = Store.ConfigPath + ".sha256";
        string digest = File.ReadAllText(path);
        File.WriteAllText(Store.ConfigPath, """{"language":"ru"}""");
        File.WriteAllText(Path.Combine(_root.FullName, legacy), "stale");
        File.WriteAllText(path, checksum switch { "valid" => digest, "crlf" => digest + "\r\n", _ => checksum });
        Assert.Equal(profile.Id, Assert.Single(Store.Load().Profiles!).Id);
        Assert.Equal(digest, File.ReadAllText(path));
        Assert.Equal(File.ReadAllBytes(BackupPath), File.ReadAllBytes(Store.ConfigPath));
        File.WriteAllText(Store.ConfigPath, "{");
        File.WriteAllText(path, new string('a', 64));
        Assert.Throws<InvalidDataException>(() => Store.Load());
    }

    [Fact]
    public void ExplicitClearInEarlierClientStillWinsOverOldBackupAndPayload()
    {
        SaveProfile();
        File.WriteAllText(Store.ConfigPath, """{"profiles":[],"language":"ru"}""");
        Assert.Empty(Store.Load().Profiles!);
        File.Delete(Store.ConfigPath);
        Assert.Empty(Store.Load().Profiles!);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void StaleCatalogCannotOverwriteAnAdditionOrResurrectARemoval(bool deleting)
    {
        var store = Store;
        if (deleting) SaveProfile();
        var stale = store.Load();
        var other = Store.Load();
        other.Profiles = deleting ? [] : [new SubscriptionProfile()];
        Store.Save(other);
        var before = File.ReadAllBytes(Store.ConfigPath);
        stale.Profiles = deleting ? [new SubscriptionProfile()] : [];
        Assert.Throws<ConfigConflictException>(() => store.Save(stale));
        Assert.Equal(before, File.ReadAllBytes(Store.ConfigPath));
        Assert.Equal(before, File.ReadAllBytes(BackupPath));
        Assert.Equal(deleting ? 0 : 1, Store.Load().Profiles!.Count);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LanguageEditReplaysAgainstTheLatestListWithoutLosingAProfile(bool emptyList)
    {
        if (emptyList) Store.Save(new AppConfig { Profiles = [], Language = "en" });
        using var first = Controller();
        using var second = Controller();
        await first.InitializeAsync();
        await second.InitializeAsync();
        var lang = second.GetSnapshot().Language == "en" ? "ru" : "en";
        var profile = Assert.Single((await first.ManageSubscriptionAsync(new("add", Source: SyntheticNode))).Subscriptions);
        var updated = await second.SetLanguageAsync(lang);
        Assert.Equal(profile.Id, Assert.Single(updated.Subscriptions).Id);
        Assert.Single(updated.Servers);
        var persisted = Store.Load();
        Assert.Equal(lang, persisted.Language);
        Assert.Equal(profile.Id, Assert.Single(persisted.Profiles!).Id);
        Assert.Equal(File.ReadAllBytes(Store.ConfigPath), File.ReadAllBytes(BackupPath));
    }

    private const string SyntheticNode = "vless://11111111-2222-4333-8444-555555555555@198.51.100.11:443?security=tls&type=tcp#demo";
    private VpnController Controller() => new(_root.FullName, TestPaths.ResolveRuntimeDir())
    {
        IsSelfTestMode = true,
        ProbeAdaptersAsync = (_, _) => Task.FromResult(new List<AdapterCandidate>())
    };

    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task OlderClientClearNeedsExplicitRecoveryAndDoesNotReenableProvider(bool missingRevision, bool dismiss)
    {
        string id;
        using (var app = Controller())
        {
            await app.InitializeAsync();
            var state = await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode));
            id = Assert.Single(state.Subscriptions).Id;
        }
        var original = Assert.Single(Store.Load().Profiles!);
        File.WriteAllText(Store.ConfigPath, missingRevision
            ? $$"""{"profiles":[{"id":"{{id}}"}],"language":"ru"}"""
            : """{"profiles":[],"language":"ru"}""");
        Assert.Single(Store.Load().RecoveryCandidates!);
        using var reopened = Controller();
        await reopened.InitializeAsync();
        var before = reopened.GetSnapshot();
        Assert.Empty(before.Servers);
        Assert.Equal(1, before.RecoverableProfiles);
        if (!missingRevision) Assert.Empty(before.Subscriptions);
        var after = await reopened.ManageSubscriptionAsync(new(dismiss ? "dismissRecovery" : "recoverLocal"));
        Assert.Equal(0, after.RecoverableProfiles);
        Assert.Empty(after.Servers);
        Assert.Null(Store.Load().RecoveryCandidates);
        if (dismiss)
        {
            Assert.Empty(after.Subscriptions);
            return;
        }
        var recovered = Assert.Single(after.Subscriptions);
        Assert.Equal(id, recovered.Id);
        Assert.False(recovered.Enabled);
        Assert.False(recovered.AutoUpdate);
        Assert.Equal("private", recovered.HwidMode);
        Assert.Equal(original.Revision, Assert.Single(Store.Load().Profiles!).Revision);
        var enabled = await reopened.ManageSubscriptionAsync(new("edit", Id: id, Enabled: true));
        Assert.Single(enabled.Servers);
    }

    [Fact]
    public async Task ExplicitCurrentDeletionHasNoRecoveryOffer()
    {
        using var app = Controller();
        await app.InitializeAsync();
        var id = Assert.Single((await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode))).Subscriptions).Id;
        var deleted = await app.ManageSubscriptionAsync(new("remove", Id: id));
        Assert.Empty(deleted.Subscriptions);
        Assert.Null(Store.Load().RecoveryCandidates);
        Assert.Equal(0, deleted.RecoverableProfiles);
    }

    [Theory]
    [InlineData("retryLocal")]
    [InlineData("refresh")]
    public async Task LockedPayloadReopensOfflineInTheSameProcessWithoutRewritingTheRevision(string action)
    {
        using (var app = Controller())
        {
            await app.InitializeAsync();
            await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode));
        }
        var original = Assert.Single(Store.Load().Profiles!);
        string path = Path.Combine(_root.FullName, "profiles", original.Revision + ".dat");
        byte[] bytes = File.ReadAllBytes(path);
        using var reopened = Controller();
        using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
        using (File.Open(path + ".bak", FileMode.Open, FileAccess.Read, FileShare.None))
        {
            await reopened.InitializeAsync();
            var blocked = reopened.GetSnapshot();
            Assert.Equal("locked", Assert.Single(blocked.Subscriptions).StorageStatus);
            Assert.Empty(blocked.Servers);
            var retry = await reopened.ManageSubscriptionAsync(new(action, Id: original.Id));
            Assert.Equal("locked", Assert.Single(retry.Subscriptions).StorageStatus);
        }
        var after = await reopened.ManageSubscriptionAsync(new(action, Id: original.Id));
        var profile = Assert.Single(after.Subscriptions);
        Assert.Null(profile.StorageStatus);
        Assert.Null(profile.Meta.LastError);
        Assert.Single(after.Servers);
        Assert.Equal(original.Revision, Assert.Single(Store.Load().Profiles!).Revision);
        Assert.Equal(bytes, File.ReadAllBytes(path));
        Assert.Equal(bytes, File.ReadAllBytes(path + ".bak"));
    }

    [Fact]
    public async Task VerifiedPrimaryHealsCorruptBackupsBeforeAnotherLaunchLosesTheOriginals()
    {
        using (var app = Controller())
        {
            await app.InitializeAsync();
            await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode));
        }
        var original = Assert.Single(Store.Load().Profiles!);
        string file = Path.Combine(_root.FullName, "profiles", original.Revision + ".dat");
        File.WriteAllText(BackupPath, "{");
        File.WriteAllBytes(file + ".bak", [0, 1, 2]);
        using (var healthy = Controller())
        {
            await healthy.InitializeAsync();
            Assert.Single(healthy.GetSnapshot().Servers);
        }
        Assert.Equal(File.ReadAllBytes(Store.ConfigPath), File.ReadAllBytes(BackupPath));
        Assert.Equal(File.ReadAllBytes(file), File.ReadAllBytes(file + ".bak"));
        File.Delete(Store.ConfigPath);
        File.Delete(file);
        using var repaired = Controller();
        await repaired.InitializeAsync();
        Assert.Single(repaired.GetSnapshot().Servers);
        Assert.Equal(original.Id, Assert.Single(repaired.GetSnapshot().Subscriptions).Id);
    }

    [Fact]
    public async Task ReadablePrimaryRemainsUsableWhenBackupsAreLocked()
    {
        using (var app = Controller())
        {
            await app.InitializeAsync();
            await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode));
        }
        var original = Assert.Single(Store.Load().Profiles!);
        string file = Path.Combine(_root.FullName, "profiles", original.Revision + ".dat.bak");
        using var configLock = File.Open(BackupPath, FileMode.Open, FileAccess.Read, FileShare.None);
        using var profileLock = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None);
        using var reopened = Controller();
        await reopened.InitializeAsync();
        Assert.Single(reopened.GetSnapshot().Servers);
        Assert.Null(Assert.Single(reopened.GetSnapshot().Subscriptions).StorageStatus);
    }

    [Fact]
    public async Task RecoveryRestoresReadableEntriesAndKeepsTheRestPending()
    {
        using (var app = Controller())
        {
            await app.InitializeAsync();
            await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode));
            await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode.Replace(".11:", ".12:")));
        }
        var original = Store.Load().Profiles!;
        Assert.Equal(2, original.Count);
        File.WriteAllText(Store.ConfigPath, """{"profiles":[],"language":"ru"}""");
        string file = Path.Combine(_root.FullName, "profiles", original[0].Revision + ".dat");
        using var reopened = Controller();
        await reopened.InitializeAsync();
        Assert.Equal(2, reopened.GetSnapshot().RecoverableProfiles);
        using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
        using (File.Open(file + ".bak", FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var partial = await reopened.ManageSubscriptionAsync(new("recoverLocal"));
            Assert.Equal(1, partial.RecoverableProfiles);
            Assert.Equal(original[1].Id, Assert.Single(partial.Subscriptions).Id);
            Assert.Empty(partial.Servers);
            Assert.False(Assert.Single(partial.Subscriptions).Enabled);
            await Assert.ThrowsAsync<InvalidDataException>(() => reopened.ManageSubscriptionAsync(new("recoverLocal")));
            Assert.Single(Store.Load().RecoveryCandidates!);
        }
        var complete = await reopened.ManageSubscriptionAsync(new("recoverLocal"));
        Assert.Equal(2, complete.Subscriptions.Count);
        Assert.Equal(0, complete.RecoverableProfiles);
        Assert.All(complete.Subscriptions, p => Assert.False(p.Enabled));
        Assert.Empty(complete.Servers);
    }

    [Fact]
    public void AFailedStageRemovesBothUncommittedCopies()
    {
        var catalog = new SubscriptionCatalog(_root.FullName);
        var invalid = SubscriptionCatalog.Create(new(), new("", "unparseable payload"), [], new());
        Assert.Throws<InvalidDataException>(() => catalog.Stage(invalid));
        Assert.Empty(_root.GetFiles("*.dat*", SearchOption.AllDirectories));
    }

    [Fact]
    public void EmptyAndTemporaryPayloadsDoNotBlockTheFirstIndexButARealCopyDoes()
    {
        var dir = _root.CreateSubdirectory("profiles");
        string path = Path.Combine(dir.FullName, Guid.NewGuid().ToString("N") + ".dat");
        File.WriteAllBytes(path, []);
        File.WriteAllBytes(path + ".tmp.abcd", [1]);
        File.WriteAllBytes(path + ".bak", [2]);
        Assert.Throws<InvalidDataException>(() => Store.Load());
        File.Delete(path + ".bak");
        Assert.True(Store.Load().InitialSetupPending);
        Assert.Equal(2, dir.GetFiles().Length);
    }

    [Fact]
    public async Task LegacyMigrationOnlyRetiresTheSourceAfterTheIndexCommits()
    {
        Store.Save(new AppConfig { SubscriptionUrl = "https://example.invalid/synthetic" });
        string cache = new SubscriptionService(_root.FullName).CachePath;
        File.WriteAllText(cache, SyntheticNode);
        _ = Store.Load();
        using (var app = new VpnController(_root.FullName) { IsSelfTestMode = true })
        using (File.Open(Store.ConfigPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var error = await Record.ExceptionAsync(() => app.InitializeAsync());
            Assert.True(error is IOException or UnauthorizedAccessException, error?.GetType().Name);
        }
        var dir = new DirectoryInfo(Path.Combine(_root.FullName, "profiles"));
        Assert.True(dir.Exists);
        Assert.Empty(dir.GetFiles());
        Assert.Equal(SyntheticNode, File.ReadAllText(cache));
        Assert.True(File.Exists(Store.SubscriptionDataPath));
        using var retry = new VpnController(_root.FullName) { IsSelfTestMode = true };
        await retry.InitializeAsync();
        Assert.Single(retry.GetSnapshot().Servers);
        Assert.Single(Store.Load().Profiles!);
        Assert.Equal(2, dir.GetFiles().Length);
        Assert.False(File.Exists(cache));
        Assert.False(File.Exists(Store.SubscriptionDataPath));
    }

    [Fact]
    public void RestoreRejectsDuplicatePropertiesAndCaseAliasesBeforeApplyingAnything()
    {
        var backup = SettingsBackup.Capture(new AppConfig(), "carbon");
        string valid = System.Text.Encoding.UTF8.GetString(backup.SerializeToUtf8Bytes());
        string duplicate = valid.Insert(1, "\"hideDeviceHwid\":false,");
        Assert.Throws<InvalidDataException>(() => SettingsBackup.ReadBytes(System.Text.Encoding.UTF8.GetBytes(duplicate)));
        var slot = new BackupSlot(new string('a', 32), "A", true, false, 24);
        var bad = backup with { Profiles = [slot, slot with { Id = slot.Id.ToUpperInvariant() }] };
        Assert.Throws<InvalidDataException>(() => SettingsBackup.ReadBytes(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(bad)));
        Assert.Throws<InvalidDataException>(() => bad.SerializeToUtf8Bytes());
    }

    [Fact]
    public void UnresolvedLegacyFaceitLabelsAllowUndoWithoutExportingOrRebindingThem()
    {
        var config = new AppConfig { FaceitMoscowServer = "legacy-private-label", FaceitFarServer = "private-far" };
        var backup = SettingsBackup.Capture(config, "carbon");
        var data = backup.SerializeToUtf8Bytes();
        Assert.DoesNotContain("private", System.Text.Encoding.UTF8.GetString(data));
        var parsed = SettingsBackup.ReadBytes(data);
        _ = CatalogIdentity.RestoreKeys(parsed, [], out var missing);
        Assert.Equal(2, missing);
        var restored = new AppConfig();
        parsed.Apply(restored, []);
        Assert.True(UserChains.IsLeaf(restored.FaceitMoscowServer));
        Assert.True(UserChains.IsLeaf(restored.FaceitFarServer));
    }

    [Fact]
    public void FailedLegacySaveKeepsTheEncryptedLink()
    {
        const string url = "https://example.invalid/synthetic";
        Store.Save(new AppConfig { SubscriptionUrl = url });
        var config = Store.Load();
        config.SubscriptionUrl = "";
        using (File.Open(Store.ConfigPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.True(Record.Exception(() => Store.Save(config)) is IOException or UnauthorizedAccessException);
        Assert.Equal(url, Store.Load().SubscriptionUrl);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("""{"language":"en"}""")]
    [InlineData("""{"profiles":null}""")]
    [InlineData("""{"profiles":[{}]}""")]
    [InlineData("""{"profiles":[null]}""")]
    [InlineData("""{"profiles":[{"id":"invalid"}]}""")]
    [InlineData("""{"profiles":[{"id":"11111111111111111111111111111111","meta":null}]}""")]
    [InlineData("""{"profiles":[],"favoriteServers":null}""")]
    [InlineData("""{"profiles":[],"favoriteServers":[null]}""")]
    [InlineData("""{"profiles":[],"tunnels":null}""")]
    [InlineData("""{"profiles":[],"tunnels":[null]}""")]
    [InlineData("""{"profiles":[],"tunnels":[{"id":"one","processes":null}]}""")]
    [InlineData("""{"profiles":[],"tunnels":[{"id":"one","domains":[null]}]}""")]
    [InlineData("""{"profiles":[],"tunnels":[{"id":"one"},{"id":"ONE"}]}""")]
    [InlineData("""{"profiles":[],"speedLimits":[null]}""")]
    public void SemanticallyBrokenPrimaryRecoversVerifiedBackup(string corrupt)
    {
        var profile = SaveProfile();
        File.WriteAllText(Store.ConfigPath, corrupt);
        var recovered = Store.Load();
        Assert.Equal(profile.Id, Assert.Single(recovered.Profiles!).Id);
        Assert.Equal("ru", recovered.Language);
        Assert.Equal(File.ReadAllBytes(Store.ConfigPath), File.ReadAllBytes(BackupPath));
        Assert.Equal(profile.Revision, Assert.Single(Store.Load().Profiles!).Revision);
    }

    [Fact]
    public void BrokenManifestWithoutBackupNeverOverwritesOrphanedProfileData()
    {
        var profile = SaveProfile();
        File.Delete(BackupPath);
        File.WriteAllText(Store.ConfigPath, "{}");
        Assert.Throws<InvalidDataException>(() => Store.Load());
        Assert.Equal("{}", File.ReadAllText(Store.ConfigPath));
        Assert.False(File.Exists(BackupPath));
        Assert.Equal(new byte[] { 1, 2, 3 },
            File.ReadAllBytes(Path.Combine(_root.FullName, "profiles", profile.Revision + ".dat")));
    }

    [Fact]
    public void StaleBackupCannotResurrectAnExplicitlyDeletedProfile()
    {
        SaveProfile();
        byte[] stale = File.ReadAllBytes(BackupPath);
        Store.Save(new AppConfig { Profiles = [] });
        Assert.Empty(Store.Load().Profiles!);
        File.WriteAllBytes(BackupPath, stale);
        File.WriteAllText(Store.ConfigPath, "{");
        Assert.Throws<InvalidDataException>(() => Store.Load());
        Assert.Equal(stale, File.ReadAllBytes(BackupPath));
        Assert.Equal("{", File.ReadAllText(Store.ConfigPath));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void InvalidDraftNeverReplacesEitherCopy(bool settingsOnly)
    {
        SaveProfile();
        var before = File.ReadAllBytes(BackupPath);
        var config = Store.Load();
        config.Tunnels = [null!];
        Assert.Throws<InvalidDataException>(() =>
        {
            if (settingsOnly) Store.SaveProfileJson(config);
            else Store.Save(config);
        });
        Assert.Equal(before, File.ReadAllBytes(Store.ConfigPath));
        Assert.Equal(before, File.ReadAllBytes(BackupPath));
    }

    [Fact]
    public async Task SettingsBackupRestoreHandlesUppercaseGuidAndLockedUiPreferences()
    {
        using var app = Controller();
        await app.InitializeAsync();
        await app.ManageSubscriptionAsync(new("add", Source: SyntheticNode, Title: "Primary"));
        var existing = Assert.Single(Store.Load().Profiles!);

        string backupPath = Path.Combine(_root.FullName, "upper.carbonbackup");
        await app.ExportBackupAsync(backupPath);
        string raw = File.ReadAllText(backupPath).Replace(
            $"\"id\":\"{existing.Id}\"",
            $"\"id\":\"{existing.Id.ToUpperInvariant()}\"",
            StringComparison.OrdinalIgnoreCase);
        File.WriteAllText(backupPath, raw);

        // BuildSummary must match the existing profile case-insensitively (0 missing sources).
        var (backup, preview) = app.InspectBackup(backupPath);
        Assert.Equal(0, preview.MissingSources);

        // Lock ui-preferences.json: restore must STILL succeed and preserve the catalog without duplicating profiles.
        var uiPrefs = new UiPreferencesStore(_root.FullName);
        uiPrefs.Save(new("glacier"));
        using (File.Open(Path.Combine(_root.FullName, "ui-preferences.json"), FileMode.Open, FileAccess.Read, FileShare.None))
        {
            var restored = await app.RestoreBackupAsync(backup);
            Assert.Single(restored.Subscriptions);
            Assert.Equal(existing.Id, restored.Subscriptions[0].Id, ignoreCase: true);
        }
    }
}
