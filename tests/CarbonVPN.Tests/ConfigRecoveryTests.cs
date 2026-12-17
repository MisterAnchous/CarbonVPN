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

    [Fact]
    public void ExplicitClearInEarlierClientStillWinsOverOldBackupAndPayload()
    {
        SaveProfile();
        File.WriteAllText(Store.ConfigPath, """{"profiles":[],"language":"ru"}""");
        Assert.Empty(Store.Load().Profiles!);
        File.Delete(Store.ConfigPath);
        Assert.Empty(Store.Load().Profiles!);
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
}
