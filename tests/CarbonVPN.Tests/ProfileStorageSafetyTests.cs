using Xunit;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;

namespace CarbonVPN.Tests;

public class ProfileStorageSafetyTests
{
    [Fact]
    public void CorruptConfig_RecoversLastCommittedSettingsWithoutDeletedProfiles()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            var store = new ConfigStore(dir, () => "en");
            var config = store.Load();
            config.Profiles = [new SubscriptionProfile()];
            store.Save(config);
            config.Profiles.Clear();
            config.Language = "ru";
            store.Save(config);
            File.WriteAllText(store.ConfigPath, "{");
            var recovered = store.Load();
            Assert.Empty(recovered.Profiles!);
            Assert.Equal("ru", recovered.Language);
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData("1.2.0", null, "legacy")]
    [InlineData("2.0.0", null, "private")]
    [InlineData("2.1.0", "denied", "denied")]
    [InlineData("2.1.1", "pseudonym", "pseudonym")]
    public void OldProfileLayout_SurvivesUpgradeAndOfflineRestart(string version, string? mode, string expected)
    {
        var dir = Directory.CreateTempSubdirectory("Миграция " + version + "-");
        try
        {
            var store = new ConfigStore(dir.FullName, () => "en");
            string revision = Guid.NewGuid().ToString("N");
            string id = Guid.NewGuid().ToString("N");
            string payload = """{"Url":"https://example.com/feed","Body":"vless://11111111-1111-1111-1111-111111111111@example.com:443#test"}""";
            byte[] data = System.Security.Cryptography.ProtectedData.Protect(
                System.Text.Encoding.UTF8.GetBytes(payload), null, System.Security.Cryptography.DataProtectionScope.CurrentUser);
            string profiles = dir.CreateSubdirectory("profiles").FullName;
            File.WriteAllBytes(Path.Combine(profiles, revision + ".dat"), data);
            string consent = mode == null ? "" : $""", "hwidMode":"{mode}", "hwidOrigin":"https://example.com" """;
            string settings = version == "1.2.0" ? "" : """ "language":"ru","dnsPreset":"quad9","hideDeviceHwid":true, """;
            File.WriteAllText(store.ConfigPath, $$"""
                { {{settings}} "favoriteServers":["test"],"tunnels":[{"id":"one","name":"Работа"}],
                  "profiles":[{"id":"{{id}}","revision":"{{revision}}","alias":"Профиль"{{consent}}}] }
                """);
            store.Load();
            var config = new ConfigStore(dir.FullName, () => "en").Load();
            var profile = Assert.Single(config.Profiles!);
            Assert.Equal(id, profile.Id);
            Assert.Equal(expected, profile.HwidMode);
            if (mode == "pseudonym") Assert.Equal("https://example.com", profile.HwidOrigin);
            Assert.Equal("test", Assert.Single(config.FavoriteServers));
            Assert.Equal("Работа", Assert.Single(config.Tunnels).Name);
            if (version != "1.2.0") Assert.Equal("quad9", config.DnsPreset);
            var entry = new SubscriptionCatalog(dir.FullName).Load(profile);
            Assert.Single(entry.Nodes);
            Assert.False(entry.View.NeedsSource);
            Assert.True(File.Exists(Path.Combine(profiles, revision + ".dat.bak")));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void MissingPrimary_RestoresBackupBeforeFirstRunDefaults()
    {
        var dir = Directory.CreateTempSubdirectory();
        try
        {
            var store = new ConfigStore(dir.FullName, () => "en");
            var config = store.Load();
            config.Language = "ru";
            config.Profiles = [new SubscriptionProfile()];
            store.Save(config);
            File.Delete(store.ConfigPath);
            Assert.Equal(config.Profiles[0].Id, Assert.Single(store.Load().Profiles!).Id);
            Assert.Equal("ru", store.Load().Language);
            Assert.True(File.Exists(store.ConfigPath));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void DamagedPayload_UsesVerifiedEncryptedBackup()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        try
        {
            var catalog = new SubscriptionCatalog(dir);
            string body = "vless://11111111-1111-1111-1111-111111111111@example.com:443#test";
            var source = new SourcePayload("", body);
            var entry = SubscriptionCatalog.Create(new SubscriptionProfile(), source,
                SubscriptionPipeline.Default.Parse(body).Nodes, new SubscriptionMeta());
            var staged = catalog.Stage(entry);
            string path = Path.Combine(dir, "profiles", staged.Profile.Revision + ".dat");
            using (File.Open(path, FileMode.Open, FileAccess.Read, FileShare.None))
                Assert.Equal(staged.Source, catalog.Load(staged.Profile).Source);
            File.WriteAllText(path, "damaged");
            var loaded = catalog.Load(staged.Profile);
            Assert.Equal("recovered", loaded.StorageStatus);
            Assert.Equal(staged.Source, loaded.Source);
            Assert.Equal(File.ReadAllBytes(path + ".bak"), File.ReadAllBytes(path));
            Assert.Null(catalog.Load(staged.Profile).StorageStatus);
            catalog.Retire([staged], []);
            Assert.False(File.Exists(path + ".bak"));
        }
        finally { if (Directory.Exists(dir)) Directory.Delete(dir, true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AReadableCopyFromAnotherProfileOrGenerationCannotReplaceTheActualSource(bool sameProfile)
    {
        var dir = Directory.CreateTempSubdirectory("profile-copy-");
        try
        {
            var catalog = new SubscriptionCatalog(dir.FullName);
            CatalogEntry Write(SubscriptionProfile profile, int port)
            {
                string body = $"proxies:\n  - {{name: Voice, type: http, server: 127.0.0.2, port: {port}}}";
                return catalog.Stage(SubscriptionCatalog.Create(profile, new SourcePayload("", body),
                    SubscriptionPipeline.Default.Parse(body).Nodes, new()));
            }
            var owner = Write(new(), 11201);
            var other = Write(sameProfile ? owner.Profile : new(), 11202);
            string FileName(CatalogEntry entry) => Path.Combine(dir.FullName, "profiles", entry.Profile.Revision + ".dat");
            string original = FileName(owner);
            byte[] expected = File.ReadAllBytes(original);
            byte[] different = File.ReadAllBytes(FileName(other));

            // A healthy primary must repair even a readable, valid but unrelated backup.
            File.WriteAllBytes(original + ".bak", different);
            Assert.Equal(11201, Assert.Single(catalog.Load(owner.Profile).Nodes).Port);
            Assert.Equal(expected, File.ReadAllBytes(original + ".bak"));
            // If the primary was swapped, recover the original from its own copy.
            File.WriteAllBytes(original, different);
            Assert.Equal(11201, Assert.Single(catalog.Load(owner.Profile).Nodes).Port);
            Assert.Equal(expected, File.ReadAllBytes(original));
            // Never boot two copies of a previous revision under the current identity.
            File.WriteAllBytes(original, different);
            File.WriteAllBytes(original + ".bak", different);
            var blocked = catalog.Load(owner.Profile);
            Assert.Empty(blocked.Nodes);
            Assert.Null(blocked.Source);
            Assert.Equal("invalid", blocked.StorageStatus);
            Assert.Equal(11202, Assert.Single(catalog.Load(other.Profile).Nodes).Port);
            Assert.Null(catalog.Load(owner.Profile with { Id = Guid.NewGuid().ToString("N") }).Source);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public void MissingRecordedRevision_IsNotAnUnlinkedProfile()
    {
        string dir = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        var profile = new SubscriptionProfile { Revision = Guid.NewGuid().ToString("N") };
        var entry = new SubscriptionCatalog(dir).Load(profile);
        Assert.False(entry.View.NeedsSource);
        Assert.Equal("missing", entry.StorageStatus);
        Assert.Null(entry.Source);
        Assert.Empty(entry.Nodes);
        Assert.Equal(0, entry.Profile.Meta.NodeCount);
        Assert.False(string.IsNullOrWhiteSpace(entry.Profile.Meta.LastError));
        Assert.Equal(profile.Revision, entry.Profile.Revision);
        Assert.False(Directory.Exists(dir));
    }
}
