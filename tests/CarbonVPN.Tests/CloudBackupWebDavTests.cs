using System.Collections.Concurrent;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Localization;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

/// <summary>
/// Isolated unit & integration tests for encrypted WebDAV backups.
/// Uses an in-process loopback HTTP WebDAV server on ephemeral ports — never touches active VPN,
/// TUN, Windows services, elevation, real user profile, or external network.
/// </summary>
[Collection("ClashLoopback")]
public sealed class CloudBackupWebDavTests
{
    private const string SampleVlessA =
        "vless://11111111-1111-1111-1111-111111111111@198.51.100.10:443?encryption=none&type=tcp&security=tls&sni=example.com#DE%20Frankfurt";
    private const string SampleVlessB =
        "vless://22222222-2222-2222-2222-222222222222@198.51.100.20:443?encryption=none&type=tcp&security=tls&sni=example.net#NL%20Amsterdam";

    // Encryption & Integrity (CloudBackupCrypto)

    [Fact]
    public void CloudBackupCrypto_RoundTrip_UsesUniqueSaltAndNonce_AndHidesPlaintext()
    {
        string sampleJson = """{"version":1,"accent":"sakura","tunnels":[{"id":"secret-tunnel","domains":["private.example.org"]}]}""";
        byte[] plaintext = Encoding.UTF8.GetBytes(sampleJson);

        byte[] enc1 = CloudBackupCrypto.Encrypt(plaintext, "StrongPass#2026", iterations: CloudBackupCrypto.MinIterations);
        byte[] enc2 = CloudBackupCrypto.Encrypt(plaintext, "StrongPass#2026", iterations: CloudBackupCrypto.MinIterations);

        Assert.NotEqual(enc1, enc2);
        Assert.Equal("CVPNENC\0", Encoding.ASCII.GetString(enc1, 0, 8));

        string asciiDump = Encoding.Latin1.GetString(enc1);
        Assert.DoesNotContain("sakura", asciiDump, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("secret-tunnel", asciiDump, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("private.example.org", asciiDump, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("StrongPass", asciiDump, StringComparison.OrdinalIgnoreCase);

        byte[] dec1 = CloudBackupCrypto.Decrypt(enc1, "StrongPass#2026");
        byte[] dec2 = CloudBackupCrypto.Decrypt(enc2, "StrongPass#2026");
        Assert.Equal(plaintext, dec1);
        Assert.Equal(plaintext, dec2);
    }

    [Fact]
    public void CloudBackupCrypto_RejectsWrongPassword_Tampering_InvalidParameters_AndGzipBomb()
    {
        byte[] plaintext = Encoding.UTF8.GetBytes("""{"version":1,"accent":"carbon"}""");
        const string pass = "MySecretVaultKey!99";
        byte[] encrypted = CloudBackupCrypto.Encrypt(plaintext, pass, iterations: CloudBackupCrypto.MinIterations);

        // Wrong password
        var wrongEx = Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(encrypted, "WrongPassword!99"));
        Assert.DoesNotContain("WrongPassword", wrongEx.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(pass, wrongEx.Message, StringComparison.Ordinal);

        // Weak / invalid passwords rejected before encrypting
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Encrypt(plaintext, ""));
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Encrypt(plaintext, "12345"));
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Encrypt(plaintext, "bad\npass"));

        // Tamper header (AAD) — flags/salt/nonce
        byte[] tamperedSalt = (byte[])encrypted.Clone();
        tamperedSalt[20] ^= 0x01;
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(tamperedSalt, pass));

        // Tamper auth tag
        byte[] tamperedTag = (byte[])encrypted.Clone();
        tamperedTag[48] ^= 0x80;
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(tamperedTag, pass));

        // Tamper ciphertext
        byte[] tamperedCipher = (byte[])encrypted.Clone();
        tamperedCipher[^1] ^= 0xFF;
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(tamperedCipher, pass));

        // Bad magic
        byte[] badMagic = (byte[])encrypted.Clone();
        badMagic[0] = (byte)'X';
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(badMagic, pass));

        // Out-of-bounds iteration count downgrade / DoS
        byte[] lowIter = (byte[])encrypted.Clone();
        lowIter[12] = 0; lowIter[13] = 0; lowIter[14] = 0x10; lowIter[15] = 0x00; // 4096
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(lowIter, pass));

        byte[] hugeIter = (byte[])encrypted.Clone();
        hugeIter[12] = 0x7F; hugeIter[13] = 0x00; hugeIter[14] = 0x00; hugeIter[15] = 0x00;
        Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(hugeIter, pass));

        // GZip bomb (validly encrypted gzip stream expanding past 8 MiB limit)
        byte[] bombPlain = new byte[CloudBackupCrypto.MaxPlaintextBytes + 4096];
        byte[] bombEncrypted = EncryptRawCompressedPayloadForTest(bombPlain, pass);
        var bombEx = Assert.Throws<InvalidDataException>(() => CloudBackupCrypto.Decrypt(bombEncrypted, pass));
        Assert.Equal(AppLocalization.T("cloud.crypto.unpackedTooLarge"), bombEx.Message);
    }

    // DPAPI Secret Store (WebDavSecretStore)

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LegacySyncDetailsNeverReachTheUiOrTheNextSave(bool succeeded)
    {
        string tempDir = CreateTempDir();
        try
        {
            var store = new WebDavSecretStore(tempDir);
            const string marker = "legacy-status-canary";
            var legacy = JsonSerializer.SerializeToUtf8Bytes(new
            {
                version = 1, provider = CloudBackupProviders.Yandex, serverUrl = "https://cloud.example.org",
                remotePath = "backup", username = "fixture", password = "test", encryptionPassword = "test-backup",
                lastSyncAction = "upload", lastSyncOk = succeeded, lastSyncAt = DateTimeOffset.UtcNow,
                lastSyncMessage = @"C:\fixture\" + marker
            });
            var entropy = Encoding.UTF8.GetBytes("CarbonVPN.WebDav.v1");
            File.WriteAllBytes(store.FilePath, ProtectedData.Protect(legacy, entropy, DataProtectionScope.CurrentUser));

            var (loaded, error) = store.Load(out string? revision);
            Assert.Null(error);
            Assert.NotNull(loaded);
            var view = WebDavSecretStore.ToPublicStatus(loaded, error);
            Assert.True(view.Configured);
            Assert.Equal(succeeded, view.LastSyncOk);
            Assert.Equal("upload", view.LastSyncAction);
            Assert.DoesNotContain(marker, JsonSerializer.Serialize(view));
            Assert.Equal(AppLocalization.T(succeeded ? "webdav.uploaded" : "webdav.operationFailed"), view.LastSyncMessage);

            Assert.True(store.SaveIfUnchanged(loaded, revision));
            byte[] updated = ProtectedData.Unprotect(File.ReadAllBytes(store.FilePath), entropy, DataProtectionScope.CurrentUser);
            Assert.DoesNotContain(marker, Encoding.UTF8.GetString(updated));
            Assert.Equal(loaded, store.Load().Config);
        }
        finally { CleanupTempDir(tempDir); }
    }

    [Fact]
    public void WebDavSecretStore_UsesWindowsDpapi_HidesPlaintextOnDisk_AndHandlesCorruptFileGracefully()
    {
        string tempDir = CreateTempDir();
        try
        {
            var store = new WebDavSecretStore(tempDir);
            var stored = new WebDavStoredConfig(
                Version: 1,
                Provider: CloudBackupProviders.Yandex,
                ServerUrl: "https://webdav.yandex.ru",
                RemotePath: "CarbonVPN/Home",
                Username: "alice.secret@yandex.ru",
                Password: "yandex-app-password-777",
                EncryptionPassword: "master-e2e-passphrase-999");

            store.Save(stored);
            Assert.True(File.Exists(store.FilePath));

            // Disk file MUST be DPAPI-encrypted (no plaintext secrets or URLs).
            string rawDisk = Encoding.Latin1.GetString(File.ReadAllBytes(store.FilePath));
            Assert.DoesNotContain("alice.secret", rawDisk, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("yandex-app-password-777", rawDisk, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("master-e2e-passphrase-999", rawDisk, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("webdav.yandex.ru", rawDisk, StringComparison.OrdinalIgnoreCase);

            // Round-trip load
            var (loaded, loadError) = store.Load();
            Assert.Null(loadError);
            Assert.NotNull(loaded);
            Assert.Equal(stored.Username, loaded.Username);
            Assert.Equal(stored.Password, loaded.Password);
            Assert.Equal(stored.EncryptionPassword, loaded.EncryptionPassword);

            // Public snapshot exposes only masked username & flags
            CloudBackupStatus pub = WebDavSecretStore.ToPublicStatus(loaded, loadError);
            string pubJson = JsonSerializer.Serialize(pub);
            Assert.True(pub.Configured);
            Assert.True(pub.HasUsername);
            Assert.True(pub.HasPassword);
            Assert.True(pub.HasEncryptionPassword);
            Assert.Equal("al***t@yandex.ru", pub.MaskedUsername);
            Assert.DoesNotContain("alice.secret", pubJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("yandex-app-password-777", pubJson, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("master-e2e-passphrase-999", pubJson, StringComparison.OrdinalIgnoreCase);

            // Corrupt DPAPI file does NOT throw on Load and does NOT silently delete the file
            File.WriteAllBytes(store.FilePath, "corrupted-dpapi-bytes"u8.ToArray());
            var (corruptConfig, corruptError) = store.Load();
            Assert.Null(corruptConfig);
            Assert.NotNull(corruptError);
            Assert.True(File.Exists(store.FilePath));

            File.WriteAllBytes(store.FilePath, []);
            var (empty, error) = store.Load();
            Assert.Null(empty);
            Assert.Equal(AppLocalization.T("webdav.storeCorrupted"), error);

            // Explicit delete cleans up
            store.Delete();
            Assert.False(File.Exists(store.FilePath));
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    // URL & Path Validation (WebDavClient)

    [Fact]
    public void WebDavClient_EnforcesHttps_RejectsUserInfoAndTraversal_AndBuildsProviderPaths()
    {
        // Popular providers
        WebDavEndpoint yandex = WebDavClient.ValidateEndpoint("https://webdav.yandex.ru/", "CarbonVPN");
        Assert.Equal("https://webdav.yandex.ru", yandex.NormalizedServerUrl);
        Assert.Equal("https://webdav.yandex.ru/CarbonVPN/", Assert.Single(yandex.FolderCollectionUris).AbsoluteUri);
        Assert.Equal("https://webdav.yandex.ru/CarbonVPN/carbonvpn-backup.enc", yandex.BackupFileUri.AbsoluteUri);

        WebDavEndpoint nextcloud = WebDavClient.ValidateEndpoint(
            "https://cloud.example.com/remote.php/dav/files/alice/",
            "Backups/My PC");
        Assert.Equal("https://cloud.example.com/remote.php/dav/files/alice", nextcloud.NormalizedServerUrl);
        Assert.Equal(2, nextcloud.FolderCollectionUris.Length);
        Assert.Equal("https://cloud.example.com/remote.php/dav/files/alice/Backups/My%20PC/carbonvpn-backup.enc",
            nextcloud.BackupFileUri.AbsoluteUri);

        WebDavEndpoint koofr = WebDavClient.ValidateEndpoint(
            "https://app.koofr.net/dav/Koofr",
            "CarbonVPN/laptop.cvpnenc");
        Assert.Equal("https://app.koofr.net/dav/Koofr/CarbonVPN/laptop.cvpnenc", koofr.BackupFileUri.AbsoluteUri);

        // Root remote path (empty string)
        WebDavEndpoint rootOnly = WebDavClient.ValidateEndpoint("https://webdav.yandex.ru", "");
        Assert.Empty(rootOnly.FolderCollectionUris);
        Assert.Equal("https://webdav.yandex.ru/carbonvpn-backup.enc", rootOnly.BackupFileUri.AbsoluteUri);

        // Loopback HTTP allowed for isolated tests
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("http://127.0.0.1:45123/dav", "CarbonVPN"));
        WebDavEndpoint loopback = WebDavClient.ValidateEndpoint("http://127.0.0.1:45123/dav", "CarbonVPN", allowTestLoopback: true);
        Assert.Equal("http://127.0.0.1:45123/dav/CarbonVPN/carbonvpn-backup.enc", loopback.BackupFileUri.AbsoluteUri);

        // Reject insecure remote HTTP
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("http://webdav.yandex.ru", "CarbonVPN"));
        // Reject embedded credentials
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("https://user:pass@webdav.yandex.ru", "CarbonVPN"));
        // Reject query/fragment
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("https://webdav.yandex.ru?token=1", "CarbonVPN"));
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("https://dav.example.invalid/dav%0Apath", "CarbonVPN"));
        // Reject path traversal & backslash
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("https://webdav.yandex.ru", "../etc"));
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateEndpoint("https://webdav.yandex.ru", @"CarbonVPN\sub"));
        // Reject colon in username
        Assert.Throws<InvalidDataException>(() => WebDavClient.ValidateCredentials("bad:user", "secret123"));
    }

    // Full Cross-PC E2E Flow Against Local WebDAV Test Server

    [Fact]
    public async Task WebDavBackup_CrossPcUploadPreviewRestoreUndo_AndZeroSecretLeakage()
    {
        const string webDavUser = "sync-user@example.test";
        const string webDavPass = "super-secret-webdav-app-pass";
        const string encPass = "end-to-end-backup-passphrase-2026";

        await using var server = new LocalWebDavTestServer(webDavUser, webDavPass);
        string pcADir = CreateTempDir();
        string pcBDir = CreateTempDir();

        try
        {
            // --- Computer A: configure settings + tunnels + profiles + WebDAV, upload encrypted backup ---
            using var pcA = new VpnController(baseDataDir: pcADir, runtimeDir: TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await pcA.InitializeAsync();
            AppStateSnapshot subA = await pcA.ManageSubscriptionAsync(new("add", Source: SampleVlessA, Title: "MainSub"));
            string nodeIdA = Assert.Single(subA.Servers).Id;
            await pcA.SetFavoriteServersAsync([nodeIdA]);
            await pcA.SetChromeCompatibilityAsync(false);
            await pcA.SetDnsSettingsAsync(dnsPreset: "quad9", regionalDnsPreset: "ru");
            await pcA.SetAntiDpiSettingsAsync(tlsFragmentEnabled: true, tlsFragmentPreset: "aggressive", smuxEnabled: true);
            await pcA.SetSmartRuleAsync("adBlock", true);
            await pcA.SaveTunnelAsync(new TunnelRule
            {
                Id = "work-tunnel",
                Name = "Work Apps Secret Name",
                Icon = "globe",
                Enabled = true,
                AlwaysOn = true,
                RouteMode = TunnelRouteMode.CountryAuto,
                TargetKey = "DE",
                Processes = ["workapp.exe"],
                Domains = ["internal.corp.example"],
                IpCidrs = []
            });
            new UiPreferencesStore(pcADir).Save(new("sakura"));

            AppStateSnapshot savedStateA = await pcA.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Nextcloud,
                ServerUrl: server.BaseUrl + "/remote.php/dav/files/sync-user",
                RemotePath: "Backups/My PC",
                Username: webDavUser,
                Password: webDavPass,
                EncryptionPassword: encPass));

            Assert.True(savedStateA.CloudBackup.Configured);
            Assert.Equal(CloudBackupProviders.Nextcloud, savedStateA.CloudBackup.Provider);
            Assert.Equal("sy***r@example.test", savedStateA.CloudBackup.MaskedUsername);

            // Verify ZERO secret leakage into config.json, local .carbonbackup export, and AppStateSnapshot JSON
            string configJsonA = File.ReadAllText(Path.Combine(pcADir, "config.json"));
            Assert.DoesNotContain(webDavUser, configJsonA, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(webDavPass, configJsonA, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(encPass, configJsonA, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(server.BaseUrl, configJsonA, StringComparison.OrdinalIgnoreCase);

            string localExportPath = Path.Combine(pcADir, "local-check.carbonbackup");
            await pcA.ExportBackupAsync(localExportPath);
            string localExportText = File.ReadAllText(localExportPath);
            Assert.DoesNotContain(webDavUser, localExportText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(webDavPass, localExportText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(encPass, localExportText, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(server.BaseUrl, localExportText, StringComparison.OrdinalIgnoreCase);

            string snapshotJsonA = JsonSerializer.Serialize(savedStateA);
            Assert.DoesNotContain(webDavUser, snapshotJsonA, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(webDavPass, snapshotJsonA, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(encPass, snapshotJsonA, StringComparison.OrdinalIgnoreCase);

            // Connection test before first upload
            CloudBackupTestResult testBefore = await pcA.TestCloudBackupAsync();
            Assert.True(testBefore.Ok);
            Assert.False(testBefore.RemoteBackupExists);

            // Upload encrypted backup (creates nested MKCOL dirs + PUT)
            AppStateSnapshot uploadedStateA = await pcA.UploadCloudBackupAsync();
            Assert.Equal("upload", uploadedStateA.CloudBackup.LastSyncAction);
            Assert.True(uploadedStateA.CloudBackup.LastSyncOk);
            Assert.NotNull(uploadedStateA.CloudBackup.LastSyncAt);
            Assert.NotNull(uploadedStateA.CloudBackup.LastBackupCreatedAt);

            // Verify server stored opaque encrypted bytes (no plaintext tunnels, domains, accent, or subscription URI)
            string expectedRemoteKey = "/remote.php/dav/files/sync-user/Backups/My PC/carbonvpn-backup.enc";
            Assert.True(server.Files.TryGetValue(expectedRemoteKey, out byte[]? remoteBlob));
            Assert.NotNull(remoteBlob);
            Assert.Equal("CVPNENC\0", Encoding.ASCII.GetString(remoteBlob!, 0, 8));
            string remoteAscii = Encoding.Latin1.GetString(remoteBlob!);
            Assert.DoesNotContain("Work Apps Secret Name", remoteAscii, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("internal.corp.example", remoteAscii, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("sakura", remoteAscii, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("11111111", remoteAscii, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("tunnels", remoteAscii, StringComparison.OrdinalIgnoreCase);

            // Connection test after upload reports remote backup exists with size
            CloudBackupTestResult testAfter = await pcA.TestCloudBackupAsync();
            Assert.True(testAfter.Ok);
            Assert.True(testAfter.RemoteBackupExists);
            Assert.Equal(remoteBlob!.Length, testAfter.RemoteBackupSizeBytes);

            // --- Computer B: fresh profile with its own existing settings + subscription ---
            using var pcB = new VpnController(baseDataDir: pcBDir, runtimeDir: TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await pcB.InitializeAsync();
            AppStateSnapshot subB = await pcB.ManageSubscriptionAsync(new("add", Source: SampleVlessB, Title: "LocalPCSub"));
            await pcB.SaveTunnelAsync(new TunnelRule
            {
                Id = "local-only",
                Name = "Local Only Tunnel",
                Icon = "zap",
                Enabled = true,
                RouteMode = TunnelRouteMode.Direct,
                Processes = ["local.exe"]
            });
            new UiPreferencesStore(pcBDir).Save(new("carbon"));

            await pcB.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Nextcloud,
                ServerUrl: server.BaseUrl + "/remote.php/dav/files/sync-user",
                RemotePath: "Backups/My PC",
                Username: webDavUser,
                Password: webDavPass,
                EncryptionPassword: encPass));

            // Step 1 of restore: inspect/preview does NOT mutate Computer B's settings yet!
            var (cloudBackup, summary) = await pcB.InspectCloudBackupAsync();
            Assert.Equal("cloud", summary.Source);
            Assert.False(summary.Undo);
            Assert.Equal(1, summary.Tunnels);
            Assert.Equal(1, summary.PreviousTunnels);
            Assert.Equal(1, summary.Favorites);
            Assert.Equal(1, summary.Profiles);
            Assert.Equal(1, summary.MissingSources);
            Assert.Equal("sakura", summary.Accent);
            Assert.True(pcB.GetSnapshot().ChromeCompatibilityEnabled); // Still untouched before confirm!
            Assert.Equal("carbon", new UiPreferencesStore(pcBDir).Read().Accent);

            // Step 2 of restore: user confirms restore -> applies settings & records undo snapshot!
            AppStateSnapshot restoredB = await pcB.RestoreCloudBackupAsync(cloudBackup);
            Assert.False(restoredB.ChromeCompatibilityEnabled);
            Assert.Equal("quad9", restoredB.DnsPreset);
            Assert.Equal("ru", restoredB.RegionalDnsPreset);
            Assert.True(restoredB.TlsFragmentEnabled);
            Assert.Equal("aggressive", restoredB.TlsFragmentPreset);
            Assert.True(restoredB.SmuxEnabled);
            Assert.True(restoredB.AdBlock.Enabled);
            Assert.False(restoredB.RuDirect.Enabled);
            Assert.Single(restoredB.Tunnels, t => t.Id == "work-tunnel" && t.Domains.Contains("internal.corp.example"));
            Assert.Equal("sakura", new UiPreferencesStore(pcBDir).Read().Accent);
            // Local unrelated subscription on PC B is preserved!
            Assert.Contains(restoredB.Servers, s => s.Id == Assert.Single(subB.Servers).Id);
            // Guard remains off & untouched
            Assert.False(restoredB.GuardEnabled);
            // Cloud sync status updated
            Assert.Equal("restore", restoredB.CloudBackup.LastSyncAction);
            Assert.True(restoredB.CloudBackup.LastSyncOk);
            Assert.NotNull(restoredB.CloudBackup.LastSyncAt);

            // Undo protection: Computer B can revert to its previous settings in 1 click!
            Assert.True(pcB.CanUndoRestore);
            var (undoBackup, undoSummary) = pcB.InspectBackup(null);
            Assert.True(undoSummary.Undo);
            AppStateSnapshot revertedB = await pcB.RestoreBackupAsync(undoBackup);
            Assert.True(revertedB.ChromeCompatibilityEnabled);
            Assert.Single(revertedB.Tunnels, t => t.Id == "local-only");
            Assert.Equal("carbon", new UiPreferencesStore(pcBDir).Read().Accent);
            // Local WebDAV config remains intact after local Undo!
            Assert.True(revertedB.CloudBackup.Configured);
        }
        finally
        {
            CleanupTempDir(pcADir);
            CleanupTempDir(pcBDir);
        }
    }

    // Security: Origin-Bound Secret Reuse & Error Handling

    [Fact]
    public async Task WebDavBackup_OriginChangeBlocksCredentialReuse_AndSameOriginPreservesSecrets()
    {
        await using var serverA = new LocalWebDavTestServer("userA", "passA-secret");
        await using var serverB = new LocalWebDavTestServer("userB", "passB-secret");
        string tempDir = CreateTempDir();
        try
        {
            using var ctrl = new VpnController(baseDataDir: tempDir) { IsSelfTestMode = true };
            await ctrl.InitializeAsync();

            await ctrl.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Custom,
                ServerUrl: serverA.BaseUrl,
                RemotePath: "CarbonVPN",
                Username: "userA",
                Password: "passA-secret",
                EncryptionPassword: "enc-password-1"));

            // Same origin, change only RemotePath with empty secrets -> reuses saved secrets cleanly
            serverA.Directories["/sub"] = true;
            AppStateSnapshot updated = await ctrl.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Custom,
                ServerUrl: serverA.BaseUrl + "/sub",
                RemotePath: "NewFolder"));
            Assert.Equal("NewFolder", updated.CloudBackup.RemotePath);
            CloudBackupTestResult sameOriginTest = await ctrl.TestCloudBackupAsync();
            Assert.True(sameOriginTest.Ok);

            // Changing origin (different port = Server B) with blank secrets MUST fail and NEVER send creds to Server B!
            int requestsBefore = serverB.RequestCount;
            await Assert.ThrowsAsync<InvalidDataException>(() => ctrl.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Custom,
                ServerUrl: serverB.BaseUrl,
                RemotePath: "CarbonVPN")));
            await Assert.ThrowsAsync<InvalidDataException>(() => ctrl.TestCloudBackupAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Custom,
                ServerUrl: serverB.BaseUrl,
                RemotePath: "CarbonVPN")));
            Assert.Equal(requestsBefore, serverB.RequestCount);

            // Clearing config removes webdav.dat and resets status
            AppStateSnapshot cleared = await ctrl.ClearCloudBackupConfigAsync();
            Assert.False(cleared.CloudBackup.Configured);
            Assert.False(File.Exists(Path.Combine(tempDir, "webdav.dat")));
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    [Fact]
    public async Task WebDavBackup_HandlesHttpErrors_Redirects_CryptoErrors_SchemaInjection_AndPreviewMode()
    {
        const string user = "alice-err";
        const string pass = "secret-pass-401";
        const string encPass = "secret-enc-key-2026";
        await using var server = new LocalWebDavTestServer(user, pass);
        string tempDir = CreateTempDir();

        try
        {
            using var ctrl = new VpnController(baseDataDir: tempDir) { IsSelfTestMode = true };
            await ctrl.InitializeAsync();

            await ctrl.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                Provider: CloudBackupProviders.Yandex,
                ServerUrl: server.BaseUrl,
                RemotePath: "CarbonVPN",
                Username: user,
                Password: pass,
                EncryptionPassword: encPass));

            // 1. Wrong WebDAV password -> 401 without echoing secrets
            var ex401 = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                ctrl.TestCloudBackupAsync(new CloudBackupSaveRequest(
                    CloudBackupProviders.Yandex, server.BaseUrl, "CarbonVPN", user, "wrong-webdav-pass")));
            Assert.Equal(AppLocalization.T("webdav.http401", ctrl.Language), ex401.Message);
            Assert.DoesNotContain("wrong-webdav-pass", ex401.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(user, ex401.Message, StringComparison.Ordinal);

            // 2. 404 on restore when backup not yet uploaded
            var ex404 = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.InspectCloudBackupAsync());
            Assert.Equal(AppLocalization.T("webdav.backupNotFound", ctrl.Language), ex404.Message);

            // 3. 403 Forbidden
            server.NextOverride = _ => (403, "Forbidden", [], []);
            var ex403 = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.TestCloudBackupAsync());
            Assert.Contains("403", ex403.Message, StringComparison.Ordinal);

            // 4. 429 Too Many Requests
            server.NextOverride = _ => (429, "Too Many Requests", [], []);
            var ex429 = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.TestCloudBackupAsync());
            Assert.Contains("429", ex429.Message, StringComparison.Ordinal);

            // 5. 507 Insufficient Storage during upload
            server.NextOverride = req => req.Method == "PUT" ? (507, "Insufficient Storage", [], []) : null;
            var ex507 = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.UploadCloudBackupAsync());
            Assert.Contains("507", ex507.Message, StringComparison.Ordinal);

            // 6. 500 Internal Server Error
            server.NextOverride = _ => (500, "Internal Server Error", [], []);
            var ex500 = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.TestCloudBackupAsync());
            Assert.Contains("500", ex500.Message, StringComparison.Ordinal);

            // 7. 405 on PROPFIND with OPTIONS DAV fallback succeeds, without DAV header fails
            server.NextOverride = req => req.Method == "PROPFIND" && req.Path == "/"
                ? (405, "Method Not Allowed", [], [])
                : req.Method == "OPTIONS" ? (200, "OK", new() { ["DAV"] = "1, 2" }, []) : null;
            CloudBackupTestResult optionsFallback = await ctrl.TestCloudBackupAsync();
            Assert.True(optionsFallback.Ok);

            server.NextOverride = req => req.Method == "PROPFIND"
                ? (405, "Method Not Allowed", [], [])
                : req.Method == "OPTIONS" ? (200, "OK", [], []) : null;
            var ex405 = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.TestCloudBackupAsync());
            Assert.Contains("405", ex405.Message, StringComparison.Ordinal);

            // 8. Cross-origin redirect MUST be rejected
            server.NextOverride = _ => (302, "Found", new() { ["Location"] = "https://evil.example/steal" }, []);
            var exRedirect = await Assert.ThrowsAsync<InvalidOperationException>(() => ctrl.TestCloudBackupAsync());
            Assert.Equal(AppLocalization.T("webdav.crossOriginRedirect", ctrl.Language), exRedirect.Message);

            // 9. Same-origin redirect MUST succeed
            bool redirectedOnce = false;
            server.NextOverride = req =>
            {
                if (!redirectedOnce && req.Method == "PROPFIND" && req.Path == "/")
                {
                    redirectedOnce = true;
                    return (307, "Temporary Redirect", new() { ["Location"] = server.BaseUrl + "/redirected/" }, []);
                }
                return null;
            };
            server.Directories.TryAdd("/redirected", true);
            CloudBackupTestResult sameOriginRedirect = await ctrl.TestCloudBackupAsync();
            Assert.True(sameOriginRedirect.Ok);

            // 10. Upload valid backup, then test wrong encryption password & tampered remote bytes
            server.NextOverride = null;
            await ctrl.UploadCloudBackupAsync();

            await ctrl.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                CloudBackupProviders.Yandex, server.BaseUrl, "CarbonVPN", user, pass, "different-wrong-enc-key"));
            var exBadEnc = await Assert.ThrowsAsync<InvalidDataException>(() => ctrl.InspectCloudBackupAsync());
            Assert.Equal(AppLocalization.T("cloud.crypto.decryptFailed", ctrl.Language), exBadEnc.Message);
            Assert.DoesNotContain("different-wrong-enc-key", exBadEnc.Message, StringComparison.Ordinal);

            // Restore correct encryption password, then encrypt malicious unmapped JSON payload into server
            await ctrl.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                CloudBackupProviders.Yandex, server.BaseUrl, "CarbonVPN", user, pass, encPass));
            byte[] evilJson = """{"version":1,"apiSecret":"injected-secret"}"""u8.ToArray();
            server.Files["/CarbonVPN/carbonvpn-backup.enc"] = CloudBackupCrypto.Encrypt(evilJson, encPass, CloudBackupCrypto.MinIterations);
            await Assert.ThrowsAsync<InvalidDataException>(() => ctrl.InspectCloudBackupAsync());

            // 11. Preview mode blocks cloud backup mutations cleanly
            using var preview = new VpnController(baseDataDir: tempDir) { IsPreviewMode = true };
            await preview.InitializeAsync();
            Assert.False(preview.GetSnapshot().CloudBackup.Configured);
            await Assert.ThrowsAsync<InvalidOperationException>(() => preview.UploadCloudBackupAsync());
            await Assert.ThrowsAsync<InvalidOperationException>(() => preview.TestCloudBackupAsync());
            await Assert.ThrowsAsync<InvalidOperationException>(() => preview.InspectCloudBackupAsync());
        }
        finally
        {
            CleanupTempDir(tempDir);
        }
    }

    private sealed class FailedConnection : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            throw new HttpRequestException("sensitive path must stay internal");
    }

    [Fact]
    public async Task ActiveProxyIsTheOnlyWebDavRouteEvenWhenItFails()
    {
        List<int?> routes = [];
        var client = new WebDavClient(port => { routes.Add(port); return new FailedConnection(); });
        var endpoint = WebDavClient.ValidateEndpoint("https://backup.example.invalid", "CarbonVPN");
        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            client.DownloadAsync(endpoint, new("u", "p"), 45678, default));
        Assert.Equal(AppLocalization.T("webdav.connectFailed"), failure.Message);
        Assert.Equal([45678], routes);
    }

    [Theory]
    [InlineData("/backup?changed=1")]
    [InlineData("/backup#target")]
    [InlineData("/backup%0Afile")]
    [InlineData("user")]
    public async Task WebDavRedirectCannotExtendTheApprovedEndpoint(string target)
    {
        await using var server = new LocalWebDavTestServer("u", "p");
        var endpoint = WebDavClient.ValidateEndpoint(server.BaseUrl, "CarbonVPN", allowTestLoopback: true);
        string redirect = target == "user" ? $"http://u@127.0.0.1:{server.Port}/backup" : target;
        server.NextOverride = _ => server.RequestCount == 1
            ? (307, "Temporary Redirect", new() { ["Location"] = redirect }, [])
            : (200, "OK", [], [1]);
        var failure = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new WebDavClient().DownloadAsync(endpoint, new("u", "p"), null, default));
        Assert.Equal(1, server.RequestCount);
        Assert.Equal(AppLocalization.T("webdav.invalidRedirect"), failure.Message);
    }

    [Fact]
    public async Task OnlyTheReviewedRemoteRevisionCanBeOverwritten()
    {
        await using var server = new LocalWebDavTestServer("u", "p");
        var endpoint = WebDavClient.ValidateEndpoint(server.BaseUrl, "CarbonVPN", allowTestLoopback: true);
        var client = new WebDavClient();
        var credentials = new WebDavCredentials("u", "p");
        Task<string?> Put(int data, string? tag = null) =>
            client.UploadAsync(endpoint, credentials, [(byte)data], null, default, tag);
        string? revision = await Put(1);
        Assert.NotNull(revision);
        var first = await client.DownloadAsync(endpoint, credentials, null, default);
        Assert.Equal(revision, first.ETag);
        Assert.NotEqual(revision, await Put(2, revision));
        foreach (var tag in new[] { null, revision, "*" })
        {
            var conflict = await Assert.ThrowsAsync<InvalidOperationException>(() => Put(3, tag));
            Assert.Equal(AppLocalization.T("webdav.conflict"), conflict.Message);
        }
        Assert.Equal(new byte[] { 2 }, Assert.Single(server.Files).Value);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CompletingCloudRestoreCannotReviveOrOverwriteAChangedAccount(bool delete)
    {
        await using var server = new LocalWebDavTestServer("u", "p");
        var dir = CreateTempDir();
        try
        {
            using var ctrl = new VpnController(baseDataDir: dir) { IsSelfTestMode = true };
            await ctrl.InitializeAsync();
            await ctrl.SaveCloudBackupConfigAsync(new(CloudBackupProviders.Yandex, server.BaseUrl, "CarbonVPN",
                "u", "p", "local-test-passphrase"));
            await ctrl.UploadCloudBackupAsync();
            var other = new WebDavSecretStore(dir);
            var (initial, _) = other.Load(out var revision);
            Assert.NotNull(initial);
            Assert.NotNull(initial.RemoteETag);
            var path = Path.Combine(dir, "config.json");
            Assert.True(File.Exists(path));
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(2));
            var (backup, summary) = await ctrl.InspectCloudBackupAsync();
            Assert.True(summary.Older);
            if (delete) other.Delete();
            else other.Save(initial with { Username = "new", LastSyncAction = null });
            Assert.False(other.SaveIfUnchanged(initial, revision));
            await ctrl.RestoreCloudBackupAsync(backup);
            var (latest, _) = other.Load();
            if (delete) Assert.Null(latest);
            else
            {
                Assert.Equal("new", latest?.Username);
                Assert.Null(latest?.LastSyncAction);
            }
        }
        finally { CleanupTempDir(dir); }
    }

    [Fact]
    public async Task WebDavClient_HandlesTimeoutAndOversizedResponseCleanly()
    {
        await using var server = new LocalWebDavTestServer("u", "p");
        WebDavEndpoint endpoint = WebDavClient.ValidateEndpoint(server.BaseUrl, "CarbonVPN", allowTestLoopback: true);
        WebDavCredentials creds = new("u", "p");

        // Timeout
        server.NextOverride = _ =>
        {
            Thread.Sleep(600);
            return (200, "OK", [], []);
        };
        var fastTimeoutClient = new WebDavClient(timeout: TimeSpan.FromMilliseconds(150));
        var timeoutEx = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            fastTimeoutClient.TestConnectionAsync(endpoint, creds, localProxyPort: null, CancellationToken.None));
        Assert.Equal(AppLocalization.T("webdav.timeout"), timeoutEx.Message);

        // Oversized download rejected without OOM
        server.NextOverride = _ => (200, "OK", new() { ["Content-Length"] = (CloudBackupCrypto.MaxEncryptedBytes + 1024).ToString() }, []);
        var normalClient = new WebDavClient();
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            normalClient.DownloadAsync(endpoint, creds, localProxyPort: null, CancellationToken.None));
    }

    // Helpers & In-Process Loopback WebDAV Test Server

    private static byte[] EncryptRawCompressedPayloadForTest(byte[] hugePlaintext, string password)
    {
        byte[] compressed;
        using (var ms = new MemoryStream())
        {
            using (var gzip = new GZipStream(ms, CompressionLevel.SmallestSize, leaveOpen: true))
            {
                gzip.Write(hugePlaintext);
            }
            compressed = ms.ToArray();
        }

        // Build valid CVPNENC v1 container directly around the huge compressed stream.
        byte[] output = new byte[44 + 16 + compressed.Length];
        "CVPNENC\0"u8.CopyTo(output.AsSpan(0, 8));
        output[8] = 1; // version
        output[9] = 1; // PBKDF2-SHA256
        output[10] = 1; // AES-256-GCM
        output[11] = 1; // GZip flag
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(12, 4), CloudBackupCrypto.MinIterations);
        System.Security.Cryptography.RandomNumberGenerator.Fill(output.AsSpan(16, 16)); // salt
        System.Security.Cryptography.RandomNumberGenerator.Fill(output.AsSpan(32, 12)); // nonce
        byte[] key = System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            output.AsSpan(16, 16),
            CloudBackupCrypto.MinIterations,
            System.Security.Cryptography.HashAlgorithmName.SHA256,
            32);
        using var aes = new System.Security.Cryptography.AesGcm(key, 16);
        aes.Encrypt(
            output.AsSpan(32, 12),
            compressed,
            output.AsSpan(60),
            output.AsSpan(44, 16),
            associatedData: output.AsSpan(0, 44));
        return output;
    }

    private static string CreateTempDir()
    {
        string path = Path.Combine(Path.GetTempPath(), "CarbonVPN-WebDavTest-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void CleanupTempDir(string dir)
    {
        try
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
        catch { }
    }

    private sealed record TestRequest(string Method, string Path, Dictionary<string, string> Headers, byte[] Body);

    private sealed class LocalWebDavTestServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Task _loopTask;
        private readonly string _expectedAuthHeader;
        private int _requestCount;

        public LocalWebDavTestServer(string username, string password)
        {
            _expectedAuthHeader = "Basic " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"{username}:{password}"));
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            Directories["/"] = true;
            Directories["/remote.php"] = true;
            Directories["/remote.php/dav"] = true;
            Directories["/remote.php/dav/files"] = true;
            Directories["/remote.php/dav/files/sync-user"] = true;
            _loopTask = Task.Run(AcceptLoopAsync);
        }

        public int Port { get; }
        public string BaseUrl => $"http://127.0.0.1:{Port}";
        public int RequestCount => Volatile.Read(ref _requestCount);
        public ConcurrentDictionary<string, bool> Directories { get; } = new(StringComparer.Ordinal);
        public ConcurrentDictionary<string, byte[]> Files { get; } = new(StringComparer.Ordinal);
        public Func<TestRequest, (int Status, string Reason, Dictionary<string, string> Headers, byte[] Body)?>? NextOverride { get; set; }

        private async Task AcceptLoopAsync()
        {
            while (!_cts.IsCancellationRequested)
            {
                TcpClient? client = null;
                try
                {
                    client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                    _ = Task.Run(() => HandleClientAsync(client), _cts.Token);
                }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch { client?.Dispose(); }
            }
        }

        private async Task HandleClientAsync(TcpClient client)
        {
            using (client)
            {
                client.ReceiveTimeout = 5000;
                client.SendTimeout = 5000;
                await using NetworkStream stream = client.GetStream();
                TestRequest? req = await ReadRequestAsync(stream).ConfigureAwait(false);
                if (req is null) return;

                Interlocked.Increment(ref _requestCount);

                var (status, reason, headers, body) = ProcessRequest(req);
                await WriteResponseAsync(stream, status, reason, headers, body, req.Method == "HEAD").ConfigureAwait(false);
            }
        }

        private (int Status, string Reason, Dictionary<string, string> Headers, byte[] Body) ProcessRequest(TestRequest req)
        {
            if (!req.Headers.TryGetValue("Authorization", out string? auth) ||
                !string.Equals(auth, _expectedAuthHeader, StringComparison.Ordinal))
            {
                return (401, "Unauthorized", new() { ["WWW-Authenticate"] = "Basic realm=\"WebDAV\"" }, []);
            }

            if (NextOverride is { } ov)
            {
                var custom = ov(req);
                if (custom.HasValue)
                {
                    return custom.Value;
                }
            }

            string decodedPath = Uri.UnescapeDataString(req.Path);
            string normalized = "/" + decodedPath.Trim('/');
            if (normalized == "/") normalized = "/";

            switch (req.Method)
            {
                case "OPTIONS":
                    return (200, "OK", new() { ["DAV"] = "1, 2", ["Allow"] = "OPTIONS, PROPFIND, MKCOL, GET, HEAD, PUT" }, []);

                case "PROPFIND":
                    if (Files.TryGetValue(normalized, out byte[]? fileBytes))
                    {
                        string xml = $"""
                            <?xml version="1.0" encoding="utf-8"?>
                            <d:multistatus xmlns:d="DAV:">
                              <d:response>
                                <d:href>{req.Path}</d:href>
                                <d:propstat>
                                  <d:prop>
                                    <d:getcontentlength>{fileBytes.Length}</d:getcontentlength>
                                    <d:getlastmodified>{DateTimeOffset.UtcNow:R}</d:getlastmodified>
                                  </d:prop>
                                  <d:status>HTTP/1.1 200 OK</d:status>
                                </d:propstat>
                              </d:response>
                            </d:multistatus>
                            """;
                        return (207, "Multi-Status", new() { ["Content-Type"] = "application/xml; charset=utf-8" }, Encoding.UTF8.GetBytes(xml));
                    }

                    if (Directories.ContainsKey(normalized))
                    {
                        const string xml = """<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:"><d:response><d:propstat><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response></d:multistatus>""";
                        return (207, "Multi-Status", new() { ["Content-Type"] = "application/xml; charset=utf-8" }, Encoding.UTF8.GetBytes(xml));
                    }

                    return (404, "Not Found", [], []);

                case "MKCOL":
                    if (Directories.ContainsKey(normalized))
                    {
                        return (405, "Method Not Allowed", [], []);
                    }

                    string parentDir = GetParent(normalized);
                    if (!Directories.ContainsKey(parentDir))
                    {
                        return (409, "Conflict", [], []);
                    }

                    Directories[normalized] = true;
                    return (201, "Created", [], []);

                case "PUT":
                    string fileParent = GetParent(normalized);
                    if (!Directories.ContainsKey(fileParent))
                    {
                        return (409, "Conflict", [], []);
                    }

                    bool existed = Files.TryGetValue(normalized, out var before);
                    if (existed ? req.Headers.GetValueOrDefault("If-Match") != Tag(before!) :
                        req.Headers.GetValueOrDefault("If-None-Match") != "*")
                        return (412, "Precondition Failed", [], []);
                    Files[normalized] = req.Body;
                    return (existed ? 204 : 201, existed ? "No Content" : "Created",
                        new() { ["ETag"] = Tag(req.Body) }, []);

                case "GET":
                case "HEAD":
                    if (Files.TryGetValue(normalized, out byte[]? data))
                    {
                        return (200, "OK", new() { ["Content-Type"] = "application/octet-stream", ["ETag"] = Tag(data) }, data);
                    }

                    return (404, "Not Found", [], []);

                default:
                    return (405, "Method Not Allowed", [], []);
            }
        }

        private static string Tag(byte[] data) =>
            $"\"{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data))}\"";

        private static string GetParent(string normalizedPath)
        {
            int idx = normalizedPath.LastIndexOf('/');
            return idx <= 0 ? "/" : normalizedPath[..idx];
        }

        private static async Task<TestRequest?> ReadRequestAsync(NetworkStream stream)
        {
            using var headerBuf = new MemoryStream();
            byte[] one = new byte[1];
            int matched = 0;
            while (headerBuf.Length < 32768)
            {
                int n = await stream.ReadAsync(one.AsMemory(0, 1)).ConfigureAwait(false);
                if (n == 0) return null;
                byte b = one[0];
                headerBuf.WriteByte(b);
                matched = (matched, b) switch
                {
                    (0, (byte)'\r') => 1,
                    (1, (byte)'\n') => 2,
                    (2, (byte)'\r') => 3,
                    (3, (byte)'\n') => 4,
                    (_, (byte)'\r') => 1,
                    _ => 0
                };
                if (matched == 4) break;
            }

            string headerText = Encoding.ASCII.GetString(headerBuf.ToArray());
            string[] lines = headerText.Split("\r\n", StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length == 0) return null;

            string[] startParts = lines[0].Split(' ');
            if (startParts.Length < 2) return null;
            string method = startParts[0];
            string path = startParts[1];

            Dictionary<string, string> headers = new(StringComparer.OrdinalIgnoreCase);
            for (int i = 1; i < lines.Length; i++)
            {
                int colon = lines[i].IndexOf(':');
                if (colon > 0)
                {
                    headers[lines[i][..colon].Trim()] = lines[i][(colon + 1)..].Trim();
                }
            }

            byte[] body = [];
            if (headers.TryGetValue("Content-Length", out string? lenStr) &&
                int.TryParse(lenStr, out int len) && len > 0)
            {
                body = new byte[len];
                int read = 0;
                while (read < len)
                {
                    int chunk = await stream.ReadAsync(body.AsMemory(read, len - read)).ConfigureAwait(false);
                    if (chunk == 0) break;
                    read += chunk;
                }
            }

            return new TestRequest(method, path, headers, body);
        }

        private static async Task WriteResponseAsync(
            NetworkStream stream,
            int status,
            string reason,
            Dictionary<string, string> headers,
            byte[] body,
            bool suppressBody)
        {
            StringBuilder sb = new();
            sb.Append($"HTTP/1.1 {status} {reason}\r\n");
            if (!headers.ContainsKey("Content-Length"))
            {
                sb.Append($"Content-Length: {body.Length}\r\n");
            }
            sb.Append("Connection: close\r\n");
            foreach (var kv in headers)
            {
                sb.Append($"{kv.Key}: {kv.Value}\r\n");
            }
            sb.Append("\r\n");

            byte[] headBytes = Encoding.ASCII.GetBytes(sb.ToString());
            await stream.WriteAsync(headBytes).ConfigureAwait(false);
            if (!suppressBody && body.Length > 0)
            {
                await stream.WriteAsync(body).ConfigureAwait(false);
            }
            await stream.FlushAsync().ConfigureAwait(false);
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try { await _loopTask.ConfigureAwait(false); } catch { }
            _cts.Dispose();
        }
    }

    [Fact]
    public async Task LockedWebDavFileReportsBusyWithoutFalseDpapiOrSyncConflict()
    {
        string dir = CreateTempDir();
        try
        {
            var store = new WebDavSecretStore(dir);
            string file = Path.Combine(dir, "webdav.dat");
            File.WriteAllBytes(file, [1, 2, 3, 4]);

            // Hold exclusive lock on webdav.dat.lock (simulating another process) -> must report config.busy, not DPAPI.
            using (DataFileLock.Acquire(file))
            {
                var (loaded, err) = store.Load(out string? rev);
                Assert.Null(loaded);
                Assert.Null(rev);
                Assert.Equal(AppLocalization.T("config.busy"), err);
            }

            // Hold sharing lock on webdav.dat itself -> SaveConfigAsync must throw config.busy, NOT webdav.syncInProgress.
            using var app = new VpnController(dir, TestPaths.ResolveRuntimeDir()) { IsSelfTestMode = true };
            await app.InitializeAsync();
            using (File.Open(file, FileMode.Open, FileAccess.Read, FileShare.None))
            {
                var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                    app.SaveCloudBackupConfigAsync(new CloudBackupSaveRequest(
                        Provider: CloudBackupProviders.Nextcloud,
                        ServerUrl: "https://dav.example.invalid/dav",
                        RemotePath: "CarbonVPN",
                        Username: "user",
                        Password: "password123",
                        EncryptionPassword: "backup-password-123")));
                Assert.Equal(AppLocalization.T("config.busy"), ex.Message);
                Assert.NotEqual(AppLocalization.T("webdav.syncInProgress"), ex.Message);
            }
        }
        finally { try { Directory.Delete(dir, recursive: true); } catch { } }
    }
}
