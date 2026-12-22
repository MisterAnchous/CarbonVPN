using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CarbonVPN.Core.Models;
using CarbonVPN.Core.Services;
using Xunit;

namespace CarbonVPN.Tests;

public sealed class ReleaseSigningTests
{
    private const string ReleasesBase = "https://github.com/MisterAnchous/CarbonVPN/releases";
    private static readonly DateTimeOffset FixedNowUtc = new(2026, 12, 14, 12, 0, 0, TimeSpan.Zero);

    private sealed class StubHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            ct.ThrowIfCancellationRequested();
            HttpResponseMessage response = responder(request);
            response.RequestMessage ??= request;
            return Task.FromResult(response);
        }
    }

    private sealed class EphemeralKeyRing : IDisposable
    {
        public ECDsa Primary { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public ECDsa Backup { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public ECDsa NextBackup { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        public ECDsa Attacker { get; } = ECDsa.Create(ECCurve.NamedCurves.nistP256);

        public string PrimaryId => "carbonvpn-test-primary-2026";
        public string BackupId => "carbonvpn-test-backup-2026";
        public string NextBackupId => "carbonvpn-test-backup-2027";
        public string AttackerId => "attacker-key-2026";

        public ReleaseTrustStore CreateInitialTrustStore() => ReleaseTrustStore.FromKeys(
        [
            new TrustedReleaseKey(PrimaryId, "primary", Primary.ExportSubjectPublicKeyInfoPem()),
            new TrustedReleaseKey(BackupId, "backup", Backup.ExportSubjectPublicKeyInfoPem())
        ]);

        public ReleaseTrustStore CreateRotatedTrustStore() => ReleaseTrustStore.FromKeys(
        [
            new TrustedReleaseKey(BackupId, "primary", Backup.ExportSubjectPublicKeyInfoPem()),
            new TrustedReleaseKey(NextBackupId, "backup", NextBackup.ExportSubjectPublicKeyInfoPem())
        ],
        revokedKeyIds: [PrimaryId]);

        public void Dispose()
        {
            Primary.Dispose();
            Backup.Dispose();
            NextBackup.Dispose();
            Attacker.Dispose();
        }
    }

    private static byte[] BuildSyntheticPortableZip(string versionMarker, bool padOverOneMegabyte = true)
    {
        using MemoryStream ms = new();
        using (ZipArchive zip = new(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            void Add(string entryName, byte[] content)
            {
                ZipArchiveEntry entry = zip.CreateEntry(entryName, CompressionLevel.NoCompression);
                using Stream s = entry.Open();
                s.Write(content, 0, content.Length);
            }

            Add("CarbonVPN.exe", Encoding.UTF8.GetBytes($"MZ-FAKE-EXE-{versionMarker}"));
            Add("CarbonVPN.dll", Encoding.UTF8.GetBytes($"DLL-{versionMarker}"));
            Add("CarbonVPN.Core.dll", Encoding.UTF8.GetBytes($"CORE-{versionMarker}"));
            Add("CarbonVPN.deps.json", Encoding.UTF8.GetBytes("{}"));
            Add("CarbonVPN.runtimeconfig.json", Encoding.UTF8.GetBytes("{}"));
            Add("wwwroot/index.html", Encoding.UTF8.GetBytes($"<html>{versionMarker}</html>"));
            Add("runtime/mihomo.exe", Encoding.UTF8.GetBytes($"MIHOMO-{versionMarker}"));
            if (padOverOneMegabyte)
            {
                byte[] pad = new byte[1024 * 1024 + 4096];
                RandomNumberGenerator.Fill(pad);
                Add("runtime/payload.bin", pad);
            }
        }
        return ms.ToArray();
    }

    private static byte[] BuildSyntheticSetupBytes(int length = 1024 * 1024 + 128)
    {
        byte[] data = new byte[length];
        RandomNumberGenerator.Fill(data);
        data[0] = 0x4D;
        data[1] = 0x5A;
        return data;
    }

    private static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    private static byte[] BuildManifestBytes(
        string version,
        byte[] setupBytes,
        byte[] portableZipBytes,
        string project = ReleaseManifestVerifier.ExpectedProject,
        string architecture = ReleaseManifestVerifier.ExpectedArchitecture,
        DateTimeOffset? issuedAtUtc = null,
        DateTimeOffset? expiresAtUtc = null,
        string? tagOverride = null,
        Dictionary<string, object>? extraRootFields = null)
    {
        DateTimeOffset issued = issuedAtUtc ?? FixedNowUtc.AddDays(-1);
        DateTimeOffset expires = expiresAtUtc ?? FixedNowUtc.AddDays(180);
        string setupName = $"CarbonVPN-Setup-{version}-win-x64.exe";
        string portableName = $"CarbonVPN-v{version}-win-x64.zip";
        byte[] sourceBytes = Encoding.UTF8.GetBytes("synthetic-gpl-source-archive");
        string sumsText =
            $"{Sha256Hex(setupBytes)}  {setupName}\n" +
            $"{Sha256Hex(portableZipBytes)}  {portableName}\n" +
            $"{Sha256Hex(sourceBytes)}  mihomo-carbon-source.zip\n";
        byte[] sumsBytes = Encoding.UTF8.GetBytes(sumsText);

        var root = new Dictionary<string, object>
        {
            ["schemaVersion"] = 1,
            ["project"] = project,
            ["version"] = version,
            ["tag"] = tagOverride ?? ("v" + version),
            ["architecture"] = architecture,
            ["issuedAtUtc"] = issued.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["expiresAtUtc"] = expires.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"),
            ["files"] = new object[]
            {
                new { name = setupName, kind = "installer", size = (long)setupBytes.Length, sha256 = Sha256Hex(setupBytes) },
                new { name = portableName, kind = "portable", size = (long)portableZipBytes.Length, sha256 = Sha256Hex(portableZipBytes) },
                new { name = "SHA256SUMS.txt", kind = "checksums", size = (long)sumsBytes.Length, sha256 = Sha256Hex(sumsBytes) },
                new { name = "mihomo-carbon-source.zip", kind = "core-source", size = (long)sourceBytes.Length, sha256 = Sha256Hex(sourceBytes) }
            }
        };

        if (extraRootFields is not null)
        {
            foreach (var kv in extraRootFields)
            {
                root[kv.Key] = kv.Value;
            }
        }

        string json = JsonSerializer.Serialize(root, new JsonSerializerOptions { WriteIndented = true });
        return Encoding.UTF8.GetBytes(json.Replace("\r\n", "\n", StringComparison.Ordinal) + "\n");
    }

    private static string BuildGitHubApiReleaseJson(
        string tag,
        string setupName,
        byte[] setupBytes,
        string portableName,
        byte[] portableBytes,
        bool includeManifest = true,
        bool includeSignature = true,
        string? setupDigestOverride = null,
        string? portableDigestOverride = null,
        long? setupSizeOverride = null,
        long? portableSizeOverride = null)
    {
        List<object> assets =
        [
            new
            {
                name = setupName,
                browser_download_url = $"{ReleasesBase}/download/{tag}/{setupName}",
                size = setupSizeOverride ?? setupBytes.Length,
                digest = "sha256:" + (setupDigestOverride ?? Sha256Hex(setupBytes))
            },
            new
            {
                name = portableName,
                browser_download_url = $"{ReleasesBase}/download/{tag}/{portableName}",
                size = portableSizeOverride ?? portableBytes.Length,
                digest = "sha256:" + (portableDigestOverride ?? Sha256Hex(portableBytes))
            },
            new
            {
                name = "mihomo-carbon-source.zip",
                browser_download_url = $"{ReleasesBase}/download/{tag}/mihomo-carbon-source.zip",
                size = 2048
            },
            new
            {
                name = "SHA256SUMS.txt",
                browser_download_url = $"{ReleasesBase}/download/{tag}/SHA256SUMS.txt",
                size = 256
            }
        ];

        if (includeManifest)
        {
            assets.Add(new
            {
                name = ReleaseManifestVerifier.ManifestFileName,
                browser_download_url = $"{ReleasesBase}/download/{tag}/{ReleaseManifestVerifier.ManifestFileName}",
                size = 1024
            });
        }

        if (includeSignature)
        {
            assets.Add(new
            {
                name = ReleaseManifestVerifier.SignatureFileName,
                browser_download_url = $"{ReleasesBase}/download/{tag}/{ReleaseManifestVerifier.SignatureFileName}",
                size = 256
            });
        }

        return JsonSerializer.Serialize(new
        {
            tag_name = tag,
            html_url = $"{ReleasesBase}/tag/{tag}",
            published_at = FixedNowUtc.ToString("yyyy-MM-ddTHH:mm:ssZ"),
            body = "Release notes",
            assets
        });
    }

    private static AppUpdateService CreateService(
        ReleaseTrustStore store,
        Func<HttpRequestMessage, HttpResponseMessage> responder,
        DateTimeOffset? nowUtc = null) =>
        new(_ => new StubHandler(responder), store, () => nowUtc ?? FixedNowUtc);

    [Fact]
    public void TrustStore_EnforcesP256_DistinctKeys_AndFailsClosedWhenUnconfigured()
    {
        using EphemeralKeyRing keys = new();

        // Empty / unconfigured store fails closed.
        ReleaseTrustStore empty = ReleaseTrustStore.FromKeys([]);
        Assert.False(empty.HasActiveKeys);
        Assert.False(empty.IsProductionConfigured);

        byte[] setup = BuildSyntheticSetupBytes(2048);
        byte[] zip = BuildSyntheticPortableZip("2.1.0", padOverOneMegabyte: false);
        byte[] manifest = BuildManifestBytes("2.1.0", setup, zip);
        byte[] sig = TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId);

        var exEmpty = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(manifest, sig, empty, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.NoTrustedKeysConfigured, exEmpty.ErrorCode);

        // Duplicate primary == backup public key is rejected.
        string samePem = keys.Primary.ExportSubjectPublicKeyInfoPem();
        Assert.Throws<ArgumentException>(() => ReleaseTrustStore.FromKeys(
        [
            new TrustedReleaseKey(keys.PrimaryId, "primary", samePem),
            new TrustedReleaseKey(keys.BackupId, "backup", samePem)
        ]));

        // Non-P-256 curve (P-384) is rejected.
        using ECDsa p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        Assert.Throws<CryptographicException>(() => ReleaseTrustStore.FromKeys(
        [
            new TrustedReleaseKey(keys.PrimaryId, "primary", p384.ExportSubjectPublicKeyInfoPem())
        ]));

        // Valid primary + backup store reports IsProductionConfigured = true.
        ReleaseTrustStore validStore = keys.CreateInitialTrustStore();
        Assert.True(validStore.IsProductionConfigured);
    }

    [Fact]
    public async Task TamperingOneByte_InSetupZipOrManifest_BlocksClientAndElevatedUpdater()
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore store = keys.CreateInitialTrustStore();
        byte[] setup = BuildSyntheticSetupBytes();
        byte[] zip = BuildSyntheticPortableZip("2.1.0");
        byte[] manifest = BuildManifestBytes("2.1.0", setup, zip);
        byte[] sig = TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId);

        // 1. Tamper 1 byte in release.json (even trailing whitespace) -> InvalidSignature.
        byte[] tamperedManifest = (byte[])manifest.Clone();
        tamperedManifest[^1] = (byte)' ';
        var exManifest = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(tamperedManifest, sig, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.InvalidSignature, exManifest.ErrorCode);

        // 2. Tamper 1 byte in Setup.exe served from GitHub -> blocked in elevated stager (exit 25).
        byte[] tamperedSetup = (byte[])setup.Clone();
        tamperedSetup[128] ^= 0x01;

        string apiJson = BuildGitHubApiReleaseJson(
            "v2.1.0",
            "CarbonVPN-Setup-2.1.0-win-x64.exe", setup,
            "CarbonVPN-v2.1.0-win-x64.zip", zip);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"cvpn_sign_tamper_{Guid.NewGuid():N}");
        string installDir = Path.Combine(tempRoot, "install");
        string stagingDir = Path.Combine(tempRoot, "staging");
        Directory.CreateDirectory(installDir);
        string sentinelExe = Path.Combine(installDir, "CarbonVPN.exe");
        await File.WriteAllTextAsync(sentinelExe, "ORIGINAL-WORKING-INSTALL-2.0.0");
        await File.WriteAllTextAsync(Path.Combine(installDir, "unins000.exe"), "UNINS");

        try
        {
            bool helperLaunched = false;
            var svc = CreateService(store, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(apiJson) },
                ReleasesBase + "/download/v2.1.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifest) },
                ReleasesBase + "/download/v2.1.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(sig) },
                ReleasesBase + "/download/v2.1.0/CarbonVPN-Setup-2.1.0-win-x64.exe" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(tamperedSetup) },
                _ => new(HttpStatusCode.NotFound)
            });

            var ctx = new AppUpdateService.ElevatedStagerContext(
                IsElevated: () => true,
                GetSelfPath: () => sentinelExe,
                ValidateElevatedPath: _ => true,
                GetCurrentVersion: () => "2.0.0",
                CreateProtectedStagingDir: () => { Directory.CreateDirectory(stagingDir); return stagingDir; },
                LaunchHelperScript: (_, _) => helperLaunched = true);

            int exitCode = await svc.RunElevatedUpdateStagerCoreAsync(Environment.ProcessId, null, false, null, ctx);
            Assert.Equal(25, exitCode);
            Assert.False(helperLaunched);
            Assert.False(Directory.Exists(stagingDir));
            Assert.Equal("ORIGINAL-WORKING-INSTALL-2.0.0", await File.ReadAllTextAsync(sentinelExe));

            // 3. Tamper 1 byte in portable ZIP -> blocked in DownloadAndPrepareUpdateAsync.
            byte[] tamperedZip = (byte[])zip.Clone();
            tamperedZip[zip.Length / 2] ^= 0x01;
            string portableDir = Path.Combine(tempRoot, "portable");
            Directory.CreateDirectory(portableDir);
            string portableExe = Path.Combine(portableDir, "CarbonVPN.exe");
            await File.WriteAllTextAsync(portableExe, "ORIGINAL-PORTABLE-2.0.0");

            var portableSvc = CreateService(store, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(apiJson) },
                ReleasesBase + "/download/v2.1.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifest) },
                ReleasesBase + "/download/v2.1.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(sig) },
                ReleasesBase + "/download/v2.1.0/CarbonVPN-v2.1.0-win-x64.zip" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(tamperedZip) },
                _ => new(HttpStatusCode.NotFound)
            });

            AppUpdateInfo updateInfo = await portableSvc.CheckForUpdatesAsync("2.0.0", portableDir, null);
            Assert.True(updateInfo.UpdateAvailable);

            var zipEx = await Assert.ThrowsAsync<ReleaseVerificationException>(() =>
                portableSvc.DownloadAndPrepareUpdateAsync(updateInfo, portableDir, false, Environment.ProcessId, null, null));
            Assert.Equal(ReleaseVerificationError.AssetHashMismatch, zipEx.ErrorCode);
            Assert.Equal("ORIGINAL-PORTABLE-2.0.0", await File.ReadAllTextAsync(portableExe));
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task SimultaneousFileAndHashReplacement_IsBlockedEvenIfGitHubAccountCompromised()
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore store = keys.CreateInitialTrustStore();
        byte[] genuineSetup = BuildSyntheticSetupBytes();
        byte[] genuineZip = BuildSyntheticPortableZip("2.1.0");
        byte[] genuineManifest = BuildManifestBytes("2.1.0", genuineSetup, genuineZip);
        byte[] genuineSig = TestManifestSigner.Sign(genuineManifest, keys.Primary, keys.PrimaryId);

        // Attacker replaces Setup.exe AND updates GitHub's digest to match malicious bytes.
        byte[] evilSetup = BuildSyntheticSetupBytes(genuineSetup.Length);
        string evilApiJson = BuildGitHubApiReleaseJson(
            "v2.1.0",
            "CarbonVPN-Setup-2.1.0-win-x64.exe", evilSetup,
            "CarbonVPN-v2.1.0-win-x64.zip", genuineZip,
            setupDigestOverride: Sha256Hex(evilSetup));

        string tempDir = Path.Combine(Path.GetTempPath(), $"cvpn_compromised_gh_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        await File.WriteAllTextAsync(Path.Combine(tempDir, "unins000.exe"), "UNINS");

        try
        {
            // Case A: Attacker keeps original release.json + release.json.sig -> GitHub digest conflicts with signed manifest.
            var svcKeepManifest = CreateService(store, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(evilApiJson) },
                ReleasesBase + "/download/v2.1.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(genuineManifest) },
                ReleasesBase + "/download/v2.1.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(genuineSig) },
                _ => new(HttpStatusCode.NotFound)
            });
            var exA = await Assert.ThrowsAsync<ReleaseVerificationException>(() =>
                svcKeepManifest.CheckForUpdatesAsync("2.0.0", tempDir, null));
            Assert.Equal(ReleaseVerificationError.AssetHashMismatch, exA.ErrorCode);

            // Case B: Attacker ALSO rewrites release.json with evil Setup hash, keeping original signature -> InvalidSignature.
            byte[] evilManifest = BuildManifestBytes("2.1.0", evilSetup, genuineZip);
            var svcRewrittenManifest = CreateService(store, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(evilApiJson) },
                ReleasesBase + "/download/v2.1.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(evilManifest) },
                ReleasesBase + "/download/v2.1.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(genuineSig) },
                _ => new(HttpStatusCode.NotFound)
            });
            var exB = await Assert.ThrowsAsync<ReleaseVerificationException>(() =>
                svcRewrittenManifest.CheckForUpdatesAsync("2.0.0", tempDir, null));
            Assert.Equal(ReleaseVerificationError.InvalidSignature, exB.ErrorCode);

            // Case C: Attacker ALSO re-signs evilManifest with attacker's own key -> UntrustedKey / InvalidSignature.
            byte[] attackerSigForgedId = TestManifestSigner.Sign(evilManifest, keys.Attacker, keys.PrimaryId);
            var svcForgedSig = CreateService(store, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(evilApiJson) },
                ReleasesBase + "/download/v2.1.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(evilManifest) },
                ReleasesBase + "/download/v2.1.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(attackerSigForgedId) },
                _ => new(HttpStatusCode.NotFound)
            });
            var exC = await Assert.ThrowsAsync<ReleaseVerificationException>(() =>
                svcForgedSig.CheckForUpdatesAsync("2.0.0", tempDir, null));
            Assert.Equal(ReleaseVerificationError.InvalidSignature, exC.ErrorCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void WrongKey_NetworkKeyInjection_AndDuplicateJsonProperties_AreBlocked()
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore store = keys.CreateInitialTrustStore();
        byte[] setup = BuildSyntheticSetupBytes(4096);
        byte[] zip = BuildSyntheticPortableZip("2.1.0", padOverOneMegabyte: false);
        byte[] manifest = BuildManifestBytes("2.1.0", setup, zip);

        // 1. Unknown keyId signed by attacker key -> UntrustedKey.
        byte[] unknownKeySig = TestManifestSigner.Sign(manifest, keys.Attacker, keys.AttackerId);
        var exUnknown = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(manifest, unknownKeySig, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.UntrustedKey, exUnknown.ErrorCode);

        // 2. Network key substitution attempt: attacker injects publicKey into release.json.sig -> ForbiddenFieldInPayload.
        byte[] attackerDer = keys.Attacker.SignData(manifest, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence);
        byte[] injectedSig = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new
        {
            schemaVersion = 1,
            algorithm = ReleaseManifestVerifier.ExpectedAlgorithm,
            keyId = keys.PrimaryId,
            publicKey = keys.Attacker.ExportSubjectPublicKeyInfoPem(),
            signature = Convert.ToBase64String(attackerDer)
        }));
        var exInjectedSig = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(manifest, injectedSig, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.ForbiddenFieldInPayload, exInjectedSig.ErrorCode);

        // 3. Key substitution attempt inside release.json itself (even if signed by trusted key!) -> ForbiddenFieldInPayload.
        byte[] manifestWithPublicKey = BuildManifestBytes(
            "2.1.0", setup, zip,
            extraRootFields: new Dictionary<string, object> { ["publicKey"] = keys.Attacker.ExportSubjectPublicKeyInfoPem() });
        byte[] sigForInjectedManifest = TestManifestSigner.Sign(manifestWithPublicKey, keys.Primary, keys.PrimaryId);
        var exInjectedManifest = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(manifestWithPublicKey, sigForInjectedManifest, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.ForbiddenFieldInPayload, exInjectedManifest.ErrorCode);

        // 4. Duplicate JSON property differential attack -> rejected.
        string dupSigJson = $$"""
            {
              "schemaVersion": 1,
              "algorithm": "ECDSA-P256-SHA256",
              "keyId": "{{keys.PrimaryId}}",
              "keyId": "{{keys.AttackerId}}",
              "signature": "{{Convert.ToBase64String(attackerDer)}}"
            }
            """;
        var exDup = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(manifest, Encoding.UTF8.GetBytes(dupSigJson), store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.InvalidSignatureFormat, exDup.ErrorCode);
    }

    [Theory]
    [InlineData(false, true, ReleaseVerificationError.MissingManifest)]
    [InlineData(true, false, ReleaseVerificationError.MissingSignature)]
    public async Task UnsignedRelease_MissingManifestOrSignature_IsBlocked(
        bool includeManifest,
        bool includeSignature,
        ReleaseVerificationError expectedError)
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore store = keys.CreateInitialTrustStore();
        byte[] setup = BuildSyntheticSetupBytes(4096);
        byte[] zip = BuildSyntheticPortableZip("2.1.0", padOverOneMegabyte: false);
        byte[] manifest = BuildManifestBytes("2.1.0", setup, zip);
        byte[] sig = TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId);

        string apiJson = BuildGitHubApiReleaseJson(
            "v2.1.0",
            "CarbonVPN-Setup-2.1.0-win-x64.exe", setup,
            "CarbonVPN-v2.1.0-win-x64.zip", zip,
            includeManifest: includeManifest,
            includeSignature: includeSignature);

        string tempDir = Path.Combine(Path.GetTempPath(), $"cvpn_unsigned_{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        try
        {
            var svc = CreateService(store, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(apiJson) },
                ReleasesBase + "/download/v2.1.0/release.json" when includeManifest =>
                    new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifest) },
                ReleasesBase + "/download/v2.1.0/release.json.sig" when includeSignature =>
                    new(HttpStatusCode.OK) { Content = new ByteArrayContent(sig) },
                _ => new(HttpStatusCode.NotFound)
            });

            var ex = await Assert.ThrowsAsync<ReleaseVerificationException>(() =>
                svc.CheckForUpdatesAsync("2.0.0", tempDir, null));
            Assert.Equal(expectedError, ex.ErrorCode);

            // DownloadAndPrepareUpdateAsync also refuses unsigned AppUpdateInfo directly.
            var unsignedInfo = new AppUpdateInfo
            {
                CurrentVersion = "2.0.0",
                LatestVersion = "2.1.0",
                UpdateAvailable = true,
                AssetKind = "portable",
                AssetName = "CarbonVPN-v2.1.0-win-x64.zip",
                DownloadUrl = $"{ReleasesBase}/download/v2.1.0/CarbonVPN-v2.1.0-win-x64.zip",
                ExpectedSha256 = Sha256Hex(zip),
                TotalBytes = zip.Length,
                ManifestBytes = includeManifest ? manifest : null,
                SignatureBytes = includeSignature ? sig : null
            };
            var prepEx = await Assert.ThrowsAsync<ReleaseVerificationException>(() =>
                svc.DownloadAndPrepareUpdateAsync(unsignedInfo, tempDir, false, Environment.ProcessId, null, null));
            Assert.Equal(expectedError, prepEx.ErrorCode);
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    [Fact]
    public void Expiration_FutureTimestamp_Downgrade_TagReplay_AndMetadataMismatch_AreBlocked()
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore store = keys.CreateInitialTrustStore();
        byte[] setup = BuildSyntheticSetupBytes(4096);
        byte[] zip = BuildSyntheticPortableZip("2.1.0", padOverOneMegabyte: false);

        // 1. Expiration boundary: valid 1 second before expiry, blocked 1 second after expiry.
        DateTimeOffset expires = FixedNowUtc.AddDays(30);
        byte[] validManifest = BuildManifestBytes("2.1.0", setup, zip, issuedAtUtc: FixedNowUtc.AddDays(-1), expiresAtUtc: expires);
        byte[] validSig = TestManifestSigner.Sign(validManifest, keys.Primary, keys.PrimaryId);

        VerifiedReleaseManifest ok = ReleaseManifestVerifier.Verify(
            validManifest, validSig, store, expires.AddSeconds(-1), "2.0.0", "v2.1.0", "installer");
        Assert.Equal("2.1.0", ok.Version);

        var exExpired = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(validManifest, validSig, store, expires.AddSeconds(1), "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.ExpiredManifest, exExpired.ErrorCode);

        // 2. Far-future issuedAtUtc (> +24h) is blocked.
        byte[] futureManifest = BuildManifestBytes("2.1.0", setup, zip, issuedAtUtc: FixedNowUtc.AddDays(5), expiresAtUtc: FixedNowUtc.AddDays(90));
        byte[] futureSig = TestManifestSigner.Sign(futureManifest, keys.Primary, keys.PrimaryId);
        var exFuture = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(futureManifest, futureSig, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.NotYetValidManifest, exFuture.ErrorCode);

        // 3. Downgrade (2.2.0 -> 2.1.0) and same-version replay (2.1.0 -> 2.1.0) are blocked.
        var exDowngrade = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(validManifest, validSig, store, FixedNowUtc, "2.2.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.DowngradeBlocked, exDowngrade.ErrorCode);

        var exSame = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(validManifest, validSig, store, FixedNowUtc, "2.1.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.DowngradeBlocked, exSame.ErrorCode);

        // 4. Tag replay: valid v2.1.0 manifest replayed under GitHub tag v2.9.0 -> VersionMismatch.
        var exReplay = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(validManifest, validSig, store, FixedNowUtc, "2.0.0", "v2.9.0", "installer"));
        Assert.Equal(ReleaseVerificationError.VersionMismatch, exReplay.ErrorCode);

        // 5. Wrong project / wrong architecture -> ProjectMismatch / ArchitectureMismatch.
        byte[] wrongProjectManifest = BuildManifestBytes("2.1.0", setup, zip, project: "EvilOrg/CarbonVPN");
        byte[] wrongProjectSig = TestManifestSigner.Sign(wrongProjectManifest, keys.Primary, keys.PrimaryId);
        var exProj = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(wrongProjectManifest, wrongProjectSig, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.ProjectMismatch, exProj.ErrorCode);

        byte[] wrongArchManifest = BuildManifestBytes("2.1.0", setup, zip, architecture: "win-arm64");
        byte[] wrongArchSig = TestManifestSigner.Sign(wrongArchManifest, keys.Primary, keys.PrimaryId);
        var exArch = Assert.Throws<ReleaseVerificationException>(() =>
            ReleaseManifestVerifier.Verify(wrongArchManifest, wrongArchSig, store, FixedNowUtc, "2.0.0", "v2.1.0", "installer"));
        Assert.Equal(ReleaseVerificationError.ArchitectureMismatch, exArch.ErrorCode);
    }

    [Fact]
    public async Task KeyRotation_PreTrustedBackupKeySucceeds_AndRevokedPrimaryKeyIsRejected()
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore oldClientStore = keys.CreateInitialTrustStore();
        ReleaseTrustStore rotatedClientStore = keys.CreateRotatedTrustStore();

        byte[] setup = BuildSyntheticSetupBytes();
        byte[] zip = BuildSyntheticPortableZip("2.2.0");
        byte[] manifest220 = BuildManifestBytes("2.2.0", setup, zip);

        // Transition release v2.2.0 is signed with the pre-trusted backup key.
        byte[] sigByBackup = TestManifestSigner.Sign(manifest220, keys.Backup, keys.BackupId);
        string apiJson = BuildGitHubApiReleaseJson(
            "v2.2.0",
            "CarbonVPN-Setup-2.2.0-win-x64.exe", setup,
            "CarbonVPN-v2.2.0-win-x64.zip", zip);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"cvpn_key_rot_{Guid.NewGuid():N}");
        string installDir = Path.Combine(tempRoot, "install");
        string stagingDir = Path.Combine(tempRoot, "staging");
        Directory.CreateDirectory(installDir);
        string sentinelExe = Path.Combine(installDir, "CarbonVPN.exe");
        await File.WriteAllTextAsync(sentinelExe, "INSTALL-2.1.0");
        await File.WriteAllTextAsync(Path.Combine(installDir, "unins000.exe"), "UNINS");

        try
        {
            // 1. Existing client (holding primary + pre-trusted backup) accepts backup-signed release in both client and elevated stager.
            string? launchedScript = null;
            var svc = CreateService(oldClientStore, req => req.RequestUri!.AbsoluteUri switch
            {
                AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(apiJson) },
                ReleasesBase + "/download/v2.2.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifest220) },
                ReleasesBase + "/download/v2.2.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(sigByBackup) },
                ReleasesBase + "/download/v2.2.0/CarbonVPN-Setup-2.2.0-win-x64.exe" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(setup) },
                _ => new(HttpStatusCode.NotFound)
            });

            AppUpdateInfo info = await svc.CheckForUpdatesAsync("2.1.0", installDir, null);
            Assert.True(info.UpdateAvailable);
            Assert.Equal(keys.BackupId, info.VerifiedKeyId);

            var ctx = new AppUpdateService.ElevatedStagerContext(
                IsElevated: () => true,
                GetSelfPath: () => sentinelExe,
                ValidateElevatedPath: _ => true,
                GetCurrentVersion: () => "2.1.0",
                CreateProtectedStagingDir: () => { Directory.CreateDirectory(stagingDir); return stagingDir; },
                LaunchHelperScript: (ps1, _) => launchedScript = ps1);

            int code = await svc.RunElevatedUpdateStagerCoreAsync(Environment.ProcessId, null, false, null, ctx);
            Assert.Equal(0, code);
            Assert.NotNull(launchedScript);
            Assert.True(File.Exists(launchedScript!));

            // 2. After rotation, a release signed by the revoked old primary key is REJECTED with RevokedKey.
            byte[] manifest230 = BuildManifestBytes("2.3.0", setup, zip);
            byte[] sigByRevokedPrimary = TestManifestSigner.Sign(manifest230, keys.Primary, keys.PrimaryId);
            var exRevoked = Assert.Throws<ReleaseVerificationException>(() =>
                ReleaseManifestVerifier.Verify(manifest230, sigByRevokedPrimary, rotatedClientStore, FixedNowUtc, "2.2.0", "v2.3.0", "installer"));
            Assert.Equal(ReleaseVerificationError.RevokedKey, exRevoked.ErrorCode);

            // 3. The rotated client accepts both the promoted primary (old backup) and the new next-generation backup key.
            byte[] sigByNewBackup = TestManifestSigner.Sign(manifest230, keys.NextBackup, keys.NextBackupId);
            VerifiedReleaseManifest verifiedNext = ReleaseManifestVerifier.Verify(
                manifest230, sigByNewBackup, rotatedClientStore, FixedNowUtc, "2.2.0", "v2.3.0", "installer");
            Assert.Equal(keys.NextBackupId, verifiedNext.VerifiedKeyId);
            Assert.Equal("backup", verifiedNext.VerifiedKeyRole);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void RetryAfterAnEarlyInstallErrorCannotInventAReadyPackage()
    {
        using var updates = new AppUpdateCoordinator(() => false, () => false, () => false, () => null,
            () => new());
        updates.RetryInstall("storage");
        Assert.Equal("error", updates.GetSnapshot().Status);
        Assert.Equal("storage", updates.GetSnapshot().Error);
        Assert.Null(updates.ReadyVersion);
    }

    [Theory]
    [InlineData("offline", "ready")]
    [InlineData("unchanged", "ready")]
    [InlineData("withdrawn", "up_to_date")]
    [InlineData("busyManifest", "error")]
    [InlineData("exclusiveLock", "error")]
    [InlineData("bothBusy", "error")]
    [InlineData("busyRestore", "up_to_date")]
    [InlineData("busyBothChecks", "error")]
    [InlineData("expiredAfterError", "up_to_date")]
    [InlineData("busySchedule", "error")]
    [InlineData("replaced", "available")]
    [InlineData("newVersionSameBytes", "available")]
    [InlineData("expiredWhileOpen", "available")]
    [InlineData("expiredBeforeRestart", "available")]
    [InlineData("afterStageError", "up_to_date")]
    public async Task AReplacedOrWithdrawnUpdateDoesNotReturnAfterRestart(string scenario, string expected)
    {
        using EphemeralKeyRing keys = new();
        var store = keys.CreateInitialTrustStore();
        var now = DateTimeOffset.UtcNow;
        var dir = Directory.CreateTempSubdirectory("CarbonVPN-cache-");
        try
        {
            string version = "98.0.1";
            byte[] setup = BuildSyntheticSetupBytes(), zip = BuildSyntheticPortableZip(version);
            bool second = false;
            HttpResponseMessage Reply(HttpRequestMessage req)
            {
                if (second && scenario == "offline") throw new HttpRequestException("offline");
                if (second && scenario is "withdrawn" or "busyManifest" or "busySchedule" or "afterStageError" or
                    "exclusiveLock" or "bothBusy" or "busyRestore" or "busyBothChecks" or "expiredAfterError")
                    return new(HttpStatusCode.OK) { Content = new StringContent("""{"tag_name":"v1.0.0"}""") };
                string path = req.RequestUri!.AbsolutePath;
                if (req.RequestUri.AbsoluteUri == AppUpdateService.LatestReleaseApiUrl)
                    return new(HttpStatusCode.OK) { Content = new StringContent(BuildGitHubApiReleaseJson(
                        "v" + version, $"CarbonVPN-Setup-{version}-win-x64.exe", setup,
                        $"CarbonVPN-v{version}-win-x64.zip", zip)) };
                byte[] manifest = BuildManifestBytes(version, setup, zip,
                    issuedAtUtc: now.AddHours(-1), expiresAtUtc: now.AddDays(10));
                byte[] data = Path.GetExtension(path) switch
                {
                    ".json" => manifest,
                    ".sig" => TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId),
                    ".exe" => setup,
                    ".zip" => zip,
                    _ => throw new InvalidOperationException()
                };
                return new(HttpStatusCode.OK) { Content = new ByteArrayContent(data) };
            }

            AppUpdateCoordinator Create() => new(() => false, () => false, () => false, () => null,
                () => new(), dir.FullName, new AppUpdateService(_ => new StubHandler(Reply), store, () => now));
            using (var app = Create())
            {
                await app.CheckForUpdatesAsync();
                Assert.Equal("available", app.GetSnapshot().Status);
                await app.DownloadAsync(default);
                Assert.Equal(version, app.ReadyVersion);
                await app.ScheduleAsync(true, version, app.GetSnapshot().ExpectedSha256!, true, default);
                Assert.True(app.Scheduled);
            }

            string cache = Path.Combine(dir.FullName, "updates", "ready");
            string unrelated = Path.Combine(cache, "user.txt");
            await File.WriteAllTextAsync(unrelated, "keep");
            second = true;
            if (scenario == "expiredBeforeRestart") now = now.AddDays(11);
            if (scenario is "replaced" or "newVersionSameBytes" or "expiredWhileOpen" or "expiredBeforeRestart") version = "98.0.2";
            if (scenario == "replaced")
            {
                setup = BuildSyntheticSetupBytes();
                zip = BuildSyntheticPortableZip(version);
            }
            using (var app = Create())
            {
                string manifestFile = Path.Combine(cache, ReleaseManifestVerifier.ManifestFileName);
                using (var locked = scenario is "busyRestore" or "busyBothChecks" ? File.Open(manifestFile, FileMode.Open, FileAccess.Read, FileShare.None) : null)
                    await app.RestoreAsync(default);
                Assert.Equal(scenario is not ("busyRestore" or "busyBothChecks" or "expiredBeforeRestart"), app.Scheduled);
                if (scenario == "expiredBeforeRestart")
                {
                    Assert.Null(app.ReadyVersion);
                    Assert.Single(Directory.GetFiles(cache, "*98.0.1*"));
                }
                if (scenario is "expiredWhileOpen" or "expiredAfterError")
                {
                    if (scenario == "expiredAfterError") app.MarkUpdateFailed("test");
                    now = now.AddDays(11);
                    Assert.Null(app.ReadyVersion);
                    var expired = app.GetSnapshot();
                    Assert.Equal("error", expired.Status);
                    Assert.False(expired.UpdateAvailable || expired.InstallAtBoot);
                    Assert.False(string.IsNullOrEmpty(expired.Error));
                }
                if (scenario == "afterStageError") app.MarkUpdateFailed("test");
                using var hold = scenario switch
                {
                    "busyManifest" or "bothBusy" => File.OpenRead(manifestFile),
                    "exclusiveLock" or "busyBothChecks" => File.Open(manifestFile, FileMode.Open, FileAccess.Read, FileShare.None),
                    "busySchedule" => File.OpenRead(Path.Combine(dir.FullName, "updates", "boot.dat")),
                    _ => null
                };
                using var signatureLock = scenario == "bothBusy"
                    ? File.OpenRead(Path.Combine(cache, ReleaseManifestVerifier.SignatureFileName)) : null;
                await app.CheckForUpdatesAsync();
                Assert.Equal(expected, app.GetSnapshot().Status);
                Assert.Equal(expected == "ready", app.Scheduled);
            }
            using var next = Create();
            await next.RestoreAsync(default);
            Assert.Equal(expected == "ready" ? "98.0.1" : null, next.ReadyVersion);
            Assert.Equal(expected == "ready", next.Scheduled);
            if (scenario is "exclusiveLock" or "bothBusy" or "busyBothChecks")
            {
                // A failed cleanup must not prevent a later, fresh download.
                second = false;
                version = "98.0.3";
                zip = BuildSyntheticPortableZip(version);
                await next.CheckForUpdatesAsync();
                await next.DownloadAsync(default);
                Assert.Equal(version, next.ReadyVersion);
                using var restarted = Create();
                await restarted.RestoreAsync(default);
                Assert.Equal(version, restarted.ReadyVersion);
                Assert.False(restarted.Scheduled);
                Assert.Single(Directory.GetFiles(cache), f => f.EndsWith(".zip") || f.EndsWith(".exe"));
            }
            if (scenario == "expiredBeforeRestart") Assert.Empty(Directory.GetFiles(cache, "*98.0.1*"));
            Assert.Equal("keep", await File.ReadAllTextAsync(unrelated));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task ANewDownloadAfterAnUpgradeDoesNotLeaveASecondOldInstaller()
    {
        using EphemeralKeyRing keys = new();
        var dir = Directory.CreateTempSubdirectory("CarbonVPN-versions-");
        try
        {
            var store = keys.CreateInitialTrustStore();
            var cache = dir.CreateSubdirectory("ready");
            const string note = "keep";
            await File.WriteAllTextAsync(Path.Combine(cache.FullName, "note.txt"), note);
            async Task Download(string current, string version)
            {
                byte[] setup = BuildSyntheticSetupBytes(), zip = BuildSyntheticPortableZip(version);
                var manifest = BuildManifestBytes(version, setup, zip);
                var target = $"CarbonVPN-Setup-{version}-win-x64.exe";
                var info = new AppUpdateInfo
                {
                    CurrentVersion = current, LatestVersion = version, AssetKind = "installer", AssetName = target,
                    DownloadUrl = $"{ReleasesBase}/download/v{version}/{target}", ManifestBytes = manifest,
                    SignatureBytes = TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId)
                };
                using var service = CreateService(store, _ => new(HttpStatusCode.OK) { Content = new ByteArrayContent(setup) });
                await service.DownloadToCacheAsync(info, cache.FullName, "installer", null, (_, _, _) => { }, default);
                Assert.Equal(version, (await service.RestoreAsync(cache.FullName, current, "installer", default))?.LatestVersion);
                Assert.Null(await service.RestoreAsync(cache.FullName, version, "installer", default));
            }
            await Download("2.0.0", "2.0.1");
            await Download("2.0.1", "2.0.2");
            Assert.Equal("CarbonVPN-Setup-2.0.2-win-x64.exe", Assert.Single(cache.GetFiles("*.exe")).Name);
            Assert.Equal(note, await File.ReadAllTextAsync(Path.Combine(cache.FullName, "note.txt")));
        }
        finally { dir.Delete(true); }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task BootUsesTheSelectedPackageOnceAfterStagingAndStartsOnlyWithProfiles(bool hasProfiles)
    {
        using EphemeralKeyRing keys = new();
        var dir = Directory.CreateTempSubdirectory("CarbonVPN-boot-");
        try
        {
            const string version = "98.0.2";
            var cache = dir.CreateSubdirectory(Path.Combine("updates", "ready"));
            byte[] setup = BuildSyntheticSetupBytes(), zip = BuildSyntheticPortableZip(version);
            var manifest = BuildManifestBytes(version, setup, zip);
            File.WriteAllBytes(Path.Combine(cache.FullName, ReleaseManifestVerifier.ManifestFileName), manifest);
            File.WriteAllBytes(Path.Combine(cache.FullName, ReleaseManifestVerifier.SignatureFileName),
                TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId));
            File.WriteAllBytes(Path.Combine(cache.FullName, $"CarbonVPN-v{version}-win-x64.zip"), zip);
            DateTimeOffset now = FixedNowUtc;
            bool failStage = true;
            AppUpdateCoordinator? current = null;
            var service = new AppUpdateService(_ => new StubHandler(_ =>
            {
                // A user selected automatic boot while a background request was running.
                Assert.Equal("checking", current!.GetSnapshot().Status);
                current.ScheduleWhenReady();
                current.RetryInstall("stale click");
                Assert.Equal("checking", current.GetSnapshot().Status);
                throw new HttpRequestException("offline");
            }), keys.CreateInitialTrustStore(), () => now)
            {
                CreateStage = _ => failStage ? throw new IOException("staging busy") :
                    dir.CreateSubdirectory("isolated-stage").FullName
            };
            using var app = current = new AppUpdateCoordinator(() => false, () => false, () => false, () => null,
                () => new(), dir.FullName, service, () => hasProfiles);
            await app.RestoreAsync(default);
            Assert.Equal(version, app.ReadyVersion);
            await app.CheckForUpdatesAsync();
            Assert.True(app.Scheduled);
            now = now.AddHours(1);
            await Assert.ThrowsAsync<IOException>(() => app.PrepareAppUpdateAsync(startup: now.UtcTicks));
            Assert.Equal(version, app.ReadyVersion);
            Assert.True(app.Scheduled);
            Assert.False(app.GetSnapshot().BootInstallAttempted);
            failStage = false;
            var prepared = await app.PrepareAppUpdateAsync(startup: now.UtcTicks);
            Assert.NotNull(prepared);
            Assert.Equal(hasProfiles, prepared.RelaunchWithStartOnLaunch);
            Assert.True(File.Exists(prepared.HelperScriptPath));
            app.RetryInstall("declined");
            Assert.True(app.GetSnapshot().BootInstallAttempted);
            Assert.False(app.Scheduled);
            Assert.Null(await app.PrepareAppUpdateAsync(startup: now.UtcTicks));
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task AManualRestartCannotAcceptADifferentReadyPackage()
    {
        using EphemeralKeyRing keys = new();
        var dir = Directory.CreateTempSubdirectory("CarbonVPN-manual-");
        try
        {
            const string version = "98.0.2";
            var cache = dir.CreateSubdirectory(Path.Combine("updates", "ready"));
            byte[] setup = BuildSyntheticSetupBytes(), zip = BuildSyntheticPortableZip(version);
            var manifest = BuildManifestBytes(version, setup, zip);
            File.WriteAllBytes(Path.Combine(cache.FullName, ReleaseManifestVerifier.ManifestFileName), manifest);
            File.WriteAllBytes(Path.Combine(cache.FullName, ReleaseManifestVerifier.SignatureFileName),
                TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId));
            File.WriteAllBytes(Path.Combine(cache.FullName, $"CarbonVPN-v{version}-win-x64.zip"), zip);
            File.WriteAllBytes(Path.Combine(cache.FullName, $"CarbonVPN-Setup-{version}-win-x64.exe"), setup);
            using var app = new AppUpdateCoordinator(() => false, () => false, () => false, () => null,
                () => new(), dir.FullName, CreateService(keys.CreateInitialTrustStore(), _ => throw new InvalidOperationException()));
            await app.RestoreAsync(default);
            Assert.Equal(version, app.ReadyVersion);
            string hash = app.GetSnapshot().ExpectedSha256!;
            await app.ScheduleAsync(true, version, hash, true, default);

            // A stale request must fail before touching even the scheduled consent.
            using var hold = File.OpenRead(Path.Combine(dir.FullName, "updates", "boot.dat"));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.PrepareAppUpdateAsync());
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.PrepareAppUpdateAsync(selected: new("98.0.1", hash)));
            await Assert.ThrowsAsync<InvalidOperationException>(() => app.PrepareAppUpdateAsync(selected: new(version, new string('0', 64))));
            Assert.True(app.Scheduled);
            Assert.Null(app.GetSnapshot().Error);
            Assert.Equal(version, app.ReadyVersion);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task SignedCacheSurvivesRestartAndElevationWithoutRediscovery()
    {
        using EphemeralKeyRing keys = new();
        var store = keys.CreateInitialTrustStore();
        var dir = Directory.CreateTempSubdirectory("CarbonVPN test-");
        try
        {
            byte[] setup = BuildSyntheticSetupBytes();
            byte[] zip = BuildSyntheticPortableZip("2.1.2");
            byte[] manifest = BuildManifestBytes("2.1.2", setup, zip);
            byte[] signature = TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId);
            const string name = "CarbonVPN-Setup-2.1.2-win-x64.exe";
            var info = new AppUpdateInfo
            {
                CurrentVersion = "2.1.1", LatestVersion = "2.1.2", AssetKind = "installer", AssetName = name,
                DownloadUrl = $"{ReleasesBase}/download/v2.1.2/{name}", ManifestBytes = manifest, SignatureBytes = signature
            };
            var cache = Path.Combine(dir.FullName, "ready");
            using (var online = CreateService(store, req => new(HttpStatusCode.OK) { Content = new ByteArrayContent(setup) }))
            {
                await online.DownloadToCacheAsync(info, cache, "installer", null, (_, _, _) => { }, default);
            }
            using var offline = CreateService(store, _ => throw new InvalidOperationException("Unexpected network access"));
            var restored = await offline.RestoreAsync(cache, "2.1.1", "installer", default);
            Assert.Equal("ready", restored?.Status);
            Assert.Null(await offline.RestoreAsync(cache, "2.1.2", "installer", default));
            Assert.Null(await offline.RestoreAsync(cache, "2.1.1", "portable", default));
            await File.WriteAllTextAsync(Path.Combine(dir.FullName, "unins002.exe"), "");
            bool launched = false;
            var context = new AppUpdateService.ElevatedStagerContext(() => true,
                () => Path.Combine(dir.FullName, "CarbonVPN.exe"), _ => true, () => "2.1.1",
                () => dir.CreateSubdirectory(Guid.NewGuid().ToString("N")).FullName,
                (script, _) => launched = File.ReadAllText(script).Contains("2.1.2", StringComparison.Ordinal));
            string file = Path.Combine(cache, name);
            var selected = restored!.ExpectedSha256;
            Assert.Equal(25, await offline.RunElevatedUpdateStagerCoreAsync(0, file, false, null, context));
            Assert.False(launched);
            Assert.Equal(0, await offline.RunElevatedUpdateStagerCoreAsync(0, file, false, null, context, selected));
            Assert.True(launched);
            launched = false;
            // A replacement may itself be signed by the publisher under the
            // same version. Both copies are valid, but only one was confirmed.
            setup[63] ^= 1;
            byte[] alternate = BuildManifestBytes("2.1.2", setup, zip);
            await File.WriteAllBytesAsync(Path.Combine(cache, ReleaseManifestVerifier.ManifestFileName), alternate);
            await File.WriteAllBytesAsync(Path.Combine(cache, ReleaseManifestVerifier.SignatureFileName),
                TestManifestSigner.Sign(alternate, keys.Primary, keys.PrimaryId));
            await File.WriteAllBytesAsync(file, setup);
            var revised = await offline.RestoreAsync(cache, "2.1.1", "installer", default);
            Assert.Equal("ready", revised?.Status);
            Assert.NotEqual(selected, revised!.ExpectedSha256);
            Assert.Equal(25, await offline.RunElevatedUpdateStagerCoreAsync(0, file, false, null, context, selected));
            Assert.False(launched);

            await File.WriteAllBytesAsync(Path.Combine(cache, ReleaseManifestVerifier.ManifestFileName), manifest);
            await File.WriteAllBytesAsync(Path.Combine(cache, ReleaseManifestVerifier.SignatureFileName), signature);
            await File.WriteAllBytesAsync(file, setup);
            Assert.Null(await offline.RestoreAsync(cache, "2.1.1", "installer", default));
            Assert.NotEqual(0, await offline.RunElevatedUpdateStagerCoreAsync(0, file, false, null, context, selected));
            Assert.False(launched);
        }
        finally { dir.Delete(true); }
    }

    [Fact]
    public async Task ElevatedStager_EnforcesElevationAndPathGuards_AndRejectsTamperedCandidateWithFreshVerifiedDownload()
    {
        using EphemeralKeyRing keys = new();
        ReleaseTrustStore store = keys.CreateInitialTrustStore();
        byte[] setup = BuildSyntheticSetupBytes();
        byte[] zip = BuildSyntheticPortableZip("2.1.0");
        byte[] manifest = BuildManifestBytes("2.1.0", setup, zip);
        byte[] sig = TestManifestSigner.Sign(manifest, keys.Primary, keys.PrimaryId);
        string apiJson = BuildGitHubApiReleaseJson(
            "v2.1.0",
            "CarbonVPN-Setup-2.1.0-win-x64.exe", setup,
            "CarbonVPN-v2.1.0-win-x64.zip", zip);

        string tempRoot = Path.Combine(Path.GetTempPath(), $"cvpn_elev_stager_{Guid.NewGuid():N}");
        string installDir = Path.Combine(tempRoot, "install");
        string stagingDir = Path.Combine(tempRoot, "staging");
        Directory.CreateDirectory(installDir);
        string exePath = Path.Combine(installDir, "CarbonVPN.exe");
        await File.WriteAllTextAsync(exePath, "OLD-INSTALL");
        await File.WriteAllTextAsync(Path.Combine(installDir, "unins000.exe"), "UNINS");

        try
        {
            int downloadCalls = 0;
            var svc = CreateService(store, req =>
            {
                if (req.RequestUri!.AbsoluteUri == $"{ReleasesBase}/download/v2.1.0/CarbonVPN-Setup-2.1.0-win-x64.exe")
                {
                    downloadCalls++;
                    return new(HttpStatusCode.OK) { Content = new ByteArrayContent(setup) };
                }

                return req.RequestUri.AbsoluteUri switch
                {
                    AppUpdateService.LatestReleaseApiUrl => new(HttpStatusCode.OK) { Content = new StringContent(apiJson) },
                    ReleasesBase + "/download/v2.1.0/release.json" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(manifest) },
                    ReleasesBase + "/download/v2.1.0/release.json.sig" => new(HttpStatusCode.OK) { Content = new ByteArrayContent(sig) },
                    _ => new(HttpStatusCode.NotFound)
                };
            });

            // 1. Not elevated -> 740.
            var notElevatedCtx = new AppUpdateService.ElevatedStagerContext(
                () => false, () => exePath, _ => true, () => "2.0.0", () => stagingDir, (_, _) => { });
            Assert.Equal(740, await svc.RunElevatedUpdateStagerCoreAsync(Environment.ProcessId, null, false, null, notElevatedCtx));

            // 2. Untrusted path -> 5.
            var untrustedPathCtx = new AppUpdateService.ElevatedStagerContext(
                () => true, () => exePath, _ => false, () => "2.0.0", () => stagingDir, (_, _) => { });
            Assert.Equal(5, await svc.RunElevatedUpdateStagerCoreAsync(Environment.ProcessId, null, false, null, untrustedPathCtx));

            // 3. Tampered unprivileged candidate file -> rejected, falls back to fresh download verified against signed manifest.
            byte[] tamperedCandidate = (byte[])setup.Clone();
            tamperedCandidate[64] ^= 0xFF;
            string candidatePath = Path.Combine(tempRoot, "tampered-candidate.exe");
            await File.WriteAllBytesAsync(candidatePath, tamperedCandidate);

            string? launchedScript = null;
            var validCtx = new AppUpdateService.ElevatedStagerContext(
                () => true,
                () => exePath,
                _ => true,
                () => "2.0.0",
                () => { Directory.CreateDirectory(stagingDir); return stagingDir; },
                (ps1, _) => launchedScript = ps1);

            foreach (var request in new (string? File, string? Digest)[]
                { (candidatePath, null), (candidatePath, new string('a', 64)), (null, new string('b', 64)) })
            {
                Assert.Equal(25, await svc.RunElevatedUpdateStagerCoreAsync(Environment.ProcessId,
                    request.File, true, null, validCtx, request.Digest));
                Assert.Equal(0, downloadCalls);
                Assert.False(Directory.Exists(stagingDir));
                Assert.Null(launchedScript);
            }
            int rc = await svc.RunElevatedUpdateStagerCoreAsync(Environment.ProcessId, candidatePath, true, null, validCtx,
                Sha256Hex(setup));
            Assert.Equal(0, rc);
            Assert.Equal(1, downloadCalls);
            Assert.NotNull(launchedScript);
            string scriptText = await File.ReadAllTextAsync(launchedScript!);
            Assert.Contains(Sha256Hex(setup), scriptText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(setup.Length.ToString(), scriptText, StringComparison.Ordinal);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task PortableHelperScript_PreservesWorkingInstallationOnHashFailureAndRollsBackOnMidInstallFailure()
    {
        string tempRoot = Path.Combine(Path.GetTempPath(), $"cvpn_portable_rb_{Guid.NewGuid():N}");
        string installDir = Path.Combine(tempRoot, "install");
        string workDirA = Path.Combine(tempRoot, "workA");
        string workDirB = Path.Combine(tempRoot, "workB");
        string sourceDirA = Path.Combine(workDirA, "extracted");
        string sourceDirB = Path.Combine(workDirB, "extracted");
        Directory.CreateDirectory(installDir);
        Directory.CreateDirectory(Path.Combine(installDir, "wwwroot"));
        Directory.CreateDirectory(Path.Combine(installDir, "runtime"));

        try
        {
            // Seed a synthetic working portable installation + user data files that must NEVER be lost.
            Dictionary<string, string> originalFiles = new(StringComparer.Ordinal)
            {
                ["CarbonVPN.exe"] = "WORKING-V2.0.0-EXE",
                ["CarbonVPN.dll"] = "WORKING-V2.0.0-DLL",
                ["CarbonVPN.Core.dll"] = "WORKING-V2.0.0-CORE",
                ["CarbonVPN.deps.json"] = "{\"v\":\"2.0.0\"}",
                ["CarbonVPN.runtimeconfig.json"] = "{\"v\":\"2.0.0\"}",
                [@"wwwroot\index.html"] = "<html>v2.0.0</html>",
                [@"runtime\mihomo.exe"] = "WORKING-MIHOMO-2.0.0",
                ["config.json"] = "{\"user\":\"preserved\"}",
                ["subscription.dat"] = "ENCRYPTED-SUB-DATA"
            };
            foreach (var (rel, content) in originalFiles)
            {
                await File.WriteAllTextAsync(Path.Combine(installDir, rel), content);
            }

            // Case A: Archive SHA-256 fails right before mirror -> script exits non-zero and leaves installDir untouched.
            Directory.CreateDirectory(Path.Combine(sourceDirA, "wwwroot"));
            Directory.CreateDirectory(Path.Combine(sourceDirA, "runtime"));
            foreach (string rel in originalFiles.Keys.Where(k => k is not ("config.json" or "subscription.dat")))
            {
                await File.WriteAllTextAsync(Path.Combine(sourceDirA, rel), "NEW-V2.1.0");
            }
            string tamperedZipPath = Path.Combine(workDirA, "CarbonVPN-v2.1.0-win-x64.zip");
            await File.WriteAllBytesAsync(tamperedZipPath, Encoding.UTF8.GetBytes("TAMPERED-ARCHIVE"));

            string scriptA = AppUpdateService.BuildPortableHelperScript(
                sourceDir: sourceDirA,
                installDir: installDir,
                parentPid: 0,
                relaunchWithStartOnLaunch: false,
                workDir: workDirA,
                archivePath: tamperedZipPath,
                expectedSha256: new string('a', 64),
                helperPid: null,
                isElevated: true,
                expectedSize: 16);
            // Eliminate 2s finally sleep to keep test fast while executing the real script logic.
            scriptA = scriptA.Replace("Start-Sleep -Seconds 2", "", StringComparison.Ordinal);
            string ps1PathA = Path.Combine(tempRoot, "runA.ps1");
            await File.WriteAllTextAsync(ps1PathA, scriptA, new UTF8Encoding(true));

            int rcA = await RunWindowsPowerShellScriptAsync(ps1PathA);
            Assert.NotEqual(0, rcA);
            Assert.Contains("Archive SHA-256 verification failed", await File.ReadAllTextAsync(Path.Combine(workDirA, "CarbonVPN-SelfUpdate.log")));
            foreach (var (rel, expected) in originalFiles)
            {
                Assert.Equal(expected, await File.ReadAllTextAsync(Path.Combine(installDir, rel)));
            }

            // Case B: Simulate a mid-update failure AFTER mirror overwrites CarbonVPN.exe (missing post-check file / forced throw)
            // -> verifies automatic backup + rollback restores every original working file and preserves user data.
            Directory.CreateDirectory(Path.Combine(sourceDirB, "wwwroot"));
            Directory.CreateDirectory(Path.Combine(sourceDirB, "runtime"));
            foreach (string rel in originalFiles.Keys.Where(k => k is not ("config.json" or "subscription.dat")))
            {
                await File.WriteAllTextAsync(Path.Combine(sourceDirB, rel), "BROKEN-NEW-V2.1.0");
            }
            await File.WriteAllTextAsync(Path.Combine(sourceDirB, "new-only.dll"), "NEW");
            await File.WriteAllTextAsync(Path.Combine(installDir, "personal.txt"), "keep");
            string validZipPath = Path.Combine(workDirB, "CarbonVPN-v2.1.0-win-x64.zip");
            byte[] zipBytes = Encoding.UTF8.GetBytes("VALID-ZIP-BYTES-FOR-ROLLBACK-TEST");
            await File.WriteAllBytesAsync(validZipPath, zipBytes);

            string scriptB = AppUpdateService.BuildPortableHelperScript(
                sourceDir: sourceDirB,
                installDir: installDir,
                parentPid: 0,
                relaunchWithStartOnLaunch: false,
                workDir: workDirB,
                archivePath: validZipPath,
                expectedSha256: Sha256Hex(zipBytes),
                helperPid: null,
                isElevated: true,
                expectedSize: zipBytes.Length);
            scriptB = scriptB
                .Replace("Start-Sleep -Seconds 2", "", StringComparison.Ordinal)
                .Replace("Write-Log \"Relaunching $exePath\"", "throw 'Simulated post-mirror failure'", StringComparison.Ordinal);
            string ps1PathB = Path.Combine(tempRoot, "runB.ps1");
            await File.WriteAllTextAsync(ps1PathB, scriptB, new UTF8Encoding(true));

            int rcB = await RunWindowsPowerShellScriptAsync(ps1PathB);
            Assert.NotEqual(0, rcB);
            string log = await File.ReadAllTextAsync(Path.Combine(workDirB, "CarbonVPN-SelfUpdate.log"));
            Assert.Contains("Simulated post-mirror failure", log);
            Assert.Contains("Previous files restored.", log);
            Assert.False(File.Exists(Path.Combine(installDir, "new-only.dll")));
            Assert.Equal("keep", await File.ReadAllTextAsync(Path.Combine(installDir, "personal.txt")));
            foreach (var (rel, expected) in originalFiles)
            {
                Assert.Equal(expected, await File.ReadAllTextAsync(Path.Combine(installDir, rel)));
            }
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task InstallerFailureRestoresOldFilesAndPreservesUnrelatedFiles()
    {
        // Each of these characters terminates a single-quoted literal in Windows PowerShell.
        var dir = Directory.CreateTempSubdirectory("Обновление O'Neil-‘a’b‚c‛d-");
        try
        {
            string target = dir.CreateSubdirectory("app").FullName;
            string work = dir.CreateSubdirectory("work").FullName;
            string exe = Path.Combine(target, "CarbonVPN.exe");
            await File.WriteAllTextAsync(exe, "OLD");
            string script = AppUpdateService.BuildInstallerHelperScript("synthetic", target, 0, false, work)
                .Replace("$proc = Start-Process -FilePath $installerPath -ArgumentList $args -Wait -PassThru",
                    """
                    [IO.File]::WriteAllText($exePath, 'NEW')
                    [IO.File]::WriteAllText((Join-Path $installDir 'new.dll'), 'NEW')
                    [IO.File]::WriteAllText((Join-Path $installDir 'CarbonVPN.files'), ('CarbonVPN.exe' + [Environment]::NewLine + 'new.dll'))
                    [IO.File]::WriteAllText((Join-Path $installDir 'user.txt'), 'USER')
                    throw 'Simulated setup failure'
                    """, StringComparison.Ordinal);
            string ps1 = Path.Combine(dir.FullName, "test.ps1");
            await File.WriteAllTextAsync(ps1, script, new UTF8Encoding(true));
            Assert.NotEqual(0, await RunWindowsPowerShellScriptAsync(ps1));
            Assert.Contains("Simulated setup failure", await File.ReadAllTextAsync(Path.Combine(work, "CarbonVPN-SelfUpdate.log")));
            Assert.Equal("OLD", await File.ReadAllTextAsync(exe));
            Assert.Equal("USER", await File.ReadAllTextAsync(Path.Combine(target, "user.txt")));
            Assert.False(File.Exists(Path.Combine(target, "new.dll")));
        }
        finally { dir.Delete(true); }
    }

    private static async Task<int> RunWindowsPowerShellScriptAsync(string scriptPath)
    {
        string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        ProcessStartInfo psi = new(powershell)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        foreach (string arg in new[] { "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", scriptPath })
        {
            psi.ArgumentList.Add(arg);
        }

        using Process proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start powershell.exe.");
        Task<string> stdout = proc.StandardOutput.ReadToEndAsync();
        Task<string> stderr = proc.StandardError.ReadToEndAsync();
        await proc.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(30));
        await Task.WhenAll(stdout, stderr);
        return proc.ExitCode;
    }
}
