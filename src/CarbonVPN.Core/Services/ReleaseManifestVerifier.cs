using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using CarbonVPN.Core.Localization;

namespace CarbonVPN.Core.Services;

public enum ReleaseVerificationError
{
    NoTrustedKeysConfigured,
    MissingManifest,
    MissingSignature,
    InvalidManifestFormat,
    InvalidSignatureFormat,
    ForbiddenFieldInPayload,
    UntrustedKey,
    RevokedKey,
    InvalidSignature,
    ExpiredManifest,
    NotYetValidManifest,
    ProjectMismatch,
    ArchitectureMismatch,
    VersionMismatch,
    DowngradeBlocked,
    MissingTargetAsset,
    AssetSizeMismatch,
    AssetHashMismatch
}

public sealed class ReleaseVerificationException : Exception
{
    public ReleaseVerificationError ErrorCode { get; }

    public ReleaseVerificationException(ReleaseVerificationError errorCode, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        ErrorCode = errorCode;
    }
}

public sealed record TrustedReleaseKey(
    string KeyId,
    string Role,
    string PublicKeyPem);

public sealed record ReleaseManifestFile(
    string Name,
    string Kind,
    long Size,
    string Sha256);

public sealed record VerifiedReleaseManifest(
    int SchemaVersion,
    string Project,
    string Version,
    string Tag,
    string Architecture,
    DateTimeOffset IssuedAtUtc,
    DateTimeOffset ExpiresAtUtc,
    string VerifiedKeyId,
    string VerifiedKeyRole,
    IReadOnlyList<ReleaseManifestFile> Files)
{
    public ReleaseManifestFile? GetFileByKind(string kind) =>
        Files.FirstOrDefault(f => string.Equals(f.Kind, kind, StringComparison.Ordinal));

    public ReleaseManifestFile? GetFileByName(string name) =>
        Files.FirstOrDefault(f => string.Equals(f.Name, name, StringComparison.Ordinal));
}

/// <summary>
/// Immutable in-memory trust store of compiled-in ECDSA P-256 public keys for release verification.
/// Never loads keys from network, user config, environment variables, or CLI arguments.
/// </summary>
public sealed class ReleaseTrustStore
{
    private const string NistP256Oid = "1.2.840.10045.3.1.7";

    private readonly Dictionary<string, (TrustedReleaseKey Key, byte[] SpkiBytes)> _activeKeys;
    private readonly HashSet<string> _revokedKeyIds;

    private static readonly Lazy<ReleaseTrustStore> CompiledDefault = new(CreateCompiledDefault);

    public static ReleaseTrustStore Default => CompiledDefault.Value;

    public bool HasActiveKeys => _activeKeys.Count > 0;

    /// <summary>
    /// True only when both an active primary key and a distinct active backup key are configured.
    /// </summary>
    public bool IsProductionConfigured =>
        _activeKeys.Values.Any(v => string.Equals(v.Key.Role, "primary", StringComparison.Ordinal)) &&
        _activeKeys.Values.Any(v => string.Equals(v.Key.Role, "backup", StringComparison.Ordinal));

    public IReadOnlyCollection<TrustedReleaseKey> ActiveKeys =>
        _activeKeys.Values.Select(v => v.Key).ToArray();

    public IReadOnlyCollection<string> RevokedKeyIds => _revokedKeyIds;

    private ReleaseTrustStore(
        Dictionary<string, (TrustedReleaseKey Key, byte[] SpkiBytes)> activeKeys,
        HashSet<string> revokedKeyIds)
    {
        _activeKeys = activeKeys;
        _revokedKeyIds = revokedKeyIds;
    }

    internal static ReleaseTrustStore FromKeys(
        IEnumerable<TrustedReleaseKey> keys,
        IEnumerable<string>? revokedKeyIds = null)
    {
        ArgumentNullException.ThrowIfNull(keys);

        HashSet<string> revoked = new(StringComparer.Ordinal);
        if (revokedKeyIds is not null)
        {
            foreach (string id in revokedKeyIds)
            {
                if (!string.IsNullOrWhiteSpace(id))
                {
                    revoked.Add(id.Trim());
                }
            }
        }

        Dictionary<string, (TrustedReleaseKey Key, byte[] SpkiBytes)> active = new(StringComparer.Ordinal);
        HashSet<string> seenPublicKeyFingerprints = new(StringComparer.Ordinal);

        foreach (TrustedReleaseKey key in keys)
        {
            if (key is null)
            {
                throw new ArgumentException("Trusted release key entry cannot be null.", nameof(keys));
            }

            string keyId = key.KeyId?.Trim() ?? string.Empty;
            string role = key.Role?.Trim() ?? string.Empty;
            string pem = key.PublicKeyPem?.Trim() ?? string.Empty;

            if (!ReleaseManifestVerifier.IsValidKeyId(keyId))
            {
                throw new ArgumentException($"Invalid release key identifier '{key.KeyId}'.", nameof(keys));
            }

            if (role is not ("primary" or "backup"))
            {
                throw new ArgumentException($"Unsupported release key role '{key.Role}'.", nameof(keys));
            }

            if (revoked.Contains(keyId))
            {
                continue;
            }

            if (string.IsNullOrWhiteSpace(pem))
            {
                continue;
            }

            byte[] spkiBytes = ValidateAndExportP256Spki(pem);
            string spkiFingerprint = Convert.ToHexString(SHA256.HashData(spkiBytes));

            if (!active.TryAdd(keyId, (new TrustedReleaseKey(keyId, role, pem), spkiBytes)))
            {
                throw new ArgumentException($"Duplicate release key identifier '{keyId}'.", nameof(keys));
            }

            if (!seenPublicKeyFingerprints.Add(spkiFingerprint))
            {
                throw new ArgumentException("Primary and backup release keys must be distinct key pairs.", nameof(keys));
            }
        }

        return new ReleaseTrustStore(active, revoked);
    }

    private static ReleaseTrustStore CreateCompiledDefault()
    {
        List<TrustedReleaseKey> configured = [];
        if (!string.IsNullOrWhiteSpace(ReleaseTrustKeys.PrimaryPublicKeyPem))
        {
            configured.Add(new TrustedReleaseKey(
                ReleaseTrustKeys.PrimaryKeyId,
                "primary",
                ReleaseTrustKeys.PrimaryPublicKeyPem));
        }

        if (!string.IsNullOrWhiteSpace(ReleaseTrustKeys.BackupPublicKeyPem))
        {
            configured.Add(new TrustedReleaseKey(
                ReleaseTrustKeys.BackupKeyId,
                "backup",
                ReleaseTrustKeys.BackupPublicKeyPem));
        }

        return FromKeys(configured, ReleaseTrustKeys.RevokedKeyIds);
    }

    internal bool IsRevoked(string keyId) => _revokedKeyIds.Contains(keyId);

    internal bool TryGetKey(string keyId, out TrustedReleaseKey key, out byte[] spkiBytes)
    {
        if (_activeKeys.TryGetValue(keyId, out var entry))
        {
            key = entry.Key;
            spkiBytes = entry.SpkiBytes;
            return true;
        }

        key = default!;
        spkiBytes = [];
        return false;
    }

    internal static byte[] ValidateAndExportP256Spki(string publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem))
        {
            throw new CryptographicException("Public key PEM is empty.");
        }

        string trimmed = publicKeyPem.Trim();
        if (!trimmed.StartsWith("-----BEGIN PUBLIC KEY-----", StringComparison.Ordinal) ||
            !trimmed.EndsWith("-----END PUBLIC KEY-----", StringComparison.Ordinal))
        {
            throw new CryptographicException("Public key must be a SubjectPublicKeyInfo PEM block.");
        }

        using ECDsa ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(trimmed);
        ECParameters parameters = ecdsa.ExportParameters(includePrivateParameters: false);
        if (ecdsa.KeySize != 256 ||
            !string.Equals(parameters.Curve.Oid?.Value, NistP256Oid, StringComparison.Ordinal))
        {
            throw new CryptographicException("Release verification keys must use NIST P-256 (secp256r1).");
        }

        return ecdsa.ExportSubjectPublicKeyInfo();
    }
}

/// <summary>
/// Strict fail-closed verifier for detached ECDSA P-256 + SHA-256 release manifests
/// (release.json + release.json.sig).
/// </summary>
public static class ReleaseManifestVerifier
{
    public const string ManifestFileName = "release.json";
    public const string SignatureFileName = "release.json.sig";
    public const string ExpectedProject = $"{AppUpdateService.RepositoryOwner}/{AppUpdateService.RepositoryName}";
    public const string ExpectedArchitecture = "win-x64";
    public const string ExpectedAlgorithm = "ECDSA-P256-SHA256";
    public const int ExpectedSchemaVersion = 1;
    public const int MaxManifestBytes = 256 * 1024;
    public const int MaxSignatureBytes = 16 * 1024;
    public const int MaxFileEntries = 16;
    public const long MaxAssetBytes = 512L * 1024 * 1024;
    public static readonly TimeSpan MaxManifestLifetime = TimeSpan.FromDays(366);
    public static readonly TimeSpan MaxFutureIssuedSkew = TimeSpan.FromHours(24);

    private static readonly Regex KeyIdRegex = new(@"\A[a-z0-9][a-z0-9._-]{2,63}\z", RegexOptions.Compiled);
    private static readonly Regex StrictVersionRegex = new(@"\A[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\z", RegexOptions.Compiled);
    private static readonly Regex Sha256LowerHexRegex = new(@"\A[0-9a-f]{64}\z", RegexOptions.Compiled);
    private static readonly Regex Iso8601UtcRegex = new(
        @"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|\+00:00)\z",
        RegexOptions.Compiled);

    public static bool IsPackageIdentity(string version, string sha256) =>
        StrictVersionRegex.IsMatch(version) && Sha256LowerHexRegex.IsMatch(sha256);

    private static readonly HashSet<string> AllowedSignatureFields = new(StringComparer.Ordinal)
    {
        "schemaVersion",
        "algorithm",
        "keyId",
        "signature"
    };

    private static readonly HashSet<string> AllowedManifestFields = new(StringComparer.Ordinal)
    {
        "schemaVersion",
        "project",
        "version",
        "tag",
        "architecture",
        "issuedAtUtc",
        "expiresAtUtc",
        "files"
    };

    private static readonly HashSet<string> AllowedFileFields = new(StringComparer.Ordinal)
    {
        "name",
        "kind",
        "size",
        "sha256"
    };

    private static readonly HashSet<string> AllowedFileKinds = new(StringComparer.Ordinal)
    {
        "installer",
        "portable",
        "core-source",
        "checksums"
    };

    public static bool IsValidKeyId(string? keyId) =>
        !string.IsNullOrWhiteSpace(keyId) && KeyIdRegex.IsMatch(keyId);

    /// <summary>
    /// Verifies the detached ECDSA P-256 + SHA-256 signature over the exact raw bytes of release.json,
    /// then validates project, architecture, version, tag, anti-downgrade, expiration, and file entries.
    /// </summary>
    public static VerifiedReleaseManifest Verify(
        ReadOnlySpan<byte> manifestBytes,
        ReadOnlySpan<byte> signatureBytes,
        ReleaseTrustStore? trustStore = null,
        DateTimeOffset? nowUtc = null,
        string? currentVersion = null,
        string? expectedReleaseTag = null,
        string? requiredInstallMode = null) =>
        VerifySigned(manifestBytes, signatureBytes, trustStore, nowUtc, currentVersion, expectedReleaseTag,
            requiredInstallMode, cleanupOnly: false);

    // Cleanup may identify a previously signed package after expiry. Only
    // return its canonical basename, never a release usable for installation.
    internal static string SignedCacheName(ReadOnlySpan<byte> manifest, ReadOnlySpan<byte> signature,
        ReleaseTrustStore store, DateTimeOffset now, string mode) =>
        VerifySigned(manifest, signature, store, now, null, null, mode, cleanupOnly: true)
            .GetFileByKind(mode)?.Name ?? throw new InvalidDataException();

    private static VerifiedReleaseManifest VerifySigned(ReadOnlySpan<byte> manifestBytes,
        ReadOnlySpan<byte> signatureBytes, ReleaseTrustStore? trustStore, DateTimeOffset? nowUtc,
        string? currentVersion, string? expectedReleaseTag, string? requiredInstallMode, bool cleanupOnly)
    {
        ReleaseTrustStore store = trustStore ?? ReleaseTrustStore.Default;
        DateTimeOffset effectiveNow = (nowUtc ?? DateTimeOffset.UtcNow).ToUniversalTime();

        if (!store.HasActiveKeys)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.NoTrustedKeysConfigured,
                AppLocalization.T("update.signatureKeysUnconfigured"));
        }

        if (manifestBytes.IsEmpty)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingManifest,
                AppLocalization.T("update.manifestMissing"));
        }

        if (manifestBytes.Length > MaxManifestBytes)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidManifestFormat,
                AppLocalization.T("update.manifestInvalid"));
        }

        if (signatureBytes.IsEmpty)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.MissingSignature,
                AppLocalization.T("update.signatureMissing"));
        }

        if (signatureBytes.Length > MaxSignatureBytes)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidSignatureFormat,
                AppLocalization.T("update.signatureInvalid"));
        }

        (string keyId, byte[] derSignature) = ParseSignatureEnvelope(signatureBytes);

        // Resolve key strictly from the compiled-in trust store (never from network/payload).
        if (store.IsRevoked(keyId))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.RevokedKey,
                AppLocalization.T("update.keyRevoked"));
        }

        if (!store.TryGetKey(keyId, out TrustedReleaseKey trustedKey, out byte[] spkiBytes))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.UntrustedKey,
                AppLocalization.T("update.keyUntrusted"));
        }

        // Authenticate exact raw bytes of release.json before trusting any manifest contents.
        bool signatureValid;
        try
        {
            using ECDsa verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(spkiBytes, out int bytesRead);
            signatureValid = bytesRead == spkiBytes.Length &&
                             verifier.VerifyData(
                                 manifestBytes,
                                 derSignature,
                                 HashAlgorithmName.SHA256,
                                 DSASignatureFormat.Rfc3279DerSequence);
        }
        catch (CryptographicException)
        {
            signatureValid = false;
        }

        if (!signatureValid)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidSignature,
                AppLocalization.T("update.signatureInvalid"));
        }

        VerifiedReleaseManifest manifest = ParseAndValidateManifest(
            manifestBytes,
            trustedKey,
            effectiveNow,
            cleanupOnly,
            currentVersion,
            expectedReleaseTag,
            requiredInstallMode);

        return manifest;
    }

    public static async Task VerifyFileAgainstManifestAsync(
        string filePath,
        ReleaseManifestFile expectedFile,
        long minReasonableBytes = 1,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
        ArgumentNullException.ThrowIfNull(expectedFile);

        FileInfo info = new(filePath);
        if (!info.Exists || (info.Attributes & FileAttributes.ReparsePoint) != 0)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.AssetSizeMismatch,
                AppLocalization.T("update.fileCorruptedOrSmall"));
        }

        if (info.Length < minReasonableBytes || info.Length != expectedFile.Size)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.AssetSizeMismatch,
                AppLocalization.F("update.sizeMismatch", info.Length, expectedFile.Size));
        }

        string actualSha256;
        await using (FileStream stream = new(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true))
        {
            byte[] hash = await SHA256.HashDataAsync(stream, ct).ConfigureAwait(false);
            actualSha256 = Convert.ToHexString(hash).ToLowerInvariant();
        }

        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(actualSha256),
                Encoding.ASCII.GetBytes(expectedFile.Sha256)))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.AssetHashMismatch,
                AppLocalization.T("update.sha256Mismatch"));
        }
    }

    private static (string KeyId, byte[] DerSignature) ParseSignatureEnvelope(ReadOnlySpan<byte> signatureBytes)
    {
        AssertStrictJsonObjectWithoutDuplicates(signatureBytes, ReleaseVerificationError.InvalidSignatureFormat);

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(
                signatureBytes.ToArray(),
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 8
                });
        }
        catch (JsonException ex)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidSignatureFormat,
                AppLocalization.T("update.signatureInvalid"),
                ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"));
            }

            foreach (JsonProperty prop in root.EnumerateObject())
            {
                if (!AllowedSignatureFields.Contains(prop.Name))
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.ForbiddenFieldInPayload,
                        AppLocalization.T("update.keySubstitutionBlocked"));
                }
            }

            if (!root.TryGetProperty("schemaVersion", out JsonElement schemaEl) ||
                schemaEl.ValueKind != JsonValueKind.Number ||
                !schemaEl.TryGetInt32(out int schemaVersion) ||
                schemaVersion != ExpectedSchemaVersion)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"));
            }

            if (!root.TryGetProperty("algorithm", out JsonElement algEl) ||
                algEl.ValueKind != JsonValueKind.String ||
                !string.Equals(algEl.GetString(), ExpectedAlgorithm, StringComparison.Ordinal))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"));
            }

            if (!root.TryGetProperty("keyId", out JsonElement keyIdEl) ||
                keyIdEl.ValueKind != JsonValueKind.String)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"));
            }

            string keyId = keyIdEl.GetString() ?? string.Empty;
            if (!IsValidKeyId(keyId))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.UntrustedKey,
                    AppLocalization.T("update.keyUntrusted"));
            }

            if (!root.TryGetProperty("signature", out JsonElement sigEl) ||
                sigEl.ValueKind != JsonValueKind.String)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"));
            }

            string sigBase64 = sigEl.GetString() ?? string.Empty;
            byte[] derSig;
            try
            {
                derSig = Convert.FromBase64String(sigBase64);
            }
            catch (FormatException ex)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"),
                    ex);
            }

            if (derSig.Length is < 16 or > 256)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidSignatureFormat,
                    AppLocalization.T("update.signatureInvalid"));
            }

            return (keyId, derSig);
        }
    }

    private static VerifiedReleaseManifest ParseAndValidateManifest(
        ReadOnlySpan<byte> manifestBytes,
        TrustedReleaseKey trustedKey,
        DateTimeOffset nowUtc,
        bool cleanupOnly,
        string? currentVersion,
        string? expectedReleaseTag,
        string? requiredInstallMode)
    {
        AssertStrictJsonObjectWithoutDuplicates(manifestBytes, ReleaseVerificationError.InvalidManifestFormat);

        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(
                manifestBytes.ToArray(),
                new JsonDocumentOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 16
                });
        }
        catch (JsonException ex)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidManifestFormat,
                AppLocalization.T("update.manifestInvalid"),
                ex);
        }

        using (doc)
        {
            JsonElement root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidManifestFormat,
                    AppLocalization.T("update.manifestInvalid"));
            }

            foreach (JsonProperty prop in root.EnumerateObject())
            {
                if (!AllowedManifestFields.Contains(prop.Name))
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.ForbiddenFieldInPayload,
                        AppLocalization.T("update.keySubstitutionBlocked"));
                }
            }

            if (!root.TryGetProperty("schemaVersion", out JsonElement schemaEl) ||
                schemaEl.ValueKind != JsonValueKind.Number ||
                !schemaEl.TryGetInt32(out int schemaVersion) ||
                schemaVersion != ExpectedSchemaVersion)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidManifestFormat,
                    AppLocalization.T("update.manifestInvalid"));
            }

            string project = ReadRequiredString(root, "project");
            if (!string.Equals(project, ExpectedProject, StringComparison.Ordinal))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.ProjectMismatch,
                    AppLocalization.T("update.manifestMismatch"));
            }

            string architecture = ReadRequiredString(root, "architecture");
            if (!string.Equals(architecture, ExpectedArchitecture, StringComparison.Ordinal))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.ArchitectureMismatch,
                    AppLocalization.T("update.manifestMismatch"));
            }

            string version = ReadRequiredString(root, "version");
            if (!StrictVersionRegex.IsMatch(version))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.VersionMismatch,
                    AppLocalization.T("update.invalidVersion"));
            }

            string tag = ReadRequiredString(root, "tag");
            string canonicalTag = "v" + version;
            if (!string.Equals(tag, canonicalTag, StringComparison.Ordinal))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.VersionMismatch,
                    AppLocalization.T("update.manifestMismatch"));
            }

            if (!string.IsNullOrWhiteSpace(expectedReleaseTag) &&
                !string.Equals(tag, expectedReleaseTag.Trim(), StringComparison.Ordinal))
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.VersionMismatch,
                    AppLocalization.T("update.manifestMismatch"));
            }

            DateTimeOffset issuedAtUtc = ReadRequiredUtcTimestamp(root, "issuedAtUtc");
            DateTimeOffset expiresAtUtc = ReadRequiredUtcTimestamp(root, "expiresAtUtc");
            if (expiresAtUtc <= issuedAtUtc || (expiresAtUtc - issuedAtUtc) > MaxManifestLifetime)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidManifestFormat,
                    AppLocalization.T("update.manifestInvalid"));
            }

            if (nowUtc >= expiresAtUtc && !cleanupOnly)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.ExpiredManifest,
                    AppLocalization.F("update.manifestExpired", expiresAtUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)));
            }

            if (issuedAtUtc > nowUtc + MaxFutureIssuedSkew)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.NotYetValidManifest,
                    AppLocalization.T("update.manifestNotYetValid"));
            }

            if (!string.IsNullOrWhiteSpace(currentVersion))
            {
                string normalizedCurrent = AppUpdateService.NormalizeVersionString(currentVersion);
                if (!AppUpdateService.IsNewerVersion(normalizedCurrent, version))
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.DowngradeBlocked,
                        AppLocalization.F("update.downgradeBlocked", normalizedCurrent, version));
                }
            }

            if (!root.TryGetProperty("files", out JsonElement filesEl) ||
                filesEl.ValueKind != JsonValueKind.Array)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidManifestFormat,
                    AppLocalization.T("update.manifestInvalid"));
            }

            List<ReleaseManifestFile> files = [];
            HashSet<string> seenNames = new(StringComparer.OrdinalIgnoreCase);
            HashSet<string> seenKinds = new(StringComparer.Ordinal);

            foreach (JsonElement item in filesEl.EnumerateArray())
            {
                if (files.Count >= MaxFileEntries || item.ValueKind != JsonValueKind.Object)
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.InvalidManifestFormat,
                        AppLocalization.T("update.manifestInvalid"));
                }

                foreach (JsonProperty prop in item.EnumerateObject())
                {
                    if (!AllowedFileFields.Contains(prop.Name))
                    {
                        throw new ReleaseVerificationException(
                            ReleaseVerificationError.ForbiddenFieldInPayload,
                            AppLocalization.T("update.keySubstitutionBlocked"));
                    }
                }

                string name = ReadRequiredString(item, "name");
                string kind = ReadRequiredString(item, "kind");
                string sha256 = ReadRequiredString(item, "sha256");

                if (!item.TryGetProperty("size", out JsonElement sizeEl) ||
                    sizeEl.ValueKind != JsonValueKind.Number ||
                    !sizeEl.TryGetInt64(out long size) ||
                    size <= 0 ||
                    size > MaxAssetBytes)
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.InvalidManifestFormat,
                        AppLocalization.T("update.manifestInvalid"));
                }

                if (!IsSafeFileName(name) ||
                    !AllowedFileKinds.Contains(kind) ||
                    !Sha256LowerHexRegex.IsMatch(sha256) ||
                    !IsExpectedFileNameForKind(name, kind, version) ||
                    !seenNames.Add(name) ||
                    !seenKinds.Add(kind))
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.InvalidManifestFormat,
                        AppLocalization.T("update.manifestInvalid"));
                }

                files.Add(new ReleaseManifestFile(name, kind, size, sha256));
            }

            if (files.Count == 0)
            {
                throw new ReleaseVerificationException(
                    ReleaseVerificationError.InvalidManifestFormat,
                    AppLocalization.T("update.manifestInvalid"));
            }

            if (!string.IsNullOrWhiteSpace(requiredInstallMode))
            {
                string expectedKind = string.Equals(requiredInstallMode, "installer", StringComparison.OrdinalIgnoreCase)
                    ? "installer"
                    : "portable";
                if (!seenKinds.Contains(expectedKind))
                {
                    throw new ReleaseVerificationException(
                        ReleaseVerificationError.MissingTargetAsset,
                        AppLocalization.F("update.noWinX64Asset", version));
                }
            }

            return new VerifiedReleaseManifest(
                SchemaVersion: schemaVersion,
                Project: project,
                Version: version,
                Tag: tag,
                Architecture: architecture,
                IssuedAtUtc: issuedAtUtc,
                ExpiresAtUtc: expiresAtUtc,
                VerifiedKeyId: trustedKey.KeyId,
                VerifiedKeyRole: trustedKey.Role,
                Files: files);
        }
    }

    private static string ReadRequiredString(JsonElement obj, string propertyName)
    {
        if (!obj.TryGetProperty(propertyName, out JsonElement el) || el.ValueKind != JsonValueKind.String)
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidManifestFormat,
                AppLocalization.T("update.manifestInvalid"));
        }

        string value = el.GetString() ?? string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidManifestFormat,
                AppLocalization.T("update.manifestInvalid"));
        }

        return value;
    }

    private static DateTimeOffset ReadRequiredUtcTimestamp(JsonElement obj, string propertyName)
    {
        string raw = ReadRequiredString(obj, propertyName);
        if (!Iso8601UtcRegex.IsMatch(raw) ||
            !DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out DateTimeOffset parsed))
        {
            throw new ReleaseVerificationException(
                ReleaseVerificationError.InvalidManifestFormat,
                AppLocalization.T("update.manifestInvalid"));
        }

        return parsed.ToUniversalTime();
    }

    private static bool IsSafeFileName(string name)
    {
        if (string.IsNullOrWhiteSpace(name) ||
            name.Length > 128 ||
            name.Any(char.IsControl) ||
            name.Contains('/') ||
            name.Contains('\\') ||
            name.Contains("..", StringComparison.Ordinal) ||
            !string.Equals(name, Path.GetFileName(name), StringComparison.Ordinal) ||
            string.Equals(name, ManifestFileName, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(name, SignatureFileName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return true;
    }

    private static bool IsExpectedFileNameForKind(string name, string kind, string version) => kind switch
    {
        "installer" => string.Equals(name, $"CarbonVPN-Setup-{version}-win-x64.exe", StringComparison.Ordinal),
        "portable" => string.Equals(name, $"CarbonVPN-v{version}-win-x64.zip", StringComparison.Ordinal),
        "core-source" => string.Equals(name, "mihomo-carbon-source.zip", StringComparison.Ordinal),
        "checksums" => string.Equals(name, "SHA256SUMS.txt", StringComparison.Ordinal),
        _ => false
    };

    /// <summary>
    /// Walks the raw UTF-8 JSON token stream to reject duplicate object property names
    /// (prevents JSON parser differential attacks where one parser takes first key and another takes last).
    /// </summary>
    private static void AssertStrictJsonObjectWithoutDuplicates(
        ReadOnlySpan<byte> utf8Json,
        ReleaseVerificationError errorCode)
    {
        try
        {
            Utf8JsonReader reader = new(
                utf8Json,
                new JsonReaderOptions
                {
                    AllowTrailingCommas = false,
                    CommentHandling = JsonCommentHandling.Disallow,
                    MaxDepth = 16
                });

            Stack<HashSet<string>> scopes = new();
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;
                    case JsonTokenType.EndObject:
                        if (scopes.Count > 0)
                        {
                            scopes.Pop();
                        }
                        break;
                    case JsonTokenType.PropertyName:
                        if (scopes.Count > 0)
                        {
                            string propName = reader.GetString() ?? string.Empty;
                            if (!scopes.Peek().Add(propName))
                            {
                                throw new ReleaseVerificationException(
                                    errorCode,
                                    AppLocalization.T(errorCode == ReleaseVerificationError.InvalidSignatureFormat
                                        ? "update.signatureInvalid"
                                        : "update.manifestInvalid"));
                            }
                        }
                        break;
                }
            }
        }
        catch (JsonException ex)
        {
            throw new ReleaseVerificationException(
                errorCode,
                AppLocalization.T(errorCode == ReleaseVerificationError.InvalidSignatureFormat
                    ? "update.signatureInvalid"
                    : "update.manifestInvalid"),
                ex);
        }
    }
}
