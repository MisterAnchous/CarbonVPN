#requires -Version 7.0
<#
.SYNOPSIS
    Offline ECDSA P-256 + SHA-256 release signing, verification, and key management tool for CarbonVPN.

.DESCRIPTION
    Implements CarbonVPN's independent detached release manifest signing scheme without paid services
    and without ever storing private keys in Git, logs, or GitHub Actions:
      - InitKeys:          Generate independent primary + backup NIST P-256 keypairs strictly outside the repository.
      - InstallPublicKeys: Embed ONLY public SPKI PEM keys (+ optional revoked key IDs) into ReleaseTrustKeys.cs.
      - GenerateManifest:  Build deterministic unsigned release.json covering all release artifacts.
      - Sign:              Verify all artifacts in ReleaseDir, sign exact release.json bytes, write release.json.sig.
      - Verify:            Verify release.json + release.json.sig + expiration + anti-downgrade + all artifact hashes.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('InitKeys', 'InstallPublicKeys', 'GenerateManifest', 'Sign', 'Verify')]
    [string]$Action,

    [string]$KeyDir = '',
    [string]$PrimaryKeyId = 'carbonvpn-release-primary-2026',
    [string]$BackupKeyId = 'carbonvpn-release-backup-2026',
    [string]$PublicKeysFile = '',
    [string]$TargetCsPath = '',
    [string[]]$RevokedKeyIds = @(),

    [string]$ReleaseDir = '',
    [string]$Version = '',
    [string]$ExpectedVersion = '',
    [string]$CurrentVersion = '',
    [int]$ValidDays = 180,
    [string]$IssuedAtUtc = '',
    [string]$NowUtc = '',
    [switch]$AllowPartial,

    [string]$PrivateKeyPath = '',
    [string]$KeyId = '',
    [string]$PassphraseEnv = '',
    [switch]$AllowUnencryptedKey,
    [switch]$SkipRepoKeyCheck,
    [switch]$RequireConfiguredRepoKeys,
    [bool]$CheckFiles = $true,
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Script:RepoRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $PSScriptRoot)).Path
$Script:ExpectedProject = 'MisterAnchous/CarbonVPN'
$Script:ExpectedArchitecture = 'win-x64'
$Script:ExpectedAlgorithm = 'ECDSA-P256-SHA256'
$Script:ExpectedSchemaVersion = 1
$Script:NistP256Oid = '1.2.840.10045.3.1.7'
$Script:MaxManifestBytes = 256 * 1024
$Script:MaxSignatureBytes = 16 * 1024
$Script:MaxAssetBytes = 512L * 1024 * 1024
$Script:Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

if (-not ('CarbonVpnReleaseCryptoHelper' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text.Json;

public static class CarbonVpnReleaseCryptoHelper
{
    public static string ExportEncryptedPkcs8Pem(ECDsa key, string passphrase, int iterations)
    {
        var pbe = new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, iterations);
        return key.ExportEncryptedPkcs8PrivateKeyPem(passphrase.AsSpan(), pbe);
    }

    public static void ImportEncryptedPkcs8Pem(ECDsa key, string pem, string passphrase)
    {
        key.ImportFromEncryptedPem(pem.AsSpan(), passphrase.AsSpan());
    }

    public static int ImportSpki(ECDsa key, byte[] spki)
    {
        key.ImportSubjectPublicKeyInfo(spki, out int bytesRead);
        return bytesRead;
    }

    public static JsonDocument ParseStrictJson(byte[] utf8Bytes)
    {
        var opts = new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 16
        };
        return JsonDocument.Parse(utf8Bytes, opts);
    }

    public static void AssertStrictJsonNoDuplicates(byte[] utf8Bytes, string label)
    {
        var opts = new JsonReaderOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
            MaxDepth = 16
        };
        var reader = new Utf8JsonReader(utf8Bytes, opts);
        var scopes = new Stack<HashSet<string>>();
        while (reader.Read())
        {
            switch (reader.TokenType)
            {
                case JsonTokenType.StartObject:
                    scopes.Push(new HashSet<string>(StringComparer.Ordinal));
                    break;
                case JsonTokenType.EndObject:
                    if (scopes.Count > 0) scopes.Pop();
                    break;
                case JsonTokenType.PropertyName:
                    if (scopes.Count > 0)
                    {
                        string prop = reader.GetString() ?? string.Empty;
                        if (!scopes.Peek().Add(prop))
                        {
                            throw new InvalidOperationException($"{label} contains duplicate JSON property '{prop}'.");
                        }
                    }
                    break;
            }
        }
    }
}
'@
}

function Assert-ValidKeyId([string]$id) {
    if ([string]::IsNullOrWhiteSpace($id) -or $id -cnotmatch '^[a-z0-9][a-z0-9._-]{2,63}$') {
        throw "Invalid keyId '$id'. Use 3..64 lowercase ASCII letters, digits, '.', '_' or '-'."
    }
}

function Assert-ValidVersion([string]$ver) {
    if ([string]::IsNullOrWhiteSpace($ver) -or $ver -cnotmatch '^[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}$') {
        throw "Invalid version '$ver'. Expected X.Y.Z."
    }
}

function Resolve-CanonicalPathForContainment([string]$path) {
    $full = [IO.Path]::GetFullPath($path)
    if (Test-Path -LiteralPath $full) {
        try {
            $item = Get-Item -LiteralPath $full -Force
            if ($item.LinkTarget) {
                $target = if ([IO.Path]::IsPathRooted($item.LinkTarget)) {
                    $item.LinkTarget
                } else {
                    Join-Path (Split-Path -Parent $full) $item.LinkTarget
                }
                return [IO.Path]::GetFullPath($target).TrimEnd('\', '/')
            }
        } catch {
            # Fall through to full path.
        }
    }
    return $full.TrimEnd('\', '/')
}

function Assert-OutsideGitRepository([string]$path, [string]$purpose) {
    if ([string]::IsNullOrWhiteSpace($path)) {
        throw "$purpose path is required."
    }

    $canonical = Resolve-CanonicalPathForContainment $path
    $repoCanonical = (Resolve-CanonicalPathForContainment $Script:RepoRoot) + '\'
    if ($canonical.Equals($Script:RepoRoot.TrimEnd('\', '/'), [StringComparison]::OrdinalIgnoreCase) -or
        ($canonical + '\').StartsWith($repoCanonical, [StringComparison]::OrdinalIgnoreCase)) {
        throw "SECURITY BLOCK: $purpose MUST reside strictly outside the Git repository ('$canonical')."
    }

    $cursor = $canonical
    while (-not [string]::IsNullOrWhiteSpace($cursor)) {
        if (Test-Path -LiteralPath (Join-Path $cursor '.git')) {
            throw "SECURITY BLOCK: $purpose cannot be placed inside any Git repository ('$cursor')."
        }
        $parent = Split-Path -Parent $cursor
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $cursor) {
            break
        }
        $cursor = $parent
    }
}

function Protect-PrivateAcl([string]$path, [bool]$isDirectory) {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $userSid = $identity.User
    if ($null -eq $userSid) {
        return
    }

    if ($isDirectory) {
        $sec = New-Object System.Security.AccessControl.DirectorySecurity
        $sec.SetAccessRuleProtection($true, $false)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $userSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit),
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $sec.AddAccessRule($rule)
        [System.IO.FileSystemAclExtensions]::SetAccessControl((Get-Item -LiteralPath $path), $sec)
    } else {
        $sec = New-Object System.Security.AccessControl.FileSecurity
        $sec.SetAccessRuleProtection($true, $false)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            $userSid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $sec.AddAccessRule($rule)
        [System.IO.FileSystemAclExtensions]::SetAccessControl((Get-Item -LiteralPath $path), $sec)
    }
}

function ConvertFrom-SecureStringToPlain([securestring]$sec) {
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try {
        return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
    } finally {
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
    }
}

function Read-SigningPassphrase([string]$promptLabel, [bool]$confirm) {
    if (-not [string]::IsNullOrWhiteSpace($PassphraseEnv)) {
        $fromEnv = [Environment]::GetEnvironmentVariable($PassphraseEnv)
        if ([string]::IsNullOrEmpty($fromEnv) -or $fromEnv.Length -lt 12) {
            throw "Environment variable '$PassphraseEnv' must contain a passphrase of at least 12 characters."
        }
        return $fromEnv
    }

    $first = Read-Host -Prompt "$promptLabel (min 12 chars)" -AsSecureString
    $plain = ConvertFrom-SecureStringToPlain $first
    if ($plain.Length -lt 12) {
        throw 'Passphrase must be at least 12 characters long.'
    }

    if ($confirm) {
        $second = Read-Host -Prompt "Confirm $promptLabel" -AsSecureString
        $plain2 = ConvertFrom-SecureStringToPlain $second
        if ($plain -cne $plain2) {
            throw 'Passphrases do not match.'
        }
    }

    return $plain
}

function Get-ValidatedP256Spki([string]$publicKeyPem) {
    if ([string]::IsNullOrWhiteSpace($publicKeyPem)) {
        throw 'Public key PEM is empty.'
    }
    $trimmed = $publicKeyPem.Trim()
    if (-not $trimmed.StartsWith('-----BEGIN PUBLIC KEY-----', [StringComparison]::Ordinal) -or
        -not $trimmed.EndsWith('-----END PUBLIC KEY-----', [StringComparison]::Ordinal)) {
        throw 'Public key must be a SubjectPublicKeyInfo PEM block.'
    }
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create()
    try {
        $ecdsa.ImportFromPem($trimmed)
        $params = $ecdsa.ExportParameters($false)
        if ($ecdsa.KeySize -ne 256 -or $params.Curve.Oid.Value -cne $Script:NistP256Oid) {
            throw 'Key must use NIST P-256 (secp256r1).'
        }
        return $ecdsa.ExportSubjectPublicKeyInfo()
    } finally {
        $ecdsa.Dispose()
    }
}

function Get-Sha256HexBytes([byte[]]$bytes) {
    return [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
}

function Get-Sha256HexFile([string]$filePath) {
    return (Get-FileHash -LiteralPath $filePath -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Parse-UtcTimestamp([string]$raw, [string]$fieldName) {
    if ([string]::IsNullOrWhiteSpace($raw) -or
        $raw -cnotmatch '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|\+00:00)$') {
        throw "Invalid UTC ISO-8601 timestamp for '$fieldName': '$raw'."
    }
    $parsed = [DateTimeOffset]::Parse($raw, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
    return $parsed.ToUniversalTime()
}

function Get-EffectiveNowUtc {
    if (-not [string]::IsNullOrWhiteSpace($NowUtc)) {
        return Parse-UtcTimestamp $NowUtc 'NowUtc'
    }
    return [DateTimeOffset]::UtcNow
}

function Assert-StrictJsonNoDuplicateKeys([byte[]]$utf8Bytes, [string]$label) {
    try {
        [CarbonVpnReleaseCryptoHelper]::AssertStrictJsonNoDuplicates($utf8Bytes, $label)
    } catch {
        throw "$label is not valid strict JSON: $($_.Exception.Message)"
    }
}

function Compare-SemVerStrict([string]$current, [string]$candidate) {
    $cParts = $current.Split('.') | ForEach-Object { [int]$_ }
    $nParts = $candidate.Split('.') | ForEach-Object { [int]$_ }
    for ($i = 0; $i -lt 3; $i++) {
        $cmp = $nParts[$i].CompareTo($cParts[$i])
        if ($cmp -ne 0) { return $cmp }
    }
    return 0
}

function Read-TrustStoreFromRepoCs([string]$csPath) {
    if (-not (Test-Path -LiteralPath $csPath -PathType Leaf)) {
        throw "ReleaseTrustKeys.cs not found at '$csPath'."
    }
    $text = [IO.File]::ReadAllText($csPath, [Text.Encoding]::UTF8)

    function Extract-Const([string]$name) {
        $rawMatch = [regex]::Match($text, 'internal\s+const\s+string\s+' + [regex]::Escape($name) + '\s*=\s*"""\r?\n([\s\S]*?)\r?\n\s*""";')
        if ($rawMatch.Success) {
            return ($rawMatch.Groups[1].Value -replace "`r`n", "`n").Trim()
        }
        $simpleMatch = [regex]::Match($text, 'internal\s+const\s+string\s+' + [regex]::Escape($name) + '\s*=\s*"([^"]*)";')
        if ($simpleMatch.Success) {
            return $simpleMatch.Groups[1].Value.Trim()
        }
        throw "Could not parse constant '$name' from '$csPath'."
    }

    $primaryId = Extract-Const 'PrimaryKeyId'
    $primaryPem = Extract-Const 'PrimaryPublicKeyPem'
    $backupId = Extract-Const 'BackupKeyId'
    $backupPem = Extract-Const 'BackupPublicKeyPem'

    $revoked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $revMatch = [regex]::Match($text, 'internal\s+static\s+readonly\s+string\[\]\s+RevokedKeyIds\s*=\s*\[([\s\S]*?)\];')
    if ($revMatch.Success) {
        foreach ($m in [regex]::Matches($revMatch.Groups[1].Value, '"([^"]+)"')) {
            [void]$revoked.Add($m.Groups[1].Value.Trim())
        }
    }

    $keys = @{}
    $fingerprints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($entry in @(
        @{ Id = $primaryId; Role = 'primary'; Pem = $primaryPem },
        @{ Id = $backupId;  Role = 'backup';  Pem = $backupPem }
    )) {
        if ([string]::IsNullOrWhiteSpace($entry.Pem)) { continue }
        Assert-ValidKeyId $entry.Id
        if ($revoked.Contains($entry.Id)) { continue }
        $spki = Get-ValidatedP256Spki $entry.Pem
        $fp = Get-Sha256HexBytes $spki
        if (-not $fingerprints.Add($fp)) {
            throw 'Primary and backup keys in ReleaseTrustKeys.cs must be distinct key pairs.'
        }
        if ($keys.ContainsKey($entry.Id)) {
            throw "Duplicate keyId '$($entry.Id)' in ReleaseTrustKeys.cs."
        }
        $keys[$entry.Id] = @{ KeyId = $entry.Id; Role = $entry.Role; Pem = $entry.Pem; Spki = $spki; Fingerprint = $fp }
    }

    return @{
        Keys = $keys
        Revoked = $revoked
        HasPrimary = ($keys.Values | Where-Object { $_.Role -eq 'primary' }).Count -gt 0
        HasBackup = ($keys.Values | Where-Object { $_.Role -eq 'backup' }).Count -gt 0
    }
}

function Read-TrustStoreFromJsonFile([string]$jsonPath) {
    if (-not (Test-Path -LiteralPath $jsonPath -PathType Leaf)) {
        throw "Public keys file not found at '$jsonPath'."
    }
    $rawText = [IO.File]::ReadAllText($jsonPath, [Text.Encoding]::UTF8)
    if ($rawText -match 'PRIVATE KEY') {
        throw "SECURITY BLOCK: Public keys file '$jsonPath' contains private key material."
    }
    $rawBytes = [IO.File]::ReadAllBytes($jsonPath)
    Assert-StrictJsonNoDuplicateKeys $rawBytes 'public-keys.json'
    $obj = $rawText | ConvertFrom-Json -AsHashtable

    $revoked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    if ($obj.ContainsKey('revokedKeyIds') -and $null -ne $obj['revokedKeyIds']) {
        foreach ($r in $obj['revokedKeyIds']) {
            if (-not [string]::IsNullOrWhiteSpace([string]$r)) {
                [void]$revoked.Add(([string]$r).Trim())
            }
        }
    }

    $keys = @{}
    $fingerprints = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in @($obj['keys'])) {
        $id = [string]$item['keyId']
        $role = [string]$item['role']
        $pem = [string]$item['publicKeyPem']
        Assert-ValidKeyId $id
        if ($role -cnotin @('primary', 'backup')) {
            throw "Invalid key role '$role' for '$id'."
        }
        if ($revoked.Contains($id)) { continue }
        $spki = Get-ValidatedP256Spki $pem
        $fp = Get-Sha256HexBytes $spki
        if (-not $fingerprints.Add($fp)) {
            throw 'Primary and backup keys must be distinct key pairs.'
        }
        if ($keys.ContainsKey($id)) {
            throw "Duplicate keyId '$id' in '$jsonPath'."
        }
        $keys[$id] = @{ KeyId = $id; Role = $role; Pem = $pem.Trim(); Spki = $spki; Fingerprint = $fp }
    }

    return @{
        Keys = $keys
        Revoked = $revoked
        HasPrimary = ($keys.Values | Where-Object { $_.Role -eq 'primary' }).Count -gt 0
        HasBackup = ($keys.Values | Where-Object { $_.Role -eq 'backup' }).Count -gt 0
    }
}

function Invoke-InitKeys {
    Assert-OutsideGitRepository $KeyDir 'Offline key directory (-KeyDir)'
    Assert-ValidKeyId $PrimaryKeyId
    Assert-ValidKeyId $BackupKeyId
    if ($PrimaryKeyId -ceq $BackupKeyId) {
        throw 'PrimaryKeyId and BackupKeyId must be distinct.'
    }

    $fullKeyDir = [IO.Path]::GetFullPath($KeyDir)
    New-Item -ItemType Directory -Path $fullKeyDir -Force | Out-Null
    Protect-PrivateAcl $fullKeyDir $true

    $outputs = @(
        (Join-Path $fullKeyDir "$PrimaryKeyId.key.pem"),
        (Join-Path $fullKeyDir "$PrimaryKeyId.pub.pem"),
        (Join-Path $fullKeyDir "$BackupKeyId.key.pem"),
        (Join-Path $fullKeyDir "$BackupKeyId.pub.pem"),
        (Join-Path $fullKeyDir 'public-keys.json')
    )
    if (-not $Force) {
        foreach ($p in $outputs) {
            if (Test-Path -LiteralPath $p) {
                throw "Key file already exists: '$p'. Pass -Force to overwrite."
            }
        }
    }

    $publicEntries = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($spec in @(
        @{ KeyId = $PrimaryKeyId; Role = 'primary'; Prompt = "Primary key ($PrimaryKeyId) passphrase" },
        @{ KeyId = $BackupKeyId;  Role = 'backup';  Prompt = "Backup key ($BackupKeyId) passphrase" }
    )) {
        $passphrase = $null
        if (-not $AllowUnencryptedKey) {
            $passphrase = Read-SigningPassphrase $spec.Prompt $true
        }

        $ecdsa = [System.Security.Cryptography.ECDsa]::Create([System.Security.Cryptography.ECCurve+NamedCurves]::nistP256)
        try {
            $pubPem = ($ecdsa.ExportSubjectPublicKeyInfoPem() -replace "`r`n", "`n").Trim() + "`n"
            $spki = $ecdsa.ExportSubjectPublicKeyInfo()
            $fp = Get-Sha256HexBytes $spki

            $privPem = if ($AllowUnencryptedKey) {
                ($ecdsa.ExportPkcs8PrivateKeyPem() -replace "`r`n", "`n").Trim() + "`n"
            } else {
                (([CarbonVpnReleaseCryptoHelper]::ExportEncryptedPkcs8Pem($ecdsa, $passphrase, 600000)) -replace "`r`n", "`n").Trim() + "`n"
            }

            $privPath = Join-Path $fullKeyDir "$($spec.KeyId).key.pem"
            $pubPath = Join-Path $fullKeyDir "$($spec.KeyId).pub.pem"

            [IO.File]::WriteAllText($privPath, $privPem, $Script:Utf8NoBom)
            Protect-PrivateAcl $privPath $false
            [IO.File]::WriteAllText($pubPath, $pubPem, $Script:Utf8NoBom)

            $publicEntries.Add([ordered]@{
                keyId = $spec.KeyId
                role = $spec.Role
                algorithm = $Script:ExpectedAlgorithm
                spkiSha256 = $fp
                publicKeyPem = $pubPem.Trim()
            })
        } finally {
            $ecdsa.Dispose()
        }
    }

    $bundle = [ordered]@{
        schemaVersion = $Script:ExpectedSchemaVersion
        project = $Script:ExpectedProject
        generatedAtUtc = ([DateTimeOffset]::UtcNow).ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        keys = $publicEntries
        revokedKeyIds = @()
    }
    $pubJsonPath = Join-Path $fullKeyDir 'public-keys.json'
    $json = ($bundle | ConvertTo-Json -Depth 6) -replace "`r`n", "`n"
    [IO.File]::WriteAllText($pubJsonPath, $json + "`n", $Script:Utf8NoBom)

    Write-Host "Generated offline ECDSA P-256 release signing keys outside the repository:"
    Write-Host "  Directory:    $fullKeyDir"
    Write-Host "  Encrypted:    $(-not $AllowUnencryptedKey)"
    foreach ($entry in $publicEntries) {
        Write-Host ("  [{0,-7}] {1}  spki-sha256:{2}" -f $entry.role, $entry.keyId, $entry.spkiSha256)
    }
    Write-Host "  Public bundle: $pubJsonPath"
    Write-Host "Next step: store the backup *.key.pem in separate cold offline storage, then embed ONLY public keys:"
    Write-Host "  pwsh .\scripts\Release-Sign.ps1 -Action InstallPublicKeys -PublicKeysFile `"$pubJsonPath`""
}

function Invoke-InstallPublicKeys {
    if ([string]::IsNullOrWhiteSpace($PublicKeysFile)) {
        throw '-PublicKeysFile is required for InstallPublicKeys.'
    }
    $store = Read-TrustStoreFromJsonFile $PublicKeysFile
    if (-not $store.HasPrimary -or -not $store.HasBackup) {
        throw 'Public keys bundle must contain both a valid primary key and a distinct valid backup key.'
    }

    $primary = $store.Keys.Values | Where-Object { $_.Role -eq 'primary' } | Select-Object -First 1
    $backup = $store.Keys.Values | Where-Object { $_.Role -eq 'backup' } | Select-Object -First 1

    $revokedMerged = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($r in $store.Revoked) { [void]$revokedMerged.Add($r) }
    foreach ($r in $RevokedKeyIds) {
        if (-not [string]::IsNullOrWhiteSpace($r)) {
            Assert-ValidKeyId $r
            if ($r -ceq $primary.KeyId -or $r -ceq $backup.KeyId) {
                throw "Revoked keyId '$r' conflicts with active primary/backup key."
            }
            [void]$revokedMerged.Add($r)
        }
    }

    $target = if ([string]::IsNullOrWhiteSpace($TargetCsPath)) {
        Join-Path $Script:RepoRoot 'src\CarbonVPN.Core\Services\ReleaseTrustKeys.cs'
    } else {
        $TargetCsPath
    }

    $revokedSorted = @($revokedMerged | Sort-Object)
    $revokedLiteral = if ($revokedSorted.Count -eq 0) {
        '[]'
    } else {
        '[' + (($revokedSorted | ForEach-Object { "`"$_`"" }) -join ', ') + ']'
    }

    $indentedPrimary = (($primary.Pem -replace "`r`n", "`n").Trim() -split "`n" | ForEach-Object { "        $_" }) -join "`n"
    $indentedBackup = (($backup.Pem -replace "`r`n", "`n").Trim() -split "`n" | ForEach-Object { "        $_" }) -join "`n"

    $cs = @"
namespace CarbonVPN.Core.Services;

/// <summary>
/// Compiled-in public keys (ECDSA P-256 SubjectPublicKeyInfo PEM) trusted to verify
/// detached release manifests (release.json + release.json.sig).
///
/// SECURITY INVARIANTS:
/// - Private keys MUST NEVER be placed in this repository, Git history, logs, or GitHub Actions.
/// - Public keys are baked into the client and elevated updater at compile time and cannot be
///   replaced by network responses, config files, CLI arguments, or environment variables.
/// - Provision offline keys outside the repository and sync only the public keys here via:
///     pwsh .\scripts\Release-Sign.ps1 -Action InitKeys -KeyDir "D:\OfflineVault\CarbonVPN-Keys"
///     pwsh .\scripts\Release-Sign.ps1 -Action InstallPublicKeys -PublicKeysFile "D:\OfflineVault\CarbonVPN-Keys\public-keys.json"
/// </summary>
internal static class ReleaseTrustKeys
{
    internal const string PrimaryKeyId = "$($primary.KeyId)";
    internal const string PrimaryPublicKeyPem = """
$indentedPrimary
        """;

    internal const string BackupKeyId = "$($backup.KeyId)";
    internal const string BackupPublicKeyPem = """
$indentedBackup
        """;

    /// <summary>
    /// Key IDs permanently revoked in this build (populated during key rotation or compromise response).
    /// </summary>
    internal static readonly string[] RevokedKeyIds = $revokedLiteral;
}
"@
    $csNormalized = ($cs -replace "`r`n", "`n") + "`n"
    [IO.File]::WriteAllText($target, $csNormalized, $Script:Utf8NoBom)

    Write-Host "Updated public trust store in ${target}:"
    Write-Host "  Primary: $($primary.KeyId) (spki-sha256:$($primary.Fingerprint))"
    Write-Host "  Backup:  $($backup.KeyId) (spki-sha256:$($backup.Fingerprint))"
    Write-Host "  Revoked: $($revokedSorted.Count)"
}

function Invoke-GenerateManifest {
    Assert-ValidVersion $Version
    if ([string]::IsNullOrWhiteSpace($ReleaseDir) -or -not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
        throw "ReleaseDir not found: '$ReleaseDir'."
    }
    if ($ValidDays -lt 1 -or $ValidDays -gt 365) {
        throw "ValidDays must be between 1 and 365 (got $ValidDays)."
    }

    $dir = (Resolve-Path -LiteralPath $ReleaseDir).Path
    $tag = "v$Version"
    $issued = if ([string]::IsNullOrWhiteSpace($IssuedAtUtc)) {
        $now = [DateTimeOffset]::UtcNow
        [DateTimeOffset]::new($now.Year, $now.Month, $now.Day, $now.Hour, $now.Minute, $now.Second, [TimeSpan]::Zero)
    } else {
        Parse-UtcTimestamp $IssuedAtUtc 'IssuedAtUtc'
    }
    $expires = $issued.AddDays($ValidDays)

    $catalog = @(
        @{ Name = "CarbonVPN-Setup-$Version-win-x64.exe"; Kind = 'installer';   Required = $true },
        @{ Name = "CarbonVPN-v$Version-win-x64.zip";      Kind = 'portable';    Required = (-not $AllowPartial) },
        @{ Name = 'mihomo-carbon-source.zip';             Kind = 'core-source'; Required = $true },
        @{ Name = 'SHA256SUMS.txt';                       Kind = 'checksums';   Required = $true }
    )

    $sumsPath = Join-Path $dir 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        throw "Missing SHA256SUMS.txt in '$dir'."
    }

    $sumsMap = @{}
    foreach ($line in (Get-Content -LiteralPath $sumsPath | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        if ($line -cnotmatch '^([0-9a-f]{64})  (.+)$') {
            throw "Malformed SHA256SUMS.txt line: '$line'."
        }
        $sumsMap[$Matches[2]] = $Matches[1]
    }

    # Keep the fixed catalog order and the ordered JSON fields. A list of
    # hashtables silently discards insertion order when it converts the entry.
    $entries = [System.Collections.Generic.List[System.Collections.Specialized.OrderedDictionary]]::new()
    foreach ($item in $catalog) {
        $fullPath = Join-Path $dir $item.Name
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            if ($item.Required) {
                throw "Missing required release artifact '$($item.Name)' in '$dir'."
            }
            continue
        }

        $fileInfo = Get-Item -LiteralPath $fullPath
        if ($fileInfo.Length -le 0 -or $fileInfo.Length -gt $Script:MaxAssetBytes) {
            throw "Release artifact '$($item.Name)' has invalid size ($($fileInfo.Length) B)."
        }

        $hash = Get-Sha256HexFile $fullPath
        if ($item.Kind -ne 'checksums') {
            if (-not $sumsMap.ContainsKey($item.Name)) {
                throw "SHA256SUMS.txt is missing entry for '$($item.Name)'."
            }
            if ($sumsMap[$item.Name] -cne $hash) {
                throw "SHA256SUMS.txt hash mismatch for '$($item.Name)'."
            }
        }

        $entries.Add([ordered]@{
            name = $item.Name
            kind = $item.Kind
            size = [int64]$fileInfo.Length
            sha256 = $hash
        })
    }

    $manifest = [ordered]@{
        schemaVersion = $Script:ExpectedSchemaVersion
        project = $Script:ExpectedProject
        version = $Version
        tag = $tag
        architecture = $Script:ExpectedArchitecture
        issuedAtUtc = $issued.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        expiresAtUtc = $expires.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        files = $entries
    }

    $manifestJson = (($manifest | ConvertTo-Json -Depth 6) -replace "`r`n", "`n") + "`n"
    $manifestPath = Join-Path $dir 'release.json'
    [IO.File]::WriteAllText($manifestPath, $manifestJson, $Script:Utf8NoBom)

    Write-Host "Generated unsigned release manifest: $manifestPath ($($entries.Count) artifacts, expires $($manifest.expiresAtUtc))"
}

function Verify-ReleaseBundleCore([string]$dir, [hashtable]$trustStore) {
    $manifestPath = Join-Path $dir 'release.json'
    $sigPath = Join-Path $dir 'release.json.sig'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Missing release.json in '$dir'."
    }
    if (-not (Test-Path -LiteralPath $sigPath -PathType Leaf)) {
        throw "Missing release.json.sig in '$dir'."
    }

    $manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
    $sigBytes = [IO.File]::ReadAllBytes($sigPath)
    if ($manifestBytes.Length -eq 0 -or $manifestBytes.Length -gt $Script:MaxManifestBytes) {
        throw "release.json size out of bounds ($($manifestBytes.Length) B)."
    }
    if ($sigBytes.Length -eq 0 -or $sigBytes.Length -gt $Script:MaxSignatureBytes) {
        throw "release.json.sig size out of bounds ($($sigBytes.Length) B)."
    }

    if ($trustStore.Keys.Count -eq 0) {
        throw 'No active trusted public keys configured.'
    }

    Assert-StrictJsonNoDuplicateKeys $sigBytes 'release.json.sig'
    $sigDoc = [CarbonVpnReleaseCryptoHelper]::ParseStrictJson($sigBytes)
    try {
        $sigRoot = $sigDoc.RootElement
        if ($sigRoot.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            throw 'release.json.sig root must be a JSON object.'
        }
        $allowedSigFields = @('schemaVersion', 'algorithm', 'keyId', 'signature')
        foreach ($prop in $sigRoot.EnumerateObject()) {
            if ($prop.Name -cnotin $allowedSigFields) {
                throw "Forbidden field '$($prop.Name)' in release.json.sig (possible key substitution attempt)."
            }
        }
        $schemaEl = [System.Text.Json.JsonElement]::new()
        $schemaVal = 0
        if (-not $sigRoot.TryGetProperty('schemaVersion', [ref]$schemaEl) -or
            $schemaEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Number -or
            -not $schemaEl.TryGetInt32([ref]$schemaVal) -or
            $schemaVal -ne $Script:ExpectedSchemaVersion) {
            throw 'Unsupported or missing signature schemaVersion.'
        }
        $algEl = [System.Text.Json.JsonElement]::new()
        if (-not $sigRoot.TryGetProperty('algorithm', [ref]$algEl) -or
            $algEl.ValueKind -ne [System.Text.Json.JsonValueKind]::String -or
            $algEl.GetString() -cne $Script:ExpectedAlgorithm) {
            throw 'Unsupported or missing signature algorithm.'
        }
        $keyIdEl = [System.Text.Json.JsonElement]::new()
        if (-not $sigRoot.TryGetProperty('keyId', [ref]$keyIdEl) -or
            $keyIdEl.ValueKind -ne [System.Text.Json.JsonValueKind]::String) {
            throw 'Missing or invalid signature keyId.'
        }
        $sigKeyId = $keyIdEl.GetString()
        Assert-ValidKeyId $sigKeyId
        if ($trustStore.Revoked.Contains($sigKeyId)) {
            throw "Signing key '$sigKeyId' is revoked."
        }
        if (-not $trustStore.Keys.ContainsKey($sigKeyId)) {
            throw "Signing key '$sigKeyId' is not in the trusted key store."
        }
        $sigEl = [System.Text.Json.JsonElement]::new()
        if (-not $sigRoot.TryGetProperty('signature', [ref]$sigEl) -or
            $sigEl.ValueKind -ne [System.Text.Json.JsonValueKind]::String) {
            throw 'Missing or invalid signature field.'
        }
        $derSig = [Convert]::FromBase64String($sigEl.GetString())
        if ($derSig.Length -lt 16 -or $derSig.Length -gt 256) {
            throw 'Invalid ECDSA DER signature length.'
        }
    } finally {
        $sigDoc.Dispose()
    }

    $trustedKey = $trustStore.Keys[$sigKeyId]
    $verifier = [System.Security.Cryptography.ECDsa]::Create()
    try {
        $bytesRead = [CarbonVpnReleaseCryptoHelper]::ImportSpki($verifier, $trustedKey.Spki)
        if ($bytesRead -ne $trustedKey.Spki.Length) {
            throw 'Failed to import trusted public key SPKI.'
        }
        $sigOk = $verifier.VerifyData(
            $manifestBytes,
            $derSig,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)
        if (-not $sigOk) {
            throw 'ECDSA P-256 signature verification failed for release.json.'
        }
    } finally {
        $verifier.Dispose()
    }

    Assert-StrictJsonNoDuplicateKeys $manifestBytes 'release.json'
    $manifestDoc = [CarbonVpnReleaseCryptoHelper]::ParseStrictJson($manifestBytes)
    try {
        $mRoot = $manifestDoc.RootElement
        if ($mRoot.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
            throw 'release.json root must be a JSON object.'
        }
        $allowedManifestFields = @('schemaVersion', 'project', 'version', 'tag', 'architecture', 'issuedAtUtc', 'expiresAtUtc', 'files')
        foreach ($prop in $mRoot.EnumerateObject()) {
            if ($prop.Name -cnotin $allowedManifestFields) {
                throw "Forbidden field '$($prop.Name)' in release.json (possible key substitution attempt)."
            }
        }

        function Read-StrictString([System.Text.Json.JsonElement]$obj, [string]$field) {
            $el = [System.Text.Json.JsonElement]::new()
            if (-not $obj.TryGetProperty($field, [ref]$el) -or $el.ValueKind -ne [System.Text.Json.JsonValueKind]::String) {
                throw "Missing or non-string field '$field' in release.json."
            }
            $s = $el.GetString()
            if ([string]::IsNullOrWhiteSpace($s)) {
                throw "Empty string field '$field' in release.json."
            }
            return $s
        }

        $mSchemaEl = [System.Text.Json.JsonElement]::new()
        $mSchemaVal = 0
        if (-not $mRoot.TryGetProperty('schemaVersion', [ref]$mSchemaEl) -or
            $mSchemaEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Number -or
            -not $mSchemaEl.TryGetInt32([ref]$mSchemaVal) -or
            $mSchemaVal -ne $Script:ExpectedSchemaVersion) {
            throw 'Unsupported or missing manifest schemaVersion.'
        }
        $proj = Read-StrictString $mRoot 'project'
        if ($proj -cne $Script:ExpectedProject) {
            throw "Manifest project mismatch: '$proj'."
        }
        $arch = Read-StrictString $mRoot 'architecture'
        if ($arch -cne $Script:ExpectedArchitecture) {
            throw "Manifest architecture mismatch: '$arch'."
        }

        $ver = Read-StrictString $mRoot 'version'
        Assert-ValidVersion $ver
        $expectedTag = "v$ver"
        $tag = Read-StrictString $mRoot 'tag'
        if ($tag -cne $expectedTag) {
            throw "Manifest tag '$tag' does not match version '$ver'."
        }
        if (-not [string]::IsNullOrWhiteSpace($ExpectedVersion)) {
            Assert-ValidVersion $ExpectedVersion
            if ($ver -cne $ExpectedVersion) {
                throw "Manifest version '$ver' does not match expected version '$ExpectedVersion'."
            }
        }

        $issuedAt = Parse-UtcTimestamp (Read-StrictString $mRoot 'issuedAtUtc') 'issuedAtUtc'
        $expiresAt = Parse-UtcTimestamp (Read-StrictString $mRoot 'expiresAtUtc') 'expiresAtUtc'
        if ($expiresAt -le $issuedAt -or ($expiresAt - $issuedAt) -gt [TimeSpan]::FromDays(366)) {
            throw 'Manifest validity window is invalid.'
        }
        $now = Get-EffectiveNowUtc
        if ($now -gt $expiresAt) {
            throw "Release manifest expired at $($expiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ'))."
        }
        if ($issuedAt -gt $now.AddHours(24)) {
            throw "Release manifest issuedAtUtc ($($issuedAt.ToString('yyyy-MM-ddTHH:mm:ssZ'))) is too far in the future."
        }
        if (-not [string]::IsNullOrWhiteSpace($CurrentVersion)) {
            Assert-ValidVersion $CurrentVersion
            if ((Compare-SemVerStrict $CurrentVersion $ver) -le 0) {
                throw "Downgrade blocked: manifest version v$ver is not newer than v$CurrentVersion."
            }
        }

        $filesEl = [System.Text.Json.JsonElement]::new()
        if (-not $mRoot.TryGetProperty('files', [ref]$filesEl) -or
            $filesEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Array) {
            throw 'Missing or invalid files array in release.json.'
        }

        $fileCount = 0
        $allowedFileFields = @('name', 'kind', 'size', 'sha256')
        $seenNames = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $seenKinds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($entry in $filesEl.EnumerateArray()) {
            $fileCount++
            if ($fileCount -gt 16 -or $entry.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) {
                throw 'Invalid file entry in release.json.'
            }
            foreach ($prop in $entry.EnumerateObject()) {
                if ($prop.Name -cnotin $allowedFileFields) {
                    throw "Forbidden field '$($prop.Name)' in release.json file entry."
                }
            }
            $name = Read-StrictString $entry 'name'
            $kind = Read-StrictString $entry 'kind'
            $sha = Read-StrictString $entry 'sha256'
            $sizeEl = [System.Text.Json.JsonElement]::new()
            $size = [int64]0
            if (-not $entry.TryGetProperty('size', [ref]$sizeEl) -or
                $sizeEl.ValueKind -ne [System.Text.Json.JsonValueKind]::Number -or
                -not $sizeEl.TryGetInt64([ref]$size)) {
                throw "File size for '$name' must be an integer."
            }

            if ($name.Contains('/') -or $name.Contains('\') -or $name.Contains('..') -or
                $name -ine [IO.Path]::GetFileName($name) -or $name -ieq 'release.json' -or $name -ieq 'release.json.sig') {
                throw "Invalid file name '$name' in manifest."
            }
            $expectedName = switch ($kind) {
                'installer'   { "CarbonVPN-Setup-$ver-win-x64.exe" }
                'portable'    { "CarbonVPN-v$ver-win-x64.zip" }
                'core-source' { 'mihomo-carbon-source.zip' }
                'checksums'   { 'SHA256SUMS.txt' }
                default       { throw "Unknown file kind '$kind' in manifest." }
            }
            if ($name -cne $expectedName) {
                throw "File name '$name' does not match kind '$kind' (expected '$expectedName')."
            }
            if ($size -le 0 -or $size -gt $Script:MaxAssetBytes) {
                throw "Invalid file size '$size' for '$name'."
            }
            if ($sha -cnotmatch '^[0-9a-f]{64}$') {
                throw "Invalid sha256 '$sha' for '$name'."
            }
            if (-not $seenNames.Add($name) -or -not $seenKinds.Add($kind)) {
                throw "Duplicate file name or kind in manifest: '$name' ($kind)."
            }

            if ($CheckFiles) {
                $full = Join-Path $dir $name
                if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
                    throw "Missing artifact file listed in manifest: '$name'."
                }
                $fi = Get-Item -LiteralPath $full
                if ($fi.Length -ne $size) {
                    throw "Artifact size mismatch for '$name': actual $($fi.Length) B != manifest $size B."
                }
                $actualSha = Get-Sha256HexFile $full
                if ($actualSha -cne $sha) {
                    throw "Artifact SHA-256 mismatch for '$name': actual $actualSha != manifest $sha."
                }
            }
        }

        if ($fileCount -eq 0) {
            throw 'Manifest files array is empty.'
        }

        if (-not $AllowPartial) {
            foreach ($reqKind in @('installer', 'portable', 'core-source', 'checksums')) {
                if (-not $seenKinds.Contains($reqKind)) {
                    throw "Manifest is missing required release artifact kind '$reqKind'."
                }
            }
        }

        return [pscustomobject]@{
            Version = $ver
            Tag = $expectedTag
            KeyId = $sigKeyId
            KeyRole = $trustedKey.Role
            ExpiresAtUtc = $expiresAt.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            FileCount = $fileCount
        }
    } finally {
        $manifestDoc.Dispose()
    }
}

function Invoke-Sign {
    if ([string]::IsNullOrWhiteSpace($ReleaseDir) -or -not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
        throw "ReleaseDir not found: '$ReleaseDir'."
    }
    Assert-OutsideGitRepository $PrivateKeyPath 'Private signing key (-PrivateKeyPath)'
    if (-not (Test-Path -LiteralPath $PrivateKeyPath -PathType Leaf)) {
        throw "Private key file not found: '$PrivateKeyPath'."
    }
    Assert-ValidKeyId $KeyId

    $dir = (Resolve-Path -LiteralPath $ReleaseDir).Path
    $manifestPath = Join-Path $dir 'release.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Missing release.json in '$dir'. Run GenerateManifest or Build-Installer.ps1 first."
    }

    $manifestBytes = [IO.File]::ReadAllBytes($manifestPath)
    Assert-StrictJsonNoDuplicateKeys $manifestBytes 'release.json'
    $manifest = ([Text.Encoding]::UTF8.GetString($manifestBytes)) | ConvertFrom-Json -AsHashtable

    # Verify every listed file on disk BEFORE signing so modified files can never be signed accidentally.
    $files = @($manifest['files'])
    if ($files.Count -eq 0) {
        throw 'release.json contains no files.'
    }
    foreach ($entry in $files) {
        $full = Join-Path $dir ([string]$entry['name'])
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
            throw "Cannot sign: artifact listed in release.json is missing: '$($entry['name'])'."
        }
        $fi = Get-Item -LiteralPath $full
        if ($fi.Length -ne [int64]$entry['size']) {
            throw "Cannot sign: artifact size mismatch for '$($entry['name'])'."
        }
        $actualSha = Get-Sha256HexFile $full
        if ($actualSha -cne [string]$entry['sha256']) {
            throw "Cannot sign: artifact SHA-256 mismatch for '$($entry['name'])'."
        }
    }

    $privPemText = [IO.File]::ReadAllText($PrivateKeyPath, [Text.Encoding]::UTF8)
    $ecdsa = [System.Security.Cryptography.ECDsa]::Create()
    try {
        if ($privPemText -match '-----BEGIN ENCRYPTED PRIVATE KEY-----') {
            $passphrase = Read-SigningPassphrase "Passphrase for $KeyId" $false
            [CarbonVpnReleaseCryptoHelper]::ImportEncryptedPkcs8Pem($ecdsa, $privPemText, $passphrase)
        } else {
            $ecdsa.ImportFromPem($privPemText)
        }

        $params = $ecdsa.ExportParameters($false)
        if ($ecdsa.KeySize -ne 256 -or $params.Curve.Oid.Value -cne $Script:NistP256Oid) {
            throw 'Private key must use NIST P-256 (secp256r1).'
        }

        $derSig = $ecdsa.SignData(
            $manifestBytes,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.DSASignatureFormat]::Rfc3279DerSequence)

        $sigObj = [ordered]@{
            schemaVersion = $Script:ExpectedSchemaVersion
            algorithm = $Script:ExpectedAlgorithm
            keyId = $KeyId
            signature = [Convert]::ToBase64String($derSig)
        }
        $sigJson = (($sigObj | ConvertTo-Json -Depth 4) -replace "`r`n", "`n") + "`n"
        $sigPath = Join-Path $dir 'release.json.sig'
        [IO.File]::WriteAllText($sigPath, $sigJson, $Script:Utf8NoBom)

        # Self-verify immediately against derived public key AND trust store.
        $derivedSpki = $ecdsa.ExportSubjectPublicKeyInfo()
        $selfStore = @{
            Keys = @{ $KeyId = @{ KeyId = $KeyId; Role = 'primary'; Spki = $derivedSpki } }
            Revoked = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        }
        $verifiedSelf = Verify-ReleaseBundleCore $dir $selfStore

        if (-not $SkipRepoKeyCheck) {
            $repoStore = if (-not [string]::IsNullOrWhiteSpace($PublicKeysFile)) {
                Read-TrustStoreFromJsonFile $PublicKeysFile
            } else {
                $cs = if ([string]::IsNullOrWhiteSpace($TargetCsPath)) {
                    Join-Path $Script:RepoRoot 'src\CarbonVPN.Core\Services\ReleaseTrustKeys.cs'
                } else {
                    $TargetCsPath
                }
                Read-TrustStoreFromRepoCs $cs
            }
            $null = Verify-ReleaseBundleCore $dir $repoStore
        }

        $compactSig = ($sigObj | ConvertTo-Json -Compress)
        Write-Host "Signed and verified release $($verifiedSelf.Tag) with key '$KeyId':"
        Write-Host "  Signature file: $sigPath"
        Write-Host "  Expires (UTC):  $($verifiedSelf.ExpiresAtUtc)"
        Write-Host "  Public signature JSON (safe to paste into release.yml workflow_dispatch):"
        Write-Host "  $compactSig"
    } finally {
        $ecdsa.Dispose()
    }
}

function Invoke-Verify {
    if ([string]::IsNullOrWhiteSpace($ReleaseDir) -or -not (Test-Path -LiteralPath $ReleaseDir -PathType Container)) {
        throw "ReleaseDir not found: '$ReleaseDir'."
    }
    $dir = (Resolve-Path -LiteralPath $ReleaseDir).Path
    $store = if (-not [string]::IsNullOrWhiteSpace($PublicKeysFile)) {
        Read-TrustStoreFromJsonFile $PublicKeysFile
    } else {
        $cs = if ([string]::IsNullOrWhiteSpace($TargetCsPath)) {
            Join-Path $Script:RepoRoot 'src\CarbonVPN.Core\Services\ReleaseTrustKeys.cs'
        } else {
            $TargetCsPath
        }
        Read-TrustStoreFromRepoCs $cs
    }

    if ($RequireConfiguredRepoKeys -and (-not $store.HasPrimary -or -not $store.HasBackup)) {
        throw 'ReleaseTrustKeys.cs must configure both a valid primary key and a distinct backup key before publishing.'
    }

    $res = Verify-ReleaseBundleCore $dir $store
    Write-Host "VERIFIED release $($res.Tag) ($($res.FileCount) files, key=$($res.KeyId) [$($res.KeyRole)], expires=$($res.ExpiresAtUtc))."
}

switch ($Action) {
    'InitKeys'          { Invoke-InitKeys }
    'InstallPublicKeys' { Invoke-InstallPublicKeys }
    'GenerateManifest'  { Invoke-GenerateManifest }
    'Sign'              { Invoke-Sign }
    'Verify'            { Invoke-Verify }
}
