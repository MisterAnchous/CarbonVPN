#requires -Version 7.0
<#
.SYNOPSIS
    Isolated verification suite for scripts/Release-Sign.ps1 and pinned Inno Setup checks.
    Uses ONLY ephemeral keys inside a disposable %TEMP% directory (never touches Git, Program Files,
    dist, active VPN, or real signing keys).
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $PSScriptRoot)).Path
$signTool = Join-Path $PSScriptRoot 'Release-Sign.ps1'
$buildInstaller = Join-Path $PSScriptRoot 'Build-Installer.ps1'
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('CarbonVPN-ReleaseSignTest-' + [Guid]::NewGuid().ToString('N'))

function Assert-Fails([string]$label, [scriptblock]$block) {
    $failed = $false
    try {
        & $block | Out-Null
    } catch {
        $failed = $true
    }
    if (-not $failed) {
        throw "EXPECTED FAILURE did not trigger: $label"
    }
}

New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$passEnvName = 'CARBONVPN_TEST_SIGN_PASS_' + [Guid]::NewGuid().ToString('N')
[Environment]::SetEnvironmentVariable($passEnvName, 'EphemeralTestPassphrase#2026!')

try {
    # 1. InitKeys MUST refuse to write private keys anywhere inside the Git repository.
    $insideRepoDir = Join-Path $repoRoot 'out\forbidden-test-keys'
    Assert-Fails 'InitKeys inside Git repository' {
        & $signTool -Action InitKeys -KeyDir $insideRepoDir -PassphraseEnv $passEnvName
    }
    if (Test-Path -LiteralPath $insideRepoDir) {
        throw 'InitKeys created files inside the repository despite guard.'
    }

    # 2. Generate ephemeral encrypted PKCS#8 primary + backup keys strictly outside Git.
    $keyDir = Join-Path $tempRoot 'offline-keys'
    $initOutput = (& $signTool -Action InitKeys -KeyDir $keyDir -PrimaryKeyId 'test-primary-2026' -BackupKeyId 'test-backup-2026' -PassphraseEnv $passEnvName) -join "`n"
    if ($initOutput -match 'BEGIN [A-Z ]*PRIVATE KEY') {
        throw 'InitKeys leaked private key material to stdout.'
    }

    $primaryPriv = Join-Path $keyDir 'test-primary-2026.key.pem'
    $backupPriv = Join-Path $keyDir 'test-backup-2026.key.pem'
    $pubBundle = Join-Path $keyDir 'public-keys.json'
    foreach ($p in @($primaryPriv, $backupPriv, $pubBundle)) {
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "Expected generated key artifact missing: $p"
        }
    }
    if (([IO.File]::ReadAllText($primaryPriv)) -notmatch '-----BEGIN ENCRYPTED PRIVATE KEY-----') {
        throw 'Primary private key was not encrypted with PKCS#8.'
    }
    if (([IO.File]::ReadAllText($pubBundle)) -match 'BEGIN [A-Z ]*PRIVATE KEY') {
        throw 'public-keys.json must never contain private key material.'
    }

    # Verify private key NTFS ACL grants access ONLY to current user.
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = Get-Acl -LiteralPath $primaryPriv
    $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
    if ($rules.Count -ne 1 -or $rules[0].IdentityReference -ne $currentSid) {
        throw "Unexpected NTFS ACL on private key file (rules=$($rules.Count))."
    }

    # 3. InstallPublicKeys writes ONLY public PEMs into a disposable ReleaseTrustKeys.cs copy.
    $tempCs = Join-Path $tempRoot 'ReleaseTrustKeys.temp.cs'
    & $signTool -Action InstallPublicKeys -PublicKeysFile $pubBundle -TargetCsPath $tempCs | Out-Null
    $csContent = [IO.File]::ReadAllText($tempCs)
    if ($csContent -match 'BEGIN [A-Z ]*PRIVATE KEY') {
        throw 'ReleaseTrustKeys.cs output leaked private key material.'
    }
    if ($csContent -notmatch 'test-primary-2026' -or $csContent -notmatch 'test-backup-2026') {
        throw 'ReleaseTrustKeys.cs missing primary or backup key IDs.'
    }

    # Verify repo ReleaseTrustKeys.cs fails -RequireConfiguredRepoKeys when keys are unprovisioned.
    $repoCs = Join-Path $repoRoot 'src\CarbonVPN.Core\Services\ReleaseTrustKeys.cs'
    $repoCsText = [IO.File]::ReadAllText($repoCs)
    $repoHasEmptyKeys = $repoCsText -match 'PrimaryPublicKeyPem\s*=\s*"";'

    # 4. Build synthetic release directory with all 4 artifacts and generate unsigned release.json.
    $releaseDir = Join-Path $tempRoot 'release-2.1.0'
    New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
    $setupPath = Join-Path $releaseDir 'CarbonVPN-Setup-2.1.0-win-x64.exe'
    $zipPath = Join-Path $releaseDir 'CarbonVPN-v2.1.0-win-x64.zip'
    $srcPath = Join-Path $releaseDir 'mihomo-carbon-source.zip'
    [IO.File]::WriteAllBytes($setupPath, [Text.Encoding]::UTF8.GetBytes('MZ-SYNTHETIC-SETUP-2.1.0'))
    [IO.File]::WriteAllBytes($zipPath, [Text.Encoding]::UTF8.GetBytes('PK-SYNTHETIC-PORTABLE-2.1.0'))
    [IO.File]::WriteAllBytes($srcPath, [Text.Encoding]::UTF8.GetBytes('PK-SYNTHETIC-GPL-SOURCE-2.1.0'))

    $sumLines = @(
        "$((Get-FileHash -LiteralPath $setupPath -Algorithm SHA256).Hash.ToLowerInvariant())  CarbonVPN-Setup-2.1.0-win-x64.exe",
        "$((Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant())  CarbonVPN-v2.1.0-win-x64.zip",
        "$((Get-FileHash -LiteralPath $srcPath -Algorithm SHA256).Hash.ToLowerInvariant())  mihomo-carbon-source.zip"
    )
    [IO.File]::WriteAllText((Join-Path $releaseDir 'SHA256SUMS.txt'), ($sumLines -join "`n") + "`n", [Text.UTF8Encoding]::new($false))

    & $signTool -Action GenerateManifest -Version '2.1.0' -ReleaseDir $releaseDir -IssuedAtUtc '2026-12-14T10:00:00Z' -ValidDays 90 | Out-Null

    # The detached signature covers the exact bytes. Independent PowerShell
    # processes can randomize ordinary hashtables even for the same release.
    $generated = Join-Path $releaseDir 'release.json'
    $originalHash = (Get-FileHash -LiteralPath $generated -Algorithm SHA256).Hash
    $pwsh = Join-Path $PSHOME 'pwsh.exe'
    & $pwsh -NoLogo -NoProfile -NonInteractive -File $signTool -Action GenerateManifest -Version '2.1.0' `
        -ReleaseDir $releaseDir -IssuedAtUtc '2026-12-14T10:00:00Z' -ValidDays 90 | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $generated -Algorithm SHA256).Hash -cne $originalHash) {
        throw 'Manifest bytes changed in a second PowerShell process.'
    }
    $entries = (Get-Content -Raw -LiteralPath $generated | ConvertFrom-Json).files
    if (($entries.kind -join ',') -cne 'installer,portable,core-source,checksums') { throw 'Unexpected release asset order.' }
    foreach ($entry in $entries) {
        if (($entry.PSObject.Properties.Name -join ',') -cne 'name,kind,size,sha256') { throw 'Unexpected manifest field order.' }
    }

    # 5. Sign with encrypted primary key and verify cleanly against temp ReleaseTrustKeys.cs.
    $signOutput = (& $signTool -Action Sign -ReleaseDir $releaseDir -PrivateKeyPath $primaryPriv -KeyId 'test-primary-2026' -PassphraseEnv $passEnvName -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z') -join "`n"
    if ($signOutput -match 'BEGIN [A-Z ]*PRIVATE KEY') {
        throw 'Sign leaked private key material to stdout.'
    }
    & $signTool -Action Verify -ReleaseDir $releaseDir -ExpectedVersion '2.1.0' -CurrentVersion '2.0.0' -TargetCsPath $tempCs -RequireConfiguredRepoKeys -NowUtc '2026-12-14T12:00:00Z' | Out-Null

    if ($repoHasEmptyKeys) {
        Assert-Fails 'Unprovisioned repo ReleaseTrustKeys.cs blocks -RequireConfiguredRepoKeys' {
            & $signTool -Action Verify -ReleaseDir $releaseDir -ExpectedVersion '2.1.0' -RequireConfiguredRepoKeys -NowUtc '2026-12-14T12:00:00Z'
        }
    }

    # 6. Tamper 1 byte in Setup.exe -> Verify fails.
    $origSetup = [IO.File]::ReadAllBytes($setupPath)
    $badSetup = [byte[]]$origSetup.Clone()
    $badSetup[0] = $badSetup[0] -bxor 0x01
    [IO.File]::WriteAllBytes($setupPath, $badSetup)
    Assert-Fails '1-byte tampered Setup.exe' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }
    [IO.File]::WriteAllBytes($setupPath, $origSetup)

    # 7. Tamper 1 byte in portable ZIP -> Verify fails.
    $origZip = [IO.File]::ReadAllBytes($zipPath)
    $badZip = [byte[]]$origZip.Clone()
    $badZip[0] = $badZip[0] -bxor 0x01
    [IO.File]::WriteAllBytes($zipPath, $badZip)
    Assert-Fails '1-byte tampered portable ZIP' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }
    [IO.File]::WriteAllBytes($zipPath, $origZip)

    # 8. Tamper 1 byte in release.json -> Verify fails.
    $manifestPath = Join-Path $releaseDir 'release.json'
    $sigPath = Join-Path $releaseDir 'release.json.sig'
    $origManifest = [IO.File]::ReadAllBytes($manifestPath)
    $origSig = [IO.File]::ReadAllBytes($sigPath)
    $badManifest = [byte[]]$origManifest.Clone()
    $badManifest[$badManifest.Length - 1] = [byte][char]' '
    [IO.File]::WriteAllBytes($manifestPath, $badManifest)
    Assert-Fails '1-byte tampered release.json' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }
    [IO.File]::WriteAllBytes($manifestPath, $origManifest)

    # 9. Missing release.json.sig -> Verify fails.
    Remove-Item -LiteralPath $sigPath -Force
    Assert-Fails 'Missing release.json.sig' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }
    [IO.File]::WriteAllBytes($sigPath, $origSig)

    # 10. Injected publicKey field in release.json.sig -> Verify fails.
    $sigObj = ([Text.Encoding]::UTF8.GetString($origSig)) | ConvertFrom-Json -AsHashtable
    $sigObj['publicKey'] = '-----BEGIN PUBLIC KEY-----fake-----END PUBLIC KEY-----'
    [IO.File]::WriteAllText($sigPath, ($sigObj | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
    Assert-Fails 'Key substitution field in release.json.sig' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }
    [IO.File]::WriteAllBytes($sigPath, $origSig)

    # 11. Expired manifest -> Verify fails.
    Assert-Fails 'Expired release manifest' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2027-06-01T00:00:00Z'
    }

    # 12. Downgrade blocked (current 2.1.0 and 2.2.0 against 2.1.0 manifest).
    Assert-Fails 'Same-version non-upgrade blocked' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -CurrentVersion '2.1.0' -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }
    Assert-Fails 'Downgrade 2.2.0 -> 2.1.0 blocked' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -CurrentVersion '2.2.0' -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }

    # 13. Untrusted attacker key fails verification.
    $attackerDir = Join-Path $tempRoot 'attacker-keys'
    & $signTool -Action InitKeys -KeyDir $attackerDir -PrimaryKeyId 'attacker-primary-2026' -BackupKeyId 'attacker-backup-2026' -AllowUnencryptedKey | Out-Null
    & $signTool -Action Sign -ReleaseDir $releaseDir -PrivateKeyPath (Join-Path $attackerDir 'attacker-primary-2026.key.pem') -KeyId 'attacker-primary-2026' -SkipRepoKeyCheck -NowUtc '2026-12-14T12:00:00Z' | Out-Null
    Assert-Fails 'Untrusted attacker key rejected' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z'
    }

    # 14. Key rotation: sign with pre-trusted backup key -> old trust store accepts; revoke old primary -> old primary rejected!
    & $signTool -Action Sign -ReleaseDir $releaseDir -PrivateKeyPath $backupPriv -KeyId 'test-backup-2026' -PassphraseEnv $passEnvName -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z' | Out-Null
    & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $tempCs -NowUtc '2026-12-14T12:00:00Z' | Out-Null

    $nextKeyDir = Join-Path $tempRoot 'next-keys'
    & $signTool -Action InitKeys -KeyDir $nextKeyDir -PrimaryKeyId 'unused-2027' -BackupKeyId 'test-backup-2027' -AllowUnencryptedKey | Out-Null
    $rotatedBundle = @{
        schemaVersion = 1
        project = 'MisterAnchous/CarbonVPN'
        keys = @(
            @{ keyId = 'test-backup-2026'; role = 'primary'; publicKeyPem = ([IO.File]::ReadAllText((Join-Path $keyDir 'test-backup-2026.pub.pem'))).Trim() },
            @{ keyId = 'test-backup-2027'; role = 'backup';  publicKeyPem = ([IO.File]::ReadAllText((Join-Path $nextKeyDir 'test-backup-2027.pub.pem'))).Trim() }
        )
        revokedKeyIds = @('test-primary-2026')
    }
    $rotatedPubJson = Join-Path $tempRoot 'rotated-public-keys.json'
    [IO.File]::WriteAllText($rotatedPubJson, ($rotatedBundle | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
    $rotatedCs = Join-Path $tempRoot 'ReleaseTrustKeys.rotated.cs'
    & $signTool -Action InstallPublicKeys -PublicKeysFile $rotatedPubJson -TargetCsPath $rotatedCs | Out-Null

    # Backup-signed release passes rotated trust store; old primary-signed release is rejected as revoked.
    & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $rotatedCs -RequireConfiguredRepoKeys -NowUtc '2026-12-14T12:00:00Z' | Out-Null
    [IO.File]::WriteAllBytes($sigPath, $origSig)
    Assert-Fails 'Revoked primary key rejected after rotation' {
        & $signTool -Action Verify -ReleaseDir $releaseDir -TargetCsPath $rotatedCs -NowUtc '2026-12-14T12:00:00Z'
    }

    # 15. Cross-runtime interoperability check: verify Release-Sign.ps1 output directly with compiled C# ReleaseManifestVerifier.
    $coreDll = Join-Path $repoRoot 'src\CarbonVPN.App\bin\x64\Release\net10.0-windows\CarbonVPN.Core.dll'
    if (Test-Path -LiteralPath $coreDll -PathType Leaf) {
        [void][System.Reflection.Assembly]::LoadFrom($coreDll)
        $trustedKeyType = [CarbonVPN.Core.Services.TrustedReleaseKey]
        $trustStoreType = [CarbonVPN.Core.Services.ReleaseTrustStore]
        $verifierType = [CarbonVPN.Core.Services.ReleaseManifestVerifier]

        $primaryPem = ([IO.File]::ReadAllText((Join-Path $keyDir 'test-primary-2026.pub.pem'))).Trim()
        $backupPem = ([IO.File]::ReadAllText((Join-Path $keyDir 'test-backup-2026.pub.pem'))).Trim()
        $keyList = [System.Collections.Generic.List[CarbonVPN.Core.Services.TrustedReleaseKey]]::new()
        $keyList.Add([Activator]::CreateInstance($trustedKeyType, @('test-primary-2026', 'primary', $primaryPem)))
        $keyList.Add([Activator]::CreateInstance($trustedKeyType, @('test-backup-2026', 'backup', $backupPem)))

        $fromKeysMethod = $trustStoreType.GetMethod('FromKeys', [System.Reflection.BindingFlags]'Static,NonPublic')
        $csTrustStore = $fromKeysMethod.Invoke($null, @($keyList, $null))

        # Verify primary-signed manifest ($origManifest + $origSig) directly in C# ReleaseManifestVerifier.
        $verifyNow = [DateTimeOffset]::Parse('2026-12-14T12:00:00Z', [Globalization.CultureInfo]::InvariantCulture)
        $verifiedCs = [CarbonVPN.Core.Services.ReleaseManifestVerifier]::Verify(
            [byte[]]$origManifest,
            [byte[]]$origSig,
            $csTrustStore,
            $verifyNow,
            '2.0.0',
            'v2.1.0',
            'installer')
        if ($verifiedCs.Version -cne '2.1.0' -or $verifiedCs.VerifiedKeyId -cne 'test-primary-2026') {
            throw "C# ReleaseManifestVerifier cross-check returned unexpected result ($($verifiedCs.Version), $($verifiedCs.VerifiedKeyId))."
        }
        Write-Host 'PASS cross-runtime verification: PowerShell Release-Sign.ps1 output verified byte-for-byte by C# ReleaseManifestVerifier.'
    }

    # 16. Verify Build-Installer.ps1 syntax and pinned Inno Setup 6.7.3 version check logic.
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($buildInstaller), [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw "Build-Installer.ps1 parse error: $($errors[0])" }
    $getIsccAst = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-IsccVersion' }, $true)
    if (-not $getIsccAst) { throw 'Build-Installer.ps1 is missing Get-IsccVersion.' }
    $defaultPin = ([IO.File]::ReadAllText($buildInstaller)) -match '\$ExpectedInnoSetupVersion\s*=\s*"6\.7\.3"'
    if (-not $defaultPin) { throw 'Build-Installer.ps1 is not pinned to Inno Setup 6.7.3.' }

    Write-Host 'PASS release signing, tamper blocking, anti-downgrade, expiration, key rotation, revocation, and pinned ISCC checks.'
} finally {
    [Environment]::SetEnvironmentVariable($passEnvName, $null)
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
