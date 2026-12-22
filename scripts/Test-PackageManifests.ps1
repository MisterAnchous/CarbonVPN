#requires -Version 7.0
# Offline rehearsal on copies. No test trust anchor is accepted by the real generator.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+\z')][string]$Version,
    [Parameter(Mandatory)][string]$ReleaseDir,
    [Parameter(Mandatory)][string]$ScoopRoot
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path "$PSScriptRoot/..").Path
$work = [IO.Directory]::CreateTempSubdirectory('CarbonVPN-PackageTest-').FullName
$envName = 'CARBONVPN_TEST_' + [guid]::NewGuid().ToString('N')
[Environment]::SetEnvironmentVariable($envName, [guid]::NewGuid().ToString('N'))
try {
    $assets = "$work/release"
    $keys = "$work/keys"
    $sign = "$work/repo/scripts/Release-Sign.ps1"
    $generate = "$work/repo/scripts/New-PackageManifests.ps1"
    New-Item -ItemType Directory -Path $assets, "$work/repo/scripts", "$work/repo/src/CarbonVPN.Core/Services" | Out-Null
    Copy-Item -LiteralPath "$root/packaging" -Destination "$work/repo" -Recurse
    Copy-Item -LiteralPath "$PSScriptRoot/Release-Sign.ps1" -Destination $sign
    Copy-Item -LiteralPath "$PSScriptRoot/New-PackageManifests.ps1" -Destination $generate
    foreach ($name in @("CarbonVPN-Setup-$Version-win-x64.exe", "CarbonVPN-v$Version-win-x64.zip", 'mihomo-carbon-source.zip', 'SHA256SUMS.txt')) {
        Copy-Item -LiteralPath (Join-Path $ReleaseDir $name) -Destination $assets
    }
    & $sign -Action InitKeys -KeyDir $keys -PassphraseEnv $envName 6>$null
    & $sign -Action InstallPublicKeys -PublicKeysFile "$keys/public-keys.json" 6>$null
    & $sign -Action GenerateManifest -ReleaseDir $assets -Version $Version 6>$null
    function Assert-RejectedBundle([string]$reason) {
        try {
            & $generate -Version $Version -ReleaseDir $assets
        } catch {
            if (!$_.Exception.Message.StartsWith($reason, [StringComparison]::Ordinal)) { throw }
            if (Test-Path "$work/repo/artifacts") { throw 'Generated files for an untrusted bundle' }
            return
        }
        throw "Untrusted bundle accepted. Expected $reason"
    }
    Assert-RejectedBundle 'Missing release.json.sig in '
    & $sign -Action Sign -ReleaseDir $assets -KeyId carbonvpn-release-primary-2026 -PrivateKeyPath "$keys/carbonvpn-release-primary-2026.key.pem" -PassphraseEnv $envName 6>$null
    $manifest = "$assets/release.json"
    $original = [IO.File]::ReadAllBytes($manifest)
    [IO.File]::AppendAllText($manifest, ' ')
    Assert-RejectedBundle 'ECDSA P-256 signature verification failed for release.json.'
    [IO.File]::WriteAllBytes($manifest, $original)
    # A replaced installer and matching attacker-controlled checksum must still fail.
    $setup = "CarbonVPN-Setup-$Version-win-x64.exe"
    $copy = Join-Path $assets $setup
    $sums = Join-Path $assets 'SHA256SUMS.txt'
    $oldHash = (Get-FileHash -LiteralPath $copy).Hash.ToLowerInvariant()
    [IO.File]::AppendAllText($copy, 'test')
    $newHash = (Get-FileHash -LiteralPath $copy).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText($sums, [IO.File]::ReadAllText($sums).Replace($oldHash, $newHash))
    Assert-RejectedBundle "Artifact size mismatch for '$setup'"
    Copy-Item -LiteralPath (Join-Path $ReleaseDir $setup) -Destination $copy -Force
    Copy-Item -LiteralPath (Join-Path $ReleaseDir 'SHA256SUMS.txt') -Destination $sums -Force
    & $generate -Version $Version -ReleaseDir $assets
    $packages = "$work/repo/artifacts/packages/$Version"
    $manifestPath = "$packages/scoop/bucket/carbonvpn.json"
    $json = Get-Content -LiteralPath $manifestPath -Raw
    $zipHash = (Get-FileHash -LiteralPath "$assets/CarbonVPN-v$Version-win-x64.zip").Hash
    $installer = Get-Content -LiteralPath "$packages/winget/manifests/m/MisterAnchous/CarbonVPN/$Version/MisterAnchous.CarbonVPN.installer.yaml" -Raw
    if (($json | ConvertFrom-Json).architecture.'64bit'.hash -ne $zipHash -or
        $installer -cnotmatch "(?m)^\s+InstallerSha256: $($oldHash.ToUpperInvariant())\s*$") { throw 'Wrong digest in catalog manifest' }
    Write-Host "PASS signed catalog bundle and canonical digest verification."
    winget validate --manifest "$packages/winget/manifests/m/MisterAnchous/CarbonVPN/$Version" --disable-interactivity
    if ($LASTEXITCODE) { throw 'WinGet validation failed' }
    $ScoopSchema = Join-Path $ScoopRoot 'schema.json'
    $validator = Join-Path $ScoopRoot 'supporting/validator/bin/validator.exe'
    & $validator $ScoopSchema $manifestPath
    if ($LASTEXITCODE) { throw 'Scoop validator failed' }
    if (!($json | Test-Json -SchemaFile $ScoopSchema)) { throw 'Scoop schema validation failed' }
    Write-Host "PASS $Version rehearsal: unsigned and modified bundles rejected, signed WinGet and Scoop manifests validated."
}
finally {
    [Environment]::SetEnvironmentVariable($envName, $null)
    $target = (Resolve-Path -LiteralPath $work).Path
    if ([IO.Path]::GetDirectoryName($target) -eq [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetTempPath()) -and
        [IO.Path]::GetFileName($target).StartsWith('CarbonVPN-PackageTest-')) {
        Remove-Item -LiteralPath $target -Recurse -Force
    }
}
