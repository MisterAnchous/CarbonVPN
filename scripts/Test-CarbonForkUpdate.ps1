# Automated gate verifying CarbonVPN's mihomo fork patch applicability, version alignment, and black-box core invariants.
[CmdletBinding()]
param(
    [string]$Upstream,
    [string]$CandidateCommit,
    [switch]$AllowCandidateUpstream,
    [switch]$SkipBlackBoxTest
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$manifestPath = Join-Path $root 'core\upstream.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

Write-Host "[1/4] Verifying core/upstream.json alignment with client, CI, and BUILD.md..."
[xml]$appCsproj = Get-Content -LiteralPath (Join-Path $root 'src\CarbonVPN.App\CarbonVPN.App.csproj') -Raw
$clientVersionText = ($appCsproj.Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1).Trim()
if ([Version]$clientVersionText -lt [Version]$manifest.minClientVersion) {
    throw "Client version $clientVersionText is older than core minClientVersion $($manifest.minClientVersion)."
}
$buildMd = Get-Content -LiteralPath (Join-Path $root 'core\BUILD.md') -Raw
if ($buildMd -notmatch [Regex]::Escape([string]$manifest.version)) {
    throw "core/BUILD.md does not reference current core version $($manifest.version)."
}
$ciYml = Get-Content -LiteralPath (Join-Path $root '.github\workflows\ci.yml') -Raw
if ($ciYml -notmatch [Regex]::Escape([string]$manifest.goVersion)) {
    throw ".github/workflows/ci.yml does not match core goVersion $($manifest.goVersion)."
}
Write-Host "  Alignment OK (core=$($manifest.version), client=$clientVersionText, go=$($manifest.goVersion))."

Write-Host "[2/4] Checking hooks.patch applicability and required security/observability hooks..."
$checkArgs = @{ CheckPatchOnly = $true }
if ($Upstream) { $checkArgs.Upstream = $Upstream }
if ($CandidateCommit) { $checkArgs.CandidateCommit = $CandidateCommit }
if ($AllowCandidateUpstream) { $checkArgs.AllowCandidateUpstream = $true }
& (Join-Path $PSScriptRoot 'Build-CarbonCore.ps1') @checkArgs

if (-not $SkipBlackBoxTest) {
    $coreExe = Join-Path $root 'artifacts\core\mihomo.exe'
    if (-not (Test-Path -LiteralPath $coreExe -PathType Leaf)) {
        throw "Packaged core binary missing: $coreExe. Run Build-CarbonCore.ps1 first."
    }

    Write-Host "[3/4] Checking packaged mihomo.exe version banner..."
    $versionOut = (& $coreExe -v 2>&1) -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw "mihomo.exe -v failed ($LASTEXITCODE): $versionOut"
    }
    if ($versionOut -notmatch [Regex]::Escape([string]$manifest.version)) {
        throw "mihomo.exe -v mismatch. Expected '$($manifest.version)', got: $versionOut"
    }
    Write-Host "  Binary version OK: $($versionOut.Trim().Split("`n")[0])"

    Write-Host "[4/4] Running isolated black-box core tests (REST hardening, traffic, DNS, chains, TLS fragment)..."
    python (Join-Path $PSScriptRoot 'Test-CarbonCore.py')
    if ($LASTEXITCODE -ne 0) {
        throw "Test-CarbonCore.py failed ($LASTEXITCODE)."
    }
    python (Join-Path $PSScriptRoot 'Test-RouteRecovery.py')
    if ($LASTEXITCODE -ne 0) { throw "Test-RouteRecovery.py failed ($LASTEXITCODE)." }
    python (Join-Path $PSScriptRoot 'Test-GameRegion.py')
    if ($LASTEXITCODE -ne 0) { throw "Test-GameRegion.py failed ($LASTEXITCODE)." }
}

Write-Host "CarbonVPN fork update gate PASSED."
