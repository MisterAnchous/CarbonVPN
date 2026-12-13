[CmdletBinding()]
param(
    [string]$Version = "1.2.0",
    [string]$OutputDir = "",
    [switch]$SkipUiBuild,
    [switch]$FrameworkDependent
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "out"
}

function Find-Iscc {
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }

    $candidates = @(
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            return $candidate
        }
    }
    throw "Inno Setup 6 compiler (ISCC.exe) not found. Install Inno Setup 6 and retry."
}

$isccPath = Find-Iscc
Write-Host "Using ISCC: $isccPath"

# 1. Build React UI
if (-not $SkipUiBuild) {
    Write-Host "Building React UI..."
    Push-Location (Join-Path $repoRoot "ui")
    try {
        npm run build
        if ($LASTEXITCODE -ne 0) { throw "UI build failed with exit code $LASTEXITCODE" }
    } finally {
        Pop-Location
    }
}

# 2. Verify runtime assets
$runtimeDir = Join-Path $repoRoot "runtime"
$requiredRuntime = @("geoip.dat", "geosite.dat", "Country.mmdb", "ASN.mmdb")
foreach ($file in $requiredRuntime) {
    $path = Join-Path $runtimeDir $file
    if (-not (Test-Path -LiteralPath $path)) {
        throw "Missing required runtime asset: $path"
    }
}

foreach ($file in 'mihomo.exe','mihomo-LICENSE.txt','mihomo-carbon-source.zip') {
    if (-not (Test-Path -LiteralPath (Join-Path $repoRoot "artifacts\core\$file") -PathType Leaf)) {
        throw 'Build the instrumented core and its sources with scripts/Build-CarbonCore.ps1 -SourcePackage first.'
    }
}

# 3. Publish clean win-x64 build to a temporary staging directory
$selfContained = if ($FrameworkDependent) { "false" } else { "true" }
$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("CarbonVPN-Installer-Stage-" + [Guid]::NewGuid().ToString("N"))
$publishDir = Join-Path $stageRoot "app"
New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

try {
    $csproj = Join-Path $repoRoot "src\CarbonVPN.App\CarbonVPN.App.csproj"
    Write-Host "Publishing CarbonVPN ($Version, win-x64, self-contained=$selfContained)..."
    dotnet publish $csproj `
        --artifacts-path (Join-Path $stageRoot "artifacts") `
        -c Release `
        -r win-x64 `
        --self-contained $selfContained `
        -p:Platform=x64 `
        -p:Version=$Version `
        -p:DebugType=none `
        -p:DebugSymbols=false `
        -o $publishDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed with exit code $LASTEXITCODE" }

    # Strip non-runtime artifacts if any were emitted
    Get-ChildItem -Path $publishDir -Include "*.pdb", "*.xml" -Recurse -File | Remove-Item -Force
    foreach ($forbidden in @("artifacts", "WebView2", "WebView2-Preview", "_work", "probe_work", "config.json", "subscription.dat", "subscription.txt")) {
        $p = Join-Path $publishDir $forbidden
        if (Test-Path -LiteralPath $p) {
            Remove-Item -LiteralPath $p -Recurse -Force
        }
    }

    # Sanity-check critical files
    foreach ($check in @("CarbonVPN.exe", "wwwroot\index.html", "runtime\mihomo.exe", "runtime\geoip.dat", "runtime\geosite.dat",
        "guard\CarbonVPN.Guard.exe", "guard\CarbonVPN.Guard.dll", "Unlock-CarbonVPN.bat", "runtime\mihomo-carbon-source.zip", "runtime\mihomo-LICENSE.txt")) {
        $p = Join-Path $publishDir $check
        if (-not (Test-Path -LiteralPath $p)) {
            throw "Published staging folder is missing expected file: $check"
        }
    }

    # 4. Compile Inno Setup installer
    $issPath = Join-Path $repoRoot "installer\CarbonVPN.iss"
    Write-Host "Compiling installer with Inno Setup..."
    & $isccPath "/DAppVersion=$Version" "/DSourceDir=$publishDir" "/DOutputDir=$OutputDir" $issPath
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

    $expectedExe = Join-Path $OutputDir "CarbonVPN-Setup-$Version-win-x64.exe"
    if (-not (Test-Path -LiteralPath $expectedExe)) {
        throw "Expected installer executable was not produced: $expectedExe"
    }

    $sizeMb = [math]::Round((Get-Item -LiteralPath $expectedExe).Length / 1MB, 2)
    Write-Host "Installer built successfully: $expectedExe ($sizeMb MB)"
} finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force
    }
}
