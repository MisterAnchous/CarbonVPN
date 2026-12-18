[CmdletBinding()]
param(
    [string]$Version = "2.1.4",
    [string]$OutputDir = "",
    [switch]$SkipUiBuild,
    [switch]$FrameworkDependent,
    [switch]$SkipPortableZip,
    [string]$ExpectedInnoSetupVersion = "6.7.3",
    [switch]$AllowAnyInnoSetupVersion,
    [int]$ManifestValidDays = 180,
    [string]$ManifestIssuedAtUtc = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot "out"
}

function Get-IsccVersion([string]$isccPath) {
    $output = "" | & $isccPath - 2>&1
    foreach ($line in $output) {
        if ("$line" -match 'Compiler engine version:\s+Inno Setup\s+([0-9]+\.[0-9]+\.[0-9]+)') {
            return $Matches[1]
        }
    }
    return $null
}

function Find-Iscc {
    $candidates = [System.Collections.Generic.List[string]]::new()
    $cmd = Get-Command iscc -ErrorAction SilentlyContinue
    if ($cmd) { $candidates.Add($cmd.Source) }

    foreach ($candidate in @(
        "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        "C:\Program Files\Inno Setup 6\ISCC.exe",
        "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
    )) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            $full = (Resolve-Path -LiteralPath $candidate).Path
            if (-not ($candidates | Where-Object { $_ -ieq $full })) {
                $candidates.Add($full)
            }
        }
    }

    if ($candidates.Count -eq 0) {
        throw "Inno Setup $ExpectedInnoSetupVersion compiler (ISCC.exe) not found. Install Inno Setup $ExpectedInnoSetupVersion and retry."
    }

    $foundSummary = @()
    foreach ($candidate in $candidates) {
        $ver = Get-IsccVersion $candidate
        $foundSummary += "$candidate (version=$($ver ?? 'unknown'))"
        if ($ver -eq $ExpectedInnoSetupVersion) {
            return [pscustomobject]@{ Path = $candidate; Version = $ver }
        }
    }

    if ($AllowAnyInnoSetupVersion) {
        $first = $candidates[0]
        return [pscustomobject]@{ Path = $first; Version = (Get-IsccVersion $first) }
    }

    throw "Expected pinned Inno Setup $ExpectedInnoSetupVersion for reproducible builds, but found: $($foundSummary -join '; '). Install Inno Setup $ExpectedInnoSetupVersion or pass -AllowAnyInnoSetupVersion for local experiments."
}

function Remove-NonRuntimeFiles([string]$publishDir) {
    Get-ChildItem -Path $publishDir -Include "*.pdb", "*.xml" -Recurse -File | Remove-Item -Force
    foreach ($forbidden in @("artifacts", "WebView2", "WebView2-Preview", "_work", "probe_work", "config.json", "subscription.dat", "subscription.txt")) {
        $p = Join-Path $publishDir $forbidden
        if (Test-Path -LiteralPath $p) {
            Remove-Item -LiteralPath $p -Recurse -Force
        }
    }
}

function Assert-PublishLayout([string]$publishDir, [bool]$expectSelfContained) {
    foreach ($check in @(
        "CarbonVPN.exe", "CarbonVPN.dll", "CarbonVPN.Core.dll",
        "Renci.SshNet.dll", "BouncyCastle.Cryptography.dll", "licenses\VPS-dependencies.txt",
        "CarbonVPN.deps.json", "CarbonVPN.runtimeconfig.json",
        "CarbonVPN.Guard.dll", "CarbonVPN.Guard.deps.json", "CarbonVPN.Guard.runtimeconfig.json",
        "guard\CarbonVPN.Guard.exe", "wwwroot\index.html",
        "runtime\mihomo.exe", "runtime\mihomo-LICENSE.txt", "Unlock-CarbonVPN.bat"
    )) {
        $p = Join-Path $publishDir $check
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
            throw "Published staging folder is missing expected file: $check"
        }
    }

    foreach ($unexpected in @(
        "sing-box.exe", "winws2.exe", "WinDivert64.sys", "runtime\sing-box.exe", "runtime\winws2.exe",
        "runtime\geoip.dat", "runtime\geosite.dat", "runtime\Country.mmdb", "runtime\ASN.mmdb",
        "runtime\mihomo-carbon-source.zip",
        "guard\CarbonVPN.Guard.dll", "guard\coreclr.dll", "guard\hostfxr.dll", "guard\hostpolicy.dll"
    )) {
        $p = Join-Path $publishDir $unexpected
        if (Test-Path -LiteralPath $p) {
            throw "Published staging folder contains disallowed bloat or duplicate file: $unexpected"
        }
    }

    $guardEntries = @(Get-ChildItem -LiteralPath (Join-Path $publishDir "guard") -Recurse -File)
    if ($guardEntries.Count -ne 1 -or $guardEntries[0].Name -ine "CarbonVPN.Guard.exe") {
        $names = ($guardEntries | ForEach-Object { $_.Name }) -join ", "
        throw "guard/ must contain only the shared-runtime CarbonVPN.Guard.exe apphost, found: $names"
    }

    # Verify the shared-runtime Guard apphost actually boots from guard/ using the parent runtime.
    $guardExe = Join-Path $publishDir "guard\CarbonVPN.Guard.exe"
    $psi = New-Object System.Diagnostics.ProcessStartInfo($guardExe)
    $psi.WorkingDirectory = [Environment]::SystemDirectory
    $psi.UseShellExecute = $false
    $psi.RedirectStandardError = $true
    if ($expectSelfContained) {
        $psi.Environment["DOTNET_ROOT"] = "C:\NonExistentDotnetRoot"
    }
    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) { throw "Failed to launch Guard apphost verification process." }
    try {
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(15000)) {
            try { $proc.Kill() } catch {}
            throw "Guard apphost verification timed out."
        }
        if ($proc.ExitCode -ne 87) {
            throw "Guard apphost verification failed (expected exit code 87 for 0 args, got $($proc.ExitCode)): $($stderr.GetAwaiter().GetResult())"
        }
    } finally { $proc.Dispose() }
}

. "$PSScriptRoot/New-DeterministicZip.ps1"

$isccInfo = Find-Iscc
$isccPath = $isccInfo.Path
Write-Host "Using ISCC: $isccPath (Inno Setup $($isccInfo.Version))"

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

# 2. Verify separately built modified mihomo core & GPL-3.0 source bundle
$coreDir = Join-Path $repoRoot "artifacts\core"
foreach ($file in 'mihomo.exe', 'mihomo-LICENSE.txt', 'mihomo-carbon-source.zip') {
    if (-not (Test-Path -LiteralPath (Join-Path $coreDir $file) -PathType Leaf)) {
        throw "Build the instrumented core and its sources with scripts/Build-CarbonCore.ps1 -SourcePackage first (missing artifacts\core\$file)."
    }
}

# 3. Publish clean win-x64 build(s) in a temporary staging directory
$installerSelfContained = if ($FrameworkDependent) { "false" } else { "true" }
$stageRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("CarbonVPN-Installer-Stage-" + [Guid]::NewGuid().ToString("N"))
$installerPublishDir = Join-Path $stageRoot "installer-app"
$portablePublishDir = Join-Path $stageRoot "portable-app"
New-Item -ItemType Directory -Path $installerPublishDir -Force | Out-Null
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

try {
    $csproj = Join-Path $repoRoot "src\CarbonVPN.App\CarbonVPN.App.csproj"
    Write-Host "Publishing CarbonVPN installer payload ($Version, win-x64, self-contained=$installerSelfContained)..."
    dotnet publish $csproj `
        --artifacts-path (Join-Path $stageRoot "artifacts-installer") `
        -c Release `
        -r win-x64 `
        --self-contained $installerSelfContained `
        -p:Platform=x64 `
        -p:Version=$Version `
        "-p:PathMap=$stageRoot=/_build" `
        -p:DebugType=none `
        -p:DebugSymbols=false `
        -o $installerPublishDir
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish (installer) failed with exit code $LASTEXITCODE" }

    Remove-NonRuntimeFiles $installerPublishDir
    Assert-PublishLayout $installerPublishDir ($installerSelfContained -eq "true")

    [IO.File]::WriteAllText((Join-Path $installerPublishDir 'CarbonVPN.mode'), 'installer', [Text.Encoding]::ASCII)
    & "$PSScriptRoot/Write-UpdateInventory.ps1" -Root $installerPublishDir

    # Pin payload timestamps in the disposable staging tree only.
    $stamp = [DateTime]::new(2026, 1, 1, 0, 0, 0, [DateTimeKind]::Utc)
    Get-ChildItem -LiteralPath $installerPublishDir -Recurse -File | ForEach-Object {
        $_.LastWriteTimeUtc = $stamp
    }

    # 4. Compile Inno Setup installer
    $issPath = Join-Path $repoRoot "installer\CarbonVPN.iss"
    Write-Host "Compiling installer with Inno Setup..."
    & $isccPath "/DAppVersion=$Version" "/DSourceDir=$installerPublishDir" "/DOutputDir=$OutputDir" $issPath
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE" }

    $expectedExe = Join-Path $OutputDir "CarbonVPN-Setup-$Version-win-x64.exe"
    if (-not (Test-Path -LiteralPath $expectedExe -PathType Leaf)) {
        throw "Expected installer executable was not produced: $expectedExe"
    }

    $releaseAssets = [System.Collections.Generic.List[string]]::new()
    $releaseAssets.Add($expectedExe)

    # 5. Build self-contained portable ZIP
    if (-not $SkipPortableZip) {
        New-Item -ItemType Directory -Path $portablePublishDir -Force | Out-Null
        Write-Host "Publishing CarbonVPN portable payload ($Version, win-x64, self-contained=true)..."
        dotnet publish $csproj `
            --artifacts-path (Join-Path $stageRoot "artifacts-portable") `
            -c Release `
            -r win-x64 `
            --self-contained true `
            -p:Platform=x64 `
            -p:Version=$Version `
            "-p:PathMap=$stageRoot=/_build" `
            -p:DebugType=none `
            -p:DebugSymbols=false `
            -o $portablePublishDir
        if ($LASTEXITCODE -ne 0) { throw "dotnet publish (portable) failed with exit code $LASTEXITCODE" }

        Remove-NonRuntimeFiles $portablePublishDir
        Assert-PublishLayout $portablePublishDir $true
        [IO.File]::WriteAllText((Join-Path $portablePublishDir 'CarbonVPN.mode'), 'portable', [Text.Encoding]::ASCII)
        & "$PSScriptRoot/Write-UpdateInventory.ps1" -Root $portablePublishDir

        $portableZip = Join-Path $OutputDir "CarbonVPN-v$Version-win-x64.zip"
        Write-Host "Packing portable archive: $portableZip"
        New-DeterministicZip $portablePublishDir $portableZip -ReleaseVersion $Version
        $releaseAssets.Add($portableZip)
    }

    # 6. Copy GPL-3.0 core source archive as a standalone release asset (never inside Setup.exe or portable zip)
    $sourceAsset = Join-Path $OutputDir "mihomo-carbon-source.zip"
    Copy-Item -LiteralPath (Join-Path $coreDir "mihomo-carbon-source.zip") -Destination $sourceAsset -Force
    $releaseAssets.Add($sourceAsset)

    # 7. Write SHA256SUMS.txt
    $checksumLines = foreach ($assetPath in ($releaseAssets | Sort-Object { [System.IO.Path]::GetFileName($_) })) {
        $hash = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $name = [System.IO.Path]::GetFileName($assetPath)
        "$hash  $name"
    }
    $checksumFile = Join-Path $OutputDir "SHA256SUMS.txt"
    [System.IO.File]::WriteAllText($checksumFile, ($checksumLines -join "`n") + "`n", (New-Object System.Text.UTF8Encoding($false)))

    # 8. Generate unsigned release.json manifest (signed offline by project owner with Release-Sign.ps1)
    $manifestArgs = @{
        Action = 'GenerateManifest'
        Version = $Version
        ReleaseDir = $OutputDir
        ValidDays = $ManifestValidDays
    }
    if (-not [string]::IsNullOrWhiteSpace($ManifestIssuedAtUtc)) {
        $manifestArgs['IssuedAtUtc'] = $ManifestIssuedAtUtc
    }
    if ($SkipPortableZip) {
        $manifestArgs['AllowPartial'] = $true
    }
    & (Join-Path $PSScriptRoot 'Release-Sign.ps1') @manifestArgs

    Write-Host ""
    Write-Host "Release artifacts produced in ${OutputDir}:"
    foreach ($assetPath in ($releaseAssets | Sort-Object { [System.IO.Path]::GetFileName($_) })) {
        $item = Get-Item -LiteralPath $assetPath
        $mb = [math]::Round($item.Length / 1MB, 2)
        $hash = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
        Write-Host ("  {0,-42} {1,11:N0} B ({2,6:N2} MB)  sha256:{3}" -f $item.Name, $item.Length, $mb, $hash)
    }
    Write-Host "  SHA256SUMS.txt"
    Write-Host "  release.json (unsigned — sign locally offline with scripts/Release-Sign.ps1)"
} finally {
    if (Test-Path -LiteralPath $stageRoot) {
        Remove-Item -LiteralPath $stageRoot -Recurse -Force
    }
}
