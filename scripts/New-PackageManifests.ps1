#requires -Version 7.0
# Render local review copies only. Never fetch, install or submit a package.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[0-9]+\.[0-9]+\.[0-9]+\z')]
    [string]$Version,
    [string]$ReleaseDir = "$PSScriptRoot/../out/$Version"
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$assets = (Resolve-Path -LiteralPath $ReleaseDir).Path
# Two configured trust anchors, exact expected version and all four signed file digests.
# Never read keys from the asset directory.
& "$PSScriptRoot/Release-Sign.ps1" -Action Verify -ReleaseDir $assets -ExpectedVersion $Version -RequireConfiguredRepoKeys
$setup = "CarbonVPN-Setup-$Version-win-x64.exe"
$portable = "CarbonVPN-v$Version-win-x64.zip"
$source = 'mihomo-carbon-source.zip'
$expected = @($setup, $portable, $source)
$hashes = @{}
foreach ($line in Get-Content -LiteralPath (Join-Path $assets 'SHA256SUMS.txt')) {
    if ($line -cnotmatch '^([a-fA-F0-9]{64})  (.+)$') { throw 'Malformed SHA256SUMS.txt entry' }
    $name = $Matches[2]
    if ($name -cnotin $expected -or $hashes.ContainsKey($name)) {
        throw 'Unexpected or duplicate asset in SHA256SUMS.txt'
    }
    $hashes[$name] = $Matches[1].ToLowerInvariant()
}
foreach ($name in $expected) {
    if (!$hashes.ContainsKey($name)) { throw "Missing checksum for $name" }
    $hash = (Get-FileHash -LiteralPath (Join-Path $assets $name) -Algorithm SHA256).Hash
    if ($hash -ne $hashes[$name]) { throw "Checksum mismatch for $name" }
}

function Get-ArchiveLicenseHash([string]$Name, [string]$License, [string[]]$Required) {
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $assets $Name))
    try {
        foreach ($file in $Required) {
            $entry = $zip.GetEntry($file) ?? $zip.GetEntry("./$file")
            if (!$entry -or !$entry.Length) { throw "$Name is missing $file" }
        }
        $notice = $zip.GetEntry($License) ?? $zip.GetEntry("./$License")
        if (!$notice -or !$notice.Length) { throw "$Name is missing $License" }
        $stream = $notice.Open()
        try { return (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
        finally { $stream.Dispose() }
    } finally { $zip.Dispose() }
}
$portableLicense = Get-ArchiveLicenseHash $portable 'runtime/mihomo-LICENSE.txt' @('CarbonVPN.exe', 'runtime/mihomo.exe')
$sourceLicense = Get-ArchiveLicenseHash $source 'LICENSE' @('CARBONVPN.md', 'go.mod', 'vendor/modules.txt')
if ($portableLicense -ne $sourceLicense) { throw 'Core license differs between portable and source archives' }

$output = Join-Path $root "artifacts/packages/$Version"
$destinations = @{
    winget = "winget/manifests/m/MisterAnchous/CarbonVPN/$Version"
    scoop = 'scoop/bucket'
}
foreach ($channel in $destinations.Keys) {
    $dir = Join-Path $output $destinations[$channel]
    [void][IO.Directory]::CreateDirectory($dir)
    foreach ($template in Get-ChildItem -LiteralPath "$root/packaging/$channel" -File -Filter '*.in') {
        $text = [IO.File]::ReadAllText($template.FullName).
            Replace('@VERSION@', $Version).
            Replace('@SETUP_SHA256@', $hashes[$setup].ToUpperInvariant()).
            Replace('@ZIP_SHA256@', $hashes[$portable])
        if ($text -cmatch '@[A-Z0-9_]+@') { throw "Unresolved placeholder in $template" }
        $file = Join-Path $dir $template.BaseName
        [IO.File]::WriteAllText($file, $text.TrimEnd() + [Environment]::NewLine)
        Write-Host $file
    }
}
