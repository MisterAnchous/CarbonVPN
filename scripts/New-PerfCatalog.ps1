#Requires -Version 5.1
<#
.SYNOPSIS
    Generates deterministic synthetic Clash YAML benchmark catalogs (50 and 500 servers) with zero secrets.
.DESCRIPTION
    Creates reproducible Clash/mihomo YAML profiles using RFC 5737 TEST-NET IPs and RFC 2606 .example SNI hosts
    so CarbonVPN, Clash Verge Rev, and v2rayN can be benchmarked against identical server catalogs.
#>
[CmdletBinding()]
param(
    [string[]]$Sizes = @('50', '500'),
    [string]$OutDir = '',
    [int]$Seed = 202601,
    [switch]$ValidateWithMihomo,
    [string]$MihomoExePath = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'perf\PerfBench.Core.psm1') -Force

$parsedSizes = New-Object 'System.Collections.Generic.List[int]'
foreach ($rawItem in $Sizes) {
    foreach ($token in ($rawItem -split ',')) {
        $trimmed = $token.Trim()
        if ([string]::IsNullOrEmpty($trimmed)) { continue }
        $num = [int]$trimmed
        if ($num -lt 1 -or $num -gt 5000) {
            throw "Catalog size '$num' is out of allowed range 1..5000."
        }
        $parsedSizes.Add($num)
    }
}
if ($parsedSizes.Count -eq 0) {
    throw 'At least one catalog size must be specified.'
}

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'artifacts\perf\catalogs'
}
if (-not (Test-Path -LiteralPath $OutDir)) {
    [void][IO.Directory]::CreateDirectory($OutDir)
}

if ($ValidateWithMihomo -and [string]::IsNullOrWhiteSpace($MihomoExePath)) {
    $MihomoExePath = Join-Path $repoRoot 'src\CarbonVPN.App\bin\x64\Release\net10.0-windows\runtime\mihomo.exe'
}

$results = foreach ($size in $parsedSizes) {
    $outPath = Join-Path $OutDir "synthetic-catalog-$size.yaml"
    $cat = New-PerfSyntheticCatalog -ServerCount $size -OutputPath $outPath -Seed $Seed
    $validated = 'skipped'

    if ($ValidateWithMihomo) {
        if (-not (Test-Path -LiteralPath $MihomoExePath -PathType Leaf)) {
            throw "mihomo.exe not found at '$MihomoExePath' for -ValidateWithMihomo."
        }
        $tmpWork = Join-Path ([IO.Path]::GetTempPath()) ('CarbonVPN-CatalogCheck-' + [Guid]::NewGuid().ToString('N'))
        [void][IO.Directory]::CreateDirectory($tmpWork)
        try {
            $output = & $MihomoExePath -t -d $tmpWork -f $outPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                throw "mihomo.exe -t failed for $outPath (exit $LASTEXITCODE): $($output -join ' ')"
            }
            $validated = 'passed (mihomo -t)'
        }
        finally {
            Remove-Item -LiteralPath $tmpWork -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    [pscustomobject]@{
        Servers    = $cat.ServerCount
        Seed       = $cat.Seed
        Bytes      = $cat.Bytes
        Sha256     = $cat.Sha256
        Validation = $validated
        Path       = $cat.OutputPath
    }
}

$results | Format-Table -AutoSize
