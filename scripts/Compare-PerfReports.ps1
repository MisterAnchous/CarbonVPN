#Requires -Version 5.1
<#
.SYNOPSIS
    Compares two or more Stage 01 summary.json performance reports (clients, modes, or roadmap stages)
    and generates side-by-side comparison.csv and comparison.md.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string[]]$SummaryJsonPaths,

    [string]$OutDir = '',
    [string]$Title = 'Сравнение замеров производительности CarbonVPN и конкурентов'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'perf\PerfBench.Core.psm1') -Force

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $stamp = [DateTimeOffset]::UtcNow.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)
    $OutDir = Join-Path $repoRoot "artifacts\perf\compare-$stamp"
}

$resolvedPaths = New-Object 'System.Collections.Generic.List[string]'
foreach ($rawPath in $SummaryJsonPaths) {
    foreach ($token in ($rawPath -split ',')) {
        $trimmed = $token.Trim()
        if (-not [string]::IsNullOrEmpty($trimmed)) {
            $resolvedPaths.Add($trimmed)
        }
    }
}

$res = Compare-PerfReports -SummaryJsonPaths $resolvedPaths.ToArray() -OutDir $OutDir -Title $Title
Write-Host "[PerfBench] Comparison generated:"
Write-Host "  - CSV     : $($res.ComparisonCsv)"
Write-Host "  - Markdown: $($res.ComparisonMd)"
