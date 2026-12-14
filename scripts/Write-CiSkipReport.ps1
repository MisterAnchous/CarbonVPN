[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$TrxPath,

    [string]$OutputPath = "artifacts/ci-skipped-checks.md",

    [string]$SummaryPath = "",

    [string[]]$ExecutedChecks = @(
        "Go core build & unit tests (Build-CarbonCore.ps1)",
        "Go core loopback & CRIT-1 security tests (scripts/Test-CarbonCore.py)",
        "React UI 3-language i18n parity (ru/en/zh-CN), TypeScript & Vite build (npm run build)",
        "Playwright UI critical feature suite (scripts/Test-UiFeatures.py)",
        "Playwright UI motion, layout, contrast & mock-IPC suite (scripts/Test-UiMotion.py)",
        ".NET Release x64 build with warnings as errors (CarbonVPN.sln)",
        ".NET isolated tests: Core, Guard, App, tray, window lifecycle, IPC & 3-language localization",
        "Updater stager & rollback isolation test (scripts/Test-UpdateIsolation.ps1)",
        "Release signing, key rotation & portable rollback isolation test (scripts/Test-ReleaseSigningIsolation.ps1)",
        "Disposable VM Guard simulation suite (scripts/Test-GuardVmIsolation.ps1)",
        "Performance benchmark harness isolation test (scripts/Test-PerfBenchIsolation.ps1)",
        "Shared-runtime Guard layout & installer packaging verification"
    ),

    [switch]$AllowUnexpectedDotnetSkips
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $TrxPath -PathType Leaf)) {
    throw "Mandatory .NET TRX test report not found at '$TrxPath'."
}

[xml]$trx = Get-Content -LiteralPath $TrxPath -Raw -Encoding UTF8
$ns = New-Object System.Xml.XmlNamespaceManager($trx.NameTable)
$ns.AddNamespace("t", "http://microsoft.com/schemas/VisualStudio/TeamTest/2010")

$counters = $trx.SelectSingleNode("//t:ResultSummary/t:Counters", $ns)
if ($null -eq $counters) {
    throw "TRX report '$TrxPath' is missing ResultSummary/Counters."
}

$total = [int]$counters.GetAttribute("total")
$executed = [int]$counters.GetAttribute("executed")
$passed = [int]$counters.GetAttribute("passed")
$failed = [int]$counters.GetAttribute("failed")
$notExecuted = [int]$counters.GetAttribute("notExecuted")

$skippedNodes = @($trx.SelectNodes("//t:Results/t:UnitTestResult[@outcome='NotExecuted']", $ns))
$skippedNames = @($skippedNodes | ForEach-Object { $_.GetAttribute("testName") } | Sort-Object)

$explicitSkips = @(
    [pscustomobject]@{
        Check  = ".NET LiveIsolatedMihomoIntegrationTests (filter: FullyQualifiedName!~LiveIsolated)"
        Scope  = "Live upstream network & real subscription E2E"
        Reason = "Requires live upstream subscription file (CARBONVPN_TEST_SUBSCRIPTION_FILE) and external internet access; intentionally excluded from offline CI."
    },
    [pscustomobject]@{
        Check  = "scripts/Test-GuardVm.ps1 (real Windows OS reboot, user login, real sleep/resume, network switch, remote drop, crash recovery, upgrade/rollback)"
        Scope  = "Real WFP Boot+Persistent filters, Wintun TUN & LocalSystem SCM lifecycle"
        Reason = "Requires dedicated disposable Windows VM with administrator privileges; simulated in CI via scripts/Test-GuardVmIsolation.ps1."
    },
    [pscustomobject]@{
        Check  = "Host-side external packet capture (pcap) verifying zero IPv4/IPv6/DNS user-traffic leakage outside guest VM"
        Scope  = "External hypervisor/gateway packet verification"
        Reason = "Must be captured outside the guest OS on the VM host/router during disposable VM release verification (see docs/guard-validation.md)."
    }
)

$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add("# CarbonVPN CI Verification & Skipped-Checks Report")
$lines.Add("")
$lines.Add("- **Generated (UTC):** $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))")
$lines.Add("- **.NET TRX report:** ``$TrxPath``")
$lines.Add("- **.NET isolated summary:** total=$total, executed=$executed, passed=$passed, failed=$failed, skipped=$notExecuted")
$lines.Add("")
$lines.Add("## Executed Automated Gates")
$lines.Add("")
foreach ($item in $ExecutedChecks) {
    $lines.Add("- [x] $item")
}
$lines.Add("")
$lines.Add("## Explicitly Skipped Checks (Mandatory Disclosure)")
$lines.Add("")
$lines.Add("| Check | Scope | Reason |")
$lines.Add("|---|---|---|")
foreach ($entry in $explicitSkips) {
    $lines.Add("| $($entry.Check) | $($entry.Scope) | $($entry.Reason) |")
}
$lines.Add("")
$lines.Add("## Unexpected Skipped .NET Tests")
$lines.Add("")
if ($skippedNames.Count -eq 0 -and $notExecuted -eq 0) {
    $lines.Add('None (`0` unexpected skipped tests in the isolated .NET suite).')
} else {
    $lines.Add("Found **$notExecuted** unexpected skipped test(s):")
    foreach ($name in $skippedNames) {
        $lines.Add("- ``$name``")
    }
}

$markdown = ($lines -join "`n") + "`n"

$outDir = Split-Path -Parent $OutputPath
if (-not [string]::IsNullOrWhiteSpace($outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
Set-Content -LiteralPath $OutputPath -Value $markdown -Encoding UTF8

$effectiveSummary = if (-not [string]::IsNullOrWhiteSpace($SummaryPath)) {
    $SummaryPath
} elseif (-not [string]::IsNullOrWhiteSpace($env:GITHUB_STEP_SUMMARY)) {
    $env:GITHUB_STEP_SUMMARY
} else {
    ""
}

if (-not [string]::IsNullOrWhiteSpace($effectiveSummary)) {
    Add-Content -LiteralPath $effectiveSummary -Value $markdown -Encoding UTF8
}

Write-Host $markdown

if ($executed -le 0) {
    throw "Isolated .NET suite executed 0 tests (total=$total)."
}

if ($failed -gt 0) {
    throw "Isolated .NET suite reported $failed failed test(s)."
}

if (-not $AllowUnexpectedDotnetSkips -and ($notExecuted -gt 0 -or $skippedNames.Count -gt 0)) {
    throw "Isolated .NET suite reported $notExecuted unexpected skipped test(s): $($skippedNames -join ', ')"
}

Write-Host "PASS mandatory skipped-checks report verified ($passed/$total passed, 0 unexpected skips)."
