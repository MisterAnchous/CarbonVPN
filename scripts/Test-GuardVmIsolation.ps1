# Execute only the trial orchestration with synthetic dependencies. No Setup,
# elevation, WFP calls, registry access, network probes or system changes.
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility
$source = Join-Path $PSScriptRoot 'Test-GuardVm.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($name in 'Test-AllowedGuestSession','Add-MatrixResult','Format-MatrixReport','Invoke-GuardTrial','Invoke-LockedChecks','Invoke-ServiceCrashRecoveryCheck','Assert-ServiceState','Assert-WfpDump','Assert-NewBoot') {
    $method = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $method) { throw "Missing $name" }
    . ([ScriptBlock]::Create($method.Extent.Text))
}

$exe = 'mock-guard.exe'
$guardDll = $source
$boot = '123'
$TestAddress = [ipaddress]'192.0.2.9'
$TestPort = 443
$TestAddressV6 = $null
$TestDnsAddress = $null
$UpgradeSetupPath = $null
$RollbackSetupPath = $null
$IncludeCrashRecovery = $false
$ReportPath = Join-Path ([IO.Path]::GetTempPath()) ("guard-report-" + [guid]::NewGuid() + ".md")
$marker = Join-Path ([IO.Path]::GetTempPath()) ("guard-test-" + [guid]::NewGuid() + ".json")
$DhcpAdapter = 'Test Ethernet'
$PauseForTransitions = $false
$matrixResults = [Collections.Generic.List[object]]::new()
$operations = [Collections.Generic.List[string]]::new()
$script:svcPid = 4100

function Invoke-TestAgent($mode) {
    $operations.Add($mode)
    switch ($mode) {
        '--enable' { $script:enabled = 1 }
        '--prepare-update' { $script:state = 'Stopped' }
        '--resume' { $script:state = 'Running' }
        '--disable-guard' { $script:enabled = 0; $script:state = 'Running' }
        default { throw "Unexpected command $mode" }
    }
    if ($mode -eq $script:fail) { throw 'Synthetic failure' }
}
function Invoke-SilentSetup($installerPath, $expectedHash) {
    $operations.Add("setup:$installerPath")
}
function Stop-Process($Id, [switch]$Force) {
    $operations.Add("kill:$Id")
    $script:svcPid = $Id + 1
}
function Get-CimInstance($className,$Filter) {
    if ($className -eq 'Win32_Service') {
        return [pscustomobject]@{ PathName = '"' + $exe + '" --service'; StartName = 'LocalSystem'; StartMode = 'Auto'; State = $script:state; ProcessId = $script:svcPid }
    }
    if ($className -ne 'Win32_NetworkAdapterConfiguration' -or $Filter -notmatch 'InterfaceIndex=17 AND') { throw 'Unexpected adapter' }
    return [pscustomobject]@{ InterfaceIndex = 17 }
}
function Get-NetAdapter { [pscustomobject]@{ Name = $DhcpAdapter; Status = 'Up'; ifIndex = 17 } }
function Get-ItemPropertyValue($LiteralPath,$Name) { return $script:enabled }
function Invoke-CimMethod($InputObject,$MethodName) {
    $operations.Add($MethodName)
    return [pscustomobject]@{ ReturnValue = 0 }
}
function Assert-WfpState($expected) { if ($expected -ne [bool]$script:enabled) { throw 'WFP state mismatch' } }
function Assert-Locked { if (-not $script:enabled) { throw 'Not locked' } }
function Test-LabTcp { return -not $script:enabled }

$script:state = 'Running'
$script:enabled = 0
$clean = '<filterKey>unrelated</filterKey>'
$policy = $clean + '43e01f36-7d23-4cc3-9a2e-b6949be135a1 16640801-3c2a-4f85-8666-6e1c44dcdab9'
foreach ($lifetime in 'Persistent','Boot') {
    foreach ($direction in 'In','Out') {
        foreach ($family in 'IPv4','IPv6') { $policy += "<name>CarbonVPN - $lifetime - Block - $direction - $family</name>" }
    }
}

Test-AllowedGuestSession 'Console' $true $false 'Quick'
Test-AllowedGuestSession 'Console' $true $false 'BeforeReboot'
Test-AllowedGuestSession 'Console' $true $false 'AfterReboot'
Test-AllowedGuestSession '' $true $true 'Quick'
Test-AllowedGuestSession '31c5ce94259d4006a9e4#0' $true $true 'Quick'
foreach ($case in @(
    @('RDP-Tcp#0', $true, $false, 'Quick'),
    @('', $true, $false, 'Quick'),
    @('Console', $false, $false, 'Quick'),
    @('', $false, $true, 'Quick'),
    @('', $true, $true, 'BeforeReboot'),
    @('', $true, $true, 'AfterReboot')
)) {
    $rejected = $false
    try { Test-AllowedGuestSession $case[0] $case[1] $case[2] $case[3] } catch { $rejected = $true }
    if (-not $rejected) { throw "Invalid session accepted: $($case -join ',')" }
}

Assert-WfpDump $clean $false
Assert-WfpDump $policy $true
foreach ($bad in ($policy + '<name>CarbonVPN - Dynamic - Core</name>'), $policy.Replace('Persistent - Block - In - IPv6','Persistent - Block - In - IPv4'), $policy.Replace('Boot - Block - Out - IPv6','Boot - Block - Out - IPv4'), $clean) {
    $rejected = $false
    try { Assert-WfpDump $bad $true } catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid policy accepted.' }
}

try {
    foreach ($Phase in 'Quick','BeforeReboot','AfterReboot') {
        $operations.Clear()
        $matrixResults.Clear()
        if ($Phase -eq 'AfterReboot') {
            $record = [IO.File]::ReadAllText($marker) | ConvertFrom-Json
            $rejected = $false
            try { Assert-NewBoot $record } catch { $rejected = $true }
            if (-not $rejected) { throw 'Same boot accepted.' }
            $boot = '456'
            Assert-NewBoot $record
        }
        Invoke-GuardTrial 6>$null
        $expected = 'RenewDHCPLease --prepare-update --resume'
        if ($Phase -ne 'AfterReboot') { $expected = '--enable ' + $expected }
        if ($Phase -ne 'BeforeReboot') { $expected += ' --disable-guard --disable-guard' }
        if (($operations -join ' ') -ne $expected) { throw "Bad trial sequence for $Phase`: $($operations -join ' ')" }
        if ([IO.File]::Exists($marker) -ne ($Phase -eq 'BeforeReboot')) { throw 'Invalid reboot checkpoint' }

        # Verify explicit report contains SKIPPED entries for omitted VM checks.
        if (-not [IO.File]::Exists($ReportPath)) { throw 'Missing matrix report.' }
        $report = [IO.File]::ReadAllText($ReportPath)
        if ($report -notmatch 'ExternalHostPacketCapture \| SKIPPED') { throw 'Missing explicit SKIPPED entry for external pcap.' }
        if ($report -notmatch 'SleepWakeAndNetworkSwitch \| SKIPPED') { throw 'Missing explicit SKIPPED entry for sleep/network transitions.' }
        if ($Phase -eq 'AfterReboot' -and $report -notmatch 'RebootPersistence \| PASS') { throw 'AfterReboot did not mark RebootPersistence PASS.' }
    }

    # Verify optional crash recovery + upgrade + rollback + IPv6 + DNS checks wire cleanly.
    $Phase = 'Quick'
    $operations.Clear()
    $matrixResults.Clear()
    $IncludeCrashRecovery = $true
    $TestAddressV6 = [ipaddress]'2001:db8::9'
    $TestDnsAddress = [ipaddress]'192.0.2.53'
    $UpgradeSetupPath = 'CarbonVPN-Setup-2.0.1-win-x64.exe'
    $RollbackSetupPath = 'CarbonVPN-Setup-2.0.0-win-x64.exe'
    Invoke-GuardTrial 6>$null
    $fullReport = [IO.File]::ReadAllText($ReportPath)
    foreach ($expectedPass in 'WfpBlockV6 \| PASS','WfpBlockDnsUdp53 \| PASS','GuardServiceCrashRecovery \| PASS','InPlaceUpgradeUnderGuard \| PASS','RollbackUnderGuard \| PASS') {
        if ($fullReport -notmatch $expectedPass) { throw "Expected $expectedPass in full matrix report." }
    }
    $IncludeCrashRecovery = $false
    $TestAddressV6 = $null
    $TestDnsAddress = $null
    $UpgradeSetupPath = $null
    $RollbackSetupPath = $null

    $Phase = 'BeforeReboot'
    foreach ($script:fail in '--enable','--prepare-update','--resume') {
        $matrixResults.Clear()
        try { Invoke-GuardTrial 6>$null; throw 'Missed synthetic failure' }
        catch { if ($_.Exception.Message -ne 'Synthetic failure') { throw } }
        if ($script:enabled -or $script:state -ne 'Running' -or [IO.File]::Exists($marker)) { throw "Cleanup failed at $script:fail" }
    }
    'PASS simulated Guard VM workflow, including Boot+Persistent WFP checks, crash/upgrade orchestration, SKIPPED reporting, and cleanup on failure.'
} finally {
    if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) }
    if ([IO.File]::Exists($ReportPath)) { [IO.File]::Delete($ReportPath) }
}
