# Execute only the trial orchestration with synthetic dependencies. No Setup,
# elevation, WFP calls, registry access, network probes or system changes.
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.PowerShell.Utility
$source = Join-Path $PSScriptRoot 'Test-GuardVm.ps1'
$errors = $null
$ast = [Management.Automation.Language.Parser]::ParseFile($source, [ref]$null, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
foreach ($name in 'Test-AllowedGuestSession','Invoke-GuardTrial','Invoke-LockedChecks','Assert-ServiceState','Assert-WfpDump','Assert-NewBoot') {
    $method = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $method) { throw "Missing $name" }
    . ([ScriptBlock]::Create($method.Extent.Text))
}
$exe = 'mock-guard.exe'
$guardDll = $source
$boot = '123'
$TestAddress = [ipaddress]'192.0.2.9'
$TestPort = 443
$marker = Join-Path ([IO.Path]::GetTempPath()) ("guard-test-" + [guid]::NewGuid() + ".json")
$DhcpAdapter = 'Test Ethernet'
$PauseForTransitions = $false
$operations = [Collections.Generic.List[string]]::new()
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
function Get-CimInstance($className,$Filter) {
    if ($className -eq 'Win32_Service') {
        return [pscustomobject]@{ PathName = '"' + $exe + '" --service'; StartName = 'LocalSystem'; StartMode = 'Auto'; State = $script:state }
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
foreach ($direction in 'In','Out') {
    foreach ($family in 'IPv4','IPv6') { $policy += "<name>CarbonVPN - Persistent - Block - $direction - $family</name>" }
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
foreach ($bad in ($policy + '<name>CarbonVPN - Dynamic - Core</name>'),$policy.Replace('In - IPv6','In - IPv4'),$clean) {
    $rejected = $false
    try { Assert-WfpDump $bad $true } catch { $rejected = $true }
    if (-not $rejected) { throw 'Invalid policy accepted.' }
}
try {
    foreach ($Phase in 'Quick','BeforeReboot','AfterReboot') {
        $operations.Clear()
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
        if ($Phase -ne 'BeforeReboot') { $expected += ' --disable-guard' }
        if (($operations -join ' ') -ne $expected) { throw "Bad trial sequence for $Phase" }
        if ([IO.File]::Exists($marker) -ne ($Phase -eq 'BeforeReboot')) { throw 'Invalid reboot checkpoint' }
    }
    $Phase = 'BeforeReboot'
    foreach ($script:fail in '--enable','--prepare-update','--resume') {
        try { Invoke-GuardTrial 6>$null; throw 'Missed synthetic failure' }
        catch { if ($_.Exception.Message -ne 'Synthetic failure') { throw } }
        if ($script:enabled -or $script:state -ne 'Running' -or [IO.File]::Exists($marker)) { throw "Cleanup failed at $script:fail" }
    }
    'PASS simulated Guard VM workflow, including cleanup on failure.'
} finally { if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) } }
