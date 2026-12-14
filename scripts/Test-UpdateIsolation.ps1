# Windows PowerShell 5.1 and PowerShell 7. Only synthetic files in a new directory.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'Install-ProgramFiles.template.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($source), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$allowed = @('Test-ProfileFiles', 'Save-ProfileForRollback', 'Restore-PreviousProfile', 'Get-StartupFailure', 'Wait-CarbonStartup')
foreach ($requiredHelper in @('Invoke-ServiceMaintenance', 'Start-CarbonClientDeElevated')) {
    $helperDef = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $requiredHelper }, $true)
    if (-not $helperDef) { throw "Missing $requiredHelper" }
}
foreach ($name in $allowed) {
    $method = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $method) { throw "Missing $name" }
    . ([ScriptBlock]::Create($method.Extent.Text))
}
function Log([string]$message) { }
# Simulate the OS checks without contacting SCM, a real process or a network adapter.
$newExe = 'test-client'
$newCore = 'test-core'
$script:poll = 0
function Get-CimInstance($ClassName, $Filter) {
    if ($ClassName -eq 'Win32_Service') {
        $script:poll++
        if ($script:poll -gt 9) { throw 'Readiness never detected.' }
        return [pscustomobject]@{ ProcessId = 111 }
    }
    if ($Filter -match 'CarbonVPN.exe') {
        return [pscustomobject]@{ ProcessId = $PID; ExecutablePath = $newExe }
    }
    # A probe, an unrelated core, a core restart and finally three stable samples.
    return [pscustomobject]@{
        ProcessId = $(if ($script:poll -le 6) { 222 } else { 333 })
        ParentProcessId = $(if ($script:poll -eq 4) { 999 } else { 111 })
        SessionId = [int]($script:poll -le 3)
        ExecutablePath = $newCore
    }
}
function Get-NetAdapter($Name, $ErrorAction) { [pscustomobject]@{ Status = 'Up' } }
function Start-Sleep($Seconds) { }
Wait-CarbonStartup
if ($script:poll -ne 9) { throw 'Accepted an unrelated or unstable core.' }
if (Get-StartupFailure $PID) { throw 'Unexpected startup failure without a signal.' }
foreach ($category in 'Access', 'Core', 'Blocked', 'App') {
    $signal = [Threading.EventWaitHandle]::new($true, 'ManualReset', "Local\CarbonVPN.StartFailed.$PID.$category")
    try {
        if (-not (Get-StartupFailure $PID)) { throw "Missed startup failure: $category" }
        if (Get-StartupFailure ($PID + 1)) { throw 'Failure attributed to another client.' }
        $script:poll = 0
        $reason = $null
        try { Wait-CarbonStartup } catch { $reason = $_.Exception.Message }
        if ($script:poll -ne 1 -or $reason -ne (Get-StartupFailure $PID)) { throw "Did not fail fast: $category" }
    } finally { $signal.Dispose() }
    if (Get-StartupFailure $PID) { throw 'Failure event leaked.' }
}
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$dataDir = Join-Path $temp ('CarbonVPN-Rollback-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $dataDir) { throw 'Directory already exists' }
[void][IO.Directory]::CreateDirectory($dataDir)
try {
    $config = Join-Path $dataDir 'config.json'
    $legacy = Join-Path $dataDir 'subscription.dat'
    $cache = Join-Path $dataDir 'subscription_cache.yaml'
    $folder = Join-Path $dataDir 'profiles'
    $payload = Join-Path $folder '0123456789abcdef0123456789abcdef.dat'
    [IO.File]::WriteAllText($config, '{"format":1}')
    [IO.File]::WriteAllText($legacy, 'synthetic-link')
    [IO.File]::WriteAllText($cache, 'synthetic-cache')
    $checkOnly = $true
    Test-ProfileFiles
    $refused = $false
    try { Save-ProfileForRollback } catch { $refused = $true }
    if (-not $refused) { throw 'CheckOnly must never read a snapshot.' }
    $checkOnly = $false
    Save-ProfileForRollback
    [IO.File]::Delete($legacy)
    [IO.File]::Delete($cache)
    [IO.File]::WriteAllText($config, '{"format":2}')
    [void][IO.Directory]::CreateDirectory($folder)
    [IO.File]::WriteAllText($payload, 'synthetic-payload')
    Test-ProfileFiles
    Restore-PreviousProfile
    if ([IO.File]::ReadAllText($config) -ne '{"format":1}' -or [IO.File]::ReadAllText($legacy) -ne 'synthetic-link' -or
        [IO.File]::ReadAllText($cache) -ne 'synthetic-cache') { throw 'Legacy rollback failed.' }
    [IO.File]::Delete($legacy)
    [IO.File]::Delete($cache)
    [IO.File]::WriteAllText($config, '{"format":2}')
    Save-ProfileForRollback
    [IO.File]::Delete($payload)
    [IO.File]::WriteAllText($config, '{}')
    Restore-PreviousProfile
    Test-ProfileFiles
    if ([IO.File]::ReadAllText($config) -ne '{"format":2}' -or [IO.File]::ReadAllText($payload) -ne 'synthetic-payload') {
        throw 'Multiple profile rollback failed.'
    }
    'Startup checks, failure signals, CheckOnly isolation, both profile formats and atomic rollback passed.'
}
finally {
    $resolved = (Resolve-Path -LiteralPath $dataDir).Path
    if ((Split-Path -Parent $resolved) -eq $temp -and (Split-Path -Leaf $resolved) -match '^CarbonVPN-Rollback-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
