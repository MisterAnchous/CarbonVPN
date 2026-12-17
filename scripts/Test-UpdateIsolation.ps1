# Windows PowerShell 5.1 and PowerShell 7. Only synthetic files in a new directory.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'Install-ProgramFiles.template.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($source), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$allowed = @('Resolve-UpdateDataDirectory', 'Get-DeviceProof', 'Test-ProfileFiles', 'Save-ProfileForRollback', 'Restore-PreviousProfile', 'Get-StartupFailure', 'Wait-CarbonStartup')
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
# Processes and an adapter can be healthy while the actual window is blank.
$missing = $null
try { Wait-CarbonStartup } catch { $missing = $_.Exception.Message }
if ($missing -ne 'Readiness never detected.') { throw 'Accepted a client that never rendered the UI.' }
$script:poll = 0
$ready = [Threading.EventWaitHandle]::new($true, 'ManualReset', "Local\CarbonVPN.Ready.$PID")
try { Wait-CarbonStartup } finally { $ready.Dispose() }
if ($script:poll -ne 9) { throw 'Accepted an unrelated or unstable core.' }
if (Get-StartupFailure $PID) { throw 'Unexpected startup failure without a signal.' }
foreach ($category in 'Access', 'Core', 'Blocked', 'App', 'Ui', 'Profiles') {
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
    $local = Join-Path $dataDir 'app data'
    $custom = Join-Path $dataDir 'custom data'
    $install = Join-Path $dataDir 'installation'
    if ((Resolve-UpdateDataDirectory $local '' $install) -ne (Join-Path $local 'CarbonVPN') -or
        (Resolve-UpdateDataDirectory $local " $custom " $install) -ne $custom) { throw 'Incorrect data folder.' }
    foreach ($unsafe in 'relative', 'C:relative', 'C:\', '\relative', $install, (Join-Path $install 'data'), (Join-Path $install 'other\..\data')) {
        $blocked = $false
        try { $null = Resolve-UpdateDataDirectory $local $unsafe $install } catch { $blocked = $true }
        if (!$blocked) { throw 'An ambiguous or replaceable data folder passed validation.' }
    }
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
    $current = '{"profiles":[{"id":"123456789abcdef0123456789abcdef0","revision":"0123456789abcdef0123456789abcdef"}]}'
    [IO.File]::WriteAllText($config, $current)
    [void][IO.Directory]::CreateDirectory($folder)
    Add-Type -AssemblyName System.Security
    $plain = [Text.Encoding]::UTF8.GetBytes('{"Url":"","Body":"synthetic"}')
    $sealed = [Security.Cryptography.ProtectedData]::Protect($plain, $null, 'CurrentUser')
    $orphan = Join-Path $folder '11111111111111111111111111111111.dat'
    [IO.File]::WriteAllBytes($orphan, $sealed)
    foreach ($corrupt in @($false, $true)) {
        if ($corrupt) { [IO.File]::WriteAllText($payload, 'bad data') }
        $blocked = $false
        try { Test-ProfileFiles } catch { $blocked = $true }
        if (-not $blocked) { throw 'An unrelated or unreadable profile passed validation.' }
    }
    [IO.File]::WriteAllBytes("$payload.bak", $sealed)
    Test-ProfileFiles
    [IO.File]::WriteAllBytes($payload, $sealed)
    Test-ProfileFiles
    Restore-PreviousProfile
    if ([IO.File]::ReadAllText($config) -ne '{"format":1}' -or [IO.File]::ReadAllText($legacy) -ne 'synthetic-link' -or
        [IO.File]::ReadAllText($cache) -ne 'synthetic-cache') { throw 'Legacy rollback failed.' }
    [IO.File]::Delete($legacy)
    [IO.File]::Delete($cache)
    [IO.File]::WriteAllText($config, $current)
    [IO.File]::WriteAllText("$config.bak", $current)
    [IO.File]::WriteAllText("$config.sha256", ('a' * 64))
    $device = Join-Path $dataDir 'hwid_seed.dat'
    $encryptedDevice = [Security.Cryptography.ProtectedData]::Protect([byte[]]::new(32), $null, 'CurrentUser')
    [IO.File]::WriteAllBytes($device, $encryptedDevice)
    [IO.File]::WriteAllBytes("$device.bak", $encryptedDevice)
    Save-ProfileForRollback
    Test-ProfileFiles -Compare
    [IO.File]::Delete($device)
    Test-ProfileFiles -Compare
    [IO.File]::Delete("$device.bak")
    $blocked = $false
    try { Test-ProfileFiles -Compare } catch { $blocked = $true }
    if (!$blocked) { throw 'Device seed loss was not detected.' }
    [IO.File]::WriteAllBytes($device, $encryptedDevice)
    [IO.File]::WriteAllText($config, $current.Replace('"id":"1234', '"id":"ffff'))
    $blocked = $false
    try { Test-ProfileFiles -Compare } catch { $blocked = $true }
    if (!$blocked) { throw 'A replacement profile was not detected.' }
    [IO.File]::Delete($payload)
    [IO.File]::Delete("$payload.bak")
    [IO.File]::WriteAllText("$config.bak", '{}')
    [IO.File]::WriteAllText("$config.sha256", ('b' * 64))
    [IO.File]::WriteAllText($config, '{}')
    Restore-PreviousProfile
    Test-ProfileFiles -Compare
    if ([Convert]::ToBase64String([IO.File]::ReadAllBytes("$device.bak")) -ne [Convert]::ToBase64String($encryptedDevice)) {
        throw 'Rollback did not restore the encrypted device seed backup.'
    }
    if ([IO.File]::ReadAllText($config) -ne $current -or [IO.File]::ReadAllText("$config.bak") -ne $current -or
        [IO.File]::ReadAllText("$config.sha256") -ne ('a' * 64) -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes($payload)) -ne [Convert]::ToBase64String($sealed) -or
        [Convert]::ToBase64String([IO.File]::ReadAllBytes("$payload.bak")) -ne [Convert]::ToBase64String($sealed)) {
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
