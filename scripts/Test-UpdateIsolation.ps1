# Windows PowerShell 5.1 and PowerShell 7. Only synthetic files in a new directory.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'Install-ProgramFiles.template.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($source), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$allowed = @('Resolve-UpdateDataDirectory', 'Get-DeviceProof', 'Test-ProfileFiles', 'Get-ProfileFileNames', 'Save-ProfileForRollback', 'Restore-PreviousProfile', 'Get-StartupFailure', 'Wait-CarbonStartup')
$script:directoryPins = @{}
$allowed += 'Protect-UpdateDirectory', 'Copy-VerifiedFiles', 'Invoke-ServiceMaintenance', 'Start-CarbonClientDeElevated', 'Get-StartupArguments', 'Test-TreeHashes', 'Test-InstallAcl'
foreach ($name in $allowed) {
    $method = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $method) { throw "Missing $name" }
    . ([ScriptBlock]::Create($method.Extent.Text))
}
function Log([string]$message) { }
# Exercise the extracted helpers with fake scheduling, launch and COM boundaries.
$installDir = Join-Path ([IO.Path]::GetTempPath()) 'test-only'
$taskName = 'isolated'
$checkOnly = $true
$script:launched = @()
function Start-Process($FilePath, $ArgumentList, $WorkingDirectory, $WindowStyle) {
    if ($FilePath -ne (Join-Path $installDir 'guard\CarbonVPN.Guard.exe') -or
        $WorkingDirectory -ne $installDir -or $WindowStyle -ne 'Hidden') { throw 'Unexpected helper launch' }
    $script:launched += $ArgumentList
    return [pscustomobject]@{ ExitCode = $script:helperCode }
}
function Get-ScheduledTask {
    [pscustomobject]@{ State='Ready'; Principal=@{RunLevel=$script:level}
        Actions=@(@{Execute='test'; Arguments='--start-on-launch'}) }
}
function Start-ScheduledTask { $script:launched += 'task' }
function New-Object { throw 'No shell in this test' }
function Assert-UpdateRefusal([scriptblock]$Run, [string]$Expected) {
    try { & $Run } catch {
        if ($_.Exception.Message -notmatch $Expected) { throw }
        return
    }
    throw "Expected refusal ($Expected)."
}
foreach ($arguments in '--start-on-launch','--start-on-launch --minimized') {
    if ((Get-StartupArguments @{Arguments=$arguments}) -cne $arguments) { throw 'Changed startup arguments.' }
}
Assert-UpdateRefusal { Get-StartupArguments @{Arguments='--start-on-launch --unknown'} } 'Неожиданные аргументы'
Assert-UpdateRefusal { Invoke-ServiceMaintenance '--install-service' } 'Запрещено в режиме проверки'
Assert-UpdateRefusal { Start-CarbonClientDeElevated 'test' 'temp' @('--start-on-launch') } 'Запрещено в режиме проверки'
$checkOnly = $false
$script:helperCode = 0
Invoke-ServiceMaintenance '--prepare-update'
$script:helperCode = 41
Assert-UpdateRefusal { Invoke-ServiceMaintenance '--install-service' } 'код 41'
$script:level = 'Limited'
Start-CarbonClientDeElevated 'test' 'temp' @('--start-on-launch')
$script:level = 'Highest'
Assert-UpdateRefusal { Start-CarbonClientDeElevated 'test' 'temp' @('--start-on-launch') } 'без повышения прав'
if (($script:launched -join ',') -cne '--prepare-update,--install-service,task') { throw 'Launch contract broken.' }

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
. (Join-Path $PSScriptRoot 'Update-Service.ps1')
$missing = $null
try { Wait-CarbonStartup } catch { $missing = $_.Exception.Message }
if ($missing -ne 'Readiness never detected.') { throw 'Accepted a client that never rendered the UI.' }
$script:poll = 0
# Real pipe peer identity is exercised separately by UpdatePayloadTests.
function Get-CarbonStartupResult([int]$clientId) {
    if ($clientId -eq $PID) { return $script:reply }
}
$script:reply = 'Ready'
Wait-CarbonStartup
if ($script:poll -ne 9) { throw 'Accepted an unrelated or unstable core.' }
if (Get-StartupFailure 'Ready') { throw 'Unexpected startup failure without a signal.' }
foreach ($category in 'Access', 'Core', 'Blocked', 'App', 'Ui', 'Profiles') {
    $script:reply = $category
    if (-not (Get-StartupFailure $category)) { throw "Missed startup failure: $category" }
    if (Get-CarbonStartupResult ($PID + 1)) { throw 'Failure attributed to another client.' }
    $script:poll = 0
    $reason = $null
    try { Wait-CarbonStartup } catch { $reason = $_.Exception.Message }
    if ($script:poll -ne 1 -or $reason -ne (Get-StartupFailure $category)) { throw "Did not fail fast: $category" }
}
$temp = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$dataDir = Join-Path $temp ('CarbonVPN-Rollback-' + [Guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $dataDir) { throw 'Directory already exists' }
[void][IO.Directory]::CreateDirectory($dataDir)
try {
    & {
        $installDir = [IO.Directory]::CreateDirectory((Join-Path $dataDir 'fixture')).FullName
        $exe = Join-Path $installDir 'test.exe'
        [IO.File]::WriteAllText($exe, 'one')
        $manifest = @{ 'test.exe' = (Get-FileHash -LiteralPath $exe).Hash }
        Test-TreeHashes $installDir 'lab'
        $dest = Join-Path $dataDir 'copy'
        Copy-VerifiedFiles $installDir $dest
        Test-TreeHashes $dest 'copy'
        Assert-UpdateRefusal { [IO.Directory]::Move($installDir, "$installDir-moved") } '.'
        $junction = Join-Path $dataDir 'alias'
        [void](New-Item -ItemType Junction -Path $junction -Target $installDir)
        try {
            Assert-UpdateRefusal { Protect-UpdateDirectory $junction } 'Unsafe directory link'
        } finally { [IO.Directory]::Delete($junction) }
        [IO.File]::WriteAllText($exe, 'two')
        Assert-UpdateRefusal { Copy-VerifiedFiles $installDir $dest } 'Package changed'
        if ([IO.File]::ReadAllText((Join-Path $dest 'test.exe')) -ne 'one') { throw 'Unexpected stage change.' }
        Assert-UpdateRefusal { Test-TreeHashes $installDir 'lab' } 'SHA-256 не совпадает'
        foreach ($assignment in $ast.FindAll({param($n)
            $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$writeMask'
        }, $true)) { . ([scriptblock]::Create($assignment.Extent.Text)) }
        $adminSid = 'admin'; $systemSid = 'system'; $installerSid = 'installer'
        function Get-Acl {
            $fake = [pscustomobject]@{}
            $fake | Add-Member ScriptMethod GetOwner { 'installer' }
            $fake | Add-Member ScriptMethod GetAccessRules {
                [pscustomobject]@{ AccessControlType='Allow'; PropagationFlags=0; IdentityReference='other'; FileSystemRights=$rights }
            }
            return $fake
        }
        $rights = 1
        Test-InstallAcl
        foreach ($rights in 2,0x10000000,0x40000000) {
            Assert-UpdateRefusal { Test-InstallAcl } 'Право записи'
        }
    }
    $local = Join-Path $dataDir 'app data'
    $custom = Join-Path $dataDir 'custom data'
    $install = Join-Path $dataDir 'installation'
    if ((Resolve-UpdateDataDirectory $local '' $install) -ne (Join-Path $local 'CarbonVPN') -or
        (Resolve-UpdateDataDirectory $local " $custom " $install) -ne $custom) { throw 'Incorrect data folder.' }
    foreach ($unsafe in 'relative', 'C:relative', 'C:\', '\relative', $install, (Join-Path $install 'data'), (Join-Path $install 'other\..\data')) {
        Assert-UpdateRefusal { Resolve-UpdateDataDirectory $local $unsafe $install } 'полный путь|отдельная папка|внутри заменяемой установки'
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
    Assert-UpdateRefusal { Save-ProfileForRollback } 'Запрещено в режиме проверки'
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
        Assert-UpdateRefusal { Test-ProfileFiles } 'Не удаётся прочитать один из профилей'
    }
    [IO.File]::WriteAllBytes("$payload.bak", $sealed)
    Test-ProfileFiles
    [IO.File]::WriteAllBytes($payload, $sealed)
    Test-ProfileFiles
    Restore-PreviousProfile
    if ([IO.File]::ReadAllText($config) -ne '{"format":1}' -or [IO.File]::ReadAllText($legacy) -ne 'synthetic-link' -or
        [IO.File]::ReadAllText($cache) -ne 'synthetic-cache') { throw 'Legacy rollback failed.' }
    if ([IO.File]::Exists($payload) -or [IO.File]::Exists("$payload.bak") -or [IO.File]::Exists($orphan)) {
        throw 'Migration left new encrypted profiles behind.'
    }
    [IO.File]::Delete($legacy)
    [IO.File]::Delete($cache)
    [IO.File]::WriteAllBytes($payload, $sealed)
    [IO.File]::WriteAllBytes("$payload.bak", $sealed)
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
    Assert-UpdateRefusal { Test-ProfileFiles -Compare } 'После обновления изменились профили или локальный идентификатор устройства'
    [IO.File]::WriteAllBytes($device, $encryptedDevice)
    [IO.File]::WriteAllText($config, $current.Replace('"id":"1234', '"id":"ffff'))
    Assert-UpdateRefusal { Test-ProfileFiles -Compare } 'После обновления изменились профили или локальный идентификатор устройства'
    [IO.File]::Delete($payload)
    [IO.File]::Delete("$payload.bak")
    [IO.File]::WriteAllText("$config.bak", '{}')
    [IO.File]::WriteAllText("$config.sha256", ('b' * 64))
    [IO.File]::WriteAllText($config, '{}')
    [IO.File]::WriteAllBytes($orphan, $sealed)
    [IO.File]::WriteAllText("$device.renewed", 'new')
    $unrelated = Join-Path $folder 'personal.dat'
    [IO.File]::WriteAllText($unrelated, 'keep')
    $hold = [IO.File]::Open($config, 'Open', 'Read', 'None')
    try {
        $blocked = $false
        try { Restore-PreviousProfile } catch [IO.IOException] { $blocked = $true }
        if (!$blocked) { throw 'Locked config did not fail as expected.' }
        if ([IO.File]::ReadAllText("$config.bak") -ne '{}' -or
            [IO.File]::ReadAllText("$config.sha256") -ne ('b' * 64) -or [IO.File]::Exists($payload) -or
            ![IO.File]::Exists($orphan) -or ![IO.File]::Exists("$device.renewed")) {
            throw 'Locked config left a mixture of two profile versions.'
        }
    } finally { $hold.Dispose() }
    Restore-PreviousProfile
    if ([IO.File]::Exists($orphan) -or [IO.File]::Exists("$device.renewed") -or
        [IO.File]::ReadAllText($unrelated) -ne 'keep' -or
        @(Get-ChildItem -LiteralPath $dataDir -Recurse -Filter 'cvpn-*.tmp*').Count) {
        throw 'Restored profile set differs from saved files.'
    }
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
    foreach ($pin in $script:directoryPins.Values) { $pin.Dispose() }
    $resolved = (Resolve-Path -LiteralPath $dataDir).Path
    if ((Split-Path -Parent $resolved) -eq $temp -and (Split-Path -Leaf $resolved) -match '^CarbonVPN-Rollback-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
