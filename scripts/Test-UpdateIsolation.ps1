# Windows PowerShell 5.1 and PowerShell 7. Only synthetic files in a new directory.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'Install-ProgramFiles.template.ps1'
$tokens = $errors = $null
$ast = [Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($source), [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw $errors[0] }
$allowed = @('Test-ProfileFiles', 'Save-ProfileForRollback', 'Restore-PreviousProfile')
foreach ($name in $allowed) {
    $method = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $method) { throw "Missing $name" }
    . ([ScriptBlock]::Create($method.Extent.Text))
}
function Log([string]$message) { }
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
    'CheckOnly isolation, both profile formats, deleted payloads and atomic rollback passed.'
}
finally {
    $resolved = (Resolve-Path -LiteralPath $dataDir).Path
    if ((Split-Path -Parent $resolved) -eq $temp -and (Split-Path -Leaf $resolved) -match '^CarbonVPN-Rollback-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
