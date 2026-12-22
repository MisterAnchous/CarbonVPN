# Only synthetic files in an isolated temp directory. Run with pwsh.
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/New-DeterministicZip.ps1"

function Get-ArchiveTime([string]$Path) {
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $dates = @($zip.Entries.LastWriteTime.DateTime | Sort-Object -Unique)
        if ($dates.Count -ne 1) { throw 'ZIP entries use different timestamps.' }
        return $dates[0]
    } finally { $zip.Dispose() }
}

$temp = [IO.Path]::GetTempPath()
$root = Join-Path $temp ('CarbonVPN-Package-' + [Guid]::NewGuid().ToString('N'))
try {
    $source = [IO.Directory]::CreateDirectory((Join-Path $root 'payload')).FullName
    foreach ($file in 'CarbonVPN.exe', 'wwwroot\index.html') {
        $path = Join-Path $source $file
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
        [IO.File]::WriteAllText($path, 'old')
    }

    $legacy = Join-Path $root 'legacy.zip'
    $next = Join-Path $root 'next.zip'
    $repeat = Join-Path $root 'repeat.zip'
    $later = Join-Path $root 'later.zip'
    New-DeterministicZip $source $legacy
    if ((Get-ArchiveTime $legacy) -ne [DateTime]::new(2026,1,1)) { throw 'Core source timestamp changed.' }
    [IO.File]::WriteAllText((Join-Path $source 'CarbonVPN.exe'), 'new')
    [IO.File]::WriteAllText((Join-Path $source 'wwwroot\index.html'), 'new')
    New-DeterministicZip $source $next -ReleaseVersion '2.1.3'
    New-DeterministicZip $source $repeat -ReleaseVersion '2.1.3'
    New-DeterministicZip $source $later -ReleaseVersion '2.1.4'
    if ((Get-FileHash -LiteralPath $next).Hash -ne (Get-FileHash -LiteralPath $repeat).Hash) {
        throw 'Same release is not reproducible.'
    }
    if ((Get-ArchiveTime $legacy) -ge (Get-ArchiveTime $next) -or
        (Get-ArchiveTime $next) -ge (Get-ArchiveTime $later)) {
        throw 'Legacy clients can skip same-size files because release timestamps collide.'
    }

    # Exercise both real copy modes with equal-length, different-content files.
    $staged = Join-Path $root 'extracted'
    [IO.Compression.ZipFile]::ExtractToDirectory($next, $staged)
    foreach ($mode in 'mirror', 'include') {
        $target = Join-Path $root $mode
        [IO.Compression.ZipFile]::ExtractToDirectory($legacy, $target)
        [string[]]$flags = if ($mode -eq 'mirror') { '/MIR' } else { '/E','/IS','/IT' }
        $result = & "$env:SystemRoot\System32\robocopy.exe" $staged $target @flags /XJ /R:0 /W:0 /NFL /NDL /NJH /NJS /NP
        if ($LASTEXITCODE -ge 8) { throw "Legacy copy failed ($LASTEXITCODE). $result" }
        # GitHub's pwsh wrapper propagates the last native exit code. Robocopy
        # reports successful copies with nonzero codes. Verify the bytes below.
        $global:LASTEXITCODE = 0
        foreach ($file in 'CarbonVPN.exe', 'wwwroot\index.html') {
            if ([IO.File]::ReadAllText((Join-Path $target $file)) -ne 'new') { throw "$mode skipped $file." }
        }
    }
    'Reproducible timestamps and both legacy copy modes passed.'

    # Only import the copy and non-elevated launch functions. Never execute the update entry point.
    & {
        $tokens = $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseFile(
            (Join-Path $PSScriptRoot 'Apply-ReleaseToDist.ps1'), [ref]$tokens, [ref]$errors)
        if ($errors.Count) { throw $errors[0] }
        foreach ($name in 'Copy-CarbonDist','Start-CarbonDist') {
            $method = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
            if (!$method) { throw "Missing $name." }
            . ([ScriptBlock]::Create($method.Extent.Text))
        }
        function Write-UpdateLog {}
        function New-Object { throw 'No shell' }
        function Start-Process { throw 'Unexpected elevated launch' }
        $releaseDir = $staged
        $distDir = [IO.Directory]::CreateDirectory((Join-Path $root 'copy')).FullName
        $distExe = Join-Path $distDir 'CarbonVPN.exe'
        [IO.File]::WriteAllText((Join-Path $distDir 'personal.txt'), 'saved')
        [IO.File]::WriteAllText((Join-Path $distDir 'config.json'), 'saved')
        [IO.File]::WriteAllText((Join-Path $staged 'config.json'), 'unwanted')
        Copy-CarbonDist
        $global:LASTEXITCODE = 0
        if ([IO.File]::ReadAllText($distExe) -ne 'new') { throw 'Dist binary not replaced.' }
        foreach ($personal in 'config.json','personal.txt') {
            if ([IO.File]::ReadAllText((Join-Path $distDir $personal)) -ne 'saved') { throw 'Changed user file.' }
        }
        $message = $null
        try { Start-CarbonDist } catch { $message = $_.Exception.Message }
        if ($message -ne 'No shell') { throw "Unexpected launch: $message" }
    }

    . "$PSScriptRoot/Update-Payload.ps1"
    foreach ($rel in 'config.json.bak', 'profiles\test.dat', 'updates\prior\cached.zip', 'hwid_seed.dat', 'hwid_seed.dat.bak',
        'hwid_seed.dat.renewed', 'webdav.dat', 'ui-preferences.json', 'update-profiles.check') {
        $rejected = $false
        try { [void](Resolve-CarbonFile $source $rel) } catch { if ($_.Exception.Message -ne 'Invalid package entry.') { throw }; $rejected = $true }
        if (!$rejected) { throw "Payload allowed user data ($rel)." }
    }
    foreach ($name in 'CarbonVPN.dll','CarbonVPN.Core.dll','CarbonVPN.Guard.dll','guard\CarbonVPN.Guard.exe',
        'CarbonVPN.runtimeconfig.json','CarbonVPN.Guard.runtimeconfig.json','runtime\mihomo.exe',
        'runtime\mihomo-LICENSE.txt','Unlock-CarbonVPN.bat','wwwroot\assets\index-A.js','wwwroot\assets\index-B.css',
        'wwwroot\assets\motion-C.js','Shared.dll','Native.dll','WebView2Loader.dll','Microsoft.Web.WebView2.Core.dll',
        'Microsoft.Web.WebView2.Wpf.dll') {
        $path = Join-Path $source $name
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($path))
        [IO.File]::WriteAllText($path, 'payload')
    }
    $html = '<script src="./assets/index-A.js"></script><link href="./assets/index-B.css"><link rel="modulepreload" href="./assets/motion-C.js">'
    [IO.File]::WriteAllText((Join-Path $source 'wwwroot\index.html'), $html)
    [IO.File]::WriteAllText((Join-Path $source 'wwwroot\assets\index-A.js'), 'const i18n={"from":"a","import":"b"};import "./motion-C.js"')
    [IO.File]::WriteAllText((Join-Path $source 'CarbonVPN.deps.json'),
        '{"runtimeTarget":{"name":"win"},"targets":{"win":{"app":{"runtime":{"lib/net10.0/Shared.dll":{}}}}}}')
    [IO.File]::WriteAllText((Join-Path $source 'CarbonVPN.Guard.deps.json'),
        '{"runtimeTarget":{"name":"win"},"targets":{"win":{"guard":{"native":{"Native.dll":{}}}}}}')
    $writer = Join-Path $PSScriptRoot 'Write-UpdateInventory.ps1'
    & $writer -Root $source
    $hashes = Read-CarbonPayload -Root $source -Exact
    $inventory = Join-Path $source 'CarbonVPN.sha256'
    $list = Join-Path $source 'CarbonVPN.files'
    $rows = [IO.File]::ReadAllText($inventory)
    $files = [IO.File]::ReadAllLines($list)
    if ($hashes.Count -ne $files.Length + 1 -or $files -notcontains 'CarbonVPN.sha256' -or
        $files -notcontains 'wwwroot\assets\index-A.js' -or $files -contains 'CarbonVPN.files') {
        throw 'Legacy inventory omitted an owned file.'
    }
    if ($rows.Contains([char]13) -or [IO.File]::ReadAllBytes($inventory)[0] -eq 239) { throw 'Unexpected inventory encoding.' }
    foreach ($item in Get-ChildItem -LiteralPath $source -Recurse -File) {
        $rel = [IO.Path]::GetRelativePath($source, $item.FullName)
        $digest = (Get-FileHash -LiteralPath $item.FullName).Hash.ToLowerInvariant()
        if ($hashes[$rel] -ine $digest) { throw "Incorrect hash for $rel." }
        if ($rel -ne 'CarbonVPN.sha256' -and !$rows.Contains("$digest  $($rel.Replace('\','/'))")) {
            throw "Incorrect inventory entry for $rel."
        }
    }
    foreach ($name in 'wwwroot\assets\index-A.js','wwwroot\assets\index-B.css','wwwroot\assets\motion-C.js','Shared.dll','Native.dll') {
        $path = Join-Path $source $name
        $before = [IO.File]::ReadAllBytes($path)
        [IO.File]::Delete($path)
        $rejected = $false
        try { & $writer -Root $source }
        catch { $rejected = $_.Exception.Message.Contains([IO.Path]::GetFileName($name)) }
        if (!$rejected) { throw "Packaging accepted a broken dependency ($name)." }
        [IO.File]::WriteAllBytes($path, $before)
    }
    & $writer -Root $source
    if ($rows -cne [IO.File]::ReadAllText($inventory)) { throw 'Inventory is not reproducible.' }
    foreach ($case in @(
        @{ Name='index.html'; Text=($html + '<img src="./logo.png">'); Missing='wwwroot\logo.png' },
        @{ Name='assets\index-A.js'; Text='import("./lazy.js")'; Missing='wwwroot\assets\lazy.js' },
        @{ Name='assets\index-A.js'; Text='import{v}from"./static.js"'; Missing='wwwroot\assets\static.js' },
        @{ Name='assets\index-B.css'; Text='a{background:url("../icons/blank.svg?#v")}'; Missing='wwwroot\icons\blank.svg' }
    )) {
        $where = Join-Path (Join-Path $source 'wwwroot') $case.Name
        $original = [IO.File]::ReadAllBytes($where)
        [IO.File]::WriteAllText($where, $case.Text)
        $message = $null
        try { & $writer -Root $source } catch { $message = $_.Exception.Message }
        if ($message -ne ('Missing UI resource: ' + $case.Missing)) { throw "Broken reference was not detected: $message" }
        [IO.File]::WriteAllBytes($where, $original)
    }
    & $writer -Root $source
    'Complete inventory, UI references, runtime dependencies and legacy file list passed.'
} finally {
    $resolved = [IO.Path]::GetFullPath($root)
    if ([IO.Path]::GetDirectoryName($resolved) -eq $temp.TrimEnd('\') -and
        [IO.Path]::GetFileName($resolved) -match '^CarbonVPN-Package-[0-9a-f]{32}$') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
