# Windows PowerShell 5.1 compatible. This file is also embedded in the update helper.
function Get-CarbonHash([string]$Path) {
    $stream = [IO.File]::OpenRead($Path)
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant() }
        finally { $sha.Dispose() }
    } finally { $stream.Dispose() }
}

function Resolve-CarbonFile([string]$Root, [string]$Name) {
    if ($Name -notmatch '^[a-zA-Z0-9._ -]+(\\[a-zA-Z0-9._ -]+)*$' -or
        $Name -match '(^|\\)(profiles|updates|_work|probe_work|WebView2(-Preview)?|config\.json.*|subscription[._].*|hwid_seed\.dat.*|webdav\.dat.*|ui-preferences\.json.*|update-profiles\.check.*)(\\|$)') {
        throw 'Invalid package entry.'
    }
    $path = $Root
    foreach ($segment in $Name.Split('\')) {
        if ($segment.EndsWith('.') -or $segment.EndsWith(' ')) { throw 'Invalid path segment.' }
        $path = [IO.Path]::Combine($path, $segment)
        if ((Test-Path -LiteralPath $path) -and ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'Unexpected directory link.'
        }
    }
    return $path
}

function Read-CarbonPayload([string]$Root, [switch]$Exact) {
    $inventory = Resolve-CarbonFile $Root 'CarbonVPN.sha256'
    $hashes = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($row in [IO.File]::ReadAllLines($inventory)) {
        if ($row -cnotmatch '^([0-9a-f]{64})  ([^\\]+)$') { throw 'Invalid SHA256 inventory.' }
        $digest = $Matches[1]
        $rel = $Matches[2].Replace('/','\')
        $path = Resolve-CarbonFile $Root $rel
        if (![IO.File]::Exists($path) -or (Get-CarbonHash $path) -ne $digest) { throw "Package verification failed: $rel" }
        $hashes.Add($rel, $digest)
    }
    $hashes.Add('CarbonVPN.sha256', (Get-CarbonHash $inventory))
    foreach ($rel in 'CarbonVPN.files','CarbonVPN.exe','CarbonVPN.dll','CarbonVPN.Core.dll','CarbonVPN.Guard.dll',
        'guard\CarbonVPN.Guard.exe','runtime\mihomo.exe','wwwroot\index.html','CarbonVPN.deps.json','CarbonVPN.Guard.deps.json',
        'CarbonVPN.runtimeconfig.json','CarbonVPN.Guard.runtimeconfig.json','Microsoft.Web.WebView2.Core.dll','Microsoft.Web.WebView2.Wpf.dll') {
        if (!$hashes.ContainsKey($rel)) { throw "Missing $rel" }
    }
    $names = [Collections.Generic.HashSet[string]]::new([IO.File]::ReadAllLines((Join-Path $Root 'CarbonVPN.files')), [StringComparer]::OrdinalIgnoreCase)
    [void]$names.Add('CarbonVPN.files')
    if (!$names.SetEquals($hashes.Keys)) { throw 'File inventories disagree.' }
    if ($Exact) {
        $actual = @(Get-ChildItem -LiteralPath $Root -Recurse -Force -File)
        if ($actual.Count -ne $hashes.Count) { throw 'Unlisted staged files.' }
    }
    $html = [IO.File]::ReadAllText((Join-Path $Root 'wwwroot\index.html'))
    $js = $css = $false
    foreach ($m in [regex]::Matches($html, '(?i)<(?:script|link)\b[^>]*?\b(?:src|href)=["''](?:\./)?([^"'']+)["'']')) {
        $rel = 'wwwroot\' + $m.Groups[1].Value.Replace('/','\')
        if (!$hashes.ContainsKey($rel)) { throw "Missing UI resource: $rel" }
        if ($rel.EndsWith('.js') -and $m.Value -match '^<script') { $js = $true }
        if ($rel.EndsWith('.css')) { $css = $true }
    }
    if (!$js -or !$css) { throw 'Missing JS or CSS entry point.' }
    return $hashes
}
