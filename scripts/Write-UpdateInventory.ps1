param([Parameter(Mandatory)][string]$Root)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/Update-Payload.ps1"
$Root = (Resolve-Path -LiteralPath $Root).Path
[string[]]$names = @(Get-ChildItem -LiteralPath $Root -Force -Recurse -File |
    ForEach-Object { [IO.Path]::GetRelativePath($Root, $_.FullName) } |
    Where-Object { $_ -notin 'CarbonVPN.files','CarbonVPN.sha256' })
foreach ($name in 'CarbonVPN.deps.json','CarbonVPN.Guard.deps.json') {
    $deps = Get-Content -LiteralPath (Join-Path $Root $name) -Raw | ConvertFrom-Json -AsHashtable
    foreach ($component in $deps.targets[$deps.runtimeTarget.name].Values) {
        foreach ($kind in 'runtime','native') {
            foreach ($item in $component[$kind].Keys) {
                $dll = [IO.Path]::GetFileName($item)
                if ($dll.EndsWith('.dll') -and $dll -notin $names -and $item.Replace('/','\') -notin $names) {
                    throw "Missing runtime dependency: $dll"
                }
            }
        }
    }
}
$utf8 = [Text.UTF8Encoding]::new($false)
$files = [string[]]($names + 'CarbonVPN.sha256')
[Array]::Sort($files,[StringComparer]::Ordinal)
[IO.File]::WriteAllText((Join-Path $Root 'CarbonVPN.files'), ($files -join [char]10) + [char]10, $utf8)
$names += 'CarbonVPN.files'
[Array]::Sort($names,[StringComparer]::Ordinal)
$rows = foreach ($rel in $names) {
    (Get-CarbonHash (Join-Path $Root $rel)) + '  ' + $rel.Replace('\','/')
}
[IO.File]::WriteAllText((Join-Path $Root 'CarbonVPN.sha256'), ($rows -join [char]10) + [char]10, $utf8)
$null = Read-CarbonPayload -Root $Root -Exact
