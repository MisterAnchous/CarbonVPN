# Windows PowerShell 5.1 and PowerShell 7. Strictly synthetic data in temp directory — never touches live VPN/TUN.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "Assertion failed: $Message" }
}

function Assert-Close {
    param([double]$Actual, [double]$Expected, [double]$Tolerance, [string]$Message)
    if ([math]::Abs($Actual - $Expected) -gt $Tolerance) {
        throw "Assertion failed ($Message): expected $Expected +- $Tolerance, got $Actual"
    }
}

# Parse the benchmark scripts before running tests.
$scriptsToParse = @(
    (Join-Path $PSScriptRoot 'perf\PerfBench.Core.psm1'),
    (Join-Path $PSScriptRoot 'Measure-Performance.ps1'),
    (Join-Path $PSScriptRoot 'New-PerfCatalog.ps1'),
    (Join-Path $PSScriptRoot 'Compare-PerfReports.ps1')
)
foreach ($file in $scriptsToParse) {
    Assert-True (Test-Path -LiteralPath $file -PathType Leaf) "Missing script: $file"
    $tokens = $errors = $null
    [void][Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($file), [ref]$tokens, [ref]$errors)
    $firstErr = if ($errors.Count -gt 0) { [string]$errors[0] } else { '' }
    Assert-True ($errors.Count -eq 0) "Syntax error in ${file}: $firstErr"
}

Import-Module (Join-Path $PSScriptRoot 'perf\PerfBench.Core.psm1') -Force

# 2. CarbonVPN full tree classification (TUN + Guard + owned WebView2 + temporary probes; excludes SearchHost & foreign mihomo)
$cvProfile = Get-PerfTargetProfile -Target 'CarbonVPN'
$syntheticProcs = @(
    [pscustomobject]@{ ProcessId = 100; ParentProcessId = 50;  Name = 'CarbonVPN.exe';       ExecutablePath = 'C:\Program Files\CarbonVPN\CarbonVPN.exe';             CommandLine = '"C:\Program Files\CarbonVPN\CarbonVPN.exe" --minimized'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 101; ParentProcessId = 100; Name = 'msedgewebview2.exe';  ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe';       CommandLine = '"msedgewebview2.exe" --webview-exe-name=CarbonVPN.exe --user-data-dir="C:\Users\demo\AppData\Local\CarbonVPN\WebView2\EBWebView"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 102; ParentProcessId = 101; Name = 'msedgewebview2.exe';  ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe';       CommandLine = '"msedgewebview2.exe" --type=renderer --webview-exe-name=CarbonVPN.exe'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 103; ParentProcessId = 101; Name = 'msedgewebview2.exe';  ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe';       CommandLine = '"msedgewebview2.exe" --type=gpu-process --webview-exe-name=CarbonVPN.exe'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 500; ParentProcessId = 499; Name = 'msedgewebview2.exe';  ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe';       CommandLine = '"msedgewebview2.exe" --webview-exe-name=SearchHost.exe --user-data-dir="C:\Users\demo\AppData\Local\Packages\Client.CBS\EBWebView"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 501; ParentProcessId = 500; Name = 'msedgewebview2.exe';  ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe';       CommandLine = '"msedgewebview2.exe" --type=renderer --webview-exe-name=SearchHost.exe'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 200; ParentProcessId = 4;   Name = 'CarbonVPN.Guard.exe'; ExecutablePath = 'C:\Program Files\CarbonVPN\guard\CarbonVPN.Guard.exe'; CommandLine = '"C:\Program Files\CarbonVPN\guard\CarbonVPN.Guard.exe" --service'; SessionId = 0 },
    [pscustomobject]@{ ProcessId = 201; ParentProcessId = 200; Name = 'mihomo.exe';          ExecutablePath = 'C:\Program Files\CarbonVPN\runtime\mihomo.exe';      CommandLine = '"mihomo.exe" -d "C:\ProgramData\CarbonVPN\core" -f "C:\ProgramData\CarbonVPN\core\config.yaml"'; SessionId = 0 },
    [pscustomobject]@{ ProcessId = 105; ParentProcessId = 100; Name = 'mihomo.exe';          ExecutablePath = 'C:\Program Files\CarbonVPN\runtime\mihomo.exe';      CommandLine = '"mihomo.exe" -d "C:\Users\demo\AppData\Local\CarbonVPN\probe_work" -f "config.yaml"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 106; ParentProcessId = 100; Name = 'mihomo.exe';          ExecutablePath = 'C:\Program Files\CarbonVPN\runtime\mihomo.exe';      CommandLine = '"mihomo.exe" -t -d "C:\Temp\check" -f "C:\Temp\check\config.yaml"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 900; ParentProcessId = 888; Name = 'mihomo.exe';          ExecutablePath = 'D:\ForeignApp\mihomo.exe';                           CommandLine = '"D:\ForeignApp\mihomo.exe" -d "D:\ForeignApp\cfg"'; SessionId = 1 }
)

$cvTree = Resolve-PerfProcessTree -Processes $syntheticProcs -TargetProfile $cvProfile
Assert-True ((@($cvTree | Where-Object Bucket -eq 'Client').Count) -eq 1) 'Expected 1 Client process'
Assert-True ((@($cvTree | Where-Object Bucket -eq 'WebView2').Count) -eq 3) 'Expected 3 owned WebView2 processes'
Assert-True ((@($cvTree | Where-Object Bucket -eq 'Guard').Count) -eq 1) 'Expected 1 Guard process'
Assert-True ((@($cvTree | Where-Object Bucket -eq 'Core').Count) -eq 1) 'Expected 1 active Core process'
Assert-True ((@($cvTree | Where-Object Bucket -eq 'Probe').Count) -eq 2) 'Expected 2 temporary Probe processes'
Assert-True ((@($cvTree | Where-Object ProcessId -in @(500, 501, 900)).Count) -eq 0) 'Unrelated SearchHost WebView2 or foreign mihomo leaked into CarbonVPN tree'
Assert-True ((@($cvTree | Where-Object Bucket -eq 'Core')[0].ProcessId) -eq 201) 'Service-managed mihomo must be classified as Core'

# 3. CarbonVPN System Proxy / portable tree (no Guard, direct core + probe)
$sysProxyProcs = @(
    [pscustomobject]@{ ProcessId = 300; ParentProcessId = 50;  Name = 'CarbonVPN.exe'; ExecutablePath = 'D:\Portable\CarbonVPN\CarbonVPN.exe'; CommandLine = '"CarbonVPN.exe"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 301; ParentProcessId = 300; Name = 'mihomo.exe';    ExecutablePath = 'D:\Portable\CarbonVPN\runtime\mihomo.exe'; CommandLine = '"mihomo.exe" -d "C:\Users\demo\AppData\Local\CarbonVPN\work" -f "config.yaml"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 302; ParentProcessId = 300; Name = 'mihomo.exe';    ExecutablePath = 'D:\Portable\CarbonVPN\runtime\mihomo.exe'; CommandLine = '"mihomo.exe" -d "C:\Users\demo\AppData\Local\CarbonVPN\probe_work" -f "config.yaml"'; SessionId = 1 }
)
$spTree = Resolve-PerfProcessTree -Processes $sysProxyProcs -TargetProfile $cvProfile
Assert-True ((@($spTree | Where-Object Bucket -eq 'Guard').Count) -eq 0) 'Portable System Proxy must have 0 Guard'
Assert-True ((@($spTree | Where-Object Bucket -eq 'Core')[0].ProcessId) -eq 301) 'Direct client mihomo must be Core'
Assert-True ((@($spTree | Where-Object Bucket -eq 'Probe')[0].ProcessId) -eq 302) 'probe_work mihomo must be Probe'

# 4. Clash Verge Rev & v2rayN competitor process tree classification
$vergeProfile = Get-PerfTargetProfile -Target 'ClashVergeRev'
$vergeProcs = @(
    [pscustomobject]@{ ProcessId = 1100; ParentProcessId = 50;   Name = 'clash-verge.exe';         ExecutablePath = 'C:\Program Files\Clash Verge\clash-verge.exe'; CommandLine = '"clash-verge.exe"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 1101; ParentProcessId = 1100; Name = 'msedgewebview2.exe';      ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe'; CommandLine = '"msedgewebview2.exe" --webview-exe-name=clash-verge.exe'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 1102; ParentProcessId = 1101; Name = 'msedgewebview2.exe';      ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe'; CommandLine = '"msedgewebview2.exe" --type=renderer'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 1200; ParentProcessId = 4;    Name = 'clash-verge-service.exe'; ExecutablePath = 'C:\Program Files\Clash Verge\resources\clash-verge-service.exe'; CommandLine = '"clash-verge-service.exe"'; SessionId = 0 },
    [pscustomobject]@{ ProcessId = 1201; ParentProcessId = 1200; Name = 'verge-mihomo.exe';        ExecutablePath = 'C:\Program Files\Clash Verge\verge-mihomo.exe'; CommandLine = '"verge-mihomo.exe" -d "C:\Users\demo\AppData\Roaming\io.github.clash-verge-rev.clash-verge-rev"'; SessionId = 0 },
    [pscustomobject]@{ ProcessId = 500;  ParentProcessId = 499;  Name = 'msedgewebview2.exe';      ExecutablePath = 'C:\Program Files (x86)\Edge\msedgewebview2.exe'; CommandLine = '"msedgewebview2.exe" --webview-exe-name=SearchHost.exe'; SessionId = 1 }
)
$vergeTree = Resolve-PerfProcessTree -Processes $vergeProcs -TargetProfile $vergeProfile
Assert-True ((@($vergeTree | Where-Object Bucket -eq 'Client').Count) -eq 1) 'ClashVergeRev Client'
Assert-True ((@($vergeTree | Where-Object Bucket -eq 'WebView2').Count) -eq 2) 'ClashVergeRev WebView2'
Assert-True ((@($vergeTree | Where-Object Bucket -eq 'Guard').Count) -eq 1) 'ClashVergeRev Service'
Assert-True ((@($vergeTree | Where-Object Bucket -eq 'Core').Count) -eq 1) 'ClashVergeRev Core'
Assert-True ((@($vergeTree | Where-Object ProcessId -eq 500).Count) -eq 0) 'SearchHost leaked into ClashVergeRev'

$v2Profile = Get-PerfTargetProfile -Target 'v2rayN'
$v2Procs = @(
    [pscustomobject]@{ ProcessId = 2100; ParentProcessId = 50;   Name = 'v2rayN.exe';  ExecutablePath = 'D:\Tools\v2rayN\v2rayN.exe'; CommandLine = '"v2rayN.exe"'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 2101; ParentProcessId = 2100; Name = 'mihomo.exe';  ExecutablePath = 'D:\Tools\v2rayN\bin\mihomo\mihomo.exe'; CommandLine = '"mihomo.exe" -f config.yaml'; SessionId = 1 },
    [pscustomobject]@{ ProcessId = 2102; ParentProcessId = 2100; Name = 'xray.exe';    ExecutablePath = 'D:\Tools\v2rayN\bin\xray\xray.exe'; CommandLine = '"xray.exe" -c speedtest.json'; SessionId = 1 }
)
$v2Tree = Resolve-PerfProcessTree -Processes $v2Procs -TargetProfile $v2Profile
Assert-True ((@($v2Tree | Where-Object Bucket -eq 'Client').Count) -eq 1) 'v2rayN Client'
Assert-True ((@($v2Tree | Where-Object Bucket -eq 'Core').Count) -eq 1) 'v2rayN Core'
Assert-True ((@($v2Tree | Where-Object Bucket -eq 'Probe').Count) -eq 1) 'v2rayN speedtest Probe'

# 5. Mode detection
Assert-True ((Resolve-PerfConnectionMode -RequestedMode 'auto' -TunAdapterUp $true -GuardServiceRunning $true -WfpGuardEnabled $true) -eq 'tun-guard') 'Expected tun-guard'
Assert-True ((Resolve-PerfConnectionMode -RequestedMode 'auto' -TunAdapterUp $true -GuardServiceRunning $true -WfpGuardEnabled $false) -eq 'tun') 'Expected tun'
Assert-True ((Resolve-PerfConnectionMode -RequestedMode 'auto' -TunAdapterUp $false -SystemProxyEnabled $true -SystemProxyServer '127.0.0.1:7890') -eq 'system-proxy') 'Expected system-proxy'
Assert-True ((Resolve-PerfConnectionMode -RequestedMode 'auto' -TunAdapterUp $false -SystemProxyEnabled $false) -eq 'disconnected') 'Expected disconnected'
Assert-True ((Resolve-PerfConnectionMode -RequestedMode 'system-proxy' -TunAdapterUp $true) -eq 'system-proxy') 'Explicit override must win'

# 6. Counter delta math (Private WS, CPU ms/s sub-percent precision, newly spawned Probe, Wakeups/s without negative deltas)
$mib = 1048576
$prevCounters = @{
    100 = [pscustomobject]@{ WorkingSetPrivate = 50 * $mib; PrivateBytes = 100 * $mib; WorkingSet = 70 * $mib; CpuTicks100ns = 1000000; ThreadCount = 20; HandleCount = 800 }
    101 = [pscustomobject]@{ WorkingSetPrivate = 4 * $mib;  PrivateBytes = 20 * $mib;  WorkingSet = 10 * $mib; CpuTicks100ns = 500000;  ThreadCount = 15; HandleCount = 400 }
    102 = [pscustomobject]@{ WorkingSetPrivate = 6 * $mib;  PrivateBytes = 25 * $mib;  WorkingSet = 12 * $mib; CpuTicks100ns = 300000;  ThreadCount = 10; HandleCount = 200 }
    103 = [pscustomobject]@{ WorkingSetPrivate = 2 * $mib;  PrivateBytes = 15 * $mib;  WorkingSet = 8 * $mib;  CpuTicks100ns = 200000;  ThreadCount = 8;  HandleCount = 150 }
    200 = [pscustomobject]@{ WorkingSetPrivate = 18 * $mib; PrivateBytes = 30 * $mib;  WorkingSet = 40 * $mib; CpuTicks100ns = 400000;  ThreadCount = 14; HandleCount = 320 }
    201 = [pscustomobject]@{ WorkingSetPrivate = 120 * $mib; PrivateBytes = 200 * $mib; WorkingSet = 150 * $mib; CpuTicks100ns = 2000000; ThreadCount = 60; HandleCount = 900 }
}
# After 2.0 seconds: Client +5ms CPU (2.5 ms/s), Guard +1ms CPU (0.5 ms/s), Probe PID 105 newly appeared with 12ms CPU (6.0 ms/s)
$currCounters = @{
    100 = [pscustomobject]@{ WorkingSetPrivate = 52 * $mib; PrivateBytes = 102 * $mib; WorkingSet = 72 * $mib; CpuTicks100ns = 1050000; ThreadCount = 21; HandleCount = 810 }
    101 = [pscustomobject]@{ WorkingSetPrivate = 4 * $mib;  PrivateBytes = 20 * $mib;  WorkingSet = 10 * $mib; CpuTicks100ns = 510000;  ThreadCount = 15; HandleCount = 400 }
    102 = [pscustomobject]@{ WorkingSetPrivate = 6 * $mib;  PrivateBytes = 25 * $mib;  WorkingSet = 12 * $mib; CpuTicks100ns = 300000;  ThreadCount = 10; HandleCount = 200 }
    103 = [pscustomobject]@{ WorkingSetPrivate = 2 * $mib;  PrivateBytes = 15 * $mib;  WorkingSet = 8 * $mib;  CpuTicks100ns = 200000;  ThreadCount = 8;  HandleCount = 150 }
    200 = [pscustomobject]@{ WorkingSetPrivate = 18 * $mib; PrivateBytes = 30 * $mib;  WorkingSet = 40 * $mib; CpuTicks100ns = 410000;  ThreadCount = 14; HandleCount = 320 }
    201 = [pscustomobject]@{ WorkingSetPrivate = 120 * $mib; PrivateBytes = 200 * $mib; WorkingSet = 150 * $mib; CpuTicks100ns = 2160000; ThreadCount = 60; HandleCount = 900 }
    105 = [pscustomobject]@{ WorkingSetPrivate = 14 * $mib; PrivateBytes = 24 * $mib;  WorkingSet = 18 * $mib; CpuTicks100ns = 120000;  ThreadCount = 12; HandleCount = 120 }
}

$prevThreads = @{ '100:1' = 1000; '100:2' = 500; '200:1' = 300 } # thread 100:2 exits before T2
$currThreads = @{ '100:1' = 1120; '100:3' = 40;  '200:1' = 380 } # thread 100:3 newly spawned
$wakeRates = Get-PerfWakeupRates -PreviousThreads $prevThreads -CurrentThreads $currThreads -DeltaWallSeconds 2.0
Assert-Close $wakeRates[100] 80.0 0.001 'PID 100 wakeups/s should be (120 + 40) / 2 = 80'
Assert-Close $wakeRates[200] 40.0 0.001 'PID 200 wakeups/s should be 80 / 2 = 40'

$sampleRows = Get-PerfSampleDelta -ClassifiedProcesses $cvTree -CurrentCountersByPid $currCounters -PreviousCountersByPid $prevCounters -DeltaWallSeconds 2.0 -WakeupRatesByPid $wakeRates -RunIndex 1 -SampleIndex 1 -TimestampUtc '2026-12-14T10:00:00.000Z'
$byComp = @{}
foreach ($row in $sampleRows) { $byComp[$row.Component] = $row }

Assert-Close $byComp['Client'].PrivateWorkingSetMiB 52.0 0.001 'Client PrivateWS'
Assert-Close $byComp['Client'].CpuMsPerSec 2.5 0.001 'Client CPU ms/s'
Assert-Close $byComp['WebView2'].PrivateWorkingSetMiB 12.0 0.001 'WebView2 PrivateWS (4+6+2)'
Assert-Close $byComp['WebView2'].CpuMsPerSec 0.5 0.001 'WebView2 CPU ms/s'
Assert-Close $byComp['Guard'].CpuMsPerSec 0.5 0.001 'Guard CPU ms/s'
Assert-Close $byComp['Core'].CpuMsPerSec 8.0 0.001 'Core CPU ms/s'
Assert-Close $byComp['Probe'].CpuMsPerSec 6.0 0.001 'Newly spawned Probe CPU ms/s'
Assert-Close $byComp['TotalControlPlane'].PrivateWorkingSetMiB 82.0 0.001 'TotalControlPlane = 52 + 12 + 18'
Assert-Close $byComp['TotalAll'].PrivateWorkingSetMiB 216.0 0.001 'TotalAll = 82 + 120 + 14'
Assert-Close $byComp['TotalControlPlane'].WakeupsPerSec 120.0 0.001 'TotalControlPlane wakeups/s = 80 + 40'

# 7. Percentile math
Assert-Close (Get-PerfPercentile -Values @(10, 20, 30, 40, 50) -Percentile 50) 30.0 0.001 'Odd median'
Assert-Close (Get-PerfPercentile -Values @(10, 20, 30, 40) -Percentile 50) 25.0 0.001 'Even median'
Assert-Close (Get-PerfPercentile -Values @(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20) -Percentile 95) 19.05 0.001 'p95 R-7 interpolation'

# 8. Synthetic catalog generator (50 and 500 servers) + determinism + optional mihomo -t validation
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('CarbonVPN-PerfTest-' + [Guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($tempRoot)
try {
    $cat50a = New-PerfSyntheticCatalog -ServerCount 50 -OutputPath (Join-Path $tempRoot 'cat50a.yaml') -Seed 202601
    $cat50b = New-PerfSyntheticCatalog -ServerCount 50 -OutputPath (Join-Path $tempRoot 'cat50b.yaml') -Seed 202601
    Assert-True ($cat50a.Sha256 -eq $cat50b.Sha256) '50-server synthetic catalog must be deterministic'
    $count50 = ([regex]::Matches($cat50a.Content, '(?m)^\s{2}-\sname:\s"')).Count
    Assert-True ($count50 -eq 50) "Expected 50 proxies, got $count50"

    $cat500 = New-PerfSyntheticCatalog -ServerCount 500 -OutputPath (Join-Path $tempRoot 'cat500.yaml') -Seed 202601
    $count500 = ([regex]::Matches($cat500.Content, '(?m)^\s{2}-\sname:\s"')).Count
    Assert-True ($count500 -eq 500) "Expected 500 proxies, got $count500"
    Assert-True ($cat500.Content -notmatch '1\.1\.1\.1|8\.8\.8\.8') 'Synthetic catalog must use non-routable RFC 5737 addresses only'

    # Validate generated 50 & 500 catalogs with local mihomo.exe -t if present
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $mihomoCandidates = @()
    if (-not [string]::IsNullOrWhiteSpace($env:CARBONVPN_TEST_RUNTIME_DIR)) {
        $mihomoCandidates += (Join-Path $env:CARBONVPN_TEST_RUNTIME_DIR 'mihomo.exe')
    }
    $mihomoCandidates += (Join-Path $repoRoot 'src\CarbonVPN.App\bin\x64\Release\net10.0-windows\runtime\mihomo.exe')
    $mihomoExe = $mihomoCandidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
    $mihomoChecked = 'skipped (no local mihomo.exe)'
    if ($null -ne $mihomoExe) {
        foreach ($yamlPath in @($cat50a.OutputPath, $cat500.OutputPath)) {
            $workDir = Join-Path $tempRoot ('mihomo-' + [Guid]::NewGuid().ToString('N'))
            [void][IO.Directory]::CreateDirectory($workDir)
            $out = & $mihomoExe -t -d $workDir -f $yamlPath 2>&1
            Assert-True ($LASTEXITCODE -eq 0) "mihomo -t rejected synthetic catalog ${yamlPath}: $($out -join ' ')"
        }
        $mihomoChecked = 'passed (50 & 500 servers via mihomo -t)'
    }

    # 9. CSV / JSON / Markdown export and multi-client comparison
    $summaries = Get-PerfSummary -Samples $sampleRows -RunBoundaryWakeupsByComponent $null
    $metaBase = [pscustomobject]@{
        TimestampUtc     = '2026-12-14T10:00:00Z'
        Target           = 'CarbonVPN'
        TargetDisplay    = 'CarbonVPN'
        TargetVersion    = '2.0.0'
        Scenario         = 'cold-tray'
        Mode             = 'tun-guard'
        CatalogSize      = 50
        CatalogSizeLabel = '50 servers'
        Runs             = 3
        DurationSeconds  = 600
        WarmupSeconds    = 30
        IntervalSeconds  = 2.0
        OsCaption        = 'Windows 11 Test'
        OsVersion        = '10.0.26100'
        CpuName          = 'Synthetic CPU'
        LogicalCores     = 16
        TotalRamGiB      = 32.0
        WebView2Version  = '158.0.0.0'
        PowerShellVer    = $PSVersionTable.PSVersion.ToString()
        CounterSource    = 'SyntheticMock'
        ReadOnlySafety   = 'Да (синтетический тест)'
    }

    $cvOutDir = Join-Path $tempRoot 'out-carbonvpn'
    $cvFiles = Export-PerfCsvReport -OutDir $cvOutDir -Metadata $metaBase -Samples $sampleRows -Summaries $summaries
    $cvMd = Export-PerfMarkdownReport -OutPath (Join-Path $cvOutDir 'report.md') -Metadata $metaBase -Summaries $summaries -ProcessSnapshot $cvTree

    $parsedSamples = @(Import-Csv -LiteralPath $cvFiles.SamplesCsv)
    $parsedSummary = @(Import-Csv -LiteralPath $cvFiles.SummaryCsv)
    Assert-True ($parsedSamples.Count -eq 7) "Expected 7 sample bucket rows, got $($parsedSamples.Count)"
    Assert-True ($parsedSummary.Count -eq 7) "Expected 7 summary bucket rows, got $($parsedSummary.Count)"
    Assert-True ((($parsedSummary | Where-Object Component -eq 'Client').CpuMsPerSecP50) -eq '2.500') 'CSV must use invariant dot decimal formatting'
    $mdText = Get-Content -LiteralPath $cvMd -Raw -Encoding UTF8
    Assert-True ($mdText -match 'TotalControlPlane' -and $mdText -match 'TotalAll' -and $mdText -match 'ROADMAP') 'Markdown report missing expected sections'

    # Export a second synthetic competitor report (Clash Verge Rev) and verify Compare-PerfReports
    $vergeMeta = $metaBase.PSObject.Copy()
    $vergeMeta.Target = 'ClashVergeRev'
    $vergeMeta.TargetDisplay = 'Clash Verge Rev'
    $vergeMeta.TargetVersion = '2.2.0'
    $vergeSummaries = foreach ($s in $summaries) {
        $copy = $s.PSObject.Copy()
        if ($copy.Component -eq 'Client') { $copy.PrivateWsMiBP50 = 28.0 }
        if ($copy.Component -eq 'TotalControlPlane') { $copy.PrivateWsMiBP50 = 42.0 }
        if ($copy.Component -eq 'TotalAll') { $copy.PrivateWsMiBP50 = 162.0 }
        $copy
    }
    $vergeOutDir = Join-Path $tempRoot 'out-verge'
    $vergeFiles = Export-PerfCsvReport -OutDir $vergeOutDir -Metadata $vergeMeta -Samples $sampleRows -Summaries @($vergeSummaries)

    $cmpOutDir = Join-Path $tempRoot 'out-compare'
    $cmp = Compare-PerfReports -SummaryJsonPaths @($cvFiles.SummaryJson, $vergeFiles.SummaryJson) -OutDir $cmpOutDir
    $cmpCsv = @(Import-Csv -LiteralPath $cmp.ComparisonCsv)
    $vergeAllRow = $cmpCsv | Where-Object { $_.Target -eq 'ClashVergeRev' -and $_.Component -eq 'TotalAll' } | Select-Object -First 1
    Assert-True ($null -ne $vergeAllRow -and $vergeAllRow.DeltaPrivateWsMiB -eq '-54.00') "Expected TotalAll delta -54.00 MiB, got '$($vergeAllRow.DeltaPrivateWsMiB)'"
    Assert-True (Test-Path -LiteralPath $cmp.ComparisonMd -PathType Leaf) 'Comparison Markdown must exist'

    # 10. Safety guards & -PrintPlanOnly
    $refused = $false
    try {
        Measure-PerfWindowOpenCycles -ClientPid 100 -ClientExePath 'C:\nonexistent.exe' -Cycles 1
    }
    catch {
        $refused = ($_.Exception.Message -match 'AllowWindowInteraction')
    }
    Assert-True $refused 'Measure-PerfWindowOpenCycles must refuse without -AllowWindowInteraction'

    $scriptRefused = $false
    try {
        & (Join-Path $PSScriptRoot 'Measure-Performance.ps1') -Scenario 'window-cycles' | Out-Null
    }
    catch {
        $scriptRefused = ($_.Exception.Message -match 'AllowWindowInteraction')
    }
    Assert-True $scriptRefused 'Measure-Performance.ps1 -Scenario window-cycles must refuse without -AllowWindowInteraction'

    foreach ($sc in @('live-readonly', 'cold-tray', 'open-home', 'active-monitor', 'tray-after-open', 'long-idle', 'window-cycles')) {
        $planOut = & (Join-Path $PSScriptRoot 'Measure-Performance.ps1') -Scenario $sc -PrintPlanOnly | Out-String
        Assert-True ($planOut -match $sc) "PrintPlanOnly failed for scenario $sc"
    }

    # Path redaction
    $redacted = Protect-PerfPath "$($env:USERPROFILE)\AppData\Local\CarbonVPN\WebView2"
    Assert-True ($redacted -like '%USERPROFILE%*') "Protect-PerfPath failed to redact USERPROFILE: $redacted"

    "Performance benchmark isolation tests passed (classification, WebView2/probe isolation, CPU ms/s, wakeups, percentiles, 50/500 catalogs [$mihomoChecked], CSV/MD/Compare export, safety guards)."
}
finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
