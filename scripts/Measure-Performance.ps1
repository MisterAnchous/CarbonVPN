#Requires -Version 5.1
<#
.SYNOPSIS
    Stage 01 reproducible performance measurement harness for CarbonVPN, Clash Verge Rev, and v2rayN.
.DESCRIPTION
    Measures Client, owned WebView2, Guard service, Core (mihomo/xray/sing-box), and temporary Probe
    processes separately using Windows Performance Counters (Private Working Set, Private Bytes,
    Working Set, CPU ms/s, Threads, Handles, Context Switches/sec) with optional ETW capture and
    window open latency measurement. Exports CSV, JSON, and Markdown reports.

    By default runs strictly read-only and never starts, stops, restarts, or modifies active VPN/TUN.
#>
[CmdletBinding()]
param(
    [ValidateSet('CarbonVPN', 'ClashVergeRev', 'v2rayN')]
    [string]$Target = 'CarbonVPN',

    [ValidateSet('live-readonly', 'cold-tray', 'open-home', 'active-monitor', 'tray-after-open', 'long-idle', 'window-cycles')]
    [string]$Scenario = 'live-readonly',

    [ValidateSet('auto', 'tun', 'tun-guard', 'system-proxy')]
    [string]$Mode = 'auto',

    [ValidateRange(0, 5000)]
    [int]$CatalogSize = 0,

    [int]$DurationSeconds = -1,
    [int]$WarmupSeconds = -1,
    [int]$Runs = -1,
    [double]$IntervalSeconds = -1.0,
    [int]$Cycles = -1,

    [int]$ClientPid = 0,
    [string]$InstallRoot = '',

    [switch]$CollectWakeupsPerSample,
    [switch]$UseWmiFallback,
    [switch]$AllowWindowInteraction,
    [switch]$IncludeIsolatedWindowOpen,
    [string]$IsolatedClientExe = '',
    [switch]$CaptureEtw,
    [switch]$PrintPlanOnly,

    [string]$OutDir = ''
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'perf\PerfBench.Core.psm1') -Force

$profile = Get-PerfTargetProfile -Target $Target
$scenarioDef = Get-PerfScenarioDefinition -Scenario $Scenario

$effDuration = if ($DurationSeconds -ge 0) { $DurationSeconds } else { $scenarioDef.DurationSeconds }
$effWarmup = if ($WarmupSeconds -ge 0) { $WarmupSeconds } else { $scenarioDef.WarmupSeconds }
$effRuns = if ($Runs -gt 0) { $Runs } else { $scenarioDef.Runs }
$effInterval = if ($IntervalSeconds -gt 0.0) { $IntervalSeconds } else { [double]$scenarioDef.IntervalSeconds }
$effCycles = if ($Cycles -gt 0) { $Cycles } else { $scenarioDef.Cycles }

if ($Scenario -eq 'window-cycles' -and -not $AllowWindowInteraction -and -not $PrintPlanOnly) {
    throw "Scenario 'window-cycles' interacts with the client window and requires -AllowWindowInteraction. Never run it against an active VPN session you cannot interrupt; use -PrintPlanOnly to inspect the plan."
}

if ($CaptureEtw -and -not $PrintPlanOnly -and -not (Test-PerfIsAdministrator)) {
    throw 'ETW capture (-CaptureEtw) requires an elevated PowerShell session (Run as Administrator). Re-run without -CaptureEtw for standard read-only performance counters.'
}

$modeInfo = Get-PerfLiveModeInfo -TargetProfile $profile
$effMode = Resolve-PerfConnectionMode `
    -RequestedMode $Mode `
    -TunAdapterUp $modeInfo.TunAdapterUp `
    -GuardServiceRunning $modeInfo.GuardServiceRunning `
    -WfpGuardEnabled $modeInfo.WfpGuardEnabled `
    -SystemProxyEnabled $modeInfo.SystemProxyEnabled `
    -SystemProxyServer $modeInfo.SystemProxyServer

$catalogLabel = if ($CatalogSize -gt 0) { "$CatalogSize servers" } else { 'live / unspecified' }
$timestampUtc = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
$stampSlug = [DateTimeOffset]::UtcNow.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture)

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $OutDir = Join-Path $repoRoot "artifacts\perf\$stampSlug-$Target-$Scenario-$effMode"
}

$etwInfo = Get-PerfEtwCommands -OutDir $OutDir

if ($PrintPlanOnly) {
    [pscustomobject]@{
        Target               = $profile.DisplayName
        Scenario             = $scenarioDef.Name
        ScenarioTitle        = $scenarioDef.Title
        Mode                 = $effMode
        DetectedLiveMode     = $modeInfo.DetectedMode
        CatalogSize          = $catalogLabel
        Runs                 = $effRuns
        DurationSeconds      = $effDuration
        WarmupSeconds        = $effWarmup
        IntervalSeconds      = $effInterval
        Cycles               = $effCycles
        RequiresColdRestart  = $scenarioDef.RequiresColdRestart
        RequiresInteraction  = $scenarioDef.RequiresInteraction
        OutDir               = $OutDir
        EtwStartCommand      = $etwInfo.StartCommand
        EtwStopCommand       = $etwInfo.StopCommand
    } | Format-List
    return
}

function Get-LiveProcessDescriptors {
    return @(Get-CimInstance -ClassName Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, SessionId)
}

Write-Host "[PerfBench] Target: $($profile.DisplayName) | Scenario: $Scenario | Mode: $effMode (detected: $($modeInfo.DetectedMode)) | Catalog: $catalogLabel"
Write-Host "[PerfBench] Plan: Runs=$effRuns, Warmup=${effWarmup}s, Duration=${effDuration}s, Interval=${effInterval}s | OutDir=$OutDir"

$initialProcs = Get-LiveProcessDescriptors
$classified = Resolve-PerfProcessTree -Processes $initialProcs -TargetProfile $profile -ClientPid $ClientPid -InstallRoot $InstallRoot
if ($classified.Count -eq 0) {
    throw "No running processes matched target '$Target' (ClientPid=$ClientPid, InstallRoot='$InstallRoot'). Start the target on your testbed before measuring."
}

$bucketSummary = ((($classified | Group-Object Bucket | Sort-Object Name) | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ')
Write-Host "[PerfBench] Matched $($classified.Count) process(es): $bucketSummary"

$envMeta = Get-PerfEnvironmentMetadata -TargetProfile $profile -ClassifiedProcesses $classified
$allSamples = New-Object 'System.Collections.Generic.List[object]'
$runBoundaryWakeupsByComponent = @{}
foreach ($b in @('Client', 'WebView2', 'Guard', 'Core', 'Probe', 'TotalControlPlane', 'TotalAll')) {
    $runBoundaryWakeupsByComponent[$b] = New-Object 'System.Collections.Generic.List[double]'
}

$windowStats = $null
$counterSource = ''
$etwStarted = $false

try {
    if ($CaptureEtw) {
        if (-not (Test-Path -LiteralPath $OutDir)) { [void][IO.Directory]::CreateDirectory($OutDir) }
        Write-Host "[PerfBench] Starting ETW trace via wpr.exe..."
        & wpr.exe -start GeneralProfile -start CPU -start Heap -filemode | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "wpr.exe -start failed with exit code $LASTEXITCODE." }
        $etwStarted = $true
    }

    if ($effWarmup -gt 0) {
        Write-Host "[PerfBench] Warmup: waiting ${effWarmup}s (read-only)..."
        Start-Sleep -Seconds $effWarmup
    }

    if ($Scenario -eq 'window-cycles') {
        $clientProc = $classified | Where-Object { $_.Bucket -eq 'Client' } | Select-Object -First 1
        if ($null -eq $clientProc -or [string]::IsNullOrWhiteSpace($clientProc.ExecutablePath)) {
            throw "Could not resolve running Client executable path for target '$Target'."
        }

        $beforeRaw = Read-PerfProcessCountersRaw -UseWmiFallback:$UseWmiFallback
        $counterSource = $beforeRaw.Source
        $beforeRows = Get-PerfSampleDelta -ClassifiedProcesses $classified -CurrentCountersByPid $beforeRaw.ByPid -PreviousCountersByPid $null -DeltaWallSeconds 0.0 -WakeupRatesByPid $null -RunIndex 1 -SampleIndex 0 -TimestampUtc ([DateTimeOffset]::UtcNow.ToString('o'))
        foreach ($r in $beforeRows) { $allSamples.Add($r) }

        $titleHint = if ($profile.DefaultWindowTitles.Count -gt 0) { $profile.DefaultWindowTitles[0] } else { '' }
        Write-Host "[PerfBench] Running $effCycles interactive open/close cycles for PID $($clientProc.ProcessId)..."
        $windowStats = Measure-PerfWindowOpenCycles `
            -ClientPid $clientProc.ProcessId `
            -ClientExePath $clientProc.ExecutablePath `
            -WindowTitleContains $titleHint `
            -Cycles $effCycles `
            -AllowWindowInteraction

        $afterProcs = Get-LiveProcessDescriptors
        $classified = Resolve-PerfProcessTree -Processes $afterProcs -TargetProfile $profile -ClientPid $ClientPid -InstallRoot $InstallRoot
        $afterRaw = Read-PerfProcessCountersRaw -UseWmiFallback:$UseWmiFallback
        $afterDt = ($afterRaw.TimestampUtc - $beforeRaw.TimestampUtc).TotalSeconds
        $afterRows = Get-PerfSampleDelta -ClassifiedProcesses $classified -CurrentCountersByPid $afterRaw.ByPid -PreviousCountersByPid $beforeRaw.ByPid -DeltaWallSeconds $afterDt -WakeupRatesByPid $null -RunIndex 1 -SampleIndex 1 -TimestampUtc ([DateTimeOffset]::UtcNow.ToString('o'))
        foreach ($r in $afterRows) { $allSamples.Add($r) }
    }
    else {
        $perSampleWakeups = $CollectWakeupsPerSample.IsPresent -or ($effInterval -ge 5.0)
        for ($run = 1; $run -le $effRuns; $run++) {
            Write-Host "[PerfBench] Run $run/$effRuns (${effDuration}s, step ${effInterval}s)..."
            $procList = Get-LiveProcessDescriptors
            $classified = Resolve-PerfProcessTree -Processes $procList -TargetProfile $profile -ClientPid $ClientPid -InstallRoot $InstallRoot
            $knownPids = @($classified | ForEach-Object { [int]$_.ProcessId } | Sort-Object)

            $prevRaw = Read-PerfProcessCountersRaw -UseWmiFallback:$UseWmiFallback
            $counterSource = $prevRaw.Source
            $prevSw = [Diagnostics.Stopwatch]::StartNew()
            $runStartSw = [Diagnostics.Stopwatch]::StartNew()

            $runStartThreads = Read-PerfThreadContextSwitches -ProcessIds $knownPids -UseWmiFallback:$UseWmiFallback
            $prevThreads = $runStartThreads

            $sampleIdx = 0
            $nextTargetMs = $effInterval * 1000.0

            while ($runStartSw.Elapsed.TotalSeconds -lt $effDuration) {
                $sleepMs = [int][math]::Max(50, $nextTargetMs - $runStartSw.Elapsed.TotalMilliseconds)
                Start-Sleep -Milliseconds $sleepMs
                $nextTargetMs += ($effInterval * 1000.0)
                $sampleIdx++

                $currRaw = Read-PerfProcessCountersRaw -UseWmiFallback:$UseWmiFallback
                $deltaWall = $prevSw.Elapsed.TotalSeconds
                $prevSw.Restart()

                # Refresh Win32_Process metadata periodically or if any tracked PID disappeared / new PIDs appeared
                $needRefresh = ($sampleIdx % 5 -eq 0)
                if (-not $needRefresh) {
                    foreach ($kp in $knownPids) {
                        if (-not $currRaw.ByPid.ContainsKey($kp)) { $needRefresh = $true; break }
                    }
                }
                if ($needRefresh) {
                    $procList = Get-LiveProcessDescriptors
                    $classified = Resolve-PerfProcessTree -Processes $procList -TargetProfile $profile -ClientPid $ClientPid -InstallRoot $InstallRoot
                    $knownPids = @($classified | ForEach-Object { [int]$_.ProcessId } | Sort-Object)
                }

                $wakeupRates = $null
                if ($perSampleWakeups -and $knownPids.Count -gt 0) {
                    $currThreads = Read-PerfThreadContextSwitches -ProcessIds $knownPids -UseWmiFallback:$UseWmiFallback
                    $wakeupRates = Get-PerfWakeupRates -PreviousThreads $prevThreads.ByThreadKey -CurrentThreads $currThreads.ByThreadKey -DeltaWallSeconds $deltaWall
                    $prevThreads = $currThreads
                }

                $rows = Get-PerfSampleDelta `
                    -ClassifiedProcesses $classified `
                    -CurrentCountersByPid $currRaw.ByPid `
                    -PreviousCountersByPid $prevRaw.ByPid `
                    -DeltaWallSeconds $deltaWall `
                    -WakeupRatesByPid $wakeupRates `
                    -RunIndex $run `
                    -SampleIndex $sampleIdx `
                    -TimestampUtc $currRaw.TimestampUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)

                foreach ($r in $rows) { $allSamples.Add($r) }
                $prevRaw = $currRaw
            }

            # Run-boundary wakeup summary (always computed with near-zero observer overhead)
            $runElapsedSec = $runStartSw.Elapsed.TotalSeconds
            if ($knownPids.Count -gt 0 -and $runElapsedSec -gt 0.0) {
                $runEndThreads = Read-PerfThreadContextSwitches -ProcessIds $knownPids -UseWmiFallback:$UseWmiFallback
                $runRates = Get-PerfWakeupRates -PreviousThreads $runStartThreads.ByThreadKey -CurrentThreads $runEndThreads.ByThreadKey -DeltaWallSeconds $runElapsedSec
                $compSum = @{}
                foreach ($b in @('Client', 'WebView2', 'Guard', 'Core', 'Probe')) { $compSum[$b] = 0.0 }
                foreach ($p in $classified) {
                    if ($runRates.ContainsKey([int]$p.ProcessId)) {
                        $compSum[[string]$p.Bucket] += [double]$runRates[[int]$p.ProcessId]
                    }
                }
                foreach ($b in @('Client', 'WebView2', 'Guard', 'Core', 'Probe')) {
                    $runBoundaryWakeupsByComponent[$b].Add($compSum[$b])
                }
                $runBoundaryWakeupsByComponent['TotalControlPlane'].Add($compSum['Client'] + $compSum['WebView2'] + $compSum['Guard'])
                $runBoundaryWakeupsByComponent['TotalAll'].Add($compSum['Client'] + $compSum['WebView2'] + $compSum['Guard'] + $compSum['Core'] + $compSum['Probe'])
            }
        }
    }

    if ($IncludeIsolatedWindowOpen) {
        $exeToTest = $IsolatedClientExe
        if ([string]::IsNullOrWhiteSpace($exeToTest)) {
            $repoRoot = Split-Path -Parent $PSScriptRoot
            $exeToTest = Join-Path $repoRoot 'src\CarbonVPN.App\bin\x64\Release\net10.0-windows\CarbonVPN.exe'
        }
        Write-Host "[PerfBench] Measuring isolated cold UI startup via --self-test (temp CARBONVPN_DATA_DIR, no TUN/Guard)..."
        $windowStats = Measure-PerfWindowOpenIsolated -CarbonVpnExePath $exeToTest -Runs 3 -WarmupRuns 1
    }
}
finally {
    if ($etwStarted) {
        Write-Host "[PerfBench] Stopping ETW trace -> $($etwInfo.EtlPath)"
        & wpr.exe -stop $etwInfo.EtlPath | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "wpr.exe -stop returned $LASTEXITCODE; attempting wpr.exe -cancel."
            & wpr.exe -cancel | Out-Null
        }
    }
}

$summaries = Get-PerfSummary -Samples @($allSamples.ToArray()) -RunBoundaryWakeupsByComponent $runBoundaryWakeupsByComponent

$metadata = [pscustomobject]@{
    TimestampUtc     = $timestampUtc
    Target           = $envMeta.Target
    TargetDisplay    = $envMeta.TargetDisplay
    TargetVersion    = $envMeta.TargetVersion
    Scenario         = $Scenario
    ScenarioTitle    = $scenarioDef.Title
    Mode             = $effMode
    DetectedLiveMode = $modeInfo.DetectedMode
    CatalogSize      = $CatalogSize
    CatalogSizeLabel = $catalogLabel
    Runs             = $effRuns
    DurationSeconds  = $effDuration
    WarmupSeconds    = $effWarmup
    IntervalSeconds  = $effInterval
    OsCaption        = $envMeta.OsCaption
    OsVersion        = $envMeta.OsVersion
    CpuName          = $envMeta.CpuName
    LogicalCores     = $envMeta.LogicalCores
    TotalRamGiB      = $envMeta.TotalRamGiB
    WebView2Version  = $envMeta.WebView2Version
    PowerShellVer    = $envMeta.PowerShellVer
    CounterSource    = $counterSource
    ReadOnlySafety   = if ($AllowWindowInteraction) { 'Нет (-AllowWindowInteraction)' } else { 'Да (без перезапуска и вмешательства в VPN/TUN)' }
    WindowOpenStats  = $windowStats
}

$csvOut = Export-PerfCsvReport -OutDir $OutDir -Metadata $metadata -Samples @($allSamples.ToArray()) -Summaries $summaries
$mdOut = Export-PerfMarkdownReport -OutPath (Join-Path $OutDir 'report.md') -Metadata $metadata -Summaries $summaries -WindowOpenStats $windowStats -ProcessSnapshot $classified

Write-Host "[PerfBench] Done! Reports saved:"
Write-Host "  - Samples CSV : $($csvOut.SamplesCsv)"
Write-Host "  - Summary CSV : $($csvOut.SummaryCsv)"
Write-Host "  - Summary JSON: $($csvOut.SummaryJson)"
Write-Host "  - Markdown    : $mdOut"

$summaries | Select-Object Component,
    @{ n = 'Proc'; e = { "$(Format-PerfNumber $_.ProcessCountP50 0)/$(Format-PerfNumber $_.ProcessCountMax 0)" } },
    @{ n = 'PrivWS_p50_MiB'; e = { Format-PerfNumber $_.PrivateWsMiBP50 2 } },
    @{ n = 'PrivWS_p95_MiB'; e = { Format-PerfNumber $_.PrivateWsMiBP95 2 } },
    @{ n = 'CPU_mean_ms/s'; e = { Format-PerfNumber $_.CpuMsPerSecMean 3 } },
    @{ n = 'CPU_p50_ms/s'; e = { Format-PerfNumber $_.CpuMsPerSecP50 3 } },
    @{ n = 'CPU_p95_ms/s'; e = { Format-PerfNumber $_.CpuMsPerSecP95 3 } },
    @{ n = 'Threads'; e = { Format-PerfNumber $_.ThreadsP50 0 } },
    @{ n = 'Handles'; e = { Format-PerfNumber $_.HandlesP50 0 } },
    @{ n = 'Wakeups/s'; e = { Format-PerfNumber $_.WakeupsPerSecP50 1 } } | Format-Table -AutoSize
