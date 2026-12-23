#Requires -Version 5.1
Set-StrictMode -Version Latest

$script:Invariant = [Globalization.CultureInfo]::InvariantCulture
$script:ComponentOrder = @('Client', 'WebView2', 'Guard', 'Core', 'Probe')
$script:AllBucketsOrder = @('Client', 'WebView2', 'Guard', 'Core', 'Probe', 'TotalControlPlane', 'TotalAll')

$script:RoadmapBudgets = @{
    WebView2          = [pscustomobject]@{ TargetLabel = '0 MiB'; MaxMiB = 0.0; AuditMiB = 10.5 }
    Client            = [pscustomobject]@{ TargetLabel = '25-40 MiB'; MaxMiB = 40.0; AuditMiB = 72.9 }
    Guard             = [pscustomobject]@{ TargetLabel = '8-15 MiB'; MaxMiB = 15.0; AuditMiB = 21.1 }
    TotalControlPlane = [pscustomobject]@{ TargetLabel = '35-55 MiB'; MaxMiB = 55.0; AuditMiB = 104.5 }
    Core              = [pscustomobject]@{ TargetLabel = 'Tracked separately'; MaxMiB = $null; AuditMiB = $null }
    Probe             = [pscustomobject]@{ TargetLabel = '0 MiB idle'; MaxMiB = 0.0; AuditMiB = $null }
    TotalAll          = [pscustomobject]@{ TargetLabel = 'Full tree'; MaxMiB = $null; AuditMiB = $null }
}

function Format-PerfNumber {
    param(
        [AllowNull()][object]$Value,
        [int]$Decimals = 2
    )
    if ($null -eq $Value -or [double]::IsNaN([double]$Value) -or [double]::IsInfinity([double]$Value)) {
        return ''
    }
    return ([math]::Round([double]$Value, $Decimals)).ToString("F$Decimals", $script:Invariant)
}

function Protect-PerfPath {
    param([AllowNull()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $sanitized = $Text
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $sanitized = $sanitized -replace [regex]::Escape($env:USERPROFILE), '%USERPROFILE%'
    }
    if (-not [string]::IsNullOrWhiteSpace($env:USERNAME)) {
        $sanitized = $sanitized -replace ('\\Users\\' + [regex]::Escape($env:USERNAME) + '(?=\\|$)'), '\Users\%USERNAME%'
    }
    return $sanitized
}

function Get-PerfTargetProfile {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('CarbonVPN', 'ClashVergeRev', 'v2rayN')]
        [string]$Target
    )

    switch ($Target) {
        'CarbonVPN' {
            return [pscustomobject]@{
                Name                = 'CarbonVPN'
                DisplayName         = 'CarbonVPN'
                ClientNames         = @('CarbonVPN.exe')
                GuardNames          = @('CarbonVPN.Guard.exe')
                GuardServiceName    = 'CarbonVPNGuard'
                CoreNames           = @('mihomo.exe')
                ProbeCmdPatterns    = @('probe_work', '(^|\s)-t(\s|$)', '--test', '\\Temp\\CarbonVPN')
                WebViewExeMarkers   = @('CarbonVPN.exe')
                WebViewDirMarkers   = @('\CarbonVPN\WebView2', '\CarbonVPN-UI-')
                TunAdapterPatterns  = @('CarbonVPN-TUN')
                DefaultWindowTitles = @('CarbonVPN')
            }
        }
        'ClashVergeRev' {
            return [pscustomobject]@{
                Name                = 'ClashVergeRev'
                DisplayName         = 'Clash Verge Rev'
                ClientNames         = @('clash-verge.exe', 'Clash Verge.exe')
                GuardNames          = @('clash-verge-service.exe')
                GuardServiceName    = 'clash_verge_service'
                CoreNames           = @('verge-mihomo.exe', 'verge-mihomo-alpha.exe', 'mihomo.exe', 'clash-meta.exe')
                ProbeCmdPatterns    = @('(^|\s)-t(\s|$)', 'speedtest', 'probe')
                WebViewExeMarkers   = @('clash-verge.exe', 'Clash Verge.exe')
                WebViewDirMarkers   = @('io.github.clash-verge-rev', 'clash-verge')
                TunAdapterPatterns  = @('Meta', 'Clash', 'Mihomo')
                DefaultWindowTitles = @('Clash Verge')
            }
        }
        'v2rayN' {
            return [pscustomobject]@{
                Name                = 'v2rayN'
                DisplayName         = 'v2rayN'
                ClientNames         = @('v2rayN.exe')
                GuardNames          = @('v2rayN.Service.exe')
                GuardServiceName    = ''
                CoreNames           = @('mihomo.exe', 'xray.exe', 'sing-box.exe', 'v2ray.exe')
                ProbeCmdPatterns    = @('(^|\s)-t(\s|$)', 'speedtest', 'realping', 'probe', 'configTest')
                WebViewExeMarkers   = @('v2rayN.exe')
                WebViewDirMarkers   = @('\v2rayN\')
                TunAdapterPatterns  = @('singbox_tun', 'sing-box', 'Meta', 'v2rayN')
                DefaultWindowTitles = @('v2rayN')
            }
        }
    }
}

function Get-PerfScenarioDefinition {
    param(
        [Parameter(Mandatory)]
        [ValidateSet('live-readonly', 'cold-tray', 'open-home', 'active-monitor', 'tray-after-open', 'long-idle', 'window-cycles')]
        [string]$Scenario
    )

    switch ($Scenario) {
        'live-readonly' {
            return [pscustomobject]@{
                Name                   = 'live-readonly'
                Title                  = 'Безопасный read-only срез запущенных процессов'
                DurationSeconds        = 60
                WarmupSeconds          = 10
                Runs                   = 3
                IntervalSeconds        = 2.0
                Cycles                 = 0
                RequiresColdRestart    = $false
                RequiresInteraction    = $false
                SupportsCompetitors    = $true
                Description            = 'Неинвазивный замер уже работающего экземпляра без перезапуска, смены режимов и вмешательства в VPN/TUN.'
            }
        }
        'cold-tray' {
            return [pscustomobject]@{
                Name                   = 'cold-tray'
                Title                  = 'Холодный запуск сразу в трей'
                DurationSeconds        = 600
                WarmupSeconds          = 30
                Runs                   = 3
                IntervalSeconds        = 2.0
                Cycles                 = 0
                RequiresColdRestart    = $true
                RequiresInteraction    = $false
                SupportsCompetitors    = $true
                Description            = 'Запуск клиента сразу в трей (--minimized) без открытия окна, 10 минут на прогон (минимум 3 прогона).'
            }
        }
        'open-home' {
            return [pscustomobject]@{
                Name                   = 'open-home'
                Title                  = 'Открытый главный экран'
                DurationSeconds        = 600
                WarmupSeconds          = 20
                Runs                   = 3
                IntervalSeconds        = 2.0
                Cycles                 = 0
                RequiresColdRestart    = $false
                RequiresInteraction    = $true
                SupportsCompetitors    = $true
                Description            = 'Активное главное окно без скрытия в трей, 10 минут на прогон (минимум 3 прогона).'
            }
        }
        'active-monitor' {
            return [pscustomobject]@{
                Name                   = 'active-monitor'
                Title                  = 'Диспетчер с активными соединениями'
                DurationSeconds        = 600
                WarmupSeconds          = 20
                Runs                   = 3
                IntervalSeconds        = 2.0
                Cycles                 = 0
                RequiresColdRestart    = $false
                RequiresInteraction    = $true
                SupportsCompetitors    = $true
                Description            = 'Открытый Диспетчер потоков / Connections при активной сетевой нагрузке, 10 минут на прогон.'
            }
        }
        'tray-after-open' {
            return [pscustomobject]@{
                Name                   = 'tray-after-open'
                Title                  = 'Трей после открытия интерфейса'
                DurationSeconds        = 1800
                WarmupSeconds          = 30
                Runs                   = 3
                IntervalSeconds        = 5.0
                Cycles                 = 0
                RequiresColdRestart    = $false
                RequiresInteraction    = $true
                SupportsCompetitors    = $true
                Description            = 'Открытие интерфейса, затем сворачивание в трей и наблюдение 30 минут (проверка TrySuspendAsync / глубокого сна).'
            }
        }
        'long-idle' {
            return [pscustomobject]@{
                Name                   = 'long-idle'
                Title                  = 'Продолжительный простой'
                DurationSeconds        = 28800
                WarmupSeconds          = 60
                Runs                   = 1
                IntervalSeconds        = 15.0
                Cycles                 = 0
                RequiresColdRestart    = $false
                RequiresInteraction    = $false
                SupportsCompetitors    = $true
                Description            = 'Длительный простой в трее в течение 8 часов для выявления утечек памяти, дескрипторов и фоновых пробуждений.'
            }
        }
        'window-cycles' {
            return [pscustomobject]@{
                Name                   = 'window-cycles'
                Title                  = 'Повторное открытие и закрытие окна'
                DurationSeconds        = 0
                WarmupSeconds          = 5
                Runs                   = 1
                IntervalSeconds        = 1.0
                Cycles                 = 100
                RequiresColdRestart    = $false
                RequiresInteraction    = $true
                SupportsCompetitors    = $true
                Description            = '100 циклов открытия и закрытия окна в трей с замером задержки (p50/p95/max) и дрейфа памяти/дескрипторов.'
            }
        }
    }
}

function Test-PerfPathMatchesRoot {
    param(
        [AllowNull()][string]$Path,
        [AllowNull()][string]$InstallRoot
    )
    if ([string]::IsNullOrWhiteSpace($InstallRoot)) { return $true }
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $normRoot = ([IO.Path]::GetFullPath($InstallRoot)).TrimEnd('\') + '\'
    $normPath = try { [IO.Path]::GetFullPath($Path) } catch { $Path }
    return $normPath.StartsWith($normRoot, [StringComparison]::OrdinalIgnoreCase)
}

function Get-PerfWebViewRole {
    param([AllowNull()][string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return 'browser' }
    if ($CommandLine -match '--type=([^\s"]+)') {
        $type = $Matches[1]
        if ($type -eq 'utility' -and $CommandLine -match '--utility-sub-type=([^\s"]+)') {
            return "utility:$($Matches[1])"
        }
        return $type
    }
    return 'browser'
}

function Test-PerfAncestorInSet {
    param(
        [int]$ProcessId,
        [hashtable]$ByPid,
        [System.Collections.Generic.HashSet[int]]$TargetPids
    )
    if ($TargetPids.Count -eq 0) { return $false }
    $visited = New-Object 'System.Collections.Generic.HashSet[int]'
    $currPid = $ProcessId
    for ($depth = 0; $depth -lt 24; $depth++) {
        if (-not $visited.Add($currPid)) { return $false }
        if (-not $ByPid.ContainsKey($currPid)) { return $false }
        $proc = $ByPid[$currPid]
        $parentPid = [int]$proc.ParentProcessId
        if ($parentPid -le 0 -or $parentPid -eq $currPid) { return $false }
        if ($TargetPids.Contains($parentPid)) { return $true }
        $currPid = $parentPid
    }
    return $false
}

function Resolve-PerfProcessTree {
    <#
    .SYNOPSIS
        Classifies OS processes into Client, WebView2, Guard, Core, and Probe buckets for a target VPN client.
        Strictly excludes unrelated WebView2 instances (e.g. SearchHost) and unrelated proxy cores.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Processes,
        [Parameter(Mandatory)][pscustomobject]$TargetProfile,
        [int]$ClientPid = 0,
        [string]$InstallRoot = ''
    )

    $byPid = @{}
    foreach ($p in $Processes) {
        if ($null -eq $p) { continue }
        $procId = [int]$p.ProcessId
        if ($procId -le 0) { continue }
        $byPid[$procId] = $p
    }

    $clientSet = New-Object 'System.Collections.Generic.HashSet[int]'
    $guardSet = New-Object 'System.Collections.Generic.HashSet[int]'
    $classified = New-Object 'System.Collections.Generic.List[object]'
    $assigned = New-Object 'System.Collections.Generic.HashSet[int]'

    # Pass 1: Identify Client processes
    foreach ($p in $Processes) {
        if ($null -eq $p) { continue }
        $procId = [int]$p.ProcessId
        if ($ClientPid -gt 0 -and $procId -ne $ClientPid) { continue }
        if ($TargetProfile.ClientNames -contains $p.Name) {
            if ($ClientPid -eq 0 -and -not (Test-PerfPathMatchesRoot -Path $p.ExecutablePath -InstallRoot $InstallRoot)) {
                continue
            }
            [void]$clientSet.Add($procId)
            [void]$assigned.Add($procId)
            $classified.Add([pscustomobject]@{
                Bucket          = 'Client'
                Role            = 'client'
                ProcessId       = $procId
                ParentProcessId = [int]$p.ParentProcessId
                Name            = [string]$p.Name
                ExecutablePath  = [string]$p.ExecutablePath
                CommandLine     = [string]$p.CommandLine
                SessionId       = if ($null -ne $p.PSObject.Properties['SessionId']) { [int]$p.SessionId } else { -1 }
            })
        }
    }

    # Pass 2: Identify Guard / privileged service helper processes
    foreach ($p in $Processes) {
        if ($null -eq $p) { continue }
        $procId = [int]$p.ProcessId
        if ($assigned.Contains($procId)) { continue }
        if ($TargetProfile.GuardNames.Count -gt 0 -and ($TargetProfile.GuardNames -contains $p.Name)) {
            if (-not (Test-PerfPathMatchesRoot -Path $p.ExecutablePath -InstallRoot $InstallRoot)) {
                continue
            }
            [void]$guardSet.Add($procId)
            [void]$assigned.Add($procId)
            $classified.Add([pscustomobject]@{
                Bucket          = 'Guard'
                Role            = 'service'
                ProcessId       = $procId
                ParentProcessId = [int]$p.ParentProcessId
                Name            = [string]$p.Name
                ExecutablePath  = [string]$p.ExecutablePath
                CommandLine     = [string]$p.CommandLine
                SessionId       = if ($null -ne $p.PSObject.Properties['SessionId']) { [int]$p.SessionId } else { -1 }
            })
        }
    }

    # Pass 3: Identify WebView2 processes owned exclusively by Client
    foreach ($p in $Processes) {
        if ($null -eq $p) { continue }
        $procId = [int]$p.ProcessId
        if ($assigned.Contains($procId)) { continue }
        if ($p.Name -ine 'msedgewebview2.exe') { continue }

        $cmd = [string]$p.CommandLine
        $isDescendant = Test-PerfAncestorInSet -ProcessId $procId -ByPid $byPid -TargetPids $clientSet

        $matchesMarker = $false
        if (-not $isDescendant -and $ClientPid -eq 0 -and -not [string]::IsNullOrWhiteSpace($cmd)) {
            foreach ($exeMarker in $TargetProfile.WebViewExeMarkers) {
                if ($cmd -match ('--webview-exe-name=' + [regex]::Escape($exeMarker) + '(\s|$|")')) {
                    $matchesMarker = $true
                    break
                }
            }
            if (-not $matchesMarker) {
                foreach ($dirMarker in $TargetProfile.WebViewDirMarkers) {
                    if ($cmd.IndexOf($dirMarker, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                        $matchesMarker = $true
                        break
                    }
                }
            }
        }

        if ($isDescendant -or $matchesMarker) {
            [void]$assigned.Add($procId)
            $classified.Add([pscustomobject]@{
                Bucket          = 'WebView2'
                Role            = Get-PerfWebViewRole -CommandLine $cmd
                ProcessId       = $procId
                ParentProcessId = [int]$p.ParentProcessId
                Name            = [string]$p.Name
                ExecutablePath  = [string]$p.ExecutablePath
                CommandLine     = $cmd
                SessionId       = if ($null -ne $p.PSObject.Properties['SessionId']) { [int]$p.SessionId } else { -1 }
            })
        }
    }

    # Pass 4: Identify Core and temporary Probe processes
    $ownerSet = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($id in $clientSet) { [void]$ownerSet.Add($id) }
    foreach ($id in $guardSet) { [void]$ownerSet.Add($id) }

    $coreCandidates = New-Object 'System.Collections.Generic.List[object]'
    foreach ($p in $Processes) {
        if ($null -eq $p) { continue }
        $procId = [int]$p.ProcessId
        if ($assigned.Contains($procId)) { continue }
        if (-not ($TargetProfile.CoreNames -contains $p.Name)) { continue }

        $cmd = [string]$p.CommandLine
        $exe = [string]$p.ExecutablePath
        $ownedByGuard = Test-PerfAncestorInSet -ProcessId $procId -ByPid $byPid -TargetPids $guardSet
        $ownedByClient = Test-PerfAncestorInSet -ProcessId $procId -ByPid $byPid -TargetPids $clientSet
        $ownedByTree = $ownedByGuard -or $ownedByClient

        if (-not $ownedByTree) {
            # When client PID is scoped explicitly, only include processes in its tree (or Guard tree).
            if ($ClientPid -gt 0) { continue }
            # Otherwise allow matching by install root or explicit target folder in command line / executable path.
            $pathMatches = $false
            if (-not [string]::IsNullOrWhiteSpace($InstallRoot)) {
                $pathMatches = Test-PerfPathMatchesRoot -Path $exe -InstallRoot $InstallRoot
            }
            elseif ($TargetProfile.Name -eq 'CarbonVPN') {
                $pathMatches = ($exe -match '\\CarbonVPN\\') -or ($cmd -match '\\CarbonVPN\\')
            }
            elseif ($TargetProfile.Name -eq 'ClashVergeRev') {
                $pathMatches = ($exe -match 'Clash Verge|clash-verge') -or ($cmd -match 'clash-verge')
            }
            elseif ($TargetProfile.Name -eq 'v2rayN') {
                $pathMatches = ($exe -match 'v2rayN') -or ($cmd -match 'v2rayN')
            }
            if (-not $pathMatches) { continue }
        }

        $isProbeByCmd = $false
        foreach ($pattern in $TargetProfile.ProbeCmdPatterns) {
            if (-not [string]::IsNullOrWhiteSpace($cmd) -and ($cmd -match $pattern)) {
                $isProbeByCmd = $true
                break
            }
        }

        $coreCandidates.Add([pscustomobject]@{
            Process       = $p
            OwnedByGuard  = $ownedByGuard
            OwnedByClient = $ownedByClient
            IsProbeByCmd  = $isProbeByCmd
        })
    }

    $hasGuardCore = $false
    foreach ($c in $coreCandidates) {
        if ($c.OwnedByGuard -and -not $c.IsProbeByCmd) {
            $hasGuardCore = $true
            break
        }
    }

    $mainCoreAssigned = $false
    foreach ($c in ($coreCandidates | Sort-Object @{ Expression = { $_.IsProbeByCmd }; Ascending = $true }, @{ Expression = { -not $_.OwnedByGuard }; Ascending = $true }, @{ Expression = { [int]$_.Process.ProcessId }; Ascending = $true })) {
        $p = $c.Process
        $procId = [int]$p.ProcessId
        $bucket = 'Core'
        $role = 'core'

        if ($c.IsProbeByCmd) {
            $bucket = 'Probe'
            $role = if ($p.CommandLine -match '(^|\s)-t(\s|$)') { 'config-validate' } else { 'server-probe' }
        }
        elseif ($hasGuardCore -and -not $c.OwnedByGuard) {
            # If Guard already owns the active main core, any client-spawned mihomo is a secondary probe process.
            $bucket = 'Probe'
            $role = 'secondary-probe'
        }
        elseif ($mainCoreAssigned) {
            $bucket = 'Probe'
            $role = 'secondary-probe'
        }
        else {
            $mainCoreAssigned = $true
            $role = if ($c.OwnedByGuard) { 'core-service' } else { 'core-direct' }
        }

        [void]$assigned.Add($procId)
        $classified.Add([pscustomobject]@{
            Bucket          = $bucket
            Role            = $role
            ProcessId       = $procId
            ParentProcessId = [int]$p.ParentProcessId
            Name            = [string]$p.Name
            ExecutablePath  = [string]$p.ExecutablePath
            CommandLine     = [string]$p.CommandLine
            SessionId       = if ($null -ne $p.PSObject.Properties['SessionId']) { [int]$p.SessionId } else { -1 }
        })
    }

    return $classified.ToArray()
}

function Resolve-PerfConnectionMode {
    param(
        [ValidateSet('auto', 'tun', 'tun-guard', 'system-proxy')]
        [string]$RequestedMode = 'auto',
        [bool]$TunAdapterUp = $false,
        [bool]$GuardServiceRunning = $false,
        [bool]$WfpGuardEnabled = $false,
        [bool]$SystemProxyEnabled = $false,
        [AllowNull()][string]$SystemProxyServer = ''
    )

    if ($RequestedMode -ne 'auto') {
        return $RequestedMode
    }
    if ($TunAdapterUp) {
        if ($GuardServiceRunning -and $WfpGuardEnabled) {
            return 'tun-guard'
        }
        return 'tun'
    }
    if ($SystemProxyEnabled -and ($SystemProxyServer -match '127\.0\.0\.1|localhost')) {
        return 'system-proxy'
    }
    return 'disconnected'
}

function Get-PerfLiveModeInfo {
    param([Parameter(Mandatory)][pscustomobject]$TargetProfile)

    $tunUp = $false
    $tunName = ''
    try {
        $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
        foreach ($pattern in $TargetProfile.TunAdapterPatterns) {
            $hit = $adapters | Where-Object { $_.Name -like "*$pattern*" -or $_.InterfaceDescription -like "*$pattern*" } | Select-Object -First 1
            if ($null -ne $hit) {
                $tunUp = $true
                $tunName = [string]$hit.Name
                break
            }
        }
    }
    catch {
        $tunUp = $false
    }

    $guardRunning = $false
    $guardPid = 0
    $wfpEnabled = $false
    if (-not [string]::IsNullOrWhiteSpace($TargetProfile.GuardServiceName)) {
        try {
            $svc = Get-CimInstance -ClassName Win32_Service -Filter ("Name='" + $TargetProfile.GuardServiceName + "'") -ErrorAction SilentlyContinue
            if ($null -ne $svc -and $svc.State -eq 'Running') {
                $guardRunning = $true
                $guardPid = [int]$svc.ProcessId
            }
        }
        catch {
            $guardRunning = $false
        }

        if ($TargetProfile.Name -eq 'CarbonVPN') {
            try {
                $reg = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CarbonVPNGuard\Parameters' -Name 'WfpGuardEnabled' -ErrorAction SilentlyContinue
                if ($null -ne $reg -and [int]$reg.WfpGuardEnabled -eq 1) {
                    $wfpEnabled = $true
                }
            }
            catch {
                $wfpEnabled = $false
            }
        }
    }

    $proxyEnabled = $false
    $proxyServer = ''
    try {
        $inet = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -Name 'ProxyEnable', 'ProxyServer' -ErrorAction SilentlyContinue
        if ($null -ne $inet) {
            $proxyEnabled = ([int]$inet.ProxyEnable -eq 1)
            $proxyServer = [string]$inet.ProxyServer
        }
    }
    catch {
        $proxyEnabled = $false
    }

    $detected = Resolve-PerfConnectionMode -RequestedMode 'auto' -TunAdapterUp $tunUp -GuardServiceRunning $guardRunning -WfpGuardEnabled $wfpEnabled -SystemProxyEnabled $proxyEnabled -SystemProxyServer $proxyServer

    return [pscustomobject]@{
        DetectedMode        = $detected
        TunAdapterUp        = $tunUp
        TunAdapterName      = $tunName
        GuardServiceRunning = $guardRunning
        GuardServicePid     = $guardPid
        WfpGuardEnabled     = $wfpEnabled
        SystemProxyEnabled  = $proxyEnabled
        SystemProxyServer   = $proxyServer
    }
}

function Read-PerfProcessCountersRaw {
    <#
    .SYNOPSIS
        Reads Windows Process performance counters via .NET PerformanceCounterCategory (fast ~12ms, invariant English names),
        with automatic fallback to Win32_PerfRawData_PerfProc_Process.
    #>
    param([switch]$UseWmiFallback)

    $result = @{}
    $timestamp100ns = [DateTime]::UtcNow.Ticks
    $source = 'PerformanceCounterCategory'

    if (-not $UseWmiFallback) {
        try {
            $cat = New-Object System.Diagnostics.PerformanceCounterCategory('Process')
            $data = $cat.ReadCategory()
            $idMap = $data['id process']
            $wsPrivMap = $data['working set - private']
            $privBytesMap = $data['private bytes']
            $wsMap = $data['working set']
            $cpuMap = $data['% processor time']
            $threadsMap = $data['thread count']
            $handlesMap = $data['handle count']

            foreach ($instance in $idMap.Keys) {
                if ($instance -eq '_total' -or $instance -eq 'idle') { continue }
                $procId = [int]$idMap[$instance].RawValue
                if ($procId -le 0) { continue }
                $cpuEntry = $cpuMap[$instance]
                $sampleTs = if ($null -ne $cpuEntry -and $cpuEntry.Sample.TimeStamp100nSec -gt 0) {
                    [int64]$cpuEntry.Sample.TimeStamp100nSec
                } else {
                    $timestamp100ns
                }
                $result[$procId] = [pscustomobject]@{
                    ProcessId            = $procId
                    InstanceName         = [string]$instance
                    WorkingSetPrivate    = [int64]$wsPrivMap[$instance].RawValue
                    PrivateBytes         = [int64]$privBytesMap[$instance].RawValue
                    WorkingSet           = [int64]$wsMap[$instance].RawValue
                    CpuTicks100ns        = [int64]$cpuEntry.RawValue
                    ThreadCount          = [int]$threadsMap[$instance].RawValue
                    HandleCount          = [int]$handlesMap[$instance].RawValue
                    Timestamp100ns       = $sampleTs
                }
            }
            return [pscustomobject]@{
                Source         = $source
                TimestampUtc   = [DateTimeOffset]::UtcNow
                Timestamp100ns = $timestamp100ns
                ByPid          = $result
            }
        }
        catch {
            $source = 'Win32_PerfRawData_PerfProc_Process'
        }
    }
    else {
        $source = 'Win32_PerfRawData_PerfProc_Process'
    }

    $rows = Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Process -Property IDProcess, Name, WorkingSetPrivate, PrivateBytes, WorkingSet, PercentProcessorTime, ThreadCount, HandleCount, Timestamp_Sys100NS
    foreach ($row in $rows) {
        $procId = [int]$row.IDProcess
        if ($procId -le 0) { continue }
        $result[$procId] = [pscustomobject]@{
            ProcessId         = $procId
            InstanceName      = [string]$row.Name
            WorkingSetPrivate = [int64]$row.WorkingSetPrivate
            PrivateBytes      = [int64]$row.PrivateBytes
            WorkingSet        = [int64]$row.WorkingSet
            CpuTicks100ns     = [int64]$row.PercentProcessorTime
            ThreadCount       = [int]$row.ThreadCount
            HandleCount       = [int]$row.HandleCount
            Timestamp100ns    = [int64]$row.Timestamp_Sys100NS
        }
    }

    return [pscustomobject]@{
        Source         = $source
        TimestampUtc   = [DateTimeOffset]::UtcNow
        Timestamp100ns = $timestamp100ns
        ByPid          = $result
    }
}

function Read-PerfThreadContextSwitches {
    <#
    .SYNOPSIS
        Reads raw per-thread Context Switches counter for the specified PIDs using Windows Performance Counters.
        Returns a hashtable keyed by "PID:TID" -> [int64] raw cumulative context switch count.
    #>
    param(
        [Parameter(Mandatory)][int[]]$ProcessIds,
        [switch]$UseWmiFallback
    )

    $pidSet = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($procId in $ProcessIds) {
        if ($procId -gt 0) { [void]$pidSet.Add($procId) }
    }

    $byThreadKey = @{}
    $ts100ns = [DateTime]::UtcNow.Ticks
    if ($pidSet.Count -eq 0) {
        return [pscustomobject]@{ Timestamp100ns = $ts100ns; ByThreadKey = $byThreadKey }
    }

    if (-not $UseWmiFallback) {
        try {
            $cat = New-Object System.Diagnostics.PerformanceCounterCategory('Thread')
            $data = $cat.ReadCategory()
            $pidMap = $data['id process']
            $tidMap = $data['id thread']
            $csMap = $data['context switches/sec']
            foreach ($instance in $pidMap.Keys) {
                $procId = [int]$pidMap[$instance].RawValue
                if (-not $pidSet.Contains($procId)) { continue }
                $tid = [int]$tidMap[$instance].RawValue
                $cs = [int64]$csMap[$instance].RawValue
                $byThreadKey["${procId}:${tid}"] = $cs
            }
            return [pscustomobject]@{ Timestamp100ns = $ts100ns; ByThreadKey = $byThreadKey }
        }
        catch {
            # Fall through to WMI
        }
    }

    $filter = ($pidSet | ForEach-Object { "IDProcess=$_" }) -join ' OR '
    $rows = Get-CimInstance -ClassName Win32_PerfRawData_PerfProc_Thread -Filter $filter -Property IDProcess, IDThread, ContextSwitchesPersec -ErrorAction SilentlyContinue
    foreach ($row in $rows) {
        $procId = [int]$row.IDProcess
        $tid = [int]$row.IDThread
        $byThreadKey["${procId}:${tid}"] = [int64]$row.ContextSwitchesPersec
    }
    return [pscustomobject]@{ Timestamp100ns = $ts100ns; ByThreadKey = $byThreadKey }
}

function Get-PerfWakeupRates {
    <#
    .SYNOPSIS
        Computes wakeups/context-switches per second per PID between two Read-PerfThreadContextSwitches snapshots.
        Matches by (PID, TID) so exiting threads never cause negative deltas.
    #>
    param(
        [Parameter(Mandatory)][hashtable]$PreviousThreads,
        [Parameter(Mandatory)][hashtable]$CurrentThreads,
        [Parameter(Mandatory)][double]$DeltaWallSeconds
    )

    $ratesByPid = @{}
    if ($DeltaWallSeconds -le 0.0) { return $ratesByPid }

    $deltaByPid = @{}
    foreach ($key in $CurrentThreads.Keys) {
        $parts = $key.Split(':')
        if ($parts.Length -ne 2) { continue }
        $procId = [int]$parts[0]
        $currVal = [int64]$CurrentThreads[$key]
        $delta = if ($PreviousThreads.ContainsKey($key)) {
            $d = $currVal - [int64]$PreviousThreads[$key]
            if ($d -gt 0) { $d } else { 0 }
        }
        else {
            # Newly spawned thread during interval
            if ($currVal -gt 0) { $currVal } else { 0 }
        }
        if (-not $deltaByPid.ContainsKey($procId)) { $deltaByPid[$procId] = [int64]0 }
        $deltaByPid[$procId] += $delta
    }

    foreach ($procId in $deltaByPid.Keys) {
        $ratesByPid[$procId] = [double]$deltaByPid[$procId] / $DeltaWallSeconds
    }
    return $ratesByPid
}

function Get-PerfSampleDelta {
    <#
    .SYNOPSIS
        Pure calculation engine converting classified processes + previous/current raw counters into
        per-bucket sample rows (Client, WebView2, Guard, Core, Probe, TotalControlPlane, TotalAll).
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$ClassifiedProcesses,
        [Parameter(Mandatory)][hashtable]$CurrentCountersByPid,
        [AllowNull()][hashtable]$PreviousCountersByPid,
        [Parameter(Mandatory)][double]$DeltaWallSeconds,
        [AllowNull()][hashtable]$WakeupRatesByPid,
        [int]$RunIndex = 1,
        [int]$SampleIndex = 1,
        [string]$TimestampUtc = ''
    )

    $bucketData = @{}
    foreach ($bucket in $script:ComponentOrder) {
        $bucketData[$bucket] = [pscustomobject]@{
            ProcessCount       = 0
            Pids               = New-Object 'System.Collections.Generic.List[int]'
            PrivateWsBytes     = [int64]0
            PrivateBytes       = [int64]0
            WorkingSetBytes    = [int64]0
            CpuTotalTicks100ns = [int64]0
            CpuDeltaTicks100ns = [int64]0
            Threads            = 0
            Handles            = 0
            HasWakeupData      = $false
            WakeupsPerSec      = 0.0
        }
    }

    foreach ($proc in $ClassifiedProcesses) {
        $bucket = [string]$proc.Bucket
        if (-not $bucketData.ContainsKey($bucket)) { continue }
        $procId = [int]$proc.ProcessId
        if (-not $CurrentCountersByPid.ContainsKey($procId)) { continue }

        $curr = $CurrentCountersByPid[$procId]
        $acc = $bucketData[$bucket]
        $acc.ProcessCount++
        $acc.Pids.Add($procId)
        $acc.PrivateWsBytes += [int64]$curr.WorkingSetPrivate
        $acc.PrivateBytes += [int64]$curr.PrivateBytes
        $acc.WorkingSetBytes += [int64]$curr.WorkingSet
        $acc.CpuTotalTicks100ns += [int64]$curr.CpuTicks100ns
        $acc.Threads += [int]$curr.ThreadCount
        $acc.Handles += [int]$curr.HandleCount

        if ($DeltaWallSeconds -gt 0.0 -and $null -ne $PreviousCountersByPid) {
            if ($PreviousCountersByPid.ContainsKey($procId)) {
                $deltaTicks = [int64]$curr.CpuTicks100ns - [int64]$PreviousCountersByPid[$procId].CpuTicks100ns
                if ($deltaTicks -gt 0) { $acc.CpuDeltaTicks100ns += $deltaTicks }
            }
            else {
                # Newly spawned process (e.g. temporary server probe mihomo.exe)
                if ([int64]$curr.CpuTicks100ns -gt 0) {
                    $acc.CpuDeltaTicks100ns += [int64]$curr.CpuTicks100ns
                }
            }
        }

        if ($null -ne $WakeupRatesByPid -and $WakeupRatesByPid.ContainsKey($procId)) {
            $acc.HasWakeupData = $true
            $acc.WakeupsPerSec += [double]$WakeupRatesByPid[$procId]
        }
    }

    $hasDelta = ($DeltaWallSeconds -gt 0.0 -and $null -ne $PreviousCountersByPid)

    $makeRow = {
        param([string]$BucketName, [object]$Acc)
        $cpuMsPerSec = if ($hasDelta) {
            ([double]$Acc.CpuDeltaTicks100ns / 10000.0) / $DeltaWallSeconds
        } else {
            $null
        }
        $wakeups = if ($Acc.HasWakeupData) { $Acc.WakeupsPerSec } else { $null }
        [pscustomobject]@{
            Run                  = $RunIndex
            Sample               = $SampleIndex
            TimestampUtc         = $TimestampUtc
            DeltaWallSec         = if ($hasDelta) { [math]::Round($DeltaWallSeconds, 4) } else { $null }
            Component            = $BucketName
            ProcessCount         = [int]$Acc.ProcessCount
            Pids                 = ($Acc.Pids -join ';')
            PrivateWorkingSetMiB = [double]$Acc.PrivateWsBytes / 1048576.0
            PrivateBytesMiB      = [double]$Acc.PrivateBytes / 1048576.0
            WorkingSetMiB        = [double]$Acc.WorkingSetBytes / 1048576.0
            CpuTotalSec          = [double]$Acc.CpuTotalTicks100ns / 10000000.0
            CpuMsPerSec          = $cpuMsPerSec
            Threads              = [int]$Acc.Threads
            Handles              = [int]$Acc.Handles
            WakeupsPerSec        = $wakeups
        }
    }

    $rows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($bucket in $script:ComponentOrder) {
        $rows.Add((& $makeRow $bucket $bucketData[$bucket]))
    }

    # Aggregate TotalControlPlane (Client + WebView2 + Guard) and TotalAll (all 5)
    foreach ($aggSpec in @(
        @{ Name = 'TotalControlPlane'; Sources = @('Client', 'WebView2', 'Guard') },
        @{ Name = 'TotalAll';          Sources = @('Client', 'WebView2', 'Guard', 'Core', 'Probe') }
    )) {
        $sum = [pscustomobject]@{
            ProcessCount       = 0
            Pids               = New-Object 'System.Collections.Generic.List[int]'
            PrivateWsBytes     = [int64]0
            PrivateBytes       = [int64]0
            WorkingSetBytes    = [int64]0
            CpuTotalTicks100ns = [int64]0
            CpuDeltaTicks100ns = [int64]0
            Threads            = 0
            Handles            = 0
            HasWakeupData      = $false
            WakeupsPerSec      = 0.0
        }
        foreach ($srcName in $aggSpec.Sources) {
            $s = $bucketData[$srcName]
            $sum.ProcessCount += $s.ProcessCount
            foreach ($procId in $s.Pids) { $sum.Pids.Add($procId) }
            $sum.PrivateWsBytes += $s.PrivateWsBytes
            $sum.PrivateBytes += $s.PrivateBytes
            $sum.WorkingSetBytes += $s.WorkingSetBytes
            $sum.CpuTotalTicks100ns += $s.CpuTotalTicks100ns
            $sum.CpuDeltaTicks100ns += $s.CpuDeltaTicks100ns
            $sum.Threads += $s.Threads
            $sum.Handles += $s.Handles
            if ($s.HasWakeupData) {
                $sum.HasWakeupData = $true
                $sum.WakeupsPerSec += $s.WakeupsPerSec
            }
        }
        $rows.Add((& $makeRow $aggSpec.Name $sum))
    }

    return $rows.ToArray()
}

function Get-PerfPercentile {
    <#
    .SYNOPSIS
        Computes linear-interpolated percentile (R-7 / Excel PERCENTILE.INC) for numeric array.
    #>
    param(
        [AllowEmptyCollection()][double[]]$Values,
        [Parameter(Mandatory)][ValidateRange(0.0, 100.0)][double]$Percentile
    )

    if ($null -eq $Values -or $Values.Length -eq 0) { return $null }
    $sorted = @($Values | Sort-Object)
    $n = $sorted.Length
    if ($n -eq 1) { return [double]$sorted[0] }

    $rank = ($Percentile / 100.0) * ($n - 1)
    $low = [int][math]::Floor($rank)
    $high = [int][math]::Ceiling($rank)
    if ($low -eq $high) { return [double]$sorted[$low] }
    $frac = $rank - $low
    return [double]$sorted[$low] + $frac * ([double]$sorted[$high] - [double]$sorted[$low])
}

function Get-PerfMetricSummary {
    param([AllowEmptyCollection()][object[]]$Values)

    $nums = New-Object 'System.Collections.Generic.List[double]'
    foreach ($v in $Values) {
        if ($null -eq $v) { continue }
        $d = [double]$v
        if (-not [double]::IsNaN($d) -and -not [double]::IsInfinity($d)) {
            $nums.Add($d)
        }
    }

    if ($nums.Count -eq 0) {
        return [pscustomobject]@{
            Count = 0; Min = $null; P50 = $null; P95 = $null; Mean = $null; Max = $null
        }
    }

    $arr = $nums.ToArray()
    $sum = 0.0
    $min = $arr[0]
    $max = $arr[0]
    foreach ($x in $arr) {
        $sum += $x
        if ($x -lt $min) { $min = $x }
        if ($x -gt $max) { $max = $x }
    }

    return [pscustomobject]@{
        Count = $arr.Length
        Min   = $min
        P50   = Get-PerfPercentile -Values $arr -Percentile 50
        P95   = Get-PerfPercentile -Values $arr -Percentile 95
        Mean  = $sum / $arr.Length
        Max   = $max
    }
}

function Get-PerfSummary {
    <#
    .SYNOPSIS
        Aggregates sample rows across one or more runs into per-component median (p50), p95, mean, min, max.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Samples,
        [AllowNull()][hashtable]$RunBoundaryWakeupsByComponent
    )

    $summaries = New-Object 'System.Collections.Generic.List[object]'
    foreach ($component in $script:AllBucketsOrder) {
        $rows = @($Samples | Where-Object { $_.Component -eq $component })
        $procStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.ProcessCount })
        $pwsStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.PrivateWorkingSetMiB })
        $pbStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.PrivateBytesMiB })
        $wsStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.WorkingSetMiB })
        $cpuStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.CpuMsPerSec })
        $thrStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.Threads })
        $hdlStats = Get-PerfMetricSummary -Values @($rows | ForEach-Object { $_.Handles })

        $sampleWakeups = @($rows | Where-Object { $null -ne $_.WakeupsPerSec } | ForEach-Object { $_.WakeupsPerSec })
        if ($sampleWakeups.Count -eq 0 -and $null -ne $RunBoundaryWakeupsByComponent -and $RunBoundaryWakeupsByComponent.ContainsKey($component)) {
            $sampleWakeups = @($RunBoundaryWakeupsByComponent[$component])
        }
        $wakeStats = Get-PerfMetricSummary -Values $sampleWakeups

        $budget = $script:RoadmapBudgets[$component]
        $budgetStatus = 'N/A'
        if ($null -ne $budget -and $null -ne $budget.MaxMiB -and $null -ne $pwsStats.P50) {
            if ($pwsStats.P50 -le $budget.MaxMiB) {
                $budgetStatus = 'Within target'
            }
            else {
                $over = $pwsStats.P50 - $budget.MaxMiB
                $budgetStatus = '+' + (Format-PerfNumber $over 1) + ' MiB over target'
            }
        }

        $summaries.Add([pscustomobject]@{
            Component             = $component
            SampleCount           = $rows.Count
            ProcessCountP50       = $procStats.P50
            ProcessCountMax       = $procStats.Max
            PrivateWsMiBP50       = $pwsStats.P50
            PrivateWsMiBP95       = $pwsStats.P95
            PrivateWsMiBMean      = $pwsStats.Mean
            PrivateWsMiBMax       = $pwsStats.Max
            PrivateBytesMiBP50    = $pbStats.P50
            PrivateBytesMiBP95    = $pbStats.P95
            WorkingSetMiBP50      = $wsStats.P50
            CpuMsPerSecP50        = $cpuStats.P50
            CpuMsPerSecP95        = $cpuStats.P95
            CpuMsPerSecMean       = $cpuStats.Mean
            CpuMsPerSecMax        = $cpuStats.Max
            ThreadsP50            = $thrStats.P50
            ThreadsMax            = $thrStats.Max
            HandlesP50            = $hdlStats.P50
            HandlesMax            = $hdlStats.Max
            WakeupsPerSecP50      = $wakeStats.P50
            WakeupsPerSecP95      = $wakeStats.P95
            WakeupsSampleCount    = $wakeStats.Count
            BudgetTarget          = if ($null -ne $budget) { $budget.TargetLabel } else { '' }
            BudgetAuditMiB        = if ($null -ne $budget) { $budget.AuditMiB } else { $null }
            BudgetStatus          = $budgetStatus
        })
    }

    return $summaries.ToArray()
}

function New-PerfSyntheticCatalog {
    <#
    .SYNOPSIS
        Generates a deterministic Clash YAML subscription catalog (50 or 500 servers) with strictly non-routable
        RFC 5737 TEST-NET addresses and RFC 2606 .example domains. Zero secrets or live endpoints.
        Compatible with CarbonVPN, Clash Verge Rev, and v2rayN (mihomo core).
    #>
    param(
        [Parameter(Mandatory)][ValidateRange(1, 5000)][int]$ServerCount,
        [string]$OutputPath = '',
        [int]$Seed = 202601
    )

    $countries = @(
        @{ Code = 'DE'; Name = 'Germany';     Subnet = '198.51.100' },
        @{ Code = 'NL'; Name = 'Netherlands'; Subnet = '203.0.113'  },
        @{ Code = 'FI'; Name = 'Finland';     Subnet = '192.0.2'    },
        @{ Code = 'SE'; Name = 'Sweden';      Subnet = '198.51.100' },
        @{ Code = 'GB'; Name = 'UK';          Subnet = '203.0.113'  },
        @{ Code = 'US'; Name = 'USA';         Subnet = '192.0.2'    },
        @{ Code = 'FR'; Name = 'France';      Subnet = '198.51.100' },
        @{ Code = 'PL'; Name = 'Poland';      Subnet = '203.0.113'  },
        @{ Code = 'JP'; Name = 'Japan';       Subnet = '192.0.2'    },
        @{ Code = 'SG'; Name = 'Singapore';   Subnet = '198.51.100' }
    )
    $protocols = @('vless', 'vmess', 'trojan', 'ss', 'hysteria2')

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("# CarbonVPN Stage 01 Synthetic Benchmark Catalog")
    [void]$sb.AppendLine("# Servers: $ServerCount | Seed: $Seed | Non-routable RFC 5737 / RFC 2606 test endpoints only")
    [void]$sb.AppendLine("mixed-port: 7890")
    [void]$sb.AppendLine("allow-lan: false")
    [void]$sb.AppendLine("mode: rule")
    [void]$sb.AppendLine("log-level: warning")
    [void]$sb.AppendLine("proxies:")

    $proxyNames = New-Object 'System.Collections.Generic.List[string]'
    for ($i = 1; $i -le $ServerCount; $i++) {
        $h = ($i * 2654435761 + $Seed) % 2147483647
        $country = $countries[($i - 1) % $countries.Length]
        $proto = $protocols[($i - 1) % $protocols.Length]
        $octet = (($i * 7 + ($h % 31)) % 250) + 1
        $ip = "$($country.Subnet).$octet"
        $port = 10000 + (($i * 13 + ($Seed % 97)) % 50000)
        $idxText = $i.ToString('000', $script:Invariant)
        $name = "$($country.Code)-$($country.Name)-$idxText-$proto"
        $proxyNames.Add($name)

        $uuidPart1 = [uint32](([int64]$i * 1103515245L + [int64]$Seed) % 4294967296L)
        $uuid = ('{0:x8}-{1:x4}-4{2:x3}-8{3:x3}-{4:x12}' -f `
            $uuidPart1, `
            (($i * 17 + $Seed) % 65536), `
            (($i * 31 + $Seed) % 4096), `
            (($i * 47 + $Seed) % 4096), `
            ([int64]$i * 1000003L + $Seed))
        $sni = "node-$idxText.$($country.Code.ToLowerInvariant()).bench.example"

        [void]$sb.AppendLine("  - name: `"$name`"")
        switch ($proto) {
            'vless' {
                [void]$sb.AppendLine("    type: vless")
                [void]$sb.AppendLine("    server: $ip")
                [void]$sb.AppendLine("    port: $port")
                [void]$sb.AppendLine("    uuid: $uuid")
                [void]$sb.AppendLine("    network: tcp")
                [void]$sb.AppendLine("    tls: true")
                [void]$sb.AppendLine("    udp: true")
                [void]$sb.AppendLine("    servername: $sni")
                [void]$sb.AppendLine("    client-fingerprint: chrome")
            }
            'vmess' {
                [void]$sb.AppendLine("    type: vmess")
                [void]$sb.AppendLine("    server: $ip")
                [void]$sb.AppendLine("    port: $port")
                [void]$sb.AppendLine("    uuid: $uuid")
                [void]$sb.AppendLine("    alterId: 0")
                [void]$sb.AppendLine("    cipher: auto")
                [void]$sb.AppendLine("    tls: true")
                [void]$sb.AppendLine("    udp: true")
                [void]$sb.AppendLine("    servername: $sni")
            }
            'trojan' {
                [void]$sb.AppendLine("    type: trojan")
                [void]$sb.AppendLine("    server: $ip")
                [void]$sb.AppendLine("    port: $port")
                [void]$sb.AppendLine("    password: `"bench-pass-$idxText`"")
                [void]$sb.AppendLine("    udp: true")
                [void]$sb.AppendLine("    sni: $sni")
            }
            'ss' {
                [void]$sb.AppendLine("    type: ss")
                [void]$sb.AppendLine("    server: $ip")
                [void]$sb.AppendLine("    port: $port")
                [void]$sb.AppendLine("    cipher: aes-256-gcm")
                [void]$sb.AppendLine("    password: `"bench-ss-$idxText`"")
                [void]$sb.AppendLine("    udp: true")
            }
            'hysteria2' {
                [void]$sb.AppendLine("    type: hysteria2")
                [void]$sb.AppendLine("    server: $ip")
                [void]$sb.AppendLine("    port: $port")
                [void]$sb.AppendLine("    password: `"bench-hy2-$idxText`"")
                [void]$sb.AppendLine("    sni: $sni")
            }
        }
    }

    [void]$sb.AppendLine("proxy-groups:")
    [void]$sb.AppendLine("  - name: PROXY")
    [void]$sb.AppendLine("    type: select")
    [void]$sb.AppendLine("    proxies:")
    [void]$sb.AppendLine("      - AUTO-FASTEST")
    foreach ($pn in $proxyNames) {
        [void]$sb.AppendLine("      - `"$pn`"")
    }
    [void]$sb.AppendLine("  - name: AUTO-FASTEST")
    [void]$sb.AppendLine("    type: url-test")
    [void]$sb.AppendLine("    url: http://www.gstatic.com/generate_204")
    [void]$sb.AppendLine("    interval: 600")
    [void]$sb.AppendLine("    proxies:")
    foreach ($pn in $proxyNames) {
        [void]$sb.AppendLine("      - `"$pn`"")
    }
    [void]$sb.AppendLine("rules:")
    [void]$sb.AppendLine("  - DOMAIN-SUFFIX,local,DIRECT")
    [void]$sb.AppendLine("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
    [void]$sb.AppendLine("  - IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
    [void]$sb.AppendLine("  - MATCH,PROXY")

    $content = $sb.ToString()
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $bytes = $utf8NoBom.GetBytes($content)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hashHex = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }

    if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
        $dir = Split-Path -Parent $OutputPath
        if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
            [void][IO.Directory]::CreateDirectory($dir)
        }
        [IO.File]::WriteAllBytes($OutputPath, $bytes)
    }

    return [pscustomobject]@{
        ServerCount = $ServerCount
        Seed        = $Seed
        Bytes       = $bytes.Length
        Sha256      = $hashHex
        OutputPath  = $OutputPath
        Content     = $content
    }
}

function Get-PerfEtwCommands {
    param([string]$OutDir = 'artifacts\perf\etw')
    $etlPath = Join-Path $OutDir 'carbonvpn-perf.etl'
    return [pscustomobject]@{
        StartCommand   = "wpr.exe -start GeneralProfile -start CPU -start Heap -filemode"
        StopCommand    = "wpr.exe -stop `"$etlPath`""
        CancelCommand  = "wpr.exe -cancel"
        AnalyzeHint    = "Откройте `"$etlPath`" в Windows Performance Analyzer (WPA): CPU Usage (Sampled/Precise) -> Ready Thread / Context Switch для пробуждений, VirtualAlloc / Heap для памяти."
        EtlPath        = $etlPath
    }
}

function Test-PerfIsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

function Initialize-PerfWin32WindowHelper {
    if (-not ('CarbonPerf.Win32Window' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace CarbonPerf {
    public static class Win32Window {
        public const uint WM_CLOSE = 0x0010;

        private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, IntPtr lParam);

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint lpdwProcessId);

        [DllImport("user32.dll")]
        public static extern bool IsWindowVisible(IntPtr hWnd);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern int GetWindowText(IntPtr hWnd, StringBuilder lpString, int nMaxCount);

        [DllImport("user32.dll")]
        public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        public static IntPtr FindVisibleWindowForPid(int targetPid, string titleContains) {
            IntPtr found = IntPtr.Zero;
            EnumWindows((hWnd, lParam) => {
                uint pid;
                GetWindowThreadProcessId(hWnd, out pid);
                if ((int)pid != targetPid) return true;
                if (!IsWindowVisible(hWnd)) return true;
                if (!string.IsNullOrEmpty(titleContains)) {
                    var sb = new StringBuilder(256);
                    GetWindowText(hWnd, sb, sb.Capacity);
                    if (sb.ToString().IndexOf(titleContains, StringComparison.OrdinalIgnoreCase) < 0) return true;
                }
                found = hWnd;
                return false;
            }, IntPtr.Zero);
            return found;
        }
    }
}
"@
    }
}

function Measure-PerfWindowOpenIsolated {
    <#
    .SYNOPSIS
        Safely measures CarbonVPN cold UI window startup + WebView2/React ready latency using --self-test
        in an isolated temp CARBONVPN_DATA_DIR. Never touches live VPN, SingleInstance mutex, TUN, or Guard.
    #>
    param(
        [Parameter(Mandatory)][string]$CarbonVpnExePath,
        [int]$Runs = 3,
        [int]$WarmupRuns = 1,
        [int]$TimeoutSeconds = 45
    )

    if (-not (Test-Path -LiteralPath $CarbonVpnExePath -PathType Leaf)) {
        throw "CarbonVPN.exe not found at '$CarbonVpnExePath'."
    }

    $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ('CarbonVPN-PerfUI-' + [Guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($tempRoot)
    $latencies = New-Object 'System.Collections.Generic.List[double]'

    try {
        $totalIterations = $WarmupRuns + $Runs
        for ($i = 1; $i -le $totalIterations; $i++) {
            $iterDir = Join-Path $tempRoot "run-$i"
            [void][IO.Directory]::CreateDirectory($iterDir)
            $shot = Join-Path $iterDir 'shot.png'
            $rep = Join-Path $iterDir 'report.json'

            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $CarbonVpnExePath
            $psi.Arguments = "--self-test --screenshot `"$shot`" --report `"$rep`""
            $psi.WorkingDirectory = Split-Path -Parent $CarbonVpnExePath
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.EnvironmentVariables['CARBONVPN_DATA_DIR'] = $iterDir

            $sw = [Diagnostics.Stopwatch]::StartNew()
            $proc = [System.Diagnostics.Process]::Start($psi)
            try {
                if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) {
                    try { $proc.Kill() } catch { }
                    throw "Isolated --self-test timed out after ${TimeoutSeconds}s on iteration $i."
                }
                $sw.Stop()
                if ($proc.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $rep -PathType Leaf)) {
                    throw "Isolated --self-test failed (exit $($proc.ExitCode)) on iteration $i."
                }
                $parsed = Get-Content -LiteralPath $rep -Raw | ConvertFrom-Json
                if (-not $parsed.ok -or $parsed.coreRunning -or -not $parsed.uiReadyReceived) {
                    throw "Isolated --self-test report invalid on iteration $i."
                }
                if ($i -gt $WarmupRuns) {
                    $latencies.Add($sw.Elapsed.TotalMilliseconds)
                }
            }
            finally {
                $proc.Dispose()
            }
        }
    }
    finally {
        if (Test-Path -LiteralPath $tempRoot) {
            Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    $stats = Get-PerfMetricSummary -Values @($latencies.ToArray())
    return [pscustomobject]@{
        Mode        = 'isolated-self-test-cold-ui'
        Runs        = $Runs
        WarmupRuns  = $WarmupRuns
        LatenciesMs = @($latencies.ToArray())
        MinMs       = $stats.Min
        P50Ms       = $stats.P50
        P95Ms       = $stats.P95
        MeanMs      = $stats.Mean
        MaxMs       = $stats.Max
    }
}

function Measure-PerfWindowOpenCycles {
    <#
    .SYNOPSIS
        Measures N repeated tray-to-window open/close cycles for an already running client on a dedicated testbed.
        Requires explicit -AllowWindowInteraction switch to prevent accidental interference with live sessions.
    #>
    param(
        [Parameter(Mandatory)][int]$ClientPid,
        [Parameter(Mandatory)][string]$ClientExePath,
        [string]$WindowTitleContains = '',
        [int]$Cycles = 100,
        [int]$OpenTimeoutMs = 10000,
        [int]$HideTimeoutMs = 5000,
        [int]$PauseBetweenCyclesMs = 250,
        [switch]$AllowWindowInteraction
    )

    if (-not $AllowWindowInteraction) {
        throw 'Window open/close cycle measurement requires explicit -AllowWindowInteraction switch (safety guard for live VPN sessions).'
    }
    if ([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Run window-cycle measurements without elevation.'
    }
    if (-not (Test-Path -LiteralPath $ClientExePath -PathType Leaf)) {
        throw "Client executable not found at '$ClientExePath'."
    }

    Initialize-PerfWin32WindowHelper

    $latencies = New-Object 'System.Collections.Generic.List[double]'
    for ($cycle = 1; $cycle -le $Cycles; $cycle++) {
        # Ensure window is hidden first
        $hwnd = [CarbonPerf.Win32Window]::FindVisibleWindowForPid($ClientPid, $WindowTitleContains)
        if ($hwnd -ne [IntPtr]::Zero) {
            [void][CarbonPerf.Win32Window]::PostMessage($hwnd, [CarbonPerf.Win32Window]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
            $hideSw = [Diagnostics.Stopwatch]::StartNew()
            while ($hideSw.ElapsedMilliseconds -lt $HideTimeoutMs) {
                if ([CarbonPerf.Win32Window]::FindVisibleWindowForPid($ClientPid, $WindowTitleContains) -eq [IntPtr]::Zero) { break }
                Start-Sleep -Milliseconds 25
            }
        }

        if ($PauseBetweenCyclesMs -gt 0) {
            Start-Sleep -Milliseconds $PauseBetweenCyclesMs
        }

        # Trigger single-instance activation to reopen the window and time until visible
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $activator = Start-Process -FilePath $ClientExePath -PassThru -WindowStyle Hidden
        $openedHwnd = [IntPtr]::Zero
        while ($sw.ElapsedMilliseconds -lt $OpenTimeoutMs) {
            $openedHwnd = [CarbonPerf.Win32Window]::FindVisibleWindowForPid($ClientPid, $WindowTitleContains)
            if ($openedHwnd -ne [IntPtr]::Zero) { break }
            Start-Sleep -Milliseconds 10
        }
        $sw.Stop()
        if ($null -ne $activator -and -not $activator.HasExited) {
            try { $activator.WaitForExit(2000) | Out-Null } catch { }
        }
        if ($openedHwnd -eq [IntPtr]::Zero) {
            throw "Window did not become visible within ${OpenTimeoutMs}ms on cycle $cycle."
        }
        $latencies.Add($sw.Elapsed.TotalMilliseconds)

        # Hide window back to tray
        [void][CarbonPerf.Win32Window]::PostMessage($openedHwnd, [CarbonPerf.Win32Window]::WM_CLOSE, [IntPtr]::Zero, [IntPtr]::Zero)
        $hideSw2 = [Diagnostics.Stopwatch]::StartNew()
        while ($hideSw2.ElapsedMilliseconds -lt $HideTimeoutMs) {
            if ([CarbonPerf.Win32Window]::FindVisibleWindowForPid($ClientPid, $WindowTitleContains) -eq [IntPtr]::Zero) { break }
            Start-Sleep -Milliseconds 25
        }
    }

    $stats = Get-PerfMetricSummary -Values @($latencies.ToArray())
    return [pscustomobject]@{
        Mode        = 'interactive-tray-open-cycles'
        Cycles      = $Cycles
        LatenciesMs = @($latencies.ToArray())
        MinMs       = $stats.Min
        P50Ms       = $stats.P50
        P95Ms       = $stats.P95
        MeanMs      = $stats.Mean
        MaxMs       = $stats.Max
    }
}

function Get-PerfEnvironmentMetadata {
    param(
        [Parameter(Mandatory)][pscustomobject]$TargetProfile,
        [AllowNull()][object[]]$ClassifiedProcesses
    )

    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | Select-Object -First 1
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue

    $clientVersion = 'unknown'
    $wv2Version = 'not running'
    if ($null -ne $ClassifiedProcesses) {
        $clientProc = $ClassifiedProcesses | Where-Object { $_.Bucket -eq 'Client' -and -not [string]::IsNullOrWhiteSpace($_.ExecutablePath) } | Select-Object -First 1
        if ($null -ne $clientProc -and (Test-Path -LiteralPath $clientProc.ExecutablePath -PathType Leaf)) {
            $vi = (Get-Item -LiteralPath $clientProc.ExecutablePath).VersionInfo
            $clientVersion = if (-not [string]::IsNullOrWhiteSpace($vi.ProductVersion)) { $vi.ProductVersion } else { $vi.FileVersion }
        }
        $wvProc = $ClassifiedProcesses | Where-Object { $_.Bucket -eq 'WebView2' -and -not [string]::IsNullOrWhiteSpace($_.ExecutablePath) } | Select-Object -First 1
        if ($null -ne $wvProc -and (Test-Path -LiteralPath $wvProc.ExecutablePath -PathType Leaf)) {
            $wv2Version = (Get-Item -LiteralPath $wvProc.ExecutablePath).VersionInfo.ProductVersion
        }
    }

    return [pscustomobject]@{
        OsCaption        = if ($null -ne $os) { [string]$os.Caption } else { [Environment]::OSVersion.VersionString }
        OsVersion        = if ($null -ne $os) { "$($os.Version) (Build $($os.BuildNumber))" } else { [Environment]::OSVersion.Version.ToString() }
        CpuName          = if ($null -ne $cpu) { ([string]$cpu.Name).Trim() } else { 'unknown' }
        LogicalCores     = [Environment]::ProcessorCount
        TotalRamGiB      = if ($null -ne $cs) { [math]::Round([double]$cs.TotalPhysicalMemory / 1GB, 1) } else { 0.0 }
        PowerShellVer    = $PSVersionTable.PSVersion.ToString()
        Target           = $TargetProfile.Name
        TargetDisplay    = $TargetProfile.DisplayName
        TargetVersion    = $clientVersion
        WebView2Version  = $wv2Version
    }
}

function Export-PerfCsvReport {
    param(
        [Parameter(Mandatory)][string]$OutDir,
        [Parameter(Mandatory)][pscustomobject]$Metadata,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Samples,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Summaries
    )

    if (-not (Test-Path -LiteralPath $OutDir)) {
        [void][IO.Directory]::CreateDirectory($OutDir)
    }

    $samplesCsvPath = Join-Path $OutDir 'samples.csv'
    $summaryCsvPath = Join-Path $OutDir 'summary.csv'
    $summaryJsonPath = Join-Path $OutDir 'summary.json'

    $sampleExport = foreach ($s in $Samples) {
        [pscustomobject]@{
            Run                  = $s.Run
            Sample               = $s.Sample
            TimestampUtc         = $s.TimestampUtc
            DeltaWallSec         = Format-PerfNumber $s.DeltaWallSec 4
            Component            = $s.Component
            ProcessCount         = $s.ProcessCount
            Pids                 = $s.Pids
            PrivateWorkingSetMiB = Format-PerfNumber $s.PrivateWorkingSetMiB 3
            PrivateBytesMiB      = Format-PerfNumber $s.PrivateBytesMiB 3
            WorkingSetMiB        = Format-PerfNumber $s.WorkingSetMiB 3
            CpuTotalSec          = Format-PerfNumber $s.CpuTotalSec 4
            CpuMsPerSec          = Format-PerfNumber $s.CpuMsPerSec 3
            Threads              = $s.Threads
            Handles              = $s.Handles
            WakeupsPerSec        = Format-PerfNumber $s.WakeupsPerSec 2
        }
    }

    $summaryExport = foreach ($r in $Summaries) {
        [pscustomobject]@{
            TimestampUtc         = $Metadata.TimestampUtc
            Target               = $Metadata.Target
            TargetVersion        = $Metadata.TargetVersion
            Scenario             = $Metadata.Scenario
            Mode                 = $Metadata.Mode
            CatalogSize          = $Metadata.CatalogSize
            Runs                 = $Metadata.Runs
            DurationSeconds      = $Metadata.DurationSeconds
            WarmupSeconds        = $Metadata.WarmupSeconds
            IntervalSeconds      = Format-PerfNumber $Metadata.IntervalSeconds 2
            Component            = $r.Component
            SampleCount          = $r.SampleCount
            ProcessCountP50      = Format-PerfNumber $r.ProcessCountP50 1
            ProcessCountMax      = Format-PerfNumber $r.ProcessCountMax 0
            PrivateWsMiBP50      = Format-PerfNumber $r.PrivateWsMiBP50 2
            PrivateWsMiBP95      = Format-PerfNumber $r.PrivateWsMiBP95 2
            PrivateWsMiBMean     = Format-PerfNumber $r.PrivateWsMiBMean 2
            PrivateWsMiBMax      = Format-PerfNumber $r.PrivateWsMiBMax 2
            PrivateBytesMiBP50   = Format-PerfNumber $r.PrivateBytesMiBP50 2
            PrivateBytesMiBP95   = Format-PerfNumber $r.PrivateBytesMiBP95 2
            WorkingSetMiBP50     = Format-PerfNumber $r.WorkingSetMiBP50 2
            CpuMsPerSecP50       = Format-PerfNumber $r.CpuMsPerSecP50 3
            CpuMsPerSecP95       = Format-PerfNumber $r.CpuMsPerSecP95 3
            CpuMsPerSecMean      = Format-PerfNumber $r.CpuMsPerSecMean 3
            CpuMsPerSecMax       = Format-PerfNumber $r.CpuMsPerSecMax 3
            ThreadsP50           = Format-PerfNumber $r.ThreadsP50 1
            ThreadsMax           = Format-PerfNumber $r.ThreadsMax 0
            HandlesP50           = Format-PerfNumber $r.HandlesP50 1
            HandlesMax           = Format-PerfNumber $r.HandlesMax 0
            WakeupsPerSecP50     = Format-PerfNumber $r.WakeupsPerSecP50 2
            WakeupsPerSecP95     = Format-PerfNumber $r.WakeupsPerSecP95 2
            BudgetTarget         = $r.BudgetTarget
            BudgetStatus         = $r.BudgetStatus
        }
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $sampleCsvLines = @($sampleExport | ConvertTo-Csv -NoTypeInformation)
    [IO.File]::WriteAllLines($samplesCsvPath, $sampleCsvLines, $utf8NoBom)

    $summaryCsvLines = @($summaryExport | ConvertTo-Csv -NoTypeInformation)
    [IO.File]::WriteAllLines($summaryCsvPath, $summaryCsvLines, $utf8NoBom)

    $jsonObj = [pscustomobject]@{
        SchemaVersion = 1
        Metadata      = $Metadata
        Summaries     = @($Summaries)
    }
    $jsonText = $jsonObj | ConvertTo-Json -Depth 8
    [IO.File]::WriteAllText($summaryJsonPath, $jsonText, $utf8NoBom)

    return [pscustomobject]@{
        SamplesCsv  = $samplesCsvPath
        SummaryCsv  = $summaryCsvPath
        SummaryJson = $summaryJsonPath
    }
}

function Export-PerfMarkdownReport {
    param(
        [Parameter(Mandatory)][string]$OutPath,
        [Parameter(Mandatory)][pscustomobject]$Metadata,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Summaries,
        [AllowNull()][pscustomobject]$WindowOpenStats = $null,
        [AllowNull()][object[]]$ProcessSnapshot = $null
    )

    $dir = Split-Path -Parent $OutPath
    if (-not [string]::IsNullOrWhiteSpace($dir) -and -not (Test-Path -LiteralPath $dir)) {
        [void][IO.Directory]::CreateDirectory($dir)
    }

    $fmt = {
        param($val, [int]$dec = 2, [string]$fallback = '—')
        $s = Format-PerfNumber $val $dec
        if ([string]::IsNullOrEmpty($s)) { return $fallback }
        return $s
    }

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("# Отчёт замера производительности: $($Metadata.TargetDisplay) ($($Metadata.Scenario))")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("> **Дата (UTC):** ``$($Metadata.TimestampUtc)``")
    [void]$sb.AppendLine("> **Цель:** ``$($Metadata.TargetDisplay)`` (версия: ``$($Metadata.TargetVersion)``)")
    [void]$sb.AppendLine("> **Сценарий:** ``$($Metadata.Scenario)`` | **Режим:** ``$($Metadata.Mode)`` | **Каталог:** ``$($Metadata.CatalogSizeLabel)``")
    [void]$sb.AppendLine("> **Прогоны:** $($Metadata.Runs) × $($Metadata.DurationSeconds) с (прогрев $($Metadata.WarmupSeconds) с, шаг $(Format-PerfNumber $Metadata.IntervalSeconds 1) с)")
    [void]$sb.AppendLine("")

    [void]$sb.AppendLine("## Окружение")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("| Параметр | Значение |")
    [void]$sb.AppendLine("| --- | --- |")
    [void]$sb.AppendLine("| ОС | $($Metadata.OsCaption) · $($Metadata.OsVersion) |")
    [void]$sb.AppendLine("| CPU / RAM | $($Metadata.CpuName) ($($Metadata.LogicalCores) логич. ядер) · $(Format-PerfNumber $Metadata.TotalRamGiB 1) GiB |")
    [void]$sb.AppendLine("| WebView2 Runtime | ``$($Metadata.WebView2Version)`` |")
    [void]$sb.AppendLine("| PowerShell | ``$($Metadata.PowerShellVer)`` |")
    [void]$sb.AppendLine("| Источник счётчиков | ``$($Metadata.CounterSource)`` |")
    [void]$sb.AppendLine("| Read-only режим | $($Metadata.ReadOnlySafety) |")
    [void]$sb.AppendLine("")

    [void]$sb.AppendLine("## Сводка по компонентам (p50 / p95)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("| Компонент | Proc (p50/max) | Private WS p50 (MiB) | Private WS p95 (MiB) | Private Bytes p50 (MiB) | CPU mean (ms/s) | CPU p50 (ms/s) | CPU p95 (ms/s) | Threads (p50) | Handles (p50) | Wakeups/s (p50) |")
    [void]$sb.AppendLine("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    foreach ($r in $Summaries) {
        $procCell = "$(& $fmt $r.ProcessCountP50 0)/$(& $fmt $r.ProcessCountMax 0)"
        [void]$sb.AppendLine("| **$($r.Component)** | $procCell | $(& $fmt $r.PrivateWsMiBP50 2) | $(& $fmt $r.PrivateWsMiBP95 2) | $(& $fmt $r.PrivateBytesMiBP50 2) | $(& $fmt $r.CpuMsPerSecMean 3) | $(& $fmt $r.CpuMsPerSecP50 3) | $(& $fmt $r.CpuMsPerSecP95 3) | $(& $fmt $r.ThreadsP50 0) | $(& $fmt $r.HandlesP50 0) | $(& $fmt $r.WakeupsPerSecP50 1) |")
    }
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("> ``TotalControlPlane`` = ``Client + WebView2 + Guard`` (сопоставимо с бюджетом в ROADMAP и срезом Аудита №3). ``TotalAll`` = полное дерево процессов, включая ``Core`` и временные ``Probe``.")
    [void]$sb.AppendLine("")

    [void]$sb.AppendLine("## Сопоставление с целевыми бюджетами ROADMAP (глубокий трей)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("| Компонент | Оценка аудита №3 | Текущий p50 (MiB) | Цель ROADMAP | Статус |")
    [void]$sb.AppendLine("| --- | ---: | ---: | --- | --- |")
    foreach ($comp in @('WebView2', 'Client', 'Guard', 'TotalControlPlane', 'Core', 'Probe')) {
        $r = $Summaries | Where-Object { $_.Component -eq $comp } | Select-Object -First 1
        if ($null -eq $r) { continue }
        $auditText = if ($null -ne $r.BudgetAuditMiB) { "$(Format-PerfNumber $r.BudgetAuditMiB 1) MiB" } else { '—' }
        [void]$sb.AppendLine("| ``$comp`` | $auditText | $(& $fmt $r.PrivateWsMiBP50 2) | $($r.BudgetTarget) | $($r.BudgetStatus) |")
    }
    [void]$sb.AppendLine("")

    [void]$sb.AppendLine("## Время открытия окна")
    [void]$sb.AppendLine("")
    if ($null -ne $WindowOpenStats -and $null -ne $WindowOpenStats.P50Ms) {
        [void]$sb.AppendLine("| Режим измерения | Повторы | Min (ms) | p50 (ms) | p95 (ms) | Max (ms) | Цель ROADMAP |")
        [void]$sb.AppendLine("| --- | ---: | ---: | ---: | ---: | ---: | --- |")
        $countVal = if ($null -ne $WindowOpenStats.PSObject.Properties['Cycles']) { $WindowOpenStats.Cycles } else { $WindowOpenStats.Runs }
        [void]$sb.AppendLine("| ``$($WindowOpenStats.Mode)`` | $countVal | $(& $fmt $WindowOpenStats.MinMs 1) | $(& $fmt $WindowOpenStats.P50Ms 1) | $(& $fmt $WindowOpenStats.P95Ms 1) | $(& $fmt $WindowOpenStats.MaxMs 1) | <= 1500 ms (p95) |")
    }
    else {
        [void]$sb.AppendLine("_Не измерялось в данном запуске (read-only режим без вмешательства в окно). Для замера используйте сценарий ``window-cycles`` с ``-AllowWindowInteraction`` на стенде или изолированный ``--self-test``._")
    }
    [void]$sb.AppendLine("")

    if ($null -ne $ProcessSnapshot -and $ProcessSnapshot.Count -gt 0) {
        [void]$sb.AppendLine("## Классифицированное дерево процессов (снимок)")
        [void]$sb.AppendLine("")
        [void]$sb.AppendLine("| Компонент | Роль | PID | PPID | Процесс | Путь |")
        [void]$sb.AppendLine("| --- | --- | ---: | ---: | --- | --- |")
        foreach ($p in ($ProcessSnapshot | Sort-Object Bucket, ProcessId)) {
            $safePath = Protect-PerfPath $p.ExecutablePath
            [void]$sb.AppendLine("| ``$($p.Bucket)`` | ``$($p.Role)`` | $($p.ProcessId) | $($p.ParentProcessId) | ``$($p.Name)`` | ``$safePath`` |")
        }
        [void]$sb.AppendLine("")
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($OutPath, $sb.ToString(), $utf8NoBom)
    return $OutPath
}

function Compare-PerfReports {
    <#
    .SYNOPSIS
        Compares two or more summary.json files (e.g. CarbonVPN vs ClashVergeRev vs v2rayN, or v2.0.0 vs Stage 05)
        and writes comparison.csv and comparison.md.
    #>
    param(
        [Parameter(Mandatory)][string[]]$SummaryJsonPaths,
        [Parameter(Mandatory)][string]$OutDir,
        [string]$Title = 'Сравнение замеров производительности'
    )

    if ($SummaryJsonPaths.Count -lt 2) {
        throw 'Compare-PerfReports requires at least 2 summary.json files.'
    }
    if (-not (Test-Path -LiteralPath $OutDir)) {
        [void][IO.Directory]::CreateDirectory($OutDir)
    }

    $loaded = New-Object 'System.Collections.Generic.List[object]'
    foreach ($path in $SummaryJsonPaths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "Summary JSON not found: '$path'."
        }
        $doc = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
        $label = "$($doc.Metadata.TargetDisplay) [$($doc.Metadata.Mode)/$($doc.Metadata.Scenario)]"
        $loaded.Add([pscustomobject]@{
            Path     = $path
            Label    = $label
            Metadata = $doc.Metadata
            ByComp   = @{}
        })
        $entry = $loaded[$loaded.Count - 1]
        foreach ($s in $doc.Summaries) {
            $entry.ByComp[[string]$s.Component] = $s
        }
    }

    $baseline = $loaded[0]
    $csvRows = New-Object 'System.Collections.Generic.List[object]'
    foreach ($entry in $loaded) {
        foreach ($comp in $script:AllBucketsOrder) {
            $row = $entry.ByComp[$comp]
            $baseRow = $baseline.ByComp[$comp]
            if ($null -eq $row) { continue }
            $deltaPws = if ($null -ne $baseRow -and $null -ne $baseRow.PrivateWsMiBP50 -and $null -ne $row.PrivateWsMiBP50) {
                [double]$row.PrivateWsMiBP50 - [double]$baseRow.PrivateWsMiBP50
            } else { $null }
            $deltaCpu = if ($null -ne $baseRow -and $null -ne $baseRow.CpuMsPerSecP50 -and $null -ne $row.CpuMsPerSecP50) {
                [double]$row.CpuMsPerSecP50 - [double]$baseRow.CpuMsPerSecP50
            } else { $null }
            $csvRows.Add([pscustomobject]@{
                Label               = $entry.Label
                Target              = $entry.Metadata.Target
                TargetVersion       = $entry.Metadata.TargetVersion
                Scenario            = $entry.Metadata.Scenario
                Mode                = $entry.Metadata.Mode
                CatalogSize         = $entry.Metadata.CatalogSize
                Component           = $comp
                PrivateWsMiBP50     = Format-PerfNumber $row.PrivateWsMiBP50 2
                PrivateWsMiBP95     = Format-PerfNumber $row.PrivateWsMiBP95 2
                DeltaPrivateWsMiB   = Format-PerfNumber $deltaPws 2
                CpuMsPerSecP50      = Format-PerfNumber $row.CpuMsPerSecP50 3
                CpuMsPerSecP95      = Format-PerfNumber $row.CpuMsPerSecP95 3
                DeltaCpuMsPerSec    = Format-PerfNumber $deltaCpu 3
                ThreadsP50          = Format-PerfNumber $row.ThreadsP50 1
                HandlesP50          = Format-PerfNumber $row.HandlesP50 1
                WakeupsPerSecP50    = Format-PerfNumber $row.WakeupsPerSecP50 2
            })
        }
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $compCsvPath = Join-Path $OutDir 'comparison.csv'
    $compMdPath = Join-Path $OutDir 'comparison.md'
    [IO.File]::WriteAllLines($compCsvPath, @($csvRows | ConvertTo-Csv -NoTypeInformation), $utf8NoBom)

    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine("# $Title")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("> Базовый прогон для дельт: **$($baseline.Label)**")
    [void]$sb.AppendLine("")

    [void]$sb.AppendLine("## Полное дерево процессов (TotalAll) и Control Plane (TotalControlPlane)")
    [void]$sb.AppendLine("")
    [void]$sb.AppendLine("| Прогон | Режим | Каталог | ControlPlane p50 (MiB) | TotalAll p50 (MiB) | Δ TotalAll (MiB) | TotalAll CPU mean (ms/s) | Threads (p50) | Handles (p50) |")
    [void]$sb.AppendLine("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
    $baseAll = $baseline.ByComp['TotalAll']
    foreach ($entry in $loaded) {
        $cp = $entry.ByComp['TotalControlPlane']
        $all = $entry.ByComp['TotalAll']
        $dAll = if ($null -ne $baseAll -and $null -ne $all -and $null -ne $baseAll.PrivateWsMiBP50 -and $null -ne $all.PrivateWsMiBP50) {
            $d = [double]$all.PrivateWsMiBP50 - [double]$baseAll.PrivateWsMiBP50
            $prefix = if ($d -gt 0) { '+' } else { '' }
            $prefix + (Format-PerfNumber $d 2)
        } else { '—' }
        [void]$sb.AppendLine("| **$($entry.Label)** | ``$($entry.Metadata.Mode)`` | ``$($entry.Metadata.CatalogSizeLabel)`` | $(Format-PerfNumber $cp.PrivateWsMiBP50 2) | $(Format-PerfNumber $all.PrivateWsMiBP50 2) | $dAll | $(Format-PerfNumber $all.CpuMsPerSecMean 3) | $(Format-PerfNumber $all.ThreadsP50 0) | $(Format-PerfNumber $all.HandlesP50 0) |")
    }
    [void]$sb.AppendLine("")

    [void]$sb.AppendLine("## Разбивка по компонентам (Private Working Set p50, MiB)")
    [void]$sb.AppendLine("")
    $header = '| Компонент | ' + (($loaded | ForEach-Object { $_.Label }) -join ' | ') + ' |'
    $sep = '| --- | ' + (($loaded | ForEach-Object { '---:' }) -join ' | ') + ' |'
    [void]$sb.AppendLine($header)
    [void]$sb.AppendLine($sep)
    foreach ($comp in $script:AllBucketsOrder) {
        $vals = foreach ($entry in $loaded) {
            $r = $entry.ByComp[$comp]
            if ($null -ne $r -and $null -ne $r.PrivateWsMiBP50) { Format-PerfNumber $r.PrivateWsMiBP50 2 } else { '—' }
        }
        [void]$sb.AppendLine("| ``$comp`` | " + ($vals -join ' | ') + ' |')
    }
    [void]$sb.AppendLine("")

    [IO.File]::WriteAllText($compMdPath, $sb.ToString(), $utf8NoBom)
    return [pscustomobject]@{
        ComparisonCsv = $compCsvPath
        ComparisonMd  = $compMdPath
    }
}

Export-ModuleMember -Function @(
    'Format-PerfNumber',
    'Protect-PerfPath',
    'Get-PerfTargetProfile',
    'Get-PerfScenarioDefinition',
    'Resolve-PerfProcessTree',
    'Resolve-PerfConnectionMode',
    'Get-PerfLiveModeInfo',
    'Read-PerfProcessCountersRaw',
    'Read-PerfThreadContextSwitches',
    'Get-PerfWakeupRates',
    'Get-PerfSampleDelta',
    'Get-PerfPercentile',
    'Get-PerfMetricSummary',
    'Get-PerfSummary',
    'New-PerfSyntheticCatalog',
    'Get-PerfEtwCommands',
    'Test-PerfIsAdministrator',
    'Measure-PerfWindowOpenIsolated',
    'Measure-PerfWindowOpenCycles',
    'Get-PerfEnvironmentMetadata',
    'Export-PerfCsvReport',
    'Export-PerfMarkdownReport',
    'Compare-PerfReports'
)
