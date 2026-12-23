# Run only from the local console of a disposable Windows guest with a snapshot.
# Never starts TUN, reboots Windows, switches Wi-Fi or disconnects an adapter.
[CmdletBinding()]
param(
    [switch]$DisposableVm,
    [System.Net.IPAddress]$TestAddress,
    [ValidateRange(1,65535)][int]$TestPort = 443,
    [System.Net.IPAddress]$TestAddressV6,
    [System.Net.IPAddress]$TestDnsAddress,
    [string]$SetupPath,
    [string]$ExpectedSetupSha256,
    [string]$UpgradeSetupPath,
    [string]$ExpectedUpgradeSha256,
    [string]$RollbackSetupPath,
    [string]$ExpectedRollbackSha256,
    [string]$DhcpAdapter,
    [ValidateSet('Quick','BeforeReboot','AfterReboot')][string]$Phase = 'Quick',
    [switch]$PauseForTransitions,
    [switch]$IncludeCrashRecovery,
    [string]$ReportPath
)
$ErrorActionPreference = 'Stop'
if (-not $DisposableVm) { throw 'Requires -DisposableVm on a clean, offline-recoverable Windows test VM.' }
if (-not $TestAddress -or [Net.IPAddress]::IsLoopback($TestAddress)) { throw 'Supply a controlled TCP endpoint outside the guest.' }
if ($TestAddressV6 -and ([Net.IPAddress]::IsLoopback($TestAddressV6) -or $TestAddressV6.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6)) {
    throw 'TestAddressV6 must be a non-loopback IPv6 address.'
}
if ($TestDnsAddress -and [Net.IPAddress]::IsLoopback($TestDnsAddress)) {
    throw 'TestDnsAddress must be a non-loopback DNS server IP outside the guest.'
}

$model = (Get-CimInstance Win32_ComputerSystem).Model
if ($model -notmatch '^(Virtual Machine|VMware Virtual Platform|VMware[0-9]+,[0-9]+|VirtualBox|KVM|QEMU|Standard PC \(.*\))$') {
    throw 'Physical and unknown machines are excluded.'
}

function Test-AllowedGuestSession([string]$sessionName, [bool]$is64Bit, [bool]$isSandbox, [string]$phase) {
    if (-not $is64Bit) { throw 'Use the local VM console (or Windows Sandbox) and x64 PowerShell.' }
    if ($isSandbox) {
        if ($phase -ne 'Quick') {
            throw 'Windows Sandbox discards state on reboot; use -Phase Quick here or a persistent VM for BeforeReboot/AfterReboot.'
        }
        return
    }
    if ($sessionName -ne 'Console') { throw 'Use the local VM console and x64 PowerShell.' }
}

$containerType = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control' -Name ContainerType -ErrorAction SilentlyContinue).ContainerType
$isSandbox = $env:USERNAME -eq 'WDAGUtilityAccount' -and $containerType -eq 4
Test-AllowedGuestSession $env:SESSIONNAME ([Environment]::Is64BitProcess) $isSandbox $Phase
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated in the test guest.' }
if (Get-Process CarbonVPN,mihomo -ErrorAction SilentlyContinue) { throw 'Client or core already running.' }
if (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.Name + ' ' + $_.InterfaceDescription) -match 'VPN|TUN|WireGuard|TAP-' }) {
    throw 'An active VPN adapter is excluded.'
}

$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CarbonVPN'
$exe = Join-Path $root 'guard\CarbonVPN.Guard.exe'
$guardDll = Join-Path $root 'CarbonVPN.Guard.dll'
$marker = Join-Path $root 'guard-vm-reboot.json'
$boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks.ToString()
$parameters = 'HKLM:\SYSTEM\CurrentControlSet\Services\CarbonVPNGuard\Parameters'
$matrixResults = [Collections.Generic.List[object]]::new()

function Add-MatrixResult([string]$check, [ValidateSet('PASS','FAIL','SKIPPED')][string]$status, [string]$detail) {
    $entry = [pscustomobject]@{ Check = $check; Status = $status; Detail = $detail }
    $matrixResults.Add($entry)
}

function Format-MatrixReport {
    $passed = @($matrixResults | Where-Object { $_.Status -eq 'PASS' }).Count
    $failed = @($matrixResults | Where-Object { $_.Status -eq 'FAIL' }).Count
    $skipped = @($matrixResults | Where-Object { $_.Status -eq 'SKIPPED' }).Count
    $lines = [Collections.Generic.List[string]]::new()
    $lines.Add("# Guard VM Verification Report ($Phase)")
    $lines.Add("")
    $lines.Add("- Summary: PASS=$passed, FAIL=$failed, SKIPPED=$skipped")
    $lines.Add("")
    $lines.Add("| Check | Status | Detail |")
    $lines.Add("| --- | --- | --- |")
    foreach ($row in $matrixResults) {
        $safeDetail = ($row.Detail -replace '\|', '/')
        $lines.Add("| $($row.Check) | $($row.Status) | $safeDetail |")
    }
    return ($lines -join [Environment]::NewLine)
}

function Assert-ServiceState([int]$enabled, [string]$state = 'Running') {
    $service = Get-CimInstance Win32_Service -Filter "Name='CarbonVPNGuard'"
    if (-not $service -or $service.PathName -ne ('"' + $exe + '" --service') -or
        $service.StartName -ne 'LocalSystem' -or $service.StartMode -ne 'Auto' -or $service.State -ne $state) {
        throw "Expected the Setup service ($state, auto, LocalSystem) at the standard path."
    }
    if ((Get-ItemPropertyValue -LiteralPath $parameters -Name WfpGuardEnabled) -ne $enabled) {
        throw 'Unexpected Guard opt-in. Use a fresh snapshot.'
    }
}

function Assert-WfpState([bool]$enabled) {
    $dump = Join-Path ([IO.Path]::GetTempPath()) ("guard-" + [guid]::NewGuid() + ".xml")
    try {
        & "$env:SystemRoot\System32\netsh.exe" wfp show state "file=$dump" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Cannot read WFP state.' }
        $xml = [IO.File]::ReadAllText($dump)
        Assert-WfpDump $xml $enabled
    } finally { if ([IO.File]::Exists($dump)) { [IO.File]::Delete($dump) } }
}

function Assert-WfpDump([string]$xml, [bool]$enabled) {
    $document = [xml]$xml
    $filters = @($document.SelectNodes("//*[local-name()='filterKey']/.."))
    if (!$filters.Count) { throw 'Incomplete WFP dump.' }
    $provider = '43e01f36-7d23-4cc3-9a2e-b6949be135a1'
    $layer = '16640801-3c2a-4f85-8666-6e1c44dcdab9'
    foreach ($key in $provider,$layer) {
        if (($xml -match $key) -ne $enabled) { throw "Unexpected Guard WFP object state ($key)." }
    }
    if ($xml -match 'CarbonVPN [^<]*Dynamic') { throw 'Stray dynamic permits.' }
    foreach ($lifetime in 'Persistent','Boot') {
        $flag = if ($lifetime -eq 'Boot') { 'FWPM_FILTER_FLAG_BOOTTIME' } else { 'FWPM_FILTER_FLAG_PERSISTENT' }
        foreach ($direction in 'In','Out') {
            $operation = if ($direction -eq 'In') { 'RECV_ACCEPT' } else { 'CONNECT' }
            foreach ($family in 'IPv4','IPv6') {
                $block = "^CarbonVPN .*?$lifetime .*?Block .*?$direction .*?$family$"
                $matching = @($filters | Where-Object { $_.displayData.name -match $block })
                if ($matching.Count -ne [int]$enabled) { throw "Unexpected $lifetime block ($direction $family)." }
                if (!$enabled) { continue }
                $filter = $matching[0]
                $expectedLayer = "FWPM_LAYER_ALE_AUTH_$($operation)_V$($family[-1])"
                $flags = $filter.SelectSingleNode("*[local-name()='flags']").InnerText
                if ($filter.action.type -ne 'FWP_ACTION_BLOCK' -or $filter.layerKey -ne $expectedLayer -or
                    $filter.providerKey -notmatch $provider -or $filter.subLayerKey -notmatch $layer -or
                    $flags -notmatch $flag -or $flags -match 'DISABLED' -or
                    $filter.SelectNodes("*[local-name()='filterCondition']/*").Count -ne 0) {
                    throw "Inactive or incorrect $lifetime block ($direction $family)."
                }
            }
        }
    }
}

function Assert-ClashSchemeNotHijacked {
    $clashCmd = (Get-ItemProperty -LiteralPath 'HKLM:\Software\Classes\clash\shell\open\command' -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
    if ($clashCmd -and $clashCmd -match 'CarbonVPN\.exe') {
        throw "Default/silent Setup unexpectedly hijacked HKLM clash:// handler: $clashCmd"
    }
}

function Invoke-TestAgent([string]$mode) {
    $child = Start-Process -FilePath $exe -ArgumentList $mode -WorkingDirectory $root -WindowStyle Hidden -PassThru -Wait
    if ($child.ExitCode -ne 0) { throw "Guard failed ($mode), code $($child.ExitCode)." }
}

function Confirm-SetupHash([string]$installerPath, [string]$expectedSha256) {
    $setup = Get-Item -LiteralPath $installerPath
    if ($setup.Name -notlike 'CarbonVPN-Setup-*-win-x64.exe') { throw 'Expected a CarbonVPN x64 Setup.' }
    if ($expectedSha256 -notmatch '^[a-f0-9]{64}$') { throw 'Setup SHA-256 required.' }
    if ((Get-FileHash -LiteralPath $setup.FullName -Algorithm SHA256).Hash -ne $expectedSha256) {
        throw 'Setup SHA-256 mismatch.'
    }
    return $setup
}

function Invoke-SilentSetup([string]$installerPath, [string]$expectedSha256) {
    $setup = Confirm-SetupHash $installerPath $expectedSha256
    # Stage in a trusted, non-user-writable parent. Verify and launch the same locked file.
    $staged = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) ("CarbonVPN-Setup-" + [guid]::NewGuid().ToString('N') + "-win-x64.exe")
    $sourceHandle = [IO.File]::Open($setup.FullName, 'Open', 'Read', 'Read')
    try {
        if ((Get-FileHash -InputStream $sourceHandle -Algorithm SHA256).Hash -ne $expectedSha256) { throw 'Source Setup changed.' }
        $sourceHandle.Position = 0
        $output = [IO.File]::Open($staged, 'CreateNew', 'Write', 'None')
        try { $sourceHandle.CopyTo($output) } finally { $output.Dispose() }
    } finally { $sourceHandle.Dispose() }
    try {
        $lease = [IO.File]::Open($staged, 'Open', 'Read', 'Read')
        try {
            if ((Get-FileHash -InputStream $lease -Algorithm SHA256).Hash -ne $expectedSha256) { throw 'Staged Setup SHA-256 mismatch.' }
            $child = Start-Process -FilePath $staged -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -WindowStyle Hidden -PassThru -Wait
            if ($child.ExitCode -ne 0) { throw "Setup failed ($($child.ExitCode))." }
        } finally { $lease.Dispose() }
    } finally { [IO.File]::Delete($staged) }
}

function Test-LabTcp([Net.IPAddress]$address,[int]$port) {
    $client = [Net.Sockets.TcpClient]::new($address.AddressFamily)
    try {
        $task = $client.ConnectAsync($address,$port)
        if (-not $task.Wait(2000)) { throw 'TCP timeout is inconclusive. Verify the lab endpoint independently.' }
        return $client.Connected
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq [Net.Sockets.SocketError]::AccessDenied) {
            return $false
        }
        throw
    }
    finally { $client.Dispose() }
}

function Test-LabUdpBlocked([Net.IPAddress]$address,[int]$port) {
    $udp = [Net.Sockets.UdpClient]::new($address.AddressFamily)
    try {
        $payload = [byte[]](0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x07,0x65,0x78,0x61,0x6d,0x70,0x6c,0x65,0x03,0x63,0x6f,0x6d,0x00,0x00,0x01,0x00,0x01)
        $udp.Connect($address, $port)
        [void]$udp.Send($payload, $payload.Length)
        return $false
    }
    catch {
        $cause = $_.Exception.GetBaseException()
        if ($cause -is [Net.Sockets.SocketException] -and $cause.SocketErrorCode -eq [Net.Sockets.SocketError]::AccessDenied) {
            return $true
        }
        throw
    }
    finally { $udp.Dispose() }
}

function Assert-Locked {
    if (Test-LabTcp $TestAddress $TestPort) { throw 'Physical-interface IPv4 TCP connection was not blocked.' }
    if ($TestAddressV6 -and (Test-LabTcp $TestAddressV6 $TestPort)) {
        throw 'Physical-interface IPv6 TCP connection was not blocked.'
    }
    if ($TestDnsAddress -and -not (Test-LabUdpBlocked $TestDnsAddress 53)) {
        throw 'UDP/53 send returned without a socket error. Verify delivery using a paired packet capture before concluding that DNS escaped.'
    }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try {
        $listener.Start()
        if (-not (Test-LabTcp ([Net.IPAddress]::Loopback) $listener.LocalEndpoint.Port)) { throw 'Loopback unexpectedly blocked.' }
    } finally { $listener.Stop() }
}

function Invoke-ServiceCrashRecoveryCheck {
    $svcProc = Get-CimInstance Win32_Service -Filter "Name='CarbonVPNGuard'"
    if (-not $svcProc -or $svcProc.ProcessId -le 0) { throw 'Cannot locate running Guard service PID for crash check.' }
    $oldPid = [int]$svcProc.ProcessId
    Stop-Process -Id $oldPid -Force
    Assert-Locked
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $restarted = $false
    while ($timer.ElapsedMilliseconds -lt 15000) {
        $cur = Get-CimInstance Win32_Service -Filter "Name='CarbonVPNGuard'"
        if ($cur -and $cur.State -eq 'Running' -and [int]$cur.ProcessId -ne $oldPid -and [int]$cur.ProcessId -gt 0) {
            $restarted = $true
            break
        }
        Start-Sleep -Milliseconds 300
    }
    if (-not $restarted) { throw 'SCM did not automatically restart CarbonVPNGuard after crash.' }
    Assert-ServiceState 1
    Assert-Locked
    Assert-WfpState $true
}

function Invoke-LockedChecks {
    Assert-ServiceState 1
    Assert-WfpState $true
    Assert-Locked
    Add-MatrixResult 'WfpBaselineAndBlockV4' 'PASS' "IPv4 TCP blocked ($TestAddress`:$TestPort), loopback allowed, Boot+Persistent filters intact."

    if ($TestAddressV6) {
        Add-MatrixResult 'WfpBlockV6' 'PASS' "IPv6 TCP blocked ($TestAddressV6`:$TestPort)."
    } else {
        Add-MatrixResult 'WfpBlockV6' 'SKIPPED' 'No -TestAddressV6 endpoint provided.'
    }

    if ($TestDnsAddress) {
        Add-MatrixResult 'WfpBlockDnsUdp53' 'PASS' "Direct UDP/53 DNS blocked ($TestDnsAddress)."
    } else {
        Add-MatrixResult 'WfpBlockDnsUdp53' 'SKIPPED' 'No -TestDnsAddress provided.'
    }

    if ($DhcpAdapter) {
        $adapter = @(Get-NetAdapter | Where-Object { $_.Name -eq $DhcpAdapter -and $_.Status -eq 'Up' })
        if ($adapter.Count -ne 1) { throw 'Specify one active DHCP adapter by exact name.' }
        $config = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($adapter[0].ifIndex) AND IPEnabled=TRUE AND DHCPEnabled=TRUE"
        if (-not $config -or (Invoke-CimMethod -InputObject $config -MethodName RenewDHCPLease).ReturnValue -ne 0) {
            throw 'Guest DHCP renewal failed.'
        }
        Assert-Locked
        Add-MatrixResult 'DhcpRenewalWhileLocked' 'PASS' "DHCP renewed on '$DhcpAdapter' while WFP lock remained enforced."
        Write-Host 'PASS DHCP renewal'
    } else {
        Add-MatrixResult 'DhcpRenewalWhileLocked' 'SKIPPED' 'No -DhcpAdapter specified.'
    }

    if ($PauseForTransitions) {
        do {
            $answer = Read-Host 'Switch guest Wi-Fi/vSwitch or sleep/wake the guest. Press Enter to check, or type done to finish'
            Assert-ServiceState 1
            Assert-Locked
        } until ($answer -eq 'done')
        Add-MatrixResult 'SleepWakeAndNetworkSwitch' 'PASS' 'Verified service state and WFP block across interactive transitions.'
    } else {
        Add-MatrixResult 'SleepWakeAndNetworkSwitch' 'SKIPPED' 'Interactive -PauseForTransitions not requested (requires real VM sleep/vSwitch).'
    }

    if ($IncludeCrashRecovery) {
        Invoke-ServiceCrashRecoveryCheck
        Add-MatrixResult 'GuardServiceCrashRecovery' 'PASS' 'SCM restarted CarbonVPNGuard after forced kill while persistent WFP blocks stayed active.'
    } else {
        Add-MatrixResult 'GuardServiceCrashRecovery' 'SKIPPED' '-IncludeCrashRecovery not requested.'
    }

    Invoke-TestAgent '--prepare-update'
    Assert-ServiceState 1 'Stopped'
    Assert-Locked
    Invoke-TestAgent '--resume'
    Assert-ServiceState 1
    Assert-Locked
    Assert-WfpState $true
    Add-MatrixResult 'PrepareUpdateAndResume' 'PASS' 'Service stopped/resumed cleanly while persistent WFP lock remained intact.'

    if ($UpgradeSetupPath) {
        Invoke-SilentSetup $UpgradeSetupPath $ExpectedUpgradeSha256
        Assert-ServiceState 1
        Assert-WfpState $true
        Assert-Locked
        Add-MatrixResult 'InPlaceUpgradeUnderGuard' 'PASS' "Upgraded from $UpgradeSetupPath with Guard active."
        if ($RollbackSetupPath) {
            Invoke-SilentSetup $RollbackSetupPath $ExpectedRollbackSha256
            Assert-ServiceState 1
            Assert-WfpState $true
            Assert-Locked
            Add-MatrixResult 'RollbackUnderGuard' 'PASS' "Rolled back with $RollbackSetupPath with Guard active."
        } else {
            Add-MatrixResult 'RollbackUnderGuard' 'SKIPPED' 'No -RollbackSetupPath provided.'
        }
    } else {
        Add-MatrixResult 'InPlaceUpgradeUnderGuard' 'SKIPPED' 'No -UpgradeSetupPath provided.'
        Add-MatrixResult 'RollbackUnderGuard' 'SKIPPED' 'No -RollbackSetupPath provided.'
    }
}

function Invoke-GuardTrial {
    $keepLocked = $false
    try {
        if ($Phase -ne 'AfterReboot') { Invoke-TestAgent '--enable' }
        Invoke-LockedChecks
        if ($Phase -eq 'BeforeReboot') {
            $record = @{ Boot = $boot; Address = $TestAddress.ToString(); Port = $TestPort; Hash = (Get-FileHash $guardDll).Hash }
            [IO.File]::WriteAllText($marker, ($record | ConvertTo-Json))
            Add-MatrixResult 'RebootPersistence' 'SKIPPED' 'Awaiting manual VM reboot and -Phase AfterReboot run.'
            Write-Host 'LOCKED. Restart the guest manually and run -Phase AfterReboot with the same endpoint.'
            $keepLocked = $true
        } elseif ($Phase -eq 'AfterReboot') {
            Add-MatrixResult 'RebootPersistence' 'PASS' 'Boot-time and persistent WFP lock survived real OS reboot.'
        } else {
            Add-MatrixResult 'RebootPersistence' 'SKIPPED' 'Quick phase does not reboot the guest OS.'
        }
        Add-MatrixResult 'ExternalHostPacketCapture' 'SKIPPED' 'Requires external host/vSwitch packet capture outside the guest.'
    } finally {
        if (-not $keepLocked) {
            Invoke-TestAgent '--disable-guard'
            Invoke-TestAgent '--disable-guard'
            Assert-ServiceState 0
            Assert-WfpState $false
            if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'Lab TCP unreachable after Guard disable.' }
            if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) }
            Add-MatrixResult 'DisableGuardIdempotentAndRestore' 'PASS' 'Repeated --disable-guard removed WFP objects and restored TCP.'
        }
        $reportText = Format-MatrixReport
        if ($ReportPath) {
            [IO.File]::WriteAllText($ReportPath, $reportText)
        }
        Write-Host $reportText
    }
    if (-not $keepLocked) { Write-Host "PASS $Phase. Guard off, service running, WFP objects removed, TCP restored." }
}

function Assert-NewBoot($record) {
    if (-not $record.Boot -or $record.Boot -eq $boot -or $record.Address -ne $TestAddress.ToString() -or
        $record.Port -ne $TestPort -or $record.Hash -ne (Get-FileHash $guardDll).Hash) {
        throw 'Expected a new boot of the same guest, build and endpoint.'
    }
}

if ($RollbackSetupPath -and !$UpgradeSetupPath) { throw 'Rollback requires an upgrade package.' }
if ($SetupPath) { [void](Confirm-SetupHash $SetupPath $ExpectedSetupSha256) }
if ($UpgradeSetupPath) { [void](Confirm-SetupHash $UpgradeSetupPath $ExpectedUpgradeSha256) }
if ($RollbackSetupPath) { [void](Confirm-SetupHash $RollbackSetupPath $ExpectedRollbackSha256) }
if ($Phase -eq 'AfterReboot') {
    if ($SetupPath -or -not [IO.File]::Exists($marker)) { throw 'Missing BeforeReboot marker or unexpected Setup.' }
    Assert-NewBoot ([IO.File]::ReadAllText($marker) | ConvertFrom-Json)
    Assert-ServiceState 1
} else {
    if ([IO.File]::Exists($marker)) { throw 'Finish AfterReboot or restore the snapshot first.' }
    Assert-WfpState $false
    if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'Lab endpoint is not initially reachable.' }
    if ($SetupPath) {
        if ((Test-Path -LiteralPath $root) -or (Get-Service CarbonVPNGuard -ErrorAction SilentlyContinue)) {
            throw 'Setup requires a clean snapshot.'
        }
        Invoke-SilentSetup $SetupPath $ExpectedSetupSha256
        Assert-WfpState $false
        Assert-ClashSchemeNotHijacked
        Add-MatrixResult 'ReleaseSetupCleanInstall' 'PASS' 'Silent Setup installed service without enabling WFP or hijacking clash://.'
    } else {
        Add-MatrixResult 'ReleaseSetupCleanInstall' 'SKIPPED' 'No -SetupPath provided (using existing VM install).'
    }
    Assert-ServiceState 0
    if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'TCP unavailable with Guard off.' }
}
Invoke-GuardTrial
