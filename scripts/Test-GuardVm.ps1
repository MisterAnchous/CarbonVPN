# Run only from the local console of a disposable Windows guest with a snapshot.
# Never starts TUN, reboots Windows, switches Wi-Fi or disconnects an adapter.
[CmdletBinding()]
param(
    [switch]$DisposableVm,
    [System.Net.IPAddress]$TestAddress,
    [ValidateRange(1,65535)][int]$TestPort = 443,
    [string]$SetupPath,
    [string]$DhcpAdapter,
    [ValidateSet('Quick','BeforeReboot','AfterReboot')][string]$Phase = 'Quick',
    [switch]$PauseForTransitions
)
$ErrorActionPreference = 'Stop'
if (-not $DisposableVm) { throw 'Requires -DisposableVm on a clean, offline-recoverable Windows test VM.' }
if (-not $TestAddress -or [Net.IPAddress]::IsLoopback($TestAddress)) { throw 'Supply a controlled TCP endpoint outside the guest.' }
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
    if ($xml -notmatch '<filterKey>') { throw 'Incomplete WFP dump.' }
    foreach ($key in '43e01f36-7d23-4cc3-9a2e-b6949be135a1','16640801-3c2a-4f85-8666-6e1c44dcdab9') {
        if (($xml -match $key) -ne $enabled) { throw "Unexpected Guard WFP object state ($key)." }
    }
    if ($xml -match 'CarbonVPN [^<]*Dynamic') { throw 'Stray dynamic permits.' }
    foreach ($direction in 'In','Out') {
        foreach ($family in 'IPv4','IPv6') {
            $block = "CarbonVPN [^<]*Persistent [^<]*Block [^<]*$direction [^<]*$family"
            if (($xml -match $block) -ne $enabled) { throw "Unexpected persistent block ($direction $family)." }
        }
    }
}

function Invoke-TestAgent([string]$mode) {
    $child = Start-Process -FilePath $exe -ArgumentList $mode -WorkingDirectory $root -WindowStyle Hidden -PassThru -Wait
    if ($child.ExitCode -ne 0) { throw "Guard failed ($mode), code $($child.ExitCode)." }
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
function Assert-Locked {
    if (Test-LabTcp $TestAddress $TestPort) { throw 'Physical-interface connection was not blocked.' }
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
    try {
        $listener.Start()
        if (-not (Test-LabTcp ([Net.IPAddress]::Loopback) $listener.LocalEndpoint.Port)) { throw 'Loopback unexpectedly blocked.' }
    } finally { $listener.Stop() }
}

function Invoke-LockedChecks {
    Assert-ServiceState 1
    Assert-WfpState $true
    Assert-Locked
    if ($DhcpAdapter) {
        $adapter = @(Get-NetAdapter | Where-Object { $_.Name -eq $DhcpAdapter -and $_.Status -eq 'Up' })
        if ($adapter.Count -ne 1) { throw 'Specify one active DHCP adapter by exact name.' }
        $config = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$($adapter[0].ifIndex) AND IPEnabled=TRUE AND DHCPEnabled=TRUE"
        if (-not $config -or (Invoke-CimMethod -InputObject $config -MethodName RenewDHCPLease).ReturnValue -ne 0) {
            throw 'Guest DHCP renewal failed.'
        }
        Assert-Locked
        Write-Host 'PASS DHCP renewal'
    }
    if ($PauseForTransitions) {
        do {
            $answer = Read-Host 'Switch guest Wi-Fi or sleep/wake the guest. Press Enter to check, or type done to finish'
            Assert-ServiceState 1
            Assert-Locked
        } until ($answer -eq 'done')
    }
    Invoke-TestAgent '--prepare-update'
    Assert-ServiceState 1 'Stopped'
    Assert-Locked
    Invoke-TestAgent '--resume'
    Assert-ServiceState 1
    Assert-Locked
    Assert-WfpState $true
}

function Invoke-GuardTrial {
    $keepLocked = $false
    try {
        if ($Phase -ne 'AfterReboot') { Invoke-TestAgent '--enable' }
        Invoke-LockedChecks
        if ($Phase -eq 'BeforeReboot') {
            $record = @{ Boot = $boot; Address = $TestAddress.ToString(); Port = $TestPort; Hash = (Get-FileHash $guardDll).Hash }
            [IO.File]::WriteAllText($marker, ($record | ConvertTo-Json))
            Write-Host 'LOCKED. Restart the guest manually and run -Phase AfterReboot with the same endpoint.'
            $keepLocked = $true
        }
    } finally {
        if (-not $keepLocked) {
            Invoke-TestAgent '--disable-guard'
            Assert-ServiceState 0
            Assert-WfpState $false
            if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'Lab TCP unreachable after Guard disable.' }
            if ([IO.File]::Exists($marker)) { [IO.File]::Delete($marker) }
        }
    }
    if (-not $keepLocked) { Write-Host "PASS $Phase. Guard off, service running, WFP objects removed, TCP restored." }
}

function Assert-NewBoot($record) {
    if (-not $record.Boot -or $record.Boot -eq $boot -or $record.Address -ne $TestAddress.ToString() -or
        $record.Port -ne $TestPort -or $record.Hash -ne (Get-FileHash $guardDll).Hash) {
        throw 'Expected a new boot of the same guest, build and endpoint.'
    }
}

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
        $setup = Get-Item -LiteralPath $SetupPath
        if ($setup.Name -notlike 'CarbonVPN-Setup-*-win-x64.exe') { throw 'Expected a CarbonVPN x64 Setup.' }
        $child = Start-Process -FilePath $setup.FullName -ArgumentList '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART' -WindowStyle Hidden -PassThru -Wait
        if ($child.ExitCode -ne 0) { throw "Setup failed ($($child.ExitCode))." }
        Assert-WfpState $false
    }
    Assert-ServiceState 0
    if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'TCP unavailable with Guard off.' }
}
Invoke-GuardTrial
