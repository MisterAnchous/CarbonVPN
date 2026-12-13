# Lab only. Run at the local console of a disposable Windows VM, before
# launching CarbonVPN. This test never creates or stops a VPN/TUN.
[CmdletBinding()]
param(
    [switch]$DisposableVm,
    [System.Net.IPAddress]$TestAddress,
    [ValidateRange(1,65535)][int]$TestPort = 443
)
$ErrorActionPreference = 'Stop'
if (-not $DisposableVm) { throw 'Requires -DisposableVm on a clean, offline-recoverable Windows test VM.' }
if (-not $TestAddress -or [Net.IPAddress]::IsLoopback($TestAddress)) { throw 'Supply a controlled TCP test endpoint outside the guest.' }
$model = (Get-CimInstance Win32_ComputerSystem).Model
if ($model -notmatch '^(Virtual Machine|VMware Virtual Platform|VirtualBox|KVM|QEMU|Standard PC \(Q35.*\))$') {
    throw 'Physical and unknown machines are excluded.'
}
if ($env:SESSIONNAME -ne 'Console') { throw 'Use the local VM console, not a remote connection.' }
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run elevated in the test guest.' }
if (Get-Process CarbonVPN,mihomo,CarbonVPN.Guard -ErrorAction SilentlyContinue) { throw 'A client is running. Skipping test.' }
if (Get-Service CarbonVPNGuard -ErrorAction SilentlyContinue) { throw 'A protection policy already exists. Skipping test.' }
if (Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and ($_.Name + ' ' + $_.InterfaceDescription) -match 'VPN|TUN|WireGuard|TAP-' }) {
    throw 'A VPN adapter is active. Skipping test.'
}
$root = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CarbonVPN'
$exe = Join-Path $root 'guard\CarbonVPN.Guard.exe'
if (-not [IO.File]::Exists($exe)) { throw 'Install the complete test build in the guest first.' }

function Invoke-TestAgent([string]$mode) {
    $child = Start-Process -FilePath $exe -ArgumentList $mode -WorkingDirectory $root -WindowStyle Hidden -PassThru -Wait
    if ($child.ExitCode -ne 0) { throw "Guard failed ($mode), code $($child.ExitCode)." }
}
function Test-LabTcp([Net.IPAddress]$address,[int]$port) {
    $client = [Net.Sockets.TcpClient]::new($address.AddressFamily)
    try { return $client.ConnectAsync($address,$port).Wait(2000) -and $client.Connected }
    catch [AggregateException] { return $false }
    catch [Net.Sockets.SocketException] { return $false }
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

if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'Lab endpoint is not initially reachable.' }
try {
    Invoke-TestAgent '--enable'
    Assert-Locked
    Invoke-TestAgent '--prepare-update'
    if ((Get-Service CarbonVPNGuard).Status -ne 'Stopped') { throw 'Service is still running.' }
    Assert-Locked
    Invoke-TestAgent '--resume'
    if ((Get-Service CarbonVPNGuard).Status -ne 'Running') { throw 'Service did not restart.' }
    Assert-Locked
}
finally { Invoke-TestAgent '--unlock' }
if (Get-Service CarbonVPNGuard -ErrorAction SilentlyContinue) { throw 'The test service was not removed.' }
if (-not (Test-LabTcp $TestAddress $TestPort)) { throw 'Lab endpoint was not reachable after reset.' }
'PASS. Persistent baseline, loopback exception, service maintenance and recovery.'
