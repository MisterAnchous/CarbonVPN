# Shared by the signed update helper and the one-off Program Files installer.
# Never execute files from a failed installation to prepare its own rollback.
function Suspend-CarbonServiceForRollback([string]$Root, [bool]$WasInstalled) {
    $guardPath = Join-Path $Root 'guard\CarbonVPN.Guard.exe'
    $registration = Get-CimInstance Win32_Service -Filter "Name='CarbonVPNGuard'" -ErrorAction Stop
    if ($registration) {
        if ($registration.PathName -ine ('"' + $guardPath + '" --service') -or
            $registration.StartName -notin 'LocalSystem', 'NT AUTHORITY\SYSTEM') {
            throw 'Unexpected CarbonVPNGuard registration.'
        }
        # A queued crash restart cannot start while disabled. The verified old
        # --install-service restores automatic start and the recovery policy.
        # Leave the persistent WFP policy intact throughout the replacement.
        Set-Service -Name CarbonVPNGuard -StartupType Disabled -ErrorAction Stop
    }
    $timeout = [Diagnostics.Stopwatch]::StartNew()
    do {
        $service = Get-Service -Name CarbonVPNGuard -ErrorAction SilentlyContinue
        if ($service -and !$registration) { throw 'Service registration changed during rollback.' }
        if ($service -and $service.Status -in 'Running','Paused') {
            try {
                $service.Stop()
            } catch [InvalidOperationException] {
                $refreshed = Get-Service -Name CarbonVPNGuard -ErrorAction SilentlyContinue
                if ($refreshed -and $refreshed.Status -in 'Running','Paused') { throw }
            }
        } elseif (!$service -or $service.Status -eq 'Stopped') {
            $hostAlive = Get-Process -Name 'CarbonVPN.Guard' -ErrorAction SilentlyContinue |
                Where-Object { $_.SessionId -eq 0 -and (!$_.Path -or $_.Path -ieq $guardPath) }
            if (!$hostAlive) {
                if ($service -and !$WasInstalled) {
                    # Undo only the registration created by this installation.
                    $removed = Start-Process -FilePath "$env:SystemRoot\System32\sc.exe" -ArgumentList 'delete CarbonVPNGuard' -WindowStyle Hidden -Wait -PassThru
                    if ($removed.ExitCode -notin 0,1060) { throw 'Service removal failed.' }
                    $service.Dispose()
                    if (Get-Service -Name CarbonVPNGuard -ErrorAction SilentlyContinue) { throw 'Service deletion pending.' }
                }
                return
            }
        }
        Start-Sleep -Milliseconds 200
    } while ($timeout.Elapsed.TotalSeconds -lt 25)
    throw 'Service still in use. Backup retained.'
}


# The name only locates a pipe. Check the actual server before reading its status.
function Get-CarbonStartupResult([int]$ClientId) {
    if (-not ('CarbonStartupPeer' -as [type])) {
        Add-Type -TypeDefinition @"
using System.Runtime.InteropServices;
public static class CarbonStartupPeer {
    [DllImport("kernel32.dll")]
    public static extern bool GetNamedPipeServerProcessId(Microsoft.Win32.SafeHandles.SafePipeHandle pipe, out uint pid);
}
"@
    }
    $pipe = [IO.Pipes.NamedPipeClientStream]::new('.', "CarbonVPN.Ready.$ClientId", 'In', 'Asynchronous', 'Anonymous')
    try {
        try { $pipe.Connect(80) } catch [TimeoutException] { return }
        [uint32]$owner = 0
        if (![CarbonStartupPeer]::GetNamedPipeServerProcessId($pipe.SafePipeHandle, [ref]$owner) -or $owner -ne $ClientId) { return }
        $data = [byte[]]::new(1)
        $read = $pipe.ReadAsync($data, 0, 1)
        if ($read.Wait(1000) -and $read.Result -eq 1 -and $data[0] -in (1..7)) {
            return @('', 'Ready', 'Ui', 'Profiles', 'Blocked', 'Access', 'Core', 'App')[$data[0]]
        }
    } catch [IO.IOException] { return }
    finally { $pipe.Dispose() }
}
