param(
    [switch]$CheckOnly,
    [switch]$Elevated
)

$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $repoRoot 'src\CarbonVPN.App\bin\x64\Release\net10.0-windows'
$distDir = Join-Path $repoRoot 'dist'
$distExe = Join-Path $distDir 'CarbonVPN.exe'
$distCore = Join-Path $distDir 'runtime\mihomo.exe'
$logPath = Join-Path $env:TEMP 'CarbonVPN-Update.log'
$requiredFiles = @(
    'CarbonVPN.exe', 'CarbonVPN.dll', 'CarbonVPN.Core.dll',
    'CarbonVPN.deps.json', 'CarbonVPN.runtimeconfig.json', 'wwwroot\index.html', 'runtime\mihomo.exe'
)

function Copy-CarbonDist {
    & "$env:SystemRoot\System32\robocopy.exe" $releaseDir $distDir /E /IS /IT /IM /XJ /R:3 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview profiles updates /XF config.json* subscription.dat* subscription.txt* subscription_* hwid_seed.dat* webdav.dat* ui-preferences.json* update-profiles.check* |
        ForEach-Object { Write-UpdateLog $_ }
    if ($LASTEXITCODE -ge 8) {
        throw "Robocopy failed with code $LASTEXITCODE."
    }
}

function Start-CarbonDist {
    $shell = New-Object -ComObject Shell.Application
    $hwnd = 0
    $desktop = $shell.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)
    if (!$desktop.Document.Application) { throw 'Desktop unavailable. Open CarbonVPN manually.' }
    $desktop.Document.Application.ShellExecute($distExe, '--start-on-launch', $distDir, 'open', 1)
}

function Write-UpdateLog([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    Write-Host $line
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
}

try {
    if (-not $Elevated) {
        Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
    }

    foreach ($file in $requiredFiles) {
        if (-not (Test-Path -LiteralPath (Join-Path $releaseDir $file) -PathType Leaf)) {
            throw "Missing release file: $file (in $releaseDir)"
        }
    }
    Write-UpdateLog "Release files are present in $releaseDir"
    if ($CheckOnly) {
        exit 0
    }

    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    $sessionCheck = Start-Process -FilePath (Join-Path $env:SystemRoot 'System32\net.exe') `
        -ArgumentList 'session' -WindowStyle Hidden -Wait -PassThru
    $isAdmin = ($sessionCheck.ExitCode -eq 0) -or $principal.IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        if ($Elevated) {
            throw 'The elevated updater did not receive administrator rights.'
        }

        Write-UpdateLog 'Requesting administrator permission.'
        $powerShell = Join-Path $PSHOME 'powershell.exe'
        $arguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}" -Elevated' -f $PSCommandPath
        $elevatedProcess = Start-Process -FilePath $powerShell -ArgumentList $arguments -Verb RunAs -PassThru
        $elevatedProcess.WaitForExit()
        exit $elevatedProcess.ExitCode
    }

    $releaseHashes = @{}
    foreach ($file in $requiredFiles) {
        $releaseHashes[$file] = (Get-FileHash -LiteralPath (Join-Path $releaseDir $file)).Hash
    }

    Write-UpdateLog '[1/4] Stopping CarbonVPN from dist and waiting for files to unlock.'
    foreach ($target in @($distExe, $distCore)) {
        $processName = [IO.Path]::GetFileName($target)
        Get-CimInstance Win32_Process -Filter "Name='$processName'" |
            Where-Object { $_.ExecutablePath -eq $target } |
            ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
    }

    $deadline = (Get-Date).AddSeconds(12)
    do {
        $lockedFile = $null
        foreach ($file in $requiredFiles) {
            $path = Join-Path $distDir $file
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            try {
                $stream = [IO.File]::Open($path, 'Open', 'ReadWrite', 'None')
                $stream.Dispose()
            }
            catch [IO.IOException] {
                $lockedFile = $path
                break
            }
        }
        if ($lockedFile) { Start-Sleep -Milliseconds 300 }
    } while ($lockedFile -and (Get-Date) -lt $deadline)
    if ($lockedFile) {
        throw "File remains locked: $lockedFile"
    }

    Write-UpdateLog '[2/4] Copying release and verifying file hashes.'
    Copy-CarbonDist
    foreach ($file in $requiredFiles) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $distDir $file)).Hash
        if ($hash -ne $releaseHashes[$file]) {
            throw "Updated file does not match the release: $file"
        }
    }

    Write-UpdateLog '[3/4] Starting the updated CarbonVPN.'
    Start-CarbonDist
    Write-UpdateLog '[4/4] Waiting for CarbonVPN-TUN.'
    $deadline = (Get-Date).AddSeconds(35)
    do {
        $app = Get-Process -Name CarbonVPN -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $distExe }
        $adapter = Get-NetAdapter -Name 'CarbonVPN-TUN' -ErrorAction SilentlyContinue |
            Where-Object { $_.Status -eq 'Up' }
        if ($app -and $adapter) {
            Write-UpdateLog 'Update complete. CarbonVPN-TUN is Up.'
            exit 0
        }
        Start-Sleep -Milliseconds 500
    } while ((Get-Date) -lt $deadline)
    throw 'CarbonVPN-TUN did not come up within 35 seconds. Check the CarbonVPN window.'
}
catch {
    Write-UpdateLog "[ERROR] $($_.Exception.Message)"
    exit 1
}
