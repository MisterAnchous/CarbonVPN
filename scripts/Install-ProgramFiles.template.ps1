# Тело одноразового установщика CarbonVPN в Program Files.
# New-ProgramFilesInstaller.ps1 склеивает этот файл с bat-заголовком и манифестом SHA-256.
# Режимы (переменная окружения CVPN_MODE): -CheckOnly — только проверки без изменений; -Elevated/пусто — установка.

$ErrorActionPreference = 'Stop'
$checkOnly = ($env:CVPN_MODE -eq '-CheckOnly')
$selfPath = $env:CVPN_SELF
$logPath = Join-Path $env:TEMP ("CarbonVPN-" + [guid]::NewGuid().ToString('N') + ".log")
$logWriter = [IO.StreamWriter]::new([IO.File]::Open($logPath, 'CreateNew', 'Write', 'Read'), [Text.Encoding]::UTF8)
$logWriter.AutoFlush = $true
$script:directoryPins = @{}
$installDir = Join-Path $env:ProgramFiles 'CarbonVPN'
$newExe = Join-Path $installDir 'CarbonVPN.exe'
$newCore = Join-Path $installDir 'runtime\mihomo.exe'
$taskName = 'CarbonVPN'
$dataDir = $null
$script:step = 'подготовка'
$script:taskBackupXml = $null
$script:shortcutBackups = @()
$script:previousProfile = $null
$script:serviceWasInstalled = $false

function Log([string]$m) {
    $line = '{0:HH:mm:ss} {1}' -f (Get-Date), $m
    Write-Host $line
    $logWriter.WriteLine($line)
}
function Step([string]$name) { $script:step = $name; Log "=== $name" }

# --- манифест из самого батника ---
$selfText = [IO.File]::ReadAllText($selfPath, [Text.Encoding]::UTF8)
$sourceDir = $null
$manifest = [ordered]@{}
foreach ($line in ($selfText -split "`r?`n")) {
    if ($line -match '^#SOURCE (.+)$') { $sourceDir = $Matches[1].Trim() }
    elseif ($line -match '^#SHA256 ([0-9A-F]{64}) (.+)$') { $manifest[$Matches[2]] = $Matches[1] }
}

$writeMask = [Security.AccessControl.FileSystemRights]'WriteData, AppendData, WriteExtendedAttributes, WriteAttributes, DeleteSubdirectoriesAndFiles, Delete, ChangePermissions, TakeOwnership'
$writeMask = [int]$writeMask -bor 0x50000000 # GENERIC_WRITE and GENERIC_ALL
$installerSid = [Security.Principal.SecurityIdentifier]::new('S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
$adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
$systemSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User

function Get-Sid($identity) {
    try { return $identity.Translate([Security.Principal.SecurityIdentifier]) } catch { return $identity }
}

# Hold each component from the volume down until commit or rollback finishes.
function Protect-UpdateDirectory([string]$path) {
    if (-not ('CarbonDirectoryPin' -as [type])) {
        Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class CarbonDirectoryPin {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFile(string path, uint access, uint share, IntPtr attr, uint mode, uint flags, IntPtr template);
    public static SafeFileHandle Open(string path) {
        // FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, no delete sharing, OPEN_REPARSE_POINT | BACKUP_SEMANTICS
        var h = CreateFile(path, 129, 3, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero);
        if (h.IsInvalid) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try {
            var flags = File.GetAttributes(path);
            if ((flags & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                throw new IOException("Unsafe directory link");
            return h;
        } catch { h.Dispose(); throw; }
    }
}
"@
    }
    $dir = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($path))
    if ($dir.FullName -notmatch '^[A-Za-z]:\\') { throw 'Expected a local directory.' }
    if ($script:directoryPins.ContainsKey($dir.FullName)) { return }
    if ($dir.Parent) { Protect-UpdateDirectory $dir.Parent.FullName }
    $script:directoryPins[$dir.FullName] = [CarbonDirectoryPin]::Open($dir.FullName)
}

function Copy-VerifiedFiles([string]$source, [string]$destination) {
    foreach ($rel in $manifest.Keys) {
        if ($rel -notmatch '^[a-zA-Z0-9._ -]+(\\[a-zA-Z0-9._ -]+)*$' -or
            ($rel.Split('\') | Where-Object { $_ -match '[. ]$' })) { throw 'Invalid package path.' }
        $file = [IO.Path]::Combine($source, $rel)
        Protect-UpdateDirectory ([IO.Path]::GetDirectoryName($file))
        if ([IO.File]::GetAttributes($file) -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked package file.' }
        $inputFile = [IO.File]::Open($file, 'Open', 'Read', 'Read')
        try {
            if ((Get-FileHash -InputStream $inputFile -Algorithm SHA256).Hash -ne $manifest[$rel]) { throw 'Package changed.' }
            $inputFile.Position = 0
            $target = [IO.Path]::Combine($destination, $rel)
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
            $out = [IO.File]::Open($target, 'CreateNew', 'Write', 'None')
            try { $inputFile.CopyTo($out) } finally { $out.Dispose() }
        } finally { $inputFile.Dispose() }
    }
}

function Test-TreeHashes([string]$dir, [string]$label) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "$label не найден: $dir" }
    $actual = @{}
    Get-ChildItem -LiteralPath $dir -Recurse -File -Force | ForEach-Object {
        $actual[$_.FullName.Substring($dir.Length).TrimStart('\')] = $_.FullName
    }
    foreach ($rel in $manifest.Keys) {
        if (-not $actual.ContainsKey($rel)) { throw "$label`: нет файла $rel" }
        $h = (Get-FileHash -LiteralPath $actual[$rel] -Algorithm SHA256).Hash
        if ($h -ne $manifest[$rel]) { throw "$label`: SHA-256 не совпадает у $rel" }
    }
    foreach ($rel in $actual.Keys) {
        if (-not $manifest.Contains($rel)) { throw "$label`: лишний файл $rel" }
    }
    Log "$label`: $($manifest.Count) файлов совпадают с манифестом SHA-256."
}

function Get-StartupArguments($action) {
    if ($action.Arguments -notin '--start-on-launch', '--start-on-launch --minimized') {
        throw 'Неожиданные аргументы задачи CarbonVPN.'
    }
    return $action.Arguments
}

function Test-InstallAcl {
    $items = @(Get-Item -LiteralPath $installDir -Force) + @(Get-ChildItem -LiteralPath $installDir -Recurse -Force)
    foreach ($item in $items) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Ссылка в каталоге установки.' }
        $acl = Get-Acl -LiteralPath $item.FullName
        $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
        if ($owner -notin $adminSid,$systemSid,$installerSid) { throw "Неверный владелец $($acl.Owner): $($item.FullName)" }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if ($ace.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) { continue }
            if (([int]$ace.FileSystemRights -band $writeMask) -eq 0) { continue }
            if ($ace.IdentityReference -notin $adminSid,$systemSid,$installerSid) {
                throw "Право записи у $($ace.IdentityReference): $($item.FullName)"
            }
        }
    }
    Log "Права: запись только у Administrators и SYSTEM ($($items.Count) объектов)."
}

# Match the client and refuse to swap the directory that holds its data.
function Resolve-UpdateDataDirectory([string]$localAppData, [string]$customPath, [string]$destination) {
    $path = if ([string]::IsNullOrWhiteSpace($customPath)) { Join-Path $localAppData.Trim() 'CarbonVPN' } else { $customPath.Trim() }
    if ($path -notmatch '^[a-z]:[\\/]') { throw 'Для локального обновления нужен полный путь к папке данных на этом компьютере.' }
    $full = [IO.Path]::GetFullPath($path).TrimEnd('\')
    $root = [IO.Path]::GetFullPath($destination).TrimEnd('\')
    if ($full.Length -le 2) { throw 'Для данных CarbonVPN нужна отдельная папка.' }
    if ($full -eq $root -or $full.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Папка данных находится внутри заменяемой установки CarbonVPN. Сохраните её отдельно перед обновлением.'
    }
    return $full
}

function Get-DataAclViolations {
    $bad = @()
    if (-not (Test-Path -LiteralPath $dataDir)) { return @("нет каталога $dataDir") }
    $items = @(Get-Item -LiteralPath $dataDir -Force) + @(Get-ChildItem -LiteralPath $dataDir -Force -File)
    $profiles = Join-Path $dataDir 'profiles'
    if (Test-Path -LiteralPath $profiles -PathType Container) {
        $items += @(Get-Item -LiteralPath $profiles -Force) + @(Get-ChildItem -LiteralPath $profiles -Force -File)
    }
    foreach ($item in $items) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { $bad += 'Недопустимая ссылка в папке данных'; continue }
        $acl = Get-Acl -LiteralPath $item.FullName
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $sid = $ace.IdentityReference
            if ($sid -ne $adminSid -and $sid -ne $systemSid -and $sid -ne $userSid) { $bad += "$($item.Name): $sid" }
        }
    }
    return $bad
}

# Keep only the slot IDs, link availability and a digest of a readable
# existing seed in memory. A successful scheduled refresh can change a revision.
function Get-DeviceProof {
    foreach ($rel in 'hwid_seed.dat', 'hwid_seed.dat.bak') {
        $path = Join-Path $dataDir $rel
        if (![IO.File]::Exists($path)) { continue }
        $seed = $null
        try {
            $file = Get-Item -LiteralPath $path -Force
            if ($file.Length -gt 16384 -or $file.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
            $seed = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($path), $null, 'CurrentUser')
            if ($seed.Length -eq 32) {
                $sha = [Security.Cryptography.SHA256]::Create()
                try { return [Convert]::ToBase64String($sha.ComputeHash($seed)) } finally { $sha.Dispose() }
            }
        } catch [Security.Cryptography.CryptographicException] { continue }
        finally { if ($null -ne $seed) { [Array]::Clear($seed, 0, $seed.Length) } }
    }
}

function Test-ProfileFiles([switch]$Capture, [switch]$Compare) {
    try {
        $settings = [IO.File]::ReadAllText((Join-Path $dataDir 'config.json')) | ConvertFrom-Json -ErrorAction Stop
    } catch { throw 'Не удалось прочитать настройки CarbonVPN. Восстановите их перед обновлением.' }
    if ($settings.recoveryCandidates) { throw 'Сначала проверьте восстановление подписок в клиенте CarbonVPN.' }
    if ($null -eq $settings.profiles -and (Test-Path -LiteralPath (Join-Path $dataDir 'subscription.dat') -PathType Leaf)) {
        if ($Compare -and $script:expectedSlots) { throw 'После обновления исчез список профилей.' }
        return
    }
    Add-Type -AssemblyName System.Security
    $profiles = Join-Path $dataDir 'profiles'
    $linked = 0
    $slots = @()
    foreach ($profile in $settings.profiles) {
        if ($profile.id -notmatch '^[0-9a-f]{32}$') { throw 'Неверная запись профиля CarbonVPN.' }
        $slots += "$($profile.id)/$($null -ne $profile.revision)/$($profile.enabled -ne $false)"
        if ($null -eq $profile.revision) { continue }
        if ($profile.revision -notmatch '^[0-9a-f]{32}$') { throw 'Неверная версия профиля CarbonVPN.' }
        $path = Join-Path $profiles ($profile.revision + '.dat')
        $readable = $false
        foreach ($candidate in @($path, "$path.bak")) {
            $plain = $null
            try {
                if (-not [IO.File]::Exists($candidate)) { continue }
                if ([IO.File]::GetAttributes($candidate) -band [IO.FileAttributes]::ReparsePoint) { continue }
                $plain = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($candidate), $null, 'CurrentUser')
                if ($plain.Length -gt 0) { $readable = $true; break }
            } catch {
                # The matching revision may still have a readable backup. Never log profile contents.
            } finally { if ($null -ne $plain) { [Array]::Clear($plain, 0, $plain.Length) } }
        }
        if (-not $readable) { throw 'Не удаётся прочитать один из профилей CarbonVPN и его резервную копию.' }
        $linked++
    }
    if (-not $linked) { throw 'Не найдены сохранённые подписки. Обновление остановлено до замены файлов.' }
    if ($Capture) {
        $script:expectedSlots = ($slots | Sort-Object) -join ','
        $script:expectedDevice = Get-DeviceProof
    } elseif ($Compare -and $script:expectedSlots) {
        if ($script:expectedSlots -cne (($slots | Sort-Object) -join ',') -or
            ($script:expectedDevice -and $script:expectedDevice -cne (Get-DeviceProof))) {
            throw 'После обновления изменились профили или локальный идентификатор устройства.'
        }
    }
}

# Keep a rollback copy only in this process, never in the installation,
# temporary folder or log. A successful migration removes the two old files.
function Get-ProfileFileNames {
    foreach ($root in @($dataDir, (Join-Path $dataDir 'profiles'))) {
        if ((Test-Path -LiteralPath $root) -and ([IO.File]::GetAttributes($root) -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'В папке данных обнаружена ссылка.'
        }
    }
    'subscription.dat', 'subscription_cache.yaml', 'config.json.bak', 'config.json.sha256',
        'hwid_seed.dat', 'hwid_seed.dat.bak', 'hwid_seed.dat.renewed'
    $profiles = Join-Path $dataDir 'profiles'
    if (Test-Path -LiteralPath $profiles -PathType Container) {
        Get-ChildItem -LiteralPath $profiles -File -Force -Filter '*.dat*' |
            Where-Object { $_.Name -match '^[0-9a-f]{32}\.dat(\.bak)?$' } | ForEach-Object { 'profiles\' + $_.Name }
    }
    'config.json'
}

function Save-ProfileForRollback {
    if ($checkOnly) { throw 'Запрещено в режиме проверки.' }
    Protect-UpdateDirectory $dataDir
    $profilesDir = Join-Path $dataDir 'profiles'
    if ([IO.Directory]::Exists($profilesDir)) { Protect-UpdateDirectory $profilesDir }
    $lease = [IO.File]::Open((Join-Path $dataDir 'config.json.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    try {
        $snapshot = [ordered]@{}
        foreach ($rel in Get-ProfileFileNames) {
            $path = Join-Path $dataDir $rel
            if (![IO.File]::Exists($path)) { continue }
            if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) { throw 'Недопустимая ссылка в данных.' }
            $snapshot[$rel] = [IO.File]::ReadAllBytes($path)
        }
        if (-not $snapshot.Contains('config.json')) { throw 'Не удалось сохранить параметры для отката.' }
        Test-ProfileFiles -Capture
        $script:previousProfile = $snapshot
    } finally { $lease.Dispose() }
}

function Restore-PreviousProfile {
    if ($checkOnly) { throw 'Запрещено в режиме проверки.' }
    if (-not $script:previousProfile) { return }
    Protect-UpdateDirectory $dataDir
    $profilesDir = Join-Path $dataDir 'profiles'
    if ([IO.Directory]::Exists($profilesDir)) { Protect-UpdateDirectory $profilesDir }
    $lease = [IO.File]::Open((Join-Path $dataDir 'config.json.lock'), 'OpenOrCreate', 'ReadWrite', 'None')
    $changes = [Collections.Generic.List[object]]::new()
    $committed = $false
    try {
        # Preflight every destination and stage all bytes before changing the first one.
        $names = @($script:previousProfile.Keys) + @(Get-ProfileFileNames)
        foreach ($rel in @($names | Where-Object { $_ -ne 'config.json' } | Sort-Object -Unique) + 'config.json') {
            if ($rel -notmatch '^(config\.json(\.bak|\.sha256)?|subscription\.dat|subscription_cache\.yaml|hwid_seed\.dat(\.bak|\.renewed)?|profiles\\[0-9a-f]{32}\.dat(\.bak)?)$') {
                throw 'Недопустимое имя файла при восстановлении.'
            }
            $path = Join-Path $dataDir $rel
            $present = [IO.File]::Exists($path)
            $wanted = $script:previousProfile.Contains($rel)
            if (!$present -and !$wanted) { continue }
            if ($present -and ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint)) {
                throw 'Недопустимая ссылка в данных.'
            }
            $parent = Split-Path -Parent $path
            [void][IO.Directory]::CreateDirectory($parent)
            Protect-UpdateDirectory $parent
            $tmp = Join-Path $parent ('cvpn-' + [Guid]::NewGuid().ToString('N') + '.tmp')
            $row = [pscustomobject]@{ Path=$path; Rel=$rel; Tmp=$tmp; Undo="$tmp.undo"; Handle=$null; Moved=$false; Replaced=$false }
            $changes.Add($row)
            if ($present) { $row.Handle = [IO.File]::Open($path, 'Open', 'ReadWrite', 'Delete') }
            if ($wanted) {
                $out = [IO.File]::Open($tmp, 'CreateNew', 'Write', 'None')
                try {
                    $bytes = $script:previousProfile[$rel]
                    $out.Write($bytes, 0, $bytes.Length)
                    $out.Flush($true)
                } finally { $out.Dispose() }
            }
        }
        foreach ($row in $changes) {
            if ($row.Handle) { [IO.File]::Move($row.Path, $row.Undo); $row.Moved = $true }
            if ($script:previousProfile.Contains($row.Rel)) {
                [IO.File]::Move($row.Tmp, $row.Path)
                $row.Replaced = $true
                if (![Collections.StructuralComparisons]::StructuralEqualityComparer.Equals(
                    [IO.File]::ReadAllBytes($row.Path), $script:previousProfile[$row.Rel])) {
                    throw 'Не совпадает содержимое восстановленного файла.'
                }
            }
        }
        Test-ProfileFiles -Compare
        $committed = $true
    } finally {
        $cleanupFailed = $false
        $changes.Reverse()
        foreach ($row in $changes) {
            try {
                if ($row.Handle) { $row.Handle.Dispose() }
                if (!$committed) {
                    if ($row.Replaced) { [IO.File]::Delete($row.Path) }
                    if ($row.Moved) { [IO.File]::Move($row.Undo, $row.Path) }
                } elseif ($row.Moved) { [IO.File]::Delete($row.Undo) }
                if ([IO.File]::Exists($row.Tmp)) { [IO.File]::Delete($row.Tmp) }
            } catch { $cleanupFailed = $true }
        }
        $lease.Dispose()
        if ($cleanupFailed) { throw 'Не удалось завершить восстановление файлов профиля.' }
    }
    Log 'Настройки и подписки прежней версии восстановлены.'
}

function Invoke-ServiceMaintenance([string]$mode) {
    if ($checkOnly) { throw 'Запрещено в режиме проверки.' }
    $helper = Join-Path $installDir 'guard\CarbonVPN.Guard.exe'
    $p = Start-Process -FilePath $helper -ArgumentList $mode -WorkingDirectory $installDir -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) { throw "Ошибка обслуживания службы CarbonVPN ($mode, код $($p.ExitCode))." }
}

function Start-CarbonClientDeElevated([string]$exe, [string]$workDir, [string[]]$argList) {
    if ($checkOnly) { throw 'Запрещено в режиме проверки.' }
    $argString = if ($argList -and $argList.Count -gt 0) { $argList -join ' ' } else { '' }
    try {
        $t = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
        if ($t -and $t.State -ne 'Disabled' -and $t.Principal.RunLevel -eq 'Limited' -and
            $t.Actions.Count -eq 1 -and $t.Actions[0].Execute -ieq $exe -and $t.Actions[0].Arguments -eq $argString) {
            Start-ScheduledTask -TaskPath '\' -TaskName $taskName
            Log 'Запуск CarbonVPN выполнен без прав администратора через задачу планировщика.'
            return
        }
    } catch {
        Log "Запуск через задачу не сработал: $($_.Exception.Message)"
    }
    try {
        $explorer = New-Object -ComObject Shell.Application
        $hwnd = 0
        $desktop = $explorer.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)
        if ($desktop -and $desktop.Document -and $desktop.Document.Application) {
            $desktop.Document.Application.ShellExecute($exe, $argString, $workDir, 'open', 1)
            Log 'Запуск CarbonVPN выполнен без прав администратора через рабочий стол Explorer.'
            return
        }
    } catch {
        Log "Непривилегированный запуск через Explorer недоступен: $($_.Exception.Message)"
    }
    throw 'Не удалось запустить CarbonVPN без повышения прав через планировщик или Explorer.'
}

function Get-StartupFailure([string]$kind) {
    # A ready signal supplements the independent OS checks below.
    $reasons = @{
        Access = 'Клиенту отказано в доступе или не удалось подтвердить подлинность службы CarbonVPN.'
        Core = 'Клиент сообщил об ошибке запуска ядра mihomo.'
        Blocked = 'Запуск ядра заблокирован. Проверьте, нет ли другого активного VPN.'
        App = 'Ошибка инициализации клиента CarbonVPN.'
        Ui = 'Интерфейс CarbonVPN не загрузился.'
        Profiles = 'Не удалось подтвердить сохранность подписок CarbonVPN.'
    }
    if ($kind) { return $reasons[$kind] }
}

function Wait-CarbonStartup {
    $deadline = (Get-Date).AddSeconds(90)
    $stable = 0
    $lastState = ''
    while ((Get-Date) -lt $deadline) {
        $svc = Get-CimInstance Win32_Service -Filter "Name='CarbonVPNGuard' AND State='Running'"
        $app = @(Get-CimInstance Win32_Process -Filter "Name='CarbonVPN.exe'" | Where-Object { $_.ExecutablePath -ieq $newExe })
        $ready = $false
        foreach ($client in $app) {
            $kind = Get-CarbonStartupResult $client.ProcessId
            $failure = Get-StartupFailure $kind
            if ($failure) { throw $failure }
            if ($kind -eq 'Ready') { $ready = $true }
        }
        $core = @(Get-CimInstance Win32_Process -Filter "Name='mihomo.exe'" | Where-Object {
            $_.ExecutablePath -ieq $newCore -and $_.SessionId -eq 0 -and $svc -and $_.ParentProcessId -eq $svc.ProcessId
        })
        $tun = Get-NetAdapter -Name 'CarbonVPN-TUN' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
        $state = "CarbonVPNGuard PID=$($svc.ProcessId), CarbonVPN PID=$($app.ProcessId), mihomo службы PID=$($core.ProcessId), CarbonVPN-TUN Up=$([bool]$tun)"
        if ($state -ne $lastState) {
            Log $state
            $lastState = $state
            $stable = 0
        }
        if ($svc -and $app.Count -and $ready -and $core.Count -and $tun) { $stable++ } else { $stable = 0 }
        if ($stable -ge 3) { return }
        Start-Sleep -Seconds 1
    }
    throw "Нет стабильного подключения за 90 секунд. $lastState"
}

function Get-OtherClientProcesses {
    Get-CimInstance Win32_Process -Filter "Name='CarbonVPN.exe' or Name='mihomo.exe'" | Where-Object {
        $p = $_.ExecutablePath
        -not ($p -and ($p -ieq $newExe -or $p -ieq $newCore))
    }
}

function Get-OurProcesses {
    Get-CimInstance Win32_Process -Filter "Name='CarbonVPN.exe' or Name='mihomo.exe'" | Where-Object {
        $_.ExecutablePath -and ($_.ExecutablePath -ieq $newExe -or $_.ExecutablePath -ieq $newCore)
    }
}

function Stop-CarbonClient([string]$exe) {
    if ($checkOnly) { throw 'Запрещено в режиме проверки.' }
    $core = Join-Path (Split-Path -Parent $exe) 'runtime\mihomo.exe'
    foreach ($path in @($exe, $core)) {
        $name = [IO.Path]::GetFileNameWithoutExtension($path)
        foreach ($proc in @(Get-Process -Name $name -ErrorAction SilentlyContinue)) {
            if ($proc.Path -ine $path) { continue }
            if ($path -eq $core -and $proc.WaitForExit(1500)) { continue }
            Log "Закрытие $path (PID $($proc.Id))"
            if (-not $proc.HasExited) { $proc.Kill() }
            if (-not $proc.WaitForExit(15000)) { throw "Не удалось закрыть $path" }
        }
    }
}
function Wait-InstallFilesUnlocked {
    $deadline = (Get-Date).AddSeconds(30)
    foreach ($file in Get-ChildItem -LiteralPath $installDir -Recurse -File -Force) {
        while ($true) {
            try {
                $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
                $stream.Dispose()
                break
            } catch [IO.IOException] {
                if ((Get-Date) -ge $deadline) { throw "Файл всё ещё занят: $($file.FullName)" }
                Start-Sleep -Milliseconds 300
            }
        }
    }
}

function Find-Shortcuts {
    $shell = New-Object -ComObject WScript.Shell
    $roots = @(
        [Environment]::GetFolderPath('Desktop'), (Join-Path $env:PUBLIC 'Desktop'),
        [Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('CommonPrograms'),
        (Join-Path $env:APPDATA 'Microsoft\Internet Explorer\Quick Launch\User Pinned\TaskBar')
    )
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Filter *.lnk -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
            $s = $shell.CreateShortcut($_.FullName)
            if ($s.TargetPath -and [IO.Path]::GetFileName($s.TargetPath) -ieq 'CarbonVPN.exe') {
                [pscustomobject]@{ Path = $_.FullName; Target = $s.TargetPath; Args = $s.Arguments; WorkDir = $s.WorkingDirectory; Icon = $s.IconLocation }
            }
        }
    }
}

function Register-ProtocolHandlers([string]$exe) {
    if ($checkOnly) { throw 'Запрещено в режиме проверки.' }
    foreach ($scheme in @('carbonvpn', 'clash')) {
        $base = "Registry::HKEY_LOCAL_MACHINE\Software\Classes\$scheme"
        if ($scheme -eq 'clash') {
            $existing = (Get-ItemProperty -LiteralPath "$base\shell\open\command" -Name '(default)' -ErrorAction SilentlyContinue).'(default)'
            if ($existing -and $existing -notmatch 'CarbonVPN\.exe') {
                $targetExe = if ($existing -match '^"([^"]+)"') { $Matches[1] } else { ($existing -split '\s+')[0] }
                if ($targetExe -and (Test-Path -LiteralPath $targetExe -PathType Leaf)) {
                    Log "Протокол clash:// уже привязан к другому приложению ($targetExe) — не перезаписываем."
                    continue
                }
            }
        }
        [void](New-Item -Path "$base\DefaultIcon" -Force)
        [void](New-Item -Path "$base\shell\open\command" -Force)
        Set-ItemProperty -LiteralPath $base -Name '(default)' -Value ("URL:" + ($scheme.Substring(0,1).ToUpper() + $scheme.Substring(1)) + " Protocol")
        Set-ItemProperty -LiteralPath $base -Name 'URL Protocol' -Value ''
        Set-ItemProperty -LiteralPath "$base\DefaultIcon" -Name '(default)' -Value "`"$exe`",0"
        Set-ItemProperty -LiteralPath "$base\shell\open\command" -Name '(default)' -Value "`"$exe`" `"%1`""
        Log "Зарегистрирован обработчик ссылок ${scheme}:// -> $exe"
    }
}

function Restore-Switch {
    if ($script:taskBackupXml) {
        try { Register-ScheduledTask -TaskPath '\' -TaskName $taskName -Xml $script:taskBackupXml -Force | Out-Null; Log 'Откат: задача CarbonVPN возвращена к прежнему виду.' }
        catch { Log "Откат задачи не удался: $($_.Exception.Message)" }
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($b in $script:shortcutBackups) {
        try {
            Protect-UpdateDirectory ([IO.Path]::GetDirectoryName($b.Path))
            if ([IO.File]::GetAttributes($b.Path) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe shortcut.' }
            $s = $shell.CreateShortcut($b.Path); $s.TargetPath = $b.Target; $s.Arguments = $b.Args
            $s.WorkingDirectory = $b.WorkDir; $s.IconLocation = $b.Icon; $s.Save()
            Log "Откат ярлыка: $($b.Path)"
        } catch { Log "Откат ярлыка не удался: $($b.Path)" }
    }
}

try {
    Log "Журнал установки $logPath"

    Step '1. Проверка сборки (SHA-256)'
    if (-not $sourceDir -or $manifest.Count -eq 0) { throw 'В батнике нет манифеста сборки.' }
    Test-TreeHashes $sourceDir 'Сборка'

    Step '2. Проверка подписки, настроек и их прав'
    $dataDir = Resolve-UpdateDataDirectory $env:LOCALAPPDATA $env:CARBONVPN_DATA_DIR $installDir
    # The new client starts via Explorer, outside this process's environment.
    $loginData = [Environment]::GetEnvironmentVariable('CARBONVPN_DATA_DIR', 'User')
    if ($null -eq $loginData) { $loginData = [Environment]::GetEnvironmentVariable('CARBONVPN_DATA_DIR', 'Machine') }
    if ((Resolve-UpdateDataDirectory $env:LOCALAPPDATA $loginData $installDir) -ne $dataDir) {
        throw 'У обновлятора и Windows разные папки данных. Проверьте CARBONVPN_DATA_DIR и войдите в Windows заново.'
    }
    $bad = @(Get-DataAclViolations)
    if ($bad.Count) { throw "Посторонний доступ к данным: $($bad -join '; ')" }
    Test-ProfileFiles
    Log 'Настройки и подписки на месте. Проверка прав пройдена.'
    $script:serviceWasInstalled = $null -ne (Get-Service -Name 'CarbonVPNGuard' -ErrorAction SilentlyContinue)
    if ($script:serviceWasInstalled -and -not (Test-Path -LiteralPath (Join-Path $installDir 'guard\CarbonVPN.Guard.exe') -PathType Leaf)) {
        throw 'Не найдена установленная служба CarbonVPN.'
    }
    Log "Служба CarbonVPNGuard сейчас: $(if ($script:serviceWasInstalled) { 'установлена' } else { 'не установлена (будет установлена автоматически)' })."

    $repo = $sourceDir -replace '\\src\\CarbonVPN\.App\\bin\\.*$', ''
    if ($repo -eq $sourceDir) { throw 'Неизвестный каталог сборки.' }
    $distExe = Join-Path $repo 'dist\CarbonVPN.exe'

    $task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue
    $runRegPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $runValue = (Get-ItemProperty -Path $runRegPath -Name 'CarbonVPN' -ErrorAction SilentlyContinue).CarbonVPN
    if ($task -and $runValue) { throw 'Есть две записи автозапуска CarbonVPN. Проверьте их перед обновлением.' }
    if ($task) {
        if ($task.Actions.Count -ne 1 -or $task.Triggers.Count -ne 1 -or
            $task.Triggers[0].CimClass.CimClassName -ne 'MSFT_TaskLogonTrigger') { throw 'Неожиданная задача автозапуска.' }
        foreach ($u in $task.Principal.UserId,$task.Triggers[0].UserId) {
            if (!$u -or ($u -ne $userSid.Value -and [Security.Principal.NTAccount]::new($u).Translate([Security.Principal.SecurityIdentifier]).Value -ne $userSid.Value)) {
                throw 'Задача автозапуска принадлежит другому пользователю.'
            }
        }
        $action = $task.Actions[0]
        Log "Задача сейчас: $($action.Execute) $($action.Arguments) (RunLevel=$($task.Principal.RunLevel))"
        $startupArgs = Get-StartupArguments $action
        $previousExe = $action.Execute.Trim('"')
        if ($previousExe -ine $newExe -and $previousExe -ine $distExe) { throw 'Неизвестный путь задачи CarbonVPN.' }
        if ($task.State -eq 'Disabled') { throw 'Задача CarbonVPN отключена.' }
    } elseif ($runValue) {
        if ($runValue -notin @( ('"' + $newExe + '" --start-on-launch'), ('"' + $newExe + '" --start-on-launch --minimized') )) {
            throw 'Обнаружена другая запись автозапуска CarbonVPN. Проверьте её в настройках.'
        }
        $previousExe = $newExe
        Log 'Автозапуск настроен для установленной копии CarbonVPN.'
    } elseif (Test-Path -LiteralPath $newExe -PathType Leaf) {
        Log 'Задача планировщика не используется; найдена существующая установка в Program Files.'
        $previousExe = $newExe
    } else {
        throw 'Не найдена задача планировщика или существующая установка CarbonVPN.'
    }

    $shortcuts = @(Find-Shortcuts | Where-Object { $_.Target -ieq $previousExe })
    foreach ($s in $shortcuts) { Log "Ярлык: $($s.Path) -> $($s.Target)" }
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='CarbonVPN.exe' or Name='mihomo.exe'")) {
        Log "Процесс: PID $($p.ProcessId) $($p.ExecutablePath)"
    }
    if ($checkOnly) {
        Log "Режим -CheckOnly: установка в $installDir, установка службы CarbonVPNGuard, перенастройка автозапуска и ярлыков ($($shortcuts.Count)) не выполнялись."
        exit 0
    }

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Нет прав администратора.' }

    Step '3. Подготовка новой сборки рядом с установленной'
    $targetDir = $installDir
    $installDir = Join-Path $env:ProgramFiles ("CarbonVPN-stage-" + [guid]::NewGuid().ToString('N'))
    $backupDir = Join-Path $env:ProgramFiles ("CarbonVPN-old-" + [guid]::NewGuid().ToString('N'))
    $allowed = @($distExe, (Join-Path (Split-Path $distExe) 'runtime\mihomo.exe'))
    foreach ($other in @(Get-OtherClientProcesses)) {
        if ($other.ExecutablePath -notin $allowed) { throw 'Обнаружена посторонняя копия VPN. Обновление отменено.' }
    }
    $icaclsExe = Join-Path $env:SystemRoot 'System32\icacls.exe'
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    & $icaclsExe $installDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    & $icaclsExe $installDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls (корень) завершился с кодом $LASTEXITCODE" }
    Copy-VerifiedFiles $sourceDir $installDir
    & $icaclsExe "$installDir\*" /reset /T /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls /reset завершился с кодом $LASTEXITCODE" }
    & $icaclsExe $installDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null

    Step '4. Проверка целостности и прав установленных файлов'
    Test-TreeHashes $installDir 'Program Files'
    Test-InstallAcl

    $stageDir = $installDir
    $installDir = $targetDir
    Step '5. Автоматическое закрытие и замена CarbonVPN'
    $switchStarted = $true
    Stop-CarbonClient $newExe
    Stop-CarbonClient $distExe
    Save-ProfileForRollback
    if ($script:serviceWasInstalled) { Invoke-ServiceMaintenance '--prepare-update' }
    if (Test-Path -LiteralPath $installDir) {
        Wait-InstallFilesUnlocked
        [IO.Directory]::Move($installDir, $backupDir)
        $savedOld = $true
    }
    [IO.Directory]::Move($stageDir, $installDir)
    $installedNew = $true
    Invoke-ServiceMaintenance '--install-service'

    Step '6. Проверка автозапуска и ярлыков'
    if ($task -and ($previousExe -ine $newExe -or $task.Principal.RunLevel -ne 'Limited')) {
        $script:taskBackupXml = Export-ScheduledTask -TaskPath '\' -TaskName $taskName
        $task = Get-ScheduledTask -TaskPath '\' -TaskName $taskName
        $task.Actions[0].Execute = $newExe
        $task.Actions[0].WorkingDirectory = $installDir
        $task.Principal.RunLevel = 'Limited'
        Set-ScheduledTask -InputObject $task | Out-Null
        $check = Get-ScheduledTask -TaskPath '\' -TaskName $taskName
        if ($check.Actions[0].Execute -ne $newExe -or $check.Actions[0].Arguments -ne $startupArgs -or $check.Actions[0].WorkingDirectory -ne $installDir) {
            throw 'Задача после изменения не совпадает с ожидаемой.'
        }
        if ($check.Principal.RunLevel -ne 'Limited') { throw 'Не удалось перевести задачу автозапуска в непривилегированный режим (Limited).' }
        Log "Задача: $newExe $startupArgs (RunLevel=$($check.Principal.RunLevel))."
    }
    if ($previousExe -ine $newExe) {
        $shell = New-Object -ComObject WScript.Shell
        foreach ($s in $shortcuts) {
            Protect-UpdateDirectory ([IO.Path]::GetDirectoryName($s.Path))
            if ([IO.File]::GetAttributes($s.Path) -band [IO.FileAttributes]::ReparsePoint) { throw 'Unsafe shortcut.' }
            $script:shortcutBackups += $s
            $l = $shell.CreateShortcut($s.Path)
            $l.TargetPath = $newExe; $l.WorkingDirectory = $installDir; $l.IconLocation = "$newExe,0"; $l.Save()
            if ($shell.CreateShortcut($s.Path).TargetPath -ine $newExe) { throw "Ярлык не обновился: $($s.Path)" }
            Log "Ярлык обновлён: $($s.Path)"
        }
    }
    Register-ProtocolHandlers $newExe

    Step '7. Запуск новой копии без прав администратора и проверка службы и CarbonVPN-TUN'
    Start-CarbonClientDeElevated $newExe $installDir @('--start-on-launch', '--after-update')
    Wait-CarbonStartup
    $foreign = @(Get-OtherClientProcesses)
    if ($foreign.Count) { throw "Работает посторонняя копия: $($foreign[0].ExecutablePath)" }
    Log "CarbonVPN и служба CarbonVPNGuard работают из $installDir, CarbonVPN-TUN Up."

    Step '8. Повторная проверка прав на данные'
    Test-ProfileFiles -Compare
    $bad = @(Get-DataAclViolations)
    if ($bad.Count) { throw "Посторонний доступ к данным: $($bad -join '; ')" }
    $ok = $true
    $script:previousProfile = $null
    if ($savedOld -and (Split-Path -Parent $backupDir) -eq $env:ProgramFiles -and
        (Split-Path -Leaf $backupDir) -match '^CarbonVPN-old-[0-9a-f]{32}$') {
        try { Remove-Item -LiteralPath $backupDir -Recurse -Force }
        catch { Log "Сохранена предыдущая версия в $backupDir" }
    }
    Log 'Готово. Установка завершена успешно.'
    exit 0
}
catch {
    Log "[ОШИБКА] Шаг «$($script:step)»: $($_.Exception.Message)"
    if (-not $checkOnly -and $switchStarted -and -not $ok) {
        try {
            if ($installedNew) {
                Stop-CarbonClient $newExe
                Suspend-CarbonServiceForRollback $installDir $script:serviceWasInstalled
                Wait-InstallFilesUnlocked
                [IO.Directory]::Move($installDir, $stageDir)
            }
            if ($savedOld) { [IO.Directory]::Move($backupDir, $installDir) }
            $recoveryErrors = @()
            if ($script:serviceWasInstalled) {
                try { Invoke-ServiceMaintenance '--install-service' } catch { $recoveryErrors += $_.Exception.Message }
            }
            if ($installedNew) {
                try { Restore-PreviousProfile } catch { $recoveryErrors += $_.Exception.Message }
            }
            if ($script:taskBackupXml -or $script:shortcutBackups.Count) { Restore-Switch }
            if ($recoveryErrors.Count) { throw ($recoveryErrors -join ' / ') }
            if (Get-ScheduledTask -TaskPath '\' -TaskName $taskName -ErrorAction SilentlyContinue) {
                Start-ScheduledTask -TaskPath '\' -TaskName $taskName
            } elseif (Test-Path -LiteralPath $previousExe -PathType Leaf) {
                Start-CarbonClientDeElevated $previousExe (Split-Path -Parent $previousExe) @('--start-on-launch', '--minimized')
            }
            Log 'Запрошен запуск прежней версии.'
        } catch { Log "Ошибка восстановления: $($_.Exception.Message)" }
    }
    Write-Host ''
    Write-Host "Установка остановлена на шаге: $($script:step)" -ForegroundColor Red
    Write-Host "Журнал: $logPath" -ForegroundColor Red
    exit 1
}
finally {
    foreach ($pin in $script:directoryPins.Values) { $pin.Dispose() }
    $logWriter.Dispose()
}
