# Тело одноразового установщика CarbonVPN в Program Files.
# New-ProgramFilesInstaller.ps1 склеивает этот файл с bat-заголовком и манифестом SHA-256.
# Режимы (переменная окружения CVPN_MODE): -CheckOnly — только проверки без изменений; -Elevated/пусто — установка.

$ErrorActionPreference = 'Stop'
$checkOnly = ($env:CVPN_MODE -eq '-CheckOnly')
$selfPath = $env:CVPN_SELF
$logPath = Join-Path $env:TEMP 'CarbonVPN-Install.log'
$installDir = Join-Path $env:ProgramFiles 'CarbonVPN'
$newExe = Join-Path $installDir 'CarbonVPN.exe'
$newCore = Join-Path $installDir 'runtime\mihomo.exe'
$taskName = 'CarbonVPN'
$dataDir = Join-Path $env:LOCALAPPDATA 'CarbonVPN'
$script:step = 'подготовка'
$script:taskBackupXml = $null
$script:shortcutBackups = @()

function Log([string]$m) {
    $line = '{0:HH:mm:ss} {1}' -f (Get-Date), $m
    Write-Host $line
    Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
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
$adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
$systemSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$userSid = [Security.Principal.WindowsIdentity]::GetCurrent().User

function Get-Sid($identity) {
    try { return $identity.Translate([Security.Principal.SecurityIdentifier]) } catch { return $identity }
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

function Test-InstallAcl {
    $items = @(Get-Item -LiteralPath $installDir -Force) + @(Get-ChildItem -LiteralPath $installDir -Recurse -Force)
    foreach ($item in $items) {
        $acl = Get-Acl -LiteralPath $item.FullName
        $owner = Get-Sid (New-Object Security.Principal.NTAccount($acl.Owner))
        if ($owner -ne $adminSid -and $owner -ne $systemSid) { throw "Неверный владелец $($acl.Owner): $($item.FullName)" }
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            if (($ace.FileSystemRights -band $writeMask) -eq 0) { continue }
            if ($ace.IdentityReference -ne $adminSid -and $ace.IdentityReference -ne $systemSid) {
                throw "Право записи у $($ace.IdentityReference): $($item.FullName)"
            }
        }
    }
    Log "Права: запись только у Administrators и SYSTEM ($($items.Count) объектов)."
}

function Get-DataAclViolations {
    $bad = @()
    if (-not (Test-Path -LiteralPath $dataDir)) { return @("нет каталога $dataDir") }
    $items = @(Get-Item -LiteralPath $dataDir -Force) + @(Get-ChildItem -LiteralPath $dataDir -Force -File)
    foreach ($item in $items) {
        $acl = Get-Acl -LiteralPath $item.FullName
        foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($ace.AccessControlType -ne 'Allow') { continue }
            $sid = $ace.IdentityReference
            if ($sid -ne $adminSid -and $sid -ne $systemSid -and $sid -ne $userSid) { $bad += "$($item.Name): $sid" }
        }
    }
    return $bad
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

function Wait-ClientsClosed([scriptblock]$query, [string]$what) {
    $procs = @(& $query)
    if ($procs.Count -eq 0) { return }
    Write-Host ''
    Write-Host ">>> Нужно закрыть работающий CarbonVPN ($what)." -ForegroundColor Yellow
    Write-Host '>>> Щёлкните правой кнопкой по значку CarbonVPN в трее и выберите «Выход».' -ForegroundColor Yellow
    Write-Host '>>> Установщик ждёт закрытия сам (до 15 минут). Интернет без VPN будет до запуска новой копии.' -ForegroundColor Yellow
    foreach ($p in $procs) { Log "Ожидание выхода: PID $($p.ProcessId) $($p.ExecutablePath)" }
    $deadline = (Get-Date).AddMinutes(15)
    while ((Get-Date) -lt $deadline) {
        if (@(& $query).Count -eq 0) { Log 'Старый клиент закрыт.'; Start-Sleep -Seconds 2; return }
        Start-Sleep -Seconds 1
    }
    throw 'CarbonVPN не был закрыт за 15 минут.'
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

function Restore-Switch {
    if ($script:taskBackupXml) {
        try { Register-ScheduledTask -TaskName $taskName -Xml $script:taskBackupXml -Force | Out-Null; Log 'Откат: задача CarbonVPN возвращена к прежнему виду.' }
        catch { Log "Откат задачи не удался: $($_.Exception.Message)" }
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($b in $script:shortcutBackups) {
        try {
            $s = $shell.CreateShortcut($b.Path); $s.TargetPath = $b.Target; $s.Arguments = $b.Args
            $s.WorkingDirectory = $b.WorkDir; $s.IconLocation = $b.Icon; $s.Save()
            Log "Откат ярлыка: $($b.Path)"
        } catch { Log "Откат ярлыка не удался: $($b.Path)" }
    }
}

try {
    Set-Content -LiteralPath $logPath -Value "CarbonVPN install $(Get-Date -Format s) mode=$($env:CVPN_MODE)" -Encoding UTF8

    Step '1. Проверка проверенной сборки (SHA-256)'
    if (-not $sourceDir -or $manifest.Count -eq 0) { throw 'В батнике нет манифеста сборки.' }
    Test-TreeHashes $sourceDir 'Сборка'

    Step '2. Проверка подписки, настроек и их прав'
    foreach ($f in 'config.json', 'subscription.dat') {
        if (-not (Test-Path -LiteralPath (Join-Path $dataDir $f))) { throw "Не найден $dataDir\$f — установка остановлена, чтобы не потерять настройки." }
    }
    $bad = @(Get-DataAclViolations)
    if ($bad.Count) { throw "Посторонний доступ к данным: $($bad -join '; ')" }
    Log "Данные в $dataDir на месте, доступ только у владельца, Administrators и SYSTEM. Установщик их не изменяет."

    $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if (-not $task) { throw 'Задача планировщика CarbonVPN не найдена.' }
    $action = $task.Actions[0]
    Log "Задача сейчас: $($action.Execute) $($action.Arguments) (RunLevel=$($task.Principal.RunLevel))"
    if ($action.Arguments -ne '--start-on-launch --minimized') { throw "Неожиданные аргументы задачи: '$($action.Arguments)'" }
    $shortcuts = @(Find-Shortcuts)
    foreach ($s in $shortcuts) { Log "Ярлык: $($s.Path) -> $($s.Target)" }
    foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name='CarbonVPN.exe' or Name='mihomo.exe'")) {
        Log "Процесс: PID $($p.ProcessId) $($p.ExecutablePath)"
    }

    if ($checkOnly) {
        Log "Режим -CheckOnly: установка в $installDir, перенастройка задачи и ярлыков ($($shortcuts.Count)) не выполнялись."
        exit 0
    }

    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Нет прав администратора.' }

    Step '3. Установка в Program Files'
    if (Test-Path -LiteralPath $installDir) {
        Wait-ClientsClosed { Get-OurProcesses } 'копия из Program Files'
    }
    New-Item -ItemType Directory -Path $installDir -Force | Out-Null
    & icacls.exe $installDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
    & icacls.exe $installDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls (корень) завершился с кодом $LASTEXITCODE" }
    & robocopy.exe $sourceDir $installDir /MIR /COPY:D /DCOPY:D /R:3 /W:1 /NFL /NDL /NJH /NJS /NP | ForEach-Object { if ($_.Trim()) { Log $_ } }
    if ($LASTEXITCODE -ge 8) { throw "robocopy завершился с кодом $LASTEXITCODE" }
    & icacls.exe "$installDir\*" /reset /T /C /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "icacls /reset завершился с кодом $LASTEXITCODE" }
    & icacls.exe $installDir /setowner '*S-1-5-32-544' /T /C /Q | Out-Null

    Step '4. Проверка целостности и прав установленных файлов'
    Test-TreeHashes $installDir 'Program Files'
    Test-InstallAcl

    Step '5. Перенастройка автозапуска и ярлыков'
    $script:taskBackupXml = Export-ScheduledTask -TaskName $taskName
    Set-Content -LiteralPath (Join-Path $env:TEMP 'CarbonVPN-Task-backup.xml') -Value $script:taskBackupXml -Encoding Unicode
    $task = Get-ScheduledTask -TaskName $taskName
    $task.Actions[0].Execute = $newExe
    $task.Actions[0].WorkingDirectory = $installDir
    Set-ScheduledTask -InputObject $task | Out-Null
    $check = Get-ScheduledTask -TaskName $taskName
    if ($check.Actions[0].Execute -ne $newExe -or $check.Actions[0].Arguments -ne '--start-on-launch --minimized' -or $check.Actions[0].WorkingDirectory -ne $installDir) {
        throw 'Задача после изменения не совпадает с ожидаемой.'
    }
    if ($check.Principal.RunLevel -ne $task.Principal.RunLevel) { throw 'Изменился уровень прав задачи.' }
    Log "Задача: $newExe --start-on-launch --minimized (RunLevel=$($check.Principal.RunLevel))."
    $shell = New-Object -ComObject WScript.Shell
    foreach ($s in $shortcuts) {
        $script:shortcutBackups += $s
        $l = $shell.CreateShortcut($s.Path)
        $l.TargetPath = $newExe; $l.WorkingDirectory = $installDir; $l.IconLocation = "$newExe,0"; $l.Save()
        if ($shell.CreateShortcut($s.Path).TargetPath -ine $newExe) { throw "Ярлык не обновился: $($s.Path)" }
        Log "Ярлык обновлён: $($s.Path)"
    }

    Step '6. Закрытие старого клиента'
    Wait-ClientsClosed { Get-OtherClientProcesses } 'старая копия из dist'

    Step '7. Запуск новой копии и проверка CarbonVPN-TUN'
    Start-ScheduledTask -TaskName $taskName
    $deadline = (Get-Date).AddSeconds(90)
    $ok = $false
    while ((Get-Date) -lt $deadline) {
        $app = @(Get-CimInstance Win32_Process -Filter "Name='CarbonVPN.exe'" | Where-Object { $_.ExecutablePath -ieq $newExe })
        $core = @(Get-CimInstance Win32_Process -Filter "Name='mihomo.exe'" | Where-Object { $_.ExecutablePath -ieq $newCore })
        $tun = Get-NetAdapter -Name 'CarbonVPN-TUN' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' }
        if ($app.Count -and $core.Count -and $tun) { $ok = $true; break }
        Start-Sleep -Seconds 1
    }
    if (-not $ok) { throw 'За 90 секунд не подтвердились CarbonVPN.exe и mihomo.exe из Program Files с поднятым CarbonVPN-TUN.' }
    $foreign = @(Get-OtherClientProcesses)
    if ($foreign.Count) { throw "Работает посторонняя копия: $($foreign[0].ExecutablePath)" }
    Log "CarbonVPN работает из $installDir, CarbonVPN-TUN Up."

    Step '8. Повторная проверка прав на данные'
    $bad = @(Get-DataAclViolations)
    if ($bad.Count) { throw "Посторонний доступ к данным: $($bad -join '; ')" }
    Log 'Готово. Установка завершена успешно.'
    exit 0
}
catch {
    Log "[ОШИБКА] Шаг «$($script:step)»: $($_.Exception.Message)"
    if (-not $checkOnly -and $script:taskBackupXml -and $script:step -notlike '8.*') {
        Restore-Switch
        Log 'Старая копия в dist не тронута — её можно запустить вручную.'
    }
    Write-Host ''
    Write-Host "Установка остановлена на шаге: $($script:step)" -ForegroundColor Red
    Write-Host "Журнал: $logPath" -ForegroundColor Red
    if (-not $checkOnly) { Read-Host 'Нажмите Enter, чтобы закрыть окно' | Out-Null }
    exit 1
}
