namespace CarbonVPN.Core.Services;

public sealed partial class AppUpdateService
{
    internal static string BuildInstallerHelperScript(
        string installerPath,
        string installDir,
        int parentPid,
        bool relaunchWithStartOnLaunch,
        string workDir,
        string? expectedSha256 = null,
        int? helperPid = null,
        bool isElevated = true,
        long expectedSize = 0,
        string? expectedVersion = null)
    {
        string escInstaller = EscapePsSingleQuoted(installerPath);
        string escInstallDir = EscapePsSingleQuoted(installDir);
        string escWorkDir = EscapePsSingleQuoted(workDir);
        string escHash = EscapePsSingleQuoted(expectedSha256 ?? string.Empty);
        string launchArgs = relaunchWithStartOnLaunch ? "'--start-on-launch'" : "@()";
        string waitPidsLiteral = helperPid.HasValue && helperPid.Value > 0
            ? $"@({parentPid}, {helperPid.Value})"
            : $"@({parentPid})";
        string elevatedFlag = isElevated ? "$true" : "$false";
        string expectedSizeLiteral = expectedSize.ToString(System.Globalization.CultureInfo.InvariantCulture);

        return $$"""
            $ErrorActionPreference = 'Stop'
            $logPath = Join-Path '{{escWorkDir}}' 'CarbonVPN-SelfUpdate.log'
            $sourceDir = $null
            $installerPath = '{{escInstaller}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $expectedSha256 = '{{escHash}}'
            $expectedSize = [int64]{{expectedSizeLiteral}}
            $waitPids = {{waitPidsLiteral}}
            $isElevated = {{elevatedFlag}}

            function Write-Log([string]$msg) {
                $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
                Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
            }

            $expectedVersion = '{{EscapePsSingleQuoted(expectedVersion ?? string.Empty)}}'
            $originalArgs = {{launchArgs}}
            {{SharedHelper}}

            try {
                Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
                Write-Log "Self-update (installer) started. Waiting for PIDs $($waitPids -join ', ')..."

                $deadline = (Get-Date).AddSeconds(25)
                while ((Get-Date) -lt $deadline) {
                    $alive = $false
                    foreach ($pidToWait in $waitPids) {
                        if ($pidToWait -gt 0 -and (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {
                            $alive = $true
                            break
                        }
                    }
                    if (-not $alive) { break }
                    Start-Sleep -Milliseconds 200
                }
                if ($alive) { throw "Previous client still busy." }

                if ($expectedSize -gt 0) {
                    $actualSize = (Get-Item -LiteralPath $installerPath).Length
                    if ($actualSize -ne $expectedSize) {
                        throw "Installer size verification failed before launch ($actualSize != $expectedSize)."
                    }
                }

                if ($expectedSha256) {
                    $actualHash = Get-CarbonHash $installerPath
                    if ($actualHash -ine $expectedSha256) {
                        throw "Installer SHA-256 verification failed before launch."
                    }
                }

                $previousAssets = @(Get-PreviousAssets $installDir)
                Copy-CarbonTree $installDir $backupDir
                $saved = Get-TreeDigests $backupDir
                Confirm-Tree $installDir $saved
                $changed = $true
                Write-Log "Running silent installer: $installerPath"
                $args = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CLOSEAPPLICATIONS', '/SP-', ('/DIR="' + $installDir + '"'))
                $proc = Start-Process -FilePath $installerPath -ArgumentList $args -Wait -PassThru
                Write-Log "Installer exited with code $($proc.ExitCode)"
                if ($proc.ExitCode -ne 0) {
                    throw "Installer exited with code $($proc.ExitCode)"
                }

                $payload = Read-CarbonPayload -Root $installDir
                foreach ($rel in $previousAssets) {
                    if (!$payload.ContainsKey($rel)) { [IO.File]::Delete((Resolve-CarbonFile $installDir $rel)) }
                }
                Write-Log "Relaunching $exePath"
                Start-CarbonDeElevated $exePath (@($originalArgs) + '--after-update' + '--parent-pid' + '{{parentPid}}') $installDir
                Wait-CarbonReady
                $completed = $true
                Write-Log 'Self-update completed.'
            }
            catch {
                Write-Log "[ERROR] $($_.Exception.Message)"
                Recover-CarbonAndNotify
                exit 1
            }
            finally {
                if ($completed) { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
            }
            """;
    }

    internal static string BuildPortableHelperScript(
        string sourceDir,
        string installDir,
        int parentPid,
        bool relaunchWithStartOnLaunch,
        string workDir,
        string? archivePath = null,
        string? expectedSha256 = null,
        int? helperPid = null,
        bool isElevated = false,
        long expectedSize = 0,
        string? expectedVersion = null)
    {
        string escSource = EscapePsSingleQuoted(sourceDir);
        string relative = Path.GetRelativePath(Path.Combine(workDir, "extracted"), sourceDir);
        string archiveInventory = relative == "." ? "CarbonVPN.sha256" :
            EscapePsSingleQuoted(relative.Replace('\\', '/') + "/CarbonVPN.sha256");
        string escInstallDir = EscapePsSingleQuoted(installDir);
        string escWorkDir = EscapePsSingleQuoted(workDir);
        string escArchive = EscapePsSingleQuoted(archivePath ?? string.Empty);
        string escHash = EscapePsSingleQuoted(expectedSha256 ?? string.Empty);
        string launchArgs = relaunchWithStartOnLaunch ? "'--start-on-launch'" : "@()";
        string waitPidsLiteral = helperPid.HasValue && helperPid.Value > 0
            ? $"@({parentPid}, {helperPid.Value})"
            : $"@({parentPid})";
        string elevatedFlag = isElevated ? "$true" : "$false";
        string expectedSizeLiteral = expectedSize.ToString(System.Globalization.CultureInfo.InvariantCulture);

        return $$"""
            $ErrorActionPreference = 'Stop'
            $logPath = Join-Path '{{escWorkDir}}' 'CarbonVPN-SelfUpdate.log'
            $sourceDir = '{{escSource}}'
            $archivePath = '{{escArchive}}'
            $installDir = '{{escInstallDir}}'
            $workDir = '{{escWorkDir}}'
            $expectedSha256 = '{{escHash}}'
            $expectedSize = [int64]{{expectedSizeLiteral}}
            $waitPids = {{waitPidsLiteral}}
            $isElevated = {{elevatedFlag}}
            $requiredFiles = @(
                'CarbonVPN.exe', 'CarbonVPN.dll', 'CarbonVPN.Core.dll',
                'CarbonVPN.deps.json', 'CarbonVPN.runtimeconfig.json', 'wwwroot\index.html', 'runtime\mihomo.exe'
            )

            function Write-Log([string]$msg) {
                $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $msg
                Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
            }

            $expectedVersion = '{{EscapePsSingleQuoted(expectedVersion ?? string.Empty)}}'
            $originalArgs = {{launchArgs}}
            {{SharedHelper}}

            try {
                Set-Content -LiteralPath $logPath -Value '' -Encoding UTF8
                Write-Log "Self-update (portable) started. Waiting for PIDs $($waitPids -join ', ')..."

                $deadline = (Get-Date).AddSeconds(25)
                while ((Get-Date) -lt $deadline) {
                    $alive = $false
                    foreach ($pidToWait in $waitPids) {
                        if ($pidToWait -gt 0 -and (Get-Process -Id $pidToWait -ErrorAction SilentlyContinue)) {
                            $alive = $true
                            break
                        }
                    }
                    if (-not $alive) { break }
                    Start-Sleep -Milliseconds 200
                }
                if ($alive) { throw "Previous client still busy." }

                if ($archivePath -and $expectedSize -gt 0) {
                    $actualSize = (Get-Item -LiteralPath $archivePath).Length
                    if ($actualSize -ne $expectedSize) {
                        throw "Archive size verification failed before extraction ($actualSize != $expectedSize)."
                    }
                }

                if ($archivePath -and $expectedSha256) {
                    $actualHash = Get-CarbonHash $archivePath
                    if ($actualHash -ine $expectedSha256) {
                        throw 'Archive SHA-256 verification failed before extraction.'
                    }
                }

                $inventory = Join-Path $sourceDir 'CarbonVPN.sha256'
                if ($expectedVersion -or [IO.File]::Exists($inventory)) {
                    $payload = Read-CarbonPayload -Root $sourceDir -Exact
                    if ($expectedVersion) {
                        Add-Type -AssemblyName System.IO.Compression.FileSystem
                        $archive = [IO.Compression.ZipFile]::OpenRead($archivePath)
                        try {
                            $entries = @($archive.Entries | Where-Object { $_.FullName.Replace('\','/') -ieq '{{archiveInventory}}' })
                            if ($entries.Count -ne 1) { throw 'Missing or ambiguous verified inventory.' }
                            $stream = $entries[0].Open()
                            $alg = [Security.Cryptography.SHA256]::Create()
                            try { $trusted = [BitConverter]::ToString($alg.ComputeHash($stream)).Replace('-', '') }
                            finally { $stream.Dispose(); $alg.Dispose() }
                            if ($trusted -ne $payload['CarbonVPN.sha256']) { throw 'Staged inventory changed.' }
                        } finally { $archive.Dispose() }
                    }
                } else { $payload = Get-TreeDigests $sourceDir }
                if ($expectedVersion) { $requiredFiles += 'CarbonVPN.Guard.dll','guard\CarbonVPN.Guard.exe' }
                foreach ($rel in $requiredFiles) {
                    if (-not (Test-Path -LiteralPath (Join-Path $sourceDir $rel) -PathType Leaf)) {
                        throw "Staged update is missing required file: $rel"
                    }
                }

                # Never force-close a client that another session opened during the update.
                if (Get-Process -Name CarbonVPN -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $exePath }) {
                    throw 'Client reopened during update.'
                }
                $lockDeadline = (Get-Date).AddSeconds(15)
                do {
                    $locked = $null
                    foreach ($rel in $requiredFiles) {
                        $full = Join-Path $installDir $rel
                        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
                        try {
                            $fs = [IO.File]::Open($full, 'Open', 'ReadWrite', 'None')
                            $fs.Dispose()
                        } catch [IO.IOException] {
                            $locked = $full
                            break
                        }
                    }
                    if ($locked) { Start-Sleep -Milliseconds 300 }
                } while ($locked -and (Get-Date) -lt $lockDeadline)

                if ($locked) {
                    throw "File remains locked: $locked"
                }

                # A portable copy can share a directory with large unrelated applications.
                # Back up only destinations this package is about to replace.
                [void][IO.Directory]::CreateDirectory($backupDir)
                $retired = @(Get-PreviousAssets $installDir | Where-Object { !$payload.ContainsKey($_) })
                foreach ($rel in @($payload.Keys) + $retired) {
                    $old = Resolve-CarbonFile $installDir $rel
                    if ([IO.File]::Exists($old)) {
                        $backup = Join-Path $backupDir $rel
                        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($backup))
                        [IO.File]::Copy($old, $backup)
                    }
                }
                $saved = Get-TreeDigests $backupDir
                Confirm-Tree $installDir $saved
                $changed = $true
                Install-CarbonPayload $sourceDir $installDir $payload $retired
                foreach ($rel in $requiredFiles) {
                    if (-not (Test-Path -LiteralPath (Join-Path $installDir $rel) -PathType Leaf)) {
                        throw "Post-update verification failed: missing $rel"
                    }
                }
                Write-Log "Relaunching $exePath"
                Start-CarbonDeElevated $exePath (@($originalArgs) + '--after-update' + '--parent-pid' + '{{parentPid}}') $installDir
                Wait-CarbonReady
                $completed = $true
                Write-Log 'Self-update completed.'
            }
            catch {
                Write-Log "[ERROR] $($_.Exception.Message)"
                Recover-CarbonAndNotify
                exit 1
            }
            finally {
                if ($completed) { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
            }
            """;
    }

    private static string SharedHelper
    {
        get
        {
            using var stream = typeof(AppUpdateService).Assembly.GetManifestResourceStream("Update-Payload.ps1")
                ?? throw new InvalidOperationException("Missing update verification script.");
            using var reader = new StreamReader(stream);
            using var service = typeof(AppUpdateService).Assembly.GetManifestResourceStream("Update-Service.ps1")
                ?? throw new InvalidOperationException("Missing update rollback script.");
            using var rollback = new StreamReader(service);
            return reader.ReadToEnd() + "\n" + rollback.ReadToEnd() + "\n" + SharedFunctions;
        }
    }

    private const string SharedFunctions = """

            function Start-CarbonDeElevated([string]$filePath, [string[]]$argList, [string]$workingDir) {
                $argString = if ($argList -and $argList.Count -gt 0) { $argList -join ' ' } else { '' }
                try {
                    $task = Get-ScheduledTask -TaskName 'CarbonVPN' -ErrorAction SilentlyContinue
                    if ($task -and $task.State -ne 'Disabled' -and $task.Principal.RunLevel -eq 'Limited' -and
                        $task.Actions.Count -eq 1 -and $task.Actions[0].Execute -ieq $filePath -and $task.Actions[0].Arguments -eq $argString) {
                        Start-ScheduledTask -TaskName 'CarbonVPN'
                        return
                    }
                } catch {
                    Write-Log "De-elevated task launch unavailable: $($_.Exception.Message)"
                }
                try {
                    $explorer = New-Object -ComObject Shell.Application
                    $hwnd = 0
                    $desktop = $explorer.Windows().FindWindowSW(0, 0, 8, [ref]$hwnd, 1)
                    if ($desktop -and $desktop.Document -and $desktop.Document.Application) {
                        $desktop.Document.Application.ShellExecute($filePath, $argString, $workingDir, 'open', 1)
                        return
                    }
                } catch {
                    Write-Log "De-elevated shell launch unavailable: $($_.Exception.Message)"
                }
                if (-not $isElevated) {
                    if ($argList -and $argList.Count -gt 0) {
                        Start-Process -FilePath $filePath -ArgumentList $argList -WorkingDirectory $workingDir
                    } else {
                        Start-Process -FilePath $filePath -WorkingDirectory $workingDir
                    }
                } else {
                    Write-Log "Skipping elevated UI relaunch fallback to keep WebView2 unprivileged."
                    throw "Interactive desktop unavailable."
                }
            }

            $backupDir = Join-Path $workDir 'rollback-backup'
            $exePath = Join-Path $installDir 'CarbonVPN.exe'
            $managedInstall = $installDir -ieq (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'CarbonVPN')
            $hadService = $managedInstall -and
                ($null -ne (Get-Service -Name 'CarbonVPNGuard' -ErrorAction SilentlyContinue))
            $changed = $false
            $completed = $false

            function Get-TreeDigests([string]$root) {
                $values = @{}
                foreach ($file in Get-ChildItem -LiteralPath $root -File -Force -Recurse) {
                    $name = $file.FullName.Substring($root.TrimEnd('\').Length + 1)
                    $values[$name] = Get-CarbonHash $file.FullName
                }
                return $values
            }

            function Copy-CarbonTree([string]$from, [string]$to) {
                & "$env:SystemRoot\System32\robocopy.exe" $from $to /E /IS /IT /IM /XJ /R:2 /W:1 /NFL /NDL /NJH /NJS /NP /XD _work probe_work WebView2 WebView2-Preview profiles updates /XF config.json* subscription.dat* subscription.txt* subscription_* hwid_seed.dat* webdav.dat* ui-preferences.json* update-profiles.check* | Out-Null
                if ($LASTEXITCODE -ge 8) { throw "Copy failed ($LASTEXITCODE)." }
            }

            function Wait-CarbonReady {
                if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw 'Missing client.' }
                if ($expectedVersion) {
                    $version = [Diagnostics.FileVersionInfo]::GetVersionInfo($exePath).ProductVersion -split '[+]'
                    if ($version[0] -ne $expectedVersion) { throw 'Unexpected client version.' }
                }
                $deadline = (Get-Date).AddSeconds(65)
                do {
                    foreach ($client in @(Get-Process -Name CarbonVPN -ErrorAction SilentlyContinue)) {
                        if ($client.Path -ine $exePath -or $client.SessionId -ne (Get-Process -Id $PID).SessionId) { continue }
                        foreach ($kind in 'App','Ui','Profiles','Blocked','Access','Core') {
                            $failedEvent = $null
                            if ([Threading.EventWaitHandle]::TryOpenExisting("Local\CarbonVPN.StartFailed.$($client.Id).$kind", [ref]$failedEvent)) {
                                try { if ($failedEvent.WaitOne(0)) { throw "Updated client failed: $kind" } }
                                finally { $failedEvent.Dispose() }
                            }
                        }
                        $event = $null
                        if ([Threading.EventWaitHandle]::TryOpenExisting("Local\CarbonVPN.Ready.$($client.Id)", [ref]$event)) {
                            try {
                                if ($event.WaitOne(0)) {
                                    if ($hadService -and (Get-Service 'CarbonVPNGuard').Status -ne 'Running') { throw 'Service unavailable.' }
                                    return
                                }
                            } finally { $event.Dispose() }
                        }
                    }
                    Start-Sleep -Milliseconds 400
                } while ((Get-Date) -lt $deadline)
                throw 'No confirmation from updated client.'
            }

            function Remove-CarbonAdditions {
                # Only consider files listed in this package, never mirror-delete a user's directory.
                if ($sourceDir) {
                    $names = $payload.Keys
                } else {
                    $list = Join-Path $installDir 'CarbonVPN.files'
                    if (-not [IO.File]::Exists($list)) { return }
                    $names = [IO.File]::ReadAllLines($list) + 'CarbonVPN.files'
                }
                $incomplete = $false
                foreach ($name in $names) {
                    if ($name -notmatch '^[a-zA-Z0-9._ -]+(\\[a-zA-Z0-9._ -]+)*$' -or
                        $name -match '(^|\\)(\.{1,2}|profiles|updates|_work|probe_work|WebView2(-Preview)?)(\\|$)' -or
                        $name -match '(^|\\)(config\.json.*|subscription[._].*|hwid_seed\.dat.*|webdav\.dat.*|ui-preferences\.json.*|update-profiles\.check.*)$') { continue }
                    $file = Join-Path $installDir $name
                    if ([IO.File]::Exists((Join-Path $backupDir $name)) -or -not [IO.File]::Exists($file)) { continue }
                    $parent = [IO.FileInfo]::new($file).Directory
                    while ($parent -and $parent.FullName -ine $installDir.TrimEnd('\')) {
                        if ($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Unexpected directory link.' }
                        $parent = $parent.Parent
                    }
                    if (!$parent) { throw 'Unexpected file outside installation.' }
                    try {
                        [IO.File]::Delete($file)
                        if (Test-Path -LiteralPath $file) { throw 'Addition still present.' }
                    } catch { $incomplete = $true; Write-Log "[CLEANUP ERROR] $name" }
                }
                if ($incomplete) { throw 'New package files remain.' }
            }

            function Recover-CarbonAndNotify {
                $restored = $false
                try { Restore-Carbon; $restored = $true }
                catch { Write-Log "[ROLLBACK ERROR] $($_.Exception.Message)" }
                if (!$expectedVersion) { return }
                $launchFailed = $false
                if ($restored -and !(Get-Process -Name CarbonVPN -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $exePath })) {
                    try {
                        # Only the restored, unelevated owner can open its DPAPI receipt.
                        Start-CarbonDeElevated $exePath (@($originalArgs) + '--after-rollback' + '--parent-pid' + [string]$waitPids[0]) $installDir
                    }
                    catch { $launchFailed = $true; Write-Log 'Manual client restart required.' }
                }
                $lang = [Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName
                if (!$changed) {
                    $message = switch ($lang) {
                        'ru' { 'Обновление не началось. Файлы CarbonVPN не изменены. Если приложение занято, повторите обновление позже.' }
                        'zh' { '更新未开始。CarbonVPN 文件未更改。如果应用正忙，请稍后重试。' }
                        default { 'The update did not start. CarbonVPN files are unchanged. If the app is busy, try again later.' }
                    }
                } elseif ($restored) {
                    $message = switch ($lang) {
                        'ru' { 'Обновление не удалось. Файлы прежней версии сохранены. Проверьте подключение и защиту в CarbonVPN.' }
                        'zh' { '更新失败。已保留旧版本文件，请在 CarbonVPN 中检查连接与保护状态。' }
                        default { 'Update failed. The previous files are in place. Check connection and protection in CarbonVPN.' }
                    }
                } else {
                    $message = switch ($lang) {
                        'ru' { 'Возврат не подтверждён. Не отключайте Guard и не удаляйте данные. Закройте сетевые приложения. Запустите сохранённый официальный установщик прежней версии в ту же папку или распакуйте её Portable в пустую папку. Проверьте защиту до работы. Резервная папка' }
                        'zh' { '无法确认恢复。请保留 Guard 和个人数据，关闭联网应用。使用已保存的旧版官方安装程序安装到原目录，或将旧版便携包解压到空目录。请先确认保护状态。备份目录' }
                        default { 'Recovery could not be confirmed. Keep Guard and your data. Close network apps. Run the saved previous official Setup in the same folder, or unpack the previous Portable into an empty folder. Verify protection before use. Backup location' }
                    }
                    $message += [Environment]::NewLine + $backupDir
                }
                if ($launchFailed) {
                    $message += ' ' + $(switch ($lang) {
                        'ru' { 'Откройте CarbonVPN вручную.' }
                        'zh' { '请手动打开 CarbonVPN。' }
                        default { 'Open CarbonVPN manually.' }
                    })
                }
                if (![Environment]::UserInteractive) { return }
                try {
                    $shell = New-Object -ComObject WScript.Shell
                    [void]$shell.Popup($message, 60, 'CarbonVPN', 48)
                } catch { Write-Log 'Could not display the recovery instructions.' }
            }

            function Restore-Carbon {
                # A failed startup signals before its framework and WebView finish shutting down.
                # Never overwrite binaries under a live process, or kill a client the user opened.
                $timeout = [Diagnostics.Stopwatch]::StartNew()
                while (Get-Process -Name CarbonVPN -ErrorAction SilentlyContinue | Where-Object { $_.Path -ieq $exePath }) {
                    if (!$changed) { return }
                    if ($timeout.Elapsed.TotalSeconds -ge 25) { throw 'Client still running. Backup retained.' }
                    Start-Sleep -Milliseconds 200
                }
                if ($changed) {
                    $guard = Join-Path $installDir 'guard\CarbonVPN.Guard.exe'
                    Confirm-Tree $backupDir $saved
                    if ($managedInstall) { Suspend-CarbonServiceForRollback $installDir $hadService }
                    $cleanupFailure = $null
                    try { Remove-CarbonAdditions } catch { $cleanupFailure = $_ }
                    Copy-CarbonTree $backupDir $installDir
                    Confirm-Tree $installDir $saved
                    if ($expectedVersion -and [IO.File]::Exists((Join-Path $installDir 'CarbonVPN.sha256'))) {
                        [void](Read-CarbonPayload -Root $installDir)
                    }
                    if ($hadService) {
                        if (!$saved.ContainsKey('guard\CarbonVPN.Guard.exe') -or !$saved.ContainsKey('CarbonVPN.Guard.dll')) {
                            throw 'Service backup incomplete.'
                        }
                        $proc = Start-Process -FilePath $guard -ArgumentList '--install-service' -Wait -WindowStyle Hidden -PassThru
                        if ($proc.ExitCode -ne 0 -or (Get-Service 'CarbonVPNGuard').Status -ne 'Running') {
                            throw 'Service recovery failed.'
                        }
                    }
                    if ($cleanupFailure) { throw $cleanupFailure }
                    Write-Log 'Previous files restored.'
                }
            }
            """;
}
