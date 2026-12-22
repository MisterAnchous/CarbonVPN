# Собирает одноразовый самоудаляющийся Update-CarbonVPN.bat с манифестом SHA-256 текущей Release-сборки.
param(
    [string]$OutputPath = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Update-CarbonVPN.bat'),
    # A verified release can be frozen next to the build output while development continues.
    [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_.-]*$')]
    [string]$ReleaseFolder = 'net10.0-windows'
)
$ErrorActionPreference = 'Stop'
$repoRoot = Split-Path -Parent $PSScriptRoot
$releaseDir = Join-Path $repoRoot "src\CarbonVPN.App\bin\x64\Release\$ReleaseFolder"
$template = Join-Path $PSScriptRoot 'Install-ProgramFiles.template.ps1'

foreach ($f in 'CarbonVPN.exe', 'CarbonVPN.dll', 'CarbonVPN.Core.dll', 'wwwroot\index.html', 'runtime\mihomo.exe',
    'Renci.SshNet.dll', 'BouncyCastle.Cryptography.dll', 'licenses\VPS-dependencies.txt',
    'runtime\mihomo-LICENSE.txt', 'guard\CarbonVPN.Guard.exe',
    'CarbonVPN.Guard.dll', 'CarbonVPN.Guard.deps.json', 'CarbonVPN.Guard.runtimeconfig.json', 'Unlock-CarbonVPN.bat') {
    if (-not (Test-Path -LiteralPath (Join-Path $releaseDir $f))) { throw "В сборке нет $f" }
}
if ((Get-FileHash -LiteralPath (Join-Path $repoRoot 'artifacts\core\mihomo.exe')).Hash -ne
    (Get-FileHash -LiteralPath (Join-Path $releaseDir 'runtime\mihomo.exe')).Hash) {
    throw 'В Release отсутствует актуальное ядро CarbonVPN. Повторите сборку.'
}

$header = @'
@echo off
chcp 65001 >nul
setlocal
set "CVPN_SELF=%~f0"
set "CVPN_MODE=%~1"
if /i "%CVPN_MODE%"=="-CheckOnly" goto run
if /i "%CVPN_MODE%"=="-Elevated" goto run
net session >nul 2>&1
if not errorlevel 1 goto run
echo Запрашиваю права администратора...
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command "try { $p = Start-Process -FilePath $env:ComSpec -ArgumentList ('/c \"\"' + $env:CVPN_SELF + '\" -Elevated\"') -Verb RunAs -Wait -PassThru; exit $p.ExitCode } catch { exit 1223 }"
set "RC=%ERRORLEVEL%"
goto done
:run
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -Command "$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine'); $t = [IO.File]::ReadAllText($env:CVPN_SELF, [Text.Encoding]::UTF8); $m = '#__CVPN' + '_PS_BEGIN__'; $i = $t.IndexOf($m); & ([ScriptBlock]::Create($t.Substring($i))); exit $LASTEXITCODE"
set "RC=%ERRORLEVEL%"
if /i "%CVPN_MODE%"=="-Elevated" exit /b %RC%
if /i "%CVPN_MODE%"=="-CheckOnly" exit /b %RC%
:done
if "%RC%"=="0" (
  echo.
  echo CarbonVPN установлен в Program Files и работает. Одноразовый батник удаляется.
  timeout /t 5 >nul
  (goto) 2>nul & del /f /q "%~f0"
)
echo.
if "%RC%"=="1223" (echo Права администратора не получены. Батник оставлен на месте.) else (echo Установка не завершена, код %RC%. Шаг и причина — в журнале "%TEMP%\CarbonVPN-Install.log". Батник оставлен на месте.)
pause
exit /b %RC%

'@

$sb = New-Object Text.StringBuilder
[void]$sb.Append($header.Replace("`r`n", "`n").Replace("`n", "`r`n"))
[void]$sb.Append("#__CVPN_PS_BEGIN__`r`n")
[void]$sb.AppendLine([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'Update-Service.ps1'), [Text.Encoding]::UTF8))
[void]$sb.Append(([IO.File]::ReadAllText($template, [Text.Encoding]::UTF8)).Replace("`r`n", "`n").Replace("`n", "`r`n"))
[void]$sb.Append("`r`n#SOURCE $releaseDir`r`n")
Get-ChildItem -LiteralPath $releaseDir -Recurse -File -Force | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($releaseDir.Length).TrimStart('\')
    [void]$sb.Append("#SHA256 $((Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash) $rel`r`n")
}
[IO.File]::WriteAllText($OutputPath, $sb.ToString(), (New-Object Text.UTF8Encoding($false)))
Write-Host "Создан $OutputPath"

