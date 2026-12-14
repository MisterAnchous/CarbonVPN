@echo off
chcp 65001 >nul
setlocal
set "CVPN_GUARD=%~dp0guard\CarbonVPN.Guard.exe"
if not exist "%CVPN_GUARD%" goto missing
echo Отключить усиленную защиту и остановить системную службу CarbonVPN на этом компьютере?
echo После этого Windows разрешит обычные подключения без VPN.
choice /C YN /M "Y - отключить, N - отмена"
if errorlevel 2 exit /b 0
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -Command "try { $p = Start-Process -FilePath $env:CVPN_GUARD -ArgumentList '--unlock' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode } catch { exit 1223 }"
if not "%ERRORLEVEL%"=="0" goto failed
echo Усиленная защита выключена, служба CarbonVPN остановлена.
echo При следующем запуске CarbonVPN восстановит системную службу автоматически.
pause
exit /b 0
:missing
echo Файл службы CarbonVPN не найден в папке установки.
pause
exit /b 2
:failed
echo Windows не смогла выключить защиту. Проверьте права администратора.
pause
exit /b 1
