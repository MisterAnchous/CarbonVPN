@echo off
setlocal
chcp 65001 >nul

"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Apply-ReleaseToDist.ps1" %*
set "RC=%ERRORLEVEL%"
if "%RC%"=="0" exit /b 0

echo.
echo CarbonVPN update failed. Exit code %RC%.
echo Log: "%TEMP%\CarbonVPN-Update.log"
pause
exit /b %RC%
