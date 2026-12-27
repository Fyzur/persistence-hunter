@echo off
rem Double-click to scan this PC and open the report.
rem Right-click and choose "Run as administrator" for a complete scan.
rem -ExecutionPolicy Bypass applies to this one window only. It changes no setting on the PC.
setlocal
set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"
"%PS%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0PersistenceHunter.ps1" %*
echo.
pause
