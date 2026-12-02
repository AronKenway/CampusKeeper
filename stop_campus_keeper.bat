@echo off
setlocal

echo Stopping CampusKeeper client ...
taskkill /F /IM CampusKeeper.exe >nul 2>nul

powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$procs=Get-CimInstance Win32_Process | Where-Object { $_.Name -in @('python.exe','pythonw.exe') -and $_.CommandLine -match 'campus_keeper_app\.py' }; foreach($p in $procs){ Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }"

if /I "%~1"=="/nopause" exit /b 0
echo.
echo CampusKeeper stopped.
pause
exit /b 0
