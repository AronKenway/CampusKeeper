@echo off
setlocal

echo Stopping CampusKeeper client ...
taskkill /F /IM CampusKeeper.exe

if /I "%~1"=="/nopause" exit /b %ERRORLEVEL%
echo.
pause
exit /b %ERRORLEVEL%
