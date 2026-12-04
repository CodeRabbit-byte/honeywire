@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0snooze.ps1" %*
echo.
pause
