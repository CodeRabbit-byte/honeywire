@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0canary.ps1" %*
echo.
pause
