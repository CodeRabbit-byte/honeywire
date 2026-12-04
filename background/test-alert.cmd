@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0test-alert.ps1" %*
echo.
pause
