@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0root.ps1" %*
echo.
pause
