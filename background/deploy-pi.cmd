@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0deploy-pi.ps1" %*
echo.
pause
