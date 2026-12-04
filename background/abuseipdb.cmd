@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0abuseipdb.ps1" %*
echo.
pause
