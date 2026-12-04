@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0discord.ps1" %*
echo.
pause
