@echo off
rem Double-click to open the Aegis web console (after deploy-windows.cmd has run once).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\open-app.ps1" %*
echo.
pause
