@echo off
rem Double-click to publish Aegis to a new public GitHub repository under your account.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\push-github.ps1" %*
echo.
pause
