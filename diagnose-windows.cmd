@echo off
rem Double-click to save the state of the Aegis pods (status, events, logs) into diagnose.txt.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\diagnose.ps1" %*
echo.
pause
