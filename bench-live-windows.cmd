@echo off
rem Double-click to run the Aegis security benchmark with a real local model (Ollama).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\bench-live.ps1" %*
echo.
pause
