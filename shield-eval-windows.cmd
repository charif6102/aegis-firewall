@echo off
rem Double-click to measure the Aegis Shield with Claude (or OpenAI) as the stage-2 judge.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\shield-eval.ps1" %*
echo.
pause
