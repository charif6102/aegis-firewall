@echo off
rem Double-click to build Aegis, deploy it to minikube with Helm, and run the end-to-end checks.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\windows\deploy-minikube.ps1" %*
echo.
pause
