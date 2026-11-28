<#
.SYNOPSIS
  Open the Aegis web console: starts minikube if it is stopped, forwards the web service to
  localhost, opens the browser and prints the sign-in details.
.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows\open-app.ps1
#>
[CmdletBinding()]
param(
    [string]$Namespace = "aegis",
    [string]$Release = "aegis",
    [int]$Port = 0,                 # 0 = first free of 3000, 3080, 8088
    [string]$MinikubeHome = "",
    [switch]$NoBrowser
)
$ErrorActionPreference = "Continue"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root
. (Join-Path $PSScriptRoot "common.ps1")

if (-not $MinikubeHome -and $env:MINIKUBE_HOME) { $MinikubeHome = $env:MINIKUBE_HOME }
if (-not $MinikubeHome) {
    $candidate = Join-Path (Split-Path $Root -Parent) "aegis-minikube"
    if (Test-Path $candidate) { $MinikubeHome = $candidate }
}
if ($MinikubeHome) { $env:MINIKUBE_HOME = $MinikubeHome }

function Test-Console([int]$P) {
    try { return (Invoke-WebRequest -UseBasicParsing -TimeoutSec 2 "http://127.0.0.1:$P/healthz").StatusCode -eq 200 } catch { return $false }
}
function Test-PortFree([int]$P) {
    $l = $null
    try { $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, $P); $l.Start(); return $true }
    catch { return $false } finally { if ($l) { $l.Stop() } }
}

# already open from an earlier run?
$open = @(3000, 3080, 8088) | Where-Object { ($Port -eq 0 -or $_ -eq $Port) -and (Test-Console $_) } | Select-Object -First 1
if ($open) {
    $Port = $open
    Write-Host "The console is already being forwarded on port $Port."
} else {
    $status = & minikube status --format "{{.Host}}" 2>$null
    if ($status -ne "Running") {
        $driver = ""
        try { $driver = ((& minikube profile list -o json 2>$null | Out-String) | ConvertFrom-Json).valid[0].Config.Driver } catch { }
        if ($driver -eq "hyperv" -and -not (Test-Admin)) {
            Write-Host "minikube is stopped and its Hyper-V VM needs administrator rights to start." -ForegroundColor Yellow
            Write-Host "Reopening as administrator: accept the Windows prompt."
            $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-File", "`"$PSCommandPath`"",
                         "-Namespace", $Namespace, "-Release", $Release, "-Port", "$Port")
            if ($MinikubeHome) { $argList += @("-MinikubeHome", "`"$MinikubeHome`"") }
            if ($NoBrowser) { $argList += "-NoBrowser" }
            Start-Process powershell -Verb RunAs -ArgumentList $argList
            exit 0
        }
        Step "Starting minikube"
        Invoke-Native minikube start
    }
    $K = Resolve-Kubectl
    Invoke-Native $K config use-context minikube | Out-Null
    Repair-Minikube $K
    Step "Waiting for the console to be ready"
    foreach ($d in @($Release, "$Release-control-plane", "$Release-web")) {
        & $K -n $Namespace rollout status "deploy/$d" --timeout=300s
        if ($LASTEXITCODE -ne 0) { throw "deployment $d is not ready: run deploy-windows.cmd first" }
    }
    if ($Port -eq 0) { $Port = @(3000, 3080, 8088) | Where-Object { Test-PortFree $_ } | Select-Object -First 1 }
    if (-not $Port) { throw "ports 3000, 3080 and 8088 are all in use: pass -Port <free port>" }
    # a separate, minimized window keeps the forward open after this script ends; closing it stops the forward
    Start-Process -FilePath $K -ArgumentList @("-n", $Namespace, "port-forward", "svc/$Release-web", "$($Port):80") `
        -WindowStyle Minimized | Out-Null
    $up = $false
    for ($i = 0; $i -lt 40 -and -not $up; $i++) { Start-Sleep -Milliseconds 500; $up = Test-Console $Port }
    if (-not $up) { throw "the port-forward to the web console did not come up" }
}

$url = "http://localhost:$Port"
$password = "(see AEGIS_ADMIN_PASSWORD in the secret aegis-control-plane)"
$keysFile = Join-Path $Root ".aegis-keys.txt"
if (Test-Path $keysFile) {
    $saved = Get-Content $keysFile -Raw | ConvertFrom-StringData
    if ($saved.ADMIN_PASSWORD) { $password = $saved.ADMIN_PASSWORD }
}
Write-Host ""
Write-Host "Aegis console:  $url" -ForegroundColor Green
Write-Host "Sign in:        admin / $password" -ForegroundColor Green
Write-Host "(The forward runs in a minimized kubectl window; close it to stop.)"
if (-not $NoBrowser) { Start-Process $url }
