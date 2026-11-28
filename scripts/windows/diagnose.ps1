<#
.SYNOPSIS
  Collect the state of the Aegis release (pods, events, logs, node resources) into diagnose.txt.
#>
param([string]$Namespace = "aegis", [string]$Release = "aegis")
$ErrorActionPreference = "Continue"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
. (Join-Path $PSScriptRoot "common.ps1")
$candidate = Join-Path (Split-Path $Root -Parent) "aegis-minikube"
if (-not $env:MINIKUBE_HOME -and (Test-Path $candidate)) { $env:MINIKUBE_HOME = $candidate }
$K = Resolve-Kubectl
$out = Join-Path $Root "diagnose.txt"

function Section([string]$Title, [scriptblock]$Cmd) {
    "`n===== $Title =====" | Out-File -Append -Encoding utf8 $out
    try { (& $Cmd 2>&1 | Out-String -Width 220) | Out-File -Append -Encoding utf8 $out } catch { "$_" | Out-File -Append -Encoding utf8 $out }
}

"Aegis diagnostics $(Get-Date -Format s)" | Out-File -Encoding utf8 $out
Section "pods" { & $K -n $Namespace get pods -o wide }
Section "deployments" { & $K -n $Namespace get deploy }
Section "pvc" { & $K -n $Namespace get pvc }
Section "events (newest last)" { & $K -n $Namespace get events --sort-by=.lastTimestamp }
foreach ($c in @("control-plane", "web")) {
    $pods = (& $K -n $Namespace get pod -l "app.kubernetes.io/component=$c,app.kubernetes.io/instance=$Release" -o "jsonpath={.items[*].metadata.name}") -split " "
    foreach ($p in $pods | Where-Object { $_ }) {
        Section "describe $p" { & $K -n $Namespace describe pod $p }
        Section "logs $p" { & $K -n $Namespace logs $p --tail=200 }
        Section "previous logs $p" { & $K -n $Namespace logs $p --previous --tail=120 }
    }
}
Section "node resources" { & $K describe node minikube | Select-String -Pattern "Capacity|Allocatable|memory|cpu|Allocated|Requests|Limits|Pressure" }
Section "free RAM on Windows (MB)" { [math]::Floor((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024) }
Write-Host "Saved $out"
