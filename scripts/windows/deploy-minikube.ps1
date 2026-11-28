<#
.SYNOPSIS
  Build Aegis (engine, Spring Boot control plane, React + Node.js web console), deploy it to a local
  minikube cluster with Helm, run the end-to-end checks, and open the console in the browser.

.DESCRIPTION
  Needs only minikube. Helm is installed with winget if it is missing. Docker Desktop is NOT
  required: the image is built inside minikube with "minikube image build".
  Works in Windows PowerShell 5.1 and PowerShell 7.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows\deploy-minikube.ps1
.EXAMPLE
  .\scripts\windows\deploy-minikube.ps1 -Driver virtualbox -MemoryMB 6144
#>
[CmdletBinding()]
param(
    [string]$Driver = "",          # virtualbox, hyperv, docker... empty = minikube's default
    [int]$Cpus = 2,
    [int]$MemoryMB = 4096,
    [string]$Namespace = "aegis",
    [string]$Release = "aegis",
    [string]$MinikubeHome = "",    # where minikube keeps its VM, images and cache (default: next to the project if it is not on C:)
    [int]$MinFreeGB = 25,
    [switch]$SkipTests,
    [switch]$SkipJavaTests,        # kept for compatibility: the Spring Boot tests are skipped by default
    [switch]$RunJavaTests,         # run the Spring Boot tests inside the minikube build (slow on a small VM; CI runs them)
    [switch]$NoBrowser
)

$ErrorActionPreference = "Continue"   # native tools write progress to stderr; exit codes are checked instead
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root
. (Join-Path $PSScriptRoot "common.ps1")

Step "Choosing where minikube stores its data"
if (-not $MinikubeHome -and $env:MINIKUBE_HOME) { $MinikubeHome = $env:MINIKUBE_HOME }
if (-not $MinikubeHome) {
    $projectDrive = Split-Path -Qualifier $Root
    if ($projectDrive -ne $env:SystemDrive) {
        $MinikubeHome = Join-Path (Split-Path $Root -Parent) "aegis-minikube"
    }
}
if ($MinikubeHome) {
    New-Item -ItemType Directory -Force -Path $MinikubeHome | Out-Null
    $env:MINIKUBE_HOME = $MinikubeHome
    Write-Host "MINIKUBE_HOME = $MinikubeHome  (the VM disk, images and cache go here)"
} else {
    Write-Host "minikube data stays in $env:USERPROFILE\.minikube"
}
$dataDrive = if ($MinikubeHome) { Split-Path -Qualifier $MinikubeHome } else { $env:SystemDrive }
$freeGB = [math]::Round((Get-PSDrive -Name $dataDrive.TrimEnd(':')).Free / 1GB, 1)
Write-Host "Free space on $($dataDrive): $freeGB GB"
if ($freeGB -lt $MinFreeGB) {
    throw "Only $freeGB GB free on $dataDrive; minikube needs about $MinFreeGB GB. Free some space or pass -MinikubeHome on another drive."
}

Step "Choosing the minikube driver"
$hypervActive = $false
try { $hypervActive = [bool](Get-CimInstance Win32_ComputerSystem).HypervisorPresent } catch { }
if ($hypervActive -and ($Driver -eq "" -or $Driver -eq "virtualbox")) {
    if ($Driver -eq "virtualbox") { Write-Host "Hyper-V is active, and VirtualBox cannot boot 64-bit VMs next to it." }
    $Driver = "hyperv"
}
if ($Driver) { Write-Host "Driver: $Driver" } else { Write-Host "Driver: minikube default" }

if ($Driver -eq "hyperv" -and -not (Test-Admin)) {
    Write-Host "The Hyper-V driver needs administrator rights."
    Write-Host "Reopening this script as administrator: accept the Windows prompt. The new window shows the progress." -ForegroundColor Yellow
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-NoExit", "-File", "`"$PSCommandPath`"",
                 "-Driver", "hyperv", "-Cpus", "$Cpus", "-MemoryMB", "$MemoryMB", "-Namespace", $Namespace,
                 "-Release", $Release, "-MinFreeGB", "$MinFreeGB")
    if ($MinikubeHome) { $argList += @("-MinikubeHome", "`"$MinikubeHome`"") }
    if ($SkipTests) { $argList += "-SkipTests" }
    if ($RunJavaTests) { $argList += "-RunJavaTests" }
    if ($NoBrowser) { $argList += "-NoBrowser" }
    Start-Process powershell -Verb RunAs -ArgumentList $argList
    exit 0
}

# Everything this run prints also goes to deploy.log (the step messages and errors at least).
try { Start-Transcript -Path (Join-Path $Root "deploy.log") -Force | Out-Null } catch { }

Step "Checking tools"
if (-not (Get-Command minikube -ErrorAction SilentlyContinue)) {
    throw "minikube not found. Install it: winget install Kubernetes.minikube   (then open a new terminal)"
}
Write-Host ("minikube: " + (& minikube version --short))
if (-not (Get-Command helm -ErrorAction SilentlyContinue)) {
    Write-Host "Helm not found, installing it with winget..."
    Invoke-Native winget install --id Helm.Helm -e --accept-source-agreements --accept-package-agreements
    Update-SessionPath
    if (-not (Get-Command helm -ErrorAction SilentlyContinue)) { throw "Helm installed but not on PATH yet: open a new terminal and run this script again." }
}
Write-Host ("helm: " + (& helm version --short))

Step "Starting minikube (Calico CNI so the NetworkPolicy is enforced)"
$status = & minikube status --format "{{.Host}}" 2>$null
if ($status -ne "Running" -and $Driver) {
    # a cluster left over from an earlier attempt with another driver cannot be reused
    try {
        $profiles = (& minikube profile list -o json 2>$null | Out-String) | ConvertFrom-Json
        $old = @($profiles.valid) + @($profiles.invalid) | Where-Object { $_ -and $_.Name -eq "minikube" }
        foreach ($o in $old) {
            if ($o.Config.Driver -and $o.Config.Driver -ne $Driver) {
                Write-Host "Removing the earlier '$($o.Config.Driver)' cluster so it can be recreated with '$Driver'..."
                Invoke-Native minikube delete
            }
        }
    } catch { }
}
$enforcePolicies = $true
if ($status -ne "Running") {
    # Size the VM to the RAM that is actually free (Hyper-V needs it all up front).
    $freeMB = [math]::Floor((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
    $vmMB = [math]::Min($MemoryMB, $freeMB - 768)
    Write-Host "Free RAM: $freeMB MB -> VM memory: $vmMB MB"
    if ($vmMB -lt 2200) {
        throw ("Only $freeMB MB of RAM is free; the cluster needs about 3000 MB. Close memory-heavy programs " +
               "(browsers, Ollama, games, other VMs) and run this again.")
    }
    $startArgs = @("start", "--cpus=$Cpus", "--memory=$vmMB")
    if ($vmMB -ge 3000) {
        $startArgs += "--cni=calico"
    } else {
        $enforcePolicies = $false
        Write-Host "Less than 3 GB for the VM: skipping Calico to save memory (NetworkPolicy will not be enforced)." -ForegroundColor Yellow
    }
    if ($Driver) { $startArgs += "--driver=$Driver" }
    $started = $false
    for ($attempt = 1; $attempt -le 2 -and -not $started; $attempt++) {
        & minikube @startArgs
        if ($LASTEXITCODE -eq 0) { $started = $true; break }
        $code = $LASTEXITCODE
        Write-Host "minikube failed to start (exit code $code): removing the broken cluster..." -ForegroundColor Yellow
        & minikube delete | Out-Null
        if ($attempt -eq 1) { Write-Host "Retrying once with a clean cluster..." -ForegroundColor Yellow }
    }
    if (-not $started) {
        throw "minikube could not start. See the message above; fix it and run this script again."
    }
} else {
    Write-Host "minikube is already running"
    $cni = & minikube ssh -- "ls /etc/cni/net.d" 2>$null | Out-String
    $enforcePolicies = $cni -match "calico"
}
$K = Resolve-Kubectl
Invoke-Native $K config use-context minikube
Repair-Minikube $K
Invoke-Native $K get nodes

Step "Building the three images inside minikube (no Docker Desktop needed)"
Write-Host "1/3 engine (Python)"
Build-MinikubeImage "aegis:0.1.0" "." "build-engine.log"
$javaTests = if ($RunJavaTests) { "true" } else { "false (they run in CI; add -RunJavaTests to run them here)" }
Write-Host "2/3 control plane (Spring Boot, Java 21; Maven runs the tests: $javaTests). The first build downloads dependencies and takes several minutes."
# No build arguments: minikube's builder (buildctl) does not take them the way docker does.
# Tests run by default; -SkipJavaTests builds from a generated Dockerfile with the default flipped.
Push-Location control-plane
try {
    $cpExtra = @()
    if (-not $RunJavaTests) {
        (Get-Content Dockerfile) -replace '^ARG RUN_TESTS=true$', 'ARG RUN_TESTS=false' | Set-Content -Encoding ASCII Dockerfile.skiptests
        $cpExtra = @("-f", "Dockerfile.skiptests")
    }
    Build-MinikubeImage "aegis-control-plane:0.1.0" "." "..\build-control-plane.log" $cpExtra
} finally { Pop-Location }
Write-Host "3/3 web console (React app + Node.js BFF)"
Build-MinikubeImage "aegis-web:0.1.0" "web" "build-web.log"

Step "Creating namespace and API-key secret"
$keyA = "sk_acme_" + [guid]::NewGuid().ToString("N").Substring(0, 16)
$keyB = "sk_globex_" + [guid]::NewGuid().ToString("N").Substring(0, 16)
$keysFile = Join-Path $Root ".aegis-keys.txt"
$jwtSecret = [guid]::NewGuid().ToString("N") + [guid]::NewGuid().ToString("N")
$adminPassword = [guid]::NewGuid().ToString("N").Substring(0, 16)
if (Test-Path $keysFile) {
    $saved = Get-Content $keysFile -Raw | ConvertFrom-StringData
    $keyA = $saved.KEY_A; $keyB = $saved.KEY_B
    if ($saved.JWT_SECRET) { $jwtSecret = $saved.JWT_SECRET }
    if ($saved.ADMIN_PASSWORD) { $adminPassword = $saved.ADMIN_PASSWORD }
    Write-Host "Reusing keys from .aegis-keys.txt"
}
"KEY_A=$keyA`nKEY_B=$keyB`nJWT_SECRET=$jwtSecret`nADMIN_PASSWORD=$adminPassword" | Set-Content -Encoding ASCII $keysFile
Write-Host "Keys are in .aegis-keys.txt (engine keys: acme = KEY_A, globex = KEY_B; console login: admin / ADMIN_PASSWORD)"
$nsYaml = & $K create namespace $Namespace --dry-run=client -o yaml
$nsYaml | & $K apply -f -
$secretYaml = & $K -n $Namespace create secret generic aegis-secrets "--from-literal=AEGIS_API_KEYS=acme:$keyA,globex:$keyB" --dry-run=client -o yaml
$secretYaml | & $K apply -f -
if ($LASTEXITCODE -ne 0) { throw "could not create the secret" }
# The control plane signs browser sessions with JWT_SECRET and calls the engine as tenant acme.
# The admin password applies when the console's user database is first created.
$cpSecretYaml = & $K -n $Namespace create secret generic aegis-control-plane "--from-literal=AEGIS_JWT_SECRET=$jwtSecret" `
    "--from-literal=AEGIS_ADMIN_PASSWORD=$adminPassword" "--from-literal=AEGIS_ENGINE_API_KEY=$keyA" --dry-run=client -o yaml
$cpSecretYaml | & $K apply -f -
if ($LASTEXITCODE -ne 0) { throw "could not create the control-plane secret" }

Step "Installing the Helm chart"
Invoke-Native helm lint deploy/helm/aegis -f deploy/helm/aegis/values-single-node.yaml
Invoke-Native helm upgrade --install $Release deploy/helm/aegis -n $Namespace `
    -f deploy/helm/aegis/values-single-node.yaml
# No helm --wait: a deployment that failed in an earlier attempt keeps its "progress deadline exceeded"
# state until it is restarted, so restart first and then wait on each rollout.
# the image tags do not change between builds: restart so rebuilt images are picked up
foreach ($d in @($Release, "$Release-control-plane", "$Release-web")) {
    Invoke-Native $K -n $Namespace rollout restart "deploy/$d"
}
foreach ($d in @($Release, "$Release-control-plane", "$Release-web")) {
    & $K -n $Namespace rollout status "deploy/$d" --timeout=420s
    if ($LASTEXITCODE -ne 0) {
        Write-Host "deploy/$d did not become ready: saving diagnostics to diagnose.txt" -ForegroundColor Yellow
        & (Join-Path $PSScriptRoot "diagnose.ps1") -Namespace $Namespace -Release $Release
        throw "deploy/$d did not become ready. Details are in diagnose.txt."
    }
}
Invoke-Native $K -n $Namespace get "pods,svc,pvc,networkpolicy"

if (-not $SkipTests) {
    Step "Running the end-to-end checks"
    $smokeArgs = @{ Namespace = $Namespace; Release = $Release; KeyA = $keyA; KeyB = $keyB; AdminPassword = $adminPassword }
    if (-not $enforcePolicies) { $smokeArgs["SkipNetworkPolicy"] = $true }
    & (Join-Path $PSScriptRoot "smoke-test.ps1") @smokeArgs
    if ($LASTEXITCODE -ne 0) { exit 1 }
}

Step "Opening the web console"
& (Join-Path $PSScriptRoot "open-app.ps1") -Namespace $Namespace -Release $Release -NoBrowser:$NoBrowser

Step "Done"
Write-Host "Later, double-click open-app-windows.cmd to open the console again."
if ($MinikubeHome) { Write-Host "In a new terminal, first run:   `$env:MINIKUBE_HOME = '$MinikubeHome'" }
Write-Host "Engine API directly:  & '$K' -n $Namespace port-forward svc/$Release 8080:80"
Write-Host "                      curl.exe -H `"x-api-key: $keyA`" http://localhost:8080/v1/tools"
