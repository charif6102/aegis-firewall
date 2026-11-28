# Shared helpers for the Windows scripts (Windows PowerShell 5.1 and PowerShell 7).

function Step([string]$Message) {
    Write-Host ""
    Write-Host "==> $Message" -ForegroundColor Cyan
}

function Invoke-Native {
    # Run a native command and stop on a non-zero exit code.
    $exe = $args[0]
    $rest = @()
    if ($args.Count -gt 1) { $rest = $args[1..($args.Count - 1)] }
    & $exe @rest
    if ($LASTEXITCODE -ne 0) { throw "'$exe $($rest -join ' ')' failed with exit code $LASTEXITCODE" }
}

function Update-SessionPath {
    $env:Path = [Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
                [Environment]::GetEnvironmentVariable("Path", "User")
}

function Resolve-Kubectl {
    # Prefer kubectl on PATH; otherwise use the copy minikube downloads for "minikube kubectl".
    $cmd = Get-Command kubectl -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    & minikube kubectl -- version --client | Out-Null
    $roots = @()
    if ($env:MINIKUBE_HOME) { $roots += $env:MINIKUBE_HOME }
    $roots += (Join-Path $env:USERPROFILE ".minikube")
    $found = $roots | Where-Object { Test-Path $_ } |
        ForEach-Object { Get-ChildItem $_ -Recurse -Filter kubectl.exe -ErrorAction SilentlyContinue } |
        Sort-Object LastWriteTime | Select-Object -Last 1
    if ($found) { return $found.FullName }
    throw "kubectl not found: install it with  winget install Kubernetes.kubectl"
}

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Test-ClusterApi([string]$Kubectl) {
    & $Kubectl get --raw /readyz --request-timeout=8s 2>$null | Out-Null
    return ($LASTEXITCODE -eq 0)
}

function Repair-Minikube([string]$Kubectl) {
    # A Hyper-V VM can report "Running" while its API server is unreachable: after sleep or a reboot the
    # Default Switch hands it a new IP, or the VM is stuck after resuming. Refresh the IP first; restart if needed.
    if (Test-ClusterApi $Kubectl) { return }
    Write-Host "The cluster API does not answer: refreshing minikube's IP address..." -ForegroundColor Yellow
    & minikube update-context | Out-Null
    for ($i = 0; $i -lt 3; $i++) { if (Test-ClusterApi $Kubectl) { Write-Host "Cluster reachable again."; return }; Start-Sleep 5 }
    Write-Host "Still unreachable: restarting the minikube VM (your installed release and data are kept)..." -ForegroundColor Yellow
    & minikube stop | Out-Null
    & minikube start
    if ($LASTEXITCODE -ne 0) { throw "minikube could not restart. Run 'minikube delete' and then deploy-windows.cmd again." }
    & minikube update-context | Out-Null
    for ($i = 0; $i -lt 24; $i++) { if (Test-ClusterApi $Kubectl) { Write-Host "Cluster reachable again."; return }; Start-Sleep 5 }
    throw "The cluster API is still unreachable after a restart. Run 'minikube delete' and then deploy-windows.cmd again."
}

function Build-MinikubeImage([string]$Tag, [string]$Context, [string]$LogName, [string[]]$Extra = @()) {
    # minikube image build can exit 0 even when the build failed, so the output goes to a log
    # and the image is looked up afterwards.
    $log = Join-Path (Get-Location) $LogName
    $argLine = (@("image", "build", "-t", $Tag) + $Extra + @($Context)) -join " "
    Write-Host "   building $Tag (log: $LogName) ..."
    $sw = [Diagnostics.Stopwatch]::StartNew()
    cmd /c "minikube $argLine > `"$log`" 2>&1"
    $code = $LASTEXITCODE
    $present = (& minikube image ls 2>$null | Out-String) -match [regex]::Escape($Tag)
    if ($code -ne 0 -or -not $present) {
        Write-Host "---- last lines of $LogName ----" -ForegroundColor Yellow
        Get-Content $log -Tail 60 | ForEach-Object { Write-Host $_ }
        throw "image $Tag was not built (exit code $code). The full output is in $LogName."
    }
    Write-Host ("   done in {0:N0}s" -f $sw.Elapsed.TotalSeconds) -ForegroundColor Green
}
