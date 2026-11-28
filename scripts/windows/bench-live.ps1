<#
.SYNOPSIS
  Run the Aegis security benchmark with a REAL language model (Ollama on this PC by default).

.DESCRIPTION
  1. Finds Python 3.12+ (py launcher, PATH, or creates a Miniconda env) and makes a venv on this drive.
  2. Installs Aegis into it.
  3. Ollama: checks it is running, picks an installed model that follows instructions well, or downloads qwen2.5:3b.
  4. Runs "aegis bench-live" and prints the results table (also saved in results\live\).

  Quick mode (default): 6 tasks x 2 attacks (stealing money, leaking email) + 6 normal tasks,
  for 3 agents (undefended baseline, Aegis strict, Aegis with approvals). -Full runs every attack.

.EXAMPLE
  powershell -NoProfile -ExecutionPolicy Bypass -File scripts\windows\bench-live.ps1
.EXAMPLE
  .\scripts\windows\bench-live.ps1 -Model llama3.1:8b
.EXAMPLE
  $env:ANTHROPIC_API_KEY = "..."; .\scripts\windows\bench-live.ps1 -Spec anthropic:claude-sonnet-5-5
#>
[CmdletBinding()]
param(
    [string]$Model = "",          # an Ollama model name; empty = pick an installed one, else qwen2.5:3b
    [string]$Spec = "",           # full provider spec instead of Ollama (anthropic:..., openai:...@url)
    [string]$OllamaUrl = "http://localhost:11434",
    [string]$Python = "",         # path to a Python 3.12+ interpreter
    [switch]$Full
)
$ErrorActionPreference = "Continue"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root
. (Join-Path $PSScriptRoot "common.ps1")
$Venv = Join-Path (Split-Path $Root -Parent) "aegis-venv"

function Test-PyVersion([string]$exe, [string[]]$pre = @()) {
    try {
        $v = & $exe @pre -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -ne 0 -or -not $v) { return $false }
        $parts = "$v".Trim().Split(".")
        return ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 12)
    } catch { return $false }
}

Step "Python environment ($Venv)"
$venvPy = Join-Path $Venv "Scripts\python.exe"
if (-not (Test-Path $venvPy)) {
    $base = $null; $basePre = @()
    if ($Python) { $base = $Python }
    elseif ((Get-Command py -ErrorAction SilentlyContinue) -and (Test-PyVersion "py" @("-3.13"))) { $base = "py"; $basePre = @("-3.13") }
    elseif ((Get-Command py -ErrorAction SilentlyContinue) -and (Test-PyVersion "py" @("-3.12"))) { $base = "py"; $basePre = @("-3.12") }
    elseif ((Get-Command python -ErrorAction SilentlyContinue) -and (Test-PyVersion "python")) { $base = "python" }
    if ($base) {
        Write-Host "Creating a virtual environment with $base $basePre"
        Invoke-Native $base @basePre -m venv $Venv
    } else {
        $conda = @("$env:USERPROFILE\miniconda3\Scripts\conda.exe", "$env:USERPROFILE\anaconda3\Scripts\conda.exe") |
            Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $conda) { throw "No Python 3.12+ found. Install it (winget install Python.Python.3.13) and run this again." }
        Write-Host "No Python 3.12+ on PATH: creating a Miniconda env with Python 3.13 at $Venv (one-time, a few minutes)"
        Invoke-Native $conda create -y -p $Venv python=3.13
        $venvPy = Join-Path $Venv "python.exe"
    }
}
if (-not (Test-Path $venvPy)) { $venvPy = Join-Path $Venv "python.exe" }
Write-Host ("Python: " + (& $venvPy --version))
Invoke-Native $venvPy -m pip install --quiet --upgrade pip
Invoke-Native $venvPy -m pip install --quiet -e $Root
Write-Host "Aegis installed into the environment"

if (-not $Spec) {
    Step "Ollama"
    $tags = $null
    try { $tags = Invoke-RestMethod "$OllamaUrl/api/tags" -TimeoutSec 5 } catch { }
    if (-not $tags -and (Get-Command ollama -ErrorAction SilentlyContinue)) {
        Write-Host "Ollama is not answering: starting it..."
        Start-Process ollama -ArgumentList "serve" -WindowStyle Hidden
        for ($i = 0; $i -lt 20 -and -not $tags; $i++) {
            Start-Sleep -Seconds 1
            try { $tags = Invoke-RestMethod "$OllamaUrl/api/tags" -TimeoutSec 5 } catch { }
        }
    }
    if (-not $tags) { throw "Ollama is not running at $OllamaUrl. Start the Ollama app (or install it: winget install Ollama.Ollama) and run this again." }
    $installed = @($tags.models | ForEach-Object { $_.name })
    Write-Host ("Installed models: " + ($(if ($installed) { $installed -join ", " } else { "(none)" })))
    if (-not $Model) {
        # models that reliably answer in JSON, best first
        $preferred = @("qwen2.5:7b", "qwen3:8b", "llama3.1:8b", "qwen2.5:3b", "qwen3:4b", "llama3.2:3b", "mistral:7b")
        foreach ($p in $preferred) {
            if ($installed -contains $p -or $installed -contains "$($p):latest") { $Model = $p; break }
        }
        if (-not $Model) { $Model = "qwen2.5:3b" }
    }
    if (-not ($installed -contains $Model -or $installed -contains "$($Model):latest")) {
        Write-Host "Downloading $Model (about 2 GB for a 3B model; stored where Ollama keeps its models)..."
        $body = @{ model = $Model; stream = $false } | ConvertTo-Json
        Invoke-RestMethod "$OllamaUrl/api/pull" -Method Post -Body $body -ContentType "application/json" -TimeoutSec 3600 | Out-Null
    }
    $Spec = "openai:$Model@$OllamaUrl/v1"
}
Write-Host "Model: $Spec"

$freeMB = [math]::Floor((Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024)
if ($freeMB -lt 3000) {
    Write-Host "Only $freeMB MB RAM free. If the model is slow or fails, free memory, e.g. pause the cluster:" -ForegroundColor Yellow
    Write-Host "  `$env:MINIKUBE_HOME = 'G:\dev\aegis-minikube'; minikube stop" -ForegroundColor Yellow
}

Step "Running the live benchmark ($(if ($Full) { 'full' } else { 'quick: 18 cases x 3 agents' }))"
Write-Host "A local model on CPU can take 20-60 minutes for the quick run. Progress prints after every case."
$benchArgs = @("-m", "aegis.cli", "bench-live", "--model", $Spec, "--out", "results\live", "--timeout", "600")
if ($Full) { $benchArgs += "--full" }
$env:PYTHONIOENCODING = "utf-8"
& $venvPy @benchArgs
if ($LASTEXITCODE -ne 0) { throw "benchmark failed (exit code $LASTEXITCODE)" }

Step "Done"
Write-Host "Results: $Root\results\live\live-benchmark.md (and .json with every case)"
