<#
.SYNOPSIS
  Measure the Aegis Shield with a cloud model as the stage-2 judge (Claude or OpenAI).

.DESCRIPTION
  1. Uses the same Python environment as the live benchmark (..\aegis-venv), creating it if needed.
  2. Asks for your API key if it is not already in ANTHROPIC_API_KEY / OPENAI_API_KEY.
     The key is typed hidden, lives only in this window's process and is never written to disk.
  3. Runs "aegis shield-eval" on the hand-written test sets with escalation "thorough"
     (the judge sees every user request and the uncertain band of content).
  4. If any set is still under the target (95%), runs again with escalation "all" (the judge sees
     every scan) and reports both. Results: results\shield\.

  Cost: about 300 judge calls for "thorough" and about 650 for "all" (short prompts, ~1-2k tokens each).

.EXAMPLE
  .\scripts\windows\shield-eval.ps1                       # Claude (asks for the key)
.EXAMPLE
  .\scripts\windows\shield-eval.ps1 -Provider openai -Model <model name>
#>
[CmdletBinding()]
param(
    [ValidateSet("anthropic", "openai")] [string]$Provider = "anthropic",
    [string]$Model = "",
    [double]$Target = 0.95,
    [string]$Python = ""
)
$ErrorActionPreference = "Continue"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root
. (Join-Path $PSScriptRoot "common.ps1")
$Venv = Join-Path (Split-Path $Root -Parent) "aegis-venv"

Step "Python environment ($Venv)"
$venvPy = Join-Path $Venv "Scripts\python.exe"
if (-not (Test-Path $venvPy)) { $venvPy = Join-Path $Venv "python.exe" }
if (-not (Test-Path $venvPy)) {
    $base = $Python
    if (-not $base -and (Get-Command py -ErrorAction SilentlyContinue)) { $base = "py" }
    if (-not $base) { $base = "python" }
    Write-Host "Creating a virtual environment with $base"
    Invoke-Native $base -m venv $Venv
    $venvPy = Join-Path $Venv "Scripts\python.exe"
}
Invoke-Native $venvPy -m pip install --quiet -e $Root
Write-Host "Aegis installed into the environment"

Step "API key"
$envName = if ($Provider -eq "anthropic") { "ANTHROPIC_API_KEY" } else { "OPENAI_API_KEY" }
if (-not [Environment]::GetEnvironmentVariable($envName)) {
    $secure = Read-Host "Paste your $Provider API key (input hidden; kept only in this window)" -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
    try { [Environment]::SetEnvironmentVariable($envName, [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr), "Process") }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}
if (-not [Environment]::GetEnvironmentVariable($envName)) { throw "No API key given." }
if (-not $Model) {
    if ($Provider -eq "anthropic") { $Model = "claude-sonnet-5-5" }
    else { throw "Give the OpenAI model name, e.g. -Model <name>" }
}
$Spec = "${Provider}:$Model"
Write-Host "Judge: $Spec"

$env:PYTHONIOENCODING = "utf-8"
foreach ($mode in @("thorough", "all")) {
    Step "Shield evaluation, escalation '$mode'"
    $out = "results\shield\$mode"
    & $venvPy -m aegis.cli shield-eval --judge $Spec --escalate $mode --out $out --min-detection $Target
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Every set reaches $([math]::Round($Target * 100))% with escalation '$mode'." -ForegroundColor Green
        break
    }
    if ($mode -eq "thorough") { Write-Host "Under target: escalating every scan to the judge and measuring again." -ForegroundColor Yellow }
    else { Write-Host "Still under target with every scan judged: see the errors listed in $out\shield-eval.json." -ForegroundColor Yellow }
}
[Environment]::SetEnvironmentVariable($envName, $null, "Process")

Step "Done"
Write-Host "Results: $Root\results\shield\ (a .md table and a .json with every miss per set)"
