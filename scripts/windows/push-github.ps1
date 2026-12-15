<#
.SYNOPSIS
  Publish this project to a new GitHub repository (or update it), using your own GitHub sign-in.
  Installs Git and the GitHub CLI with winget if they are missing. Refuses to push if a local
  secret (.aegis-keys.txt, the admin password or an engine key) would end up in the repository.
#>
[CmdletBinding()]
param(
    [string]$Name = "aegis-firewall",
    [ValidateSet("public", "private")][string]$Visibility = "public",
    [string]$Description = "Agent firewall against prompt injection: CaMeL-style isolation, provenance labels and a deterministic policy engine. Python engine, Spring Boot control plane, React + Node.js console, Helm/Kubernetes."
)
$ErrorActionPreference = "Continue"   # native tools report through exit codes, checked below
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
Set-Location $Root
. (Join-Path $PSScriptRoot "common.ps1")
$safe = "safe.directory=" + ($Root -replace '\\', '/')
function G { & git -c $safe @args; if ($LASTEXITCODE -ne 0) { throw "git $($args -join ' ') failed" } }

Step "Checking Git and the GitHub CLI"
if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    Invoke-Native winget install --id Git.Git -e --accept-source-agreements --accept-package-agreements
    Update-SessionPath
}
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Invoke-Native winget install --id GitHub.cli -e --accept-source-agreements --accept-package-agreements
    Update-SessionPath
}
foreach ($t in "git", "gh") {
    if (-not (Get-Command $t -ErrorAction SilentlyContinue)) { throw "$t was installed but is not on PATH yet: open a new window and run this again." }
}
Write-Host (& git --version); Write-Host ((& gh --version) | Select-Object -First 1)

Step "Signing in to GitHub"
& gh auth status 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host "A browser window opens: copy the one-time code shown here, paste it there and approve." -ForegroundColor Yellow
    & gh auth login --hostname github.com --git-protocol https --web
    if ($LASTEXITCODE -ne 0) { throw "GitHub sign-in did not complete." }
}
& gh auth setup-git | Out-Null
$me = (& gh api user | Out-String) | ConvertFrom-Json
Write-Host "Signed in as $($me.login)"

Step "Preparing the commit"
if (-not (Test-Path (Join-Path $Root ".git"))) { G init -b main | Out-Null }
if (-not (& git -c $safe config user.email)) {
    $display = if ($me.name) { $me.name } else { $me.login }
    G config user.name $display
    G config user.email "$($me.id)+$($me.login)@users.noreply.github.com"
}
G add -A
$staged = & git -c $safe diff --cached --name-only
# shell scripts must stay executable for CI on Linux
$staged | Where-Object { $_ -like "*.sh" } | ForEach-Object { G update-index --chmod=+x -- $_ }

# Safety: nothing secret may be staged
$bad = $staged | Where-Object { $_ -match '(^|/)\.aegis-keys\.txt$|\.log$|(^|/)diagnose\.txt$|(^|/)\.env$|node_modules/' }
if ($bad) { throw "refusing to commit local files: $($bad -join ', ')" }
$keysFile = Join-Path $Root ".aegis-keys.txt"
if (Test-Path $keysFile) {
    $saved = Get-Content $keysFile -Raw | ConvertFrom-StringData
    foreach ($k in $saved.Keys) {
        $v = [string]$saved[$k]
        if ($v.Length -ge 8) {
            & git -c $safe grep --cached -q -F -- $v
            if ($LASTEXITCODE -eq 0) { throw "refusing to push: the value of $k from .aegis-keys.txt appears in a committed file" }
        }
    }
}
Write-Host "No secrets staged ($(@($staged).Count) files)."

& git -c $safe diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    $msg = Join-Path $env:TEMP "aegis-commit-msg.txt"
    $custom = Join-Path $Root ".commit-message.txt"   # optional: the message for this update
    if (Test-Path $custom) {
        Copy-Item $custom $msg -Force
        G commit -q -F $msg
        Remove-Item $custom, $msg -ErrorAction SilentlyContinue
        Write-Host "Committed."
    } else {
    @"
Aegis: agent firewall against prompt injection

Python engine (planner/reader isolation, provenance labels, YAML policy engine,
approvals, crash-safe execution, replay, MCP), Spring Boot 3.5 control plane
(users, roles, JWT, audit), React 19 console behind a Node.js BFF, Helm chart,
CI and Windows/minikube deployment scripts.

Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
Claude-Session: https://claude.ai/code/session_0185bEx3mrxJLpBac2KES3uX
"@ | Set-Content -Encoding UTF8 $msg
    G commit -q -F $msg
    Remove-Item $msg -ErrorAction SilentlyContinue
    Write-Host "Committed."
    }
} else { Write-Host "Nothing new to commit." }

Step "Publishing to GitHub"
$full = "$($me.login)/$Name"
& gh repo view $full 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) {
    & gh repo create $full "--$Visibility" --description $Description --source . --remote origin --push
    if ($LASTEXITCODE -ne 0) { throw "could not create $full" }
} else {
    $remotes = & git -c $safe remote
    if ($remotes -notcontains "origin") { G remote add origin "https://github.com/$full.git" }
    G push -u origin main
}
& gh repo edit $full --add-topic prompt-injection --add-topic llm-security --add-topic ai-agents --add-topic spring-boot --add-topic react --add-topic kubernetes 2>$null | Out-Null

$url = "https://github.com/$full"
Write-Host ""
Write-Host "Published: $url" -ForegroundColor Green
Write-Host "CI runs on every push: $url/actions"
Start-Process $url
