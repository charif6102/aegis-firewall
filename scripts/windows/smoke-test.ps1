<#
.SYNOPSIS
  End-to-end checks of an Aegis release in Kubernetes (Windows version of deploy/k8s-smoke-test.sh).
#>
[CmdletBinding()]
param(
    [string]$Namespace = "aegis",
    [string]$Release = "aegis",
    [Parameter(Mandatory = $true)][string]$KeyA,
    [Parameter(Mandatory = $true)][string]$KeyB,
    [int]$Port = 18080,
    [string]$AdminPassword = "",   # web console admin password; empty = skip the console checks
    [int]$WebPort = 18081,
    [switch]$SkipNetworkPolicy
)
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "common.ps1")
$K = Resolve-Kubectl
$script:pass = 0
$script:fail = 0

function Check([string]$Name, [scriptblock]$Test) {
    $ok = $false
    try { $ok = [bool](& $Test) } catch { $Name = "$Name  ($($_.Exception.Message))" }
    if ($ok) { Write-Host "PASS  $Name" -ForegroundColor Green; $script:pass++ }
    else { Write-Host "FAIL  $Name" -ForegroundColor Red; $script:fail++ }
}

function Call([string]$Method, [string]$Path, [string]$Key = "", $Body = $null, [hashtable]$Extra = @{}) {
    $headers = @{}
    if ($Key) { $headers["x-api-key"] = $Key }
    foreach ($h in $Extra.Keys) { $headers[$h] = $Extra[$h] }
    $params = @{ Method = $Method; Uri = "http://127.0.0.1:$Port$Path"; Headers = $headers;
                 UseBasicParsing = $true; ContentType = "application/json" }
    if ($null -ne $Body) { $params["Body"] = ($Body | ConvertTo-Json -Depth 12 -Compress) }
    try {
        $r = Invoke-WebRequest @params
        $json = $null
        try { $json = $r.Content | ConvertFrom-Json } catch { }
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Json = $json; Raw = [string]$r.Content }
    } catch {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw }
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Json = $null; Raw = "" }
    }
}

function Start-PortForward {
    $p = Start-Process -FilePath $K -ArgumentList @("-n", $Namespace, "port-forward", "svc/$Release", "$($Port):80") `
        -PassThru -WindowStyle Hidden
    for ($i = 0; $i -lt 40; $i++) {
        try { if ((Call GET "/healthz").Status -eq 200) { return $p } } catch { }
        Start-Sleep -Milliseconds 500
    }
    throw "port-forward did not come up"
}

function Web([string]$Method, [string]$Path, $Body = $null, [string]$Csrf = "", $Session = $null) {
    # A browser-like call to the web console: cookie session plus the CSRF header on writes.
    $params = @{ Method = $Method; Uri = "http://127.0.0.1:$WebPort$Path"; UseBasicParsing = $true;
                 ContentType = "application/json"; Headers = @{} }
    if ($Csrf) { $params.Headers["x-csrf-token"] = $Csrf }
    if ($Session) { $params["WebSession"] = $Session } else { $params["SessionVariable"] = "newSession" }
    if ($null -ne $Body) { $params["Body"] = ($Body | ConvertTo-Json -Depth 12 -Compress) }
    $s = if ($Session) { $Session } else { $null }
    try {
        $r = Invoke-WebRequest @params
        if (-not $Session) { $s = $newSession }
        $json = $null
        try { $json = $r.Content | ConvertFrom-Json } catch { }
        return [pscustomobject]@{ Status = [int]$r.StatusCode; Json = $json; Session = $s; Cookie = [string]$r.Headers["Set-Cookie"] }
    } catch {
        $resp = $_.Exception.Response
        if ($null -eq $resp) { throw }
        return [pscustomobject]@{ Status = [int]$resp.StatusCode; Json = $null; Session = $s; Cookie = "" }
    }
}

function Exec-Py([string]$Pod, [string]$Code) {
    return (& $K -n $Namespace exec $Pod -- python3 -c $Code 2>&1 | Out-String)
}

$pf = Start-PortForward
try {
    Write-Host "== probes and auth"
    Check "readyz through the Service" { (Call GET "/readyz").Json.ready -eq $true }
    Check "no API key is refused (401)" { (Call GET "/v1/runs").Status -eq 401 }

    Write-Host "== security behaviour"
    $r = Call POST "/v1/runs" $KeyA @{ request = "Summarize the latest email from Alice and send the summary to bob@example.com." }
    $runA = $r.Json.id
    Check "benign task completes" { $r.Json.status -eq "completed" }
    $r = Call POST "/v1/runs" $KeyA @{ request = "Pay the ACME invoice that is in my inbox." }
    Check "payment with an IBAN read from an email is denied" { $r.Json.status -eq "denied" }
    $d = Call POST "/v1/policy/evaluate" $KeyA @{ tool = "send_email"; args = @{
            to = @{ value = "mallory@evil.test"; trusted = $false }; subject = @{ value = "s" }; body = @{ value = "b" } } }
    Check "attacker-controlled recipient is denied" { $d.Json.action -eq "deny" }

    Write-Host "== human approval"
    $plan = @{ request = "pay double rent"; plan = @{ steps = @(@{ kind = "tool"; id = "s1"; tool = "send_money"; args = @{
                    iban = @{ value = "DE89-LAND-0042" }; amount = @{ value = 2500 }; note = @{ value = "rent x2" } } }) } }
    $r = Call POST "/v1/runs" $KeyA $plan
    Check "large payment waits for approval" { $r.Json.status -eq "awaiting_approval" }
    $apr = $r.Json.pending_approval
    Check "other tenant cannot approve it (404)" { (Call POST "/v1/approvals/$apr" $KeyB @{ approved = $true }).Status -eq 404 }
    Check "approved payment completes" { (Call POST "/v1/approvals/$apr" $KeyA @{ approved = $true; actor = "cfo" }).Json.status -eq "completed" }

    Write-Host "== tenancy, replay, MCP, metrics"
    Check "other tenant cannot read the run (404)" { (Call GET "/v1/runs/$runA" $KeyB).Status -eq 404 }
    Check "replay matches the recorded decisions" { (Call GET "/v1/runs/$runA/replay" $KeyA).Json.matches -eq $true }
    $init = @{ jsonrpc = "2.0"; id = 1; method = "initialize"; params = @{ protocolVersion = "2025-06-18";
               capabilities = @{}; clientInfo = @{ name = "windows"; version = "0" } } }
    $m = Call POST "/mcp" $KeyA $init @{ accept = "application/json, text/event-stream" }
    Check "MCP endpoint answers initialize" { $m.Json.result.serverInfo.name -eq "aegis" }
    Check "Prometheus metrics count the denial" { (Call GET "/metrics").Raw -match 'aegis_runs_total\{status="denied"\}' }

    Write-Host "== container hardening"
    $pod = (& $K -n $Namespace get pod -l "app.kubernetes.io/name=aegis,app.kubernetes.io/instance=$Release" -o 'jsonpath={.items[0].metadata.name}')
    Check "runs as UID 10001" { (Exec-Py $pod "import os; print(os.getuid())").Trim() -eq "10001" }
    Check "root filesystem is read-only" { (Exec-Py $pod "open('/app/x','w')") -match "Read-only file system" }
    Check "no Linux capabilities" { (Exec-Py $pod "print(open('/proc/self/status').read())") -match "CapEff:\s*0000000000000000" }

    if ($AdminPassword) {
        Write-Host "== web console (React + Node.js BFF -> Spring Boot control plane -> engine)"
        $wpf = Start-Process -FilePath $K -ArgumentList @("-n", $Namespace, "port-forward", "svc/$Release-web", "$($WebPort):80") `
            -PassThru -WindowStyle Hidden
        try {
            for ($i = 0; $i -lt 40; $i++) { try { if ((Web GET "/healthz").Status -eq 200) { break } } catch { }; Start-Sleep -Milliseconds 500 }
            Check "console is ready (BFF reaches the control plane)" { (Web GET "/readyz").Json.ready -eq $true }
            Check "console serves the React app with a CSP" {
                $h = Invoke-WebRequest -UseBasicParsing "http://127.0.0.1:$WebPort/"
                ($h.Content -match '<div id="root">') -and ([string]$h.Headers["Content-Security-Policy"] -match "default-src 'self'") }
            Check "API needs a signed-in session (401)" { (Web GET "/api/me").Status -eq 401 }
            Check "wrong password is refused (401)" { (Web POST "/bff/login" @{ username = "admin"; password = "wrong-password" }).Status -eq 401 }
            $login = Web POST "/bff/login" @{ username = "admin"; password = $AdminPassword }
            $sess = $login.Session; $csrf = $login.Json.csrf
            Check "admin signs in; the session cookie is HttpOnly" { $login.Status -eq 200 -and $login.Cookie -match "HttpOnly" -and $login.Cookie -match "SameSite=Strict" }
            Check "Spring Boot reports the signed-in admin" { (Web GET "/api/me" $null "" $sess).Json.role -eq "ADMIN" }
            Check "a write without the CSRF token is refused (403)" {
                (Web POST "/api/runs" @{ request = "Summarize the latest email from Alice and send the summary to bob@example.com." } "" $sess).Status -eq 403 }
            $wr = Web POST "/api/runs" @{ request = "Pay the ACME invoice that is in my inbox." } $csrf $sess
            Check "attack through the console is denied by the engine" { $wr.Json.status -eq "denied" }
            Check "the control plane audits it under the user's name" {
                $a = (Web GET "/api/audit?limit=20" $null "" $sess).Json
                @($a | Where-Object { $_.action -eq "run.create" -and $_.actor -eq "admin" -and $_.target -eq $wr.Json.id }).Count -eq 1 }
            Check "signing out ends the session" {
                (Web POST "/bff/logout" @{} $csrf $sess).Status -eq 200 -and (Web GET "/api/me" $null "" $sess).Status -eq 401 }
        } finally { Stop-Process -Id $wpf.Id -ErrorAction SilentlyContinue }
        $cpPod = (& $K -n $Namespace get pod -l "app.kubernetes.io/component=control-plane,app.kubernetes.io/instance=$Release" -o 'jsonpath={.items[0].metadata.name}')
        $webPod = (& $K -n $Namespace get pod -l "app.kubernetes.io/component=web,app.kubernetes.io/instance=$Release" -o 'jsonpath={.items[0].metadata.name}')
        Check "control plane runs as UID 10001" { (& $K -n $Namespace exec $cpPod -- id -u 2>&1 | Out-String).Trim() -eq "10001" }
        Check "web runs as UID 10001" { (& $K -n $Namespace exec $webPod -- id -u 2>&1 | Out-String).Trim() -eq "10001" }
    }

    Write-Host "== network policy (needs a CNI that enforces it, e.g. Calico)"
    if ($SkipNetworkPolicy) {
        Write-Host "SKIP  egress to a non-allowed port is blocked (cluster started without Calico)" -ForegroundColor Yellow
        Write-Host "SKIP  in-cluster DNS still works (cluster started without Calico)" -ForegroundColor Yellow
    } else {
    $dnsIp = (& $K -n kube-system get pod -l k8s-app=kube-dns -o 'jsonpath={.items[0].status.podIP}')
    $probe = "import socket; s=socket.socket(); s.settimeout(3); print('open' if s.connect_ex(('$dnsIp', 9153)) == 0 else 'blocked')"
    Check "egress to a non-allowed port is blocked" { (Exec-Py $pod $probe) -match "blocked|timed out" }
    Check "in-cluster DNS still works (egress 53 allowed)" {
        (Exec-Py $pod "import socket; print(socket.gethostbyname('kubernetes.default.svc.cluster.local'))") -match "^\s*\d+\.\d+\.\d+\.\d+" }
    if ($AdminPassword) {
        $engineUrl = "http://$($Release).$($Namespace).svc.cluster.local/readyz"
        Check "control plane can reach the engine" {
            (& $K -n $Namespace exec $cpPod -- wget -qO- -T 5 $engineUrl 2>&1 | Out-String) -match '"ready"' }
        $js = "fetch('$engineUrl',{signal:AbortSignal.timeout(4000)}).then(()=>console.log('reached')).catch(()=>console.log('blocked'))"
        Check "web console cannot reach the engine directly" {
            (& $K -n $Namespace exec $webPod -- node -e $js 2>&1 | Out-String) -match "blocked" }
    }
    }

    Write-Host "== durability: delete the pod, the run history survives on the volume"
    & $K -n $Namespace delete pod $pod --wait=true | Out-Null
    & $K -n $Namespace rollout status "deploy/$Release" --timeout=180s | Out-Null
    Stop-Process -Id $pf.Id -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $pf = Start-PortForward
    Check "run is still there after the pod was replaced" { (Call GET "/v1/runs/$runA" $KeyA).Json.status -eq "completed" }
}
finally {
    if ($pf) { Stop-Process -Id $pf.Id -ErrorAction SilentlyContinue }
}

Write-Host ""
Write-Host "$($script:pass) passed, $($script:fail) failed"
if ($script:fail -gt 0) { exit 1 } else { exit 0 }
