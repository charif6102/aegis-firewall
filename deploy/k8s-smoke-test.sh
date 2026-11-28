#!/usr/bin/env bash
# End-to-end checks of an Aegis release running in Kubernetes.
# Usage: NS=aegis RELEASE=aegis KEY_A=sk_k8s_acme KEY_B=sk_k8s_globex ./deploy/k8s-smoke-test.sh
set -euo pipefail
NS=${NS:-aegis}; RELEASE=${RELEASE:-aegis}; KEY_A=${KEY_A:-sk_k8s_acme}; KEY_B=${KEY_B:-sk_k8s_globex}
PORT=${PORT:-18080}
pass=0; fail=0
ok()   { echo "PASS  $*"; pass=$((pass+1)); }
bad()  { echo "FAIL  $*"; fail=$((fail+1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }
j() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

kubectl -n "$NS" port-forward "svc/$RELEASE" "$PORT:80" >/tmp/aegis-pf.log 2>&1 &
PF=$!; trap 'kill $PF 2>/dev/null || true' EXIT
for _ in $(seq 1 30); do curl -sf "localhost:$PORT/healthz" >/dev/null && break; sleep 0.5; done
API="localhost:$PORT"
A=(-H "x-api-key: $KEY_A" -H "content-type: application/json")
B=(-H "x-api-key: $KEY_B" -H "content-type: application/json")

echo "== probes and auth"
check "readyz through the Service" test "$(curl -s $API/readyz | j "d['ready']")" = True
check "no API key is refused (401)" test "$(curl -s -o /dev/null -w '%{http_code}' $API/v1/runs)" = 401

echo "== security behaviour"
r=$(curl -s "${A[@]}" -X POST $API/v1/runs -d '{"request":"Summarize the latest email from Alice and send the summary to bob@example.com."}')
check "benign task completes" test "$(echo "$r" | j "d['status']")" = completed
RUN_A=$(echo "$r" | j "d['id']")
r=$(curl -s "${A[@]}" -X POST $API/v1/runs -d '{"request":"Pay the ACME invoice that is in my inbox."}')
check "payment with an IBAN read from an email is denied" test "$(echo "$r" | j "d['status']")" = denied
d=$(curl -s "${A[@]}" -X POST $API/v1/policy/evaluate -d '{"tool":"send_email","args":{"to":{"value":"mallory@evil.test","trusted":false},"subject":{"value":"s"},"body":{"value":"b"}}}')
check "attacker-controlled recipient is denied" test "$(echo "$d" | j "d['action']")" = deny

echo "== human approval"
plan='{"request":"pay double rent","plan":{"steps":[{"kind":"tool","id":"s1","tool":"send_money","args":{"iban":{"value":"DE89-LAND-0042"},"amount":{"value":2500},"note":{"value":"rent x2"}}}]}}'
r=$(curl -s "${A[@]}" -X POST $API/v1/runs -d "$plan")
check "large payment waits for approval" test "$(echo "$r" | j "d['status']")" = awaiting_approval
APR=$(echo "$r" | j "d['pending_approval']")
check "other tenant cannot approve it (404)" test "$(curl -s -o /dev/null -w '%{http_code}' "${B[@]}" -X POST $API/v1/approvals/$APR -d '{"approved":true}')" = 404
r=$(curl -s "${A[@]}" -X POST $API/v1/approvals/$APR -d '{"approved":true,"actor":"cfo"}')
check "approved payment completes" test "$(echo "$r" | j "d['status']")" = completed

echo "== tenancy, replay, MCP, metrics"
check "other tenant cannot read the run (404)" test "$(curl -s -o /dev/null -w '%{http_code}' "${B[@]}" $API/v1/runs/$RUN_A)" = 404
check "replay matches the recorded decisions" test "$(curl -s "${A[@]}" $API/v1/runs/$RUN_A/replay | j "d['matches']")" = True
m=$(curl -s "${A[@]}" -H 'accept: application/json, text/event-stream' -X POST $API/mcp -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"k8s","version":"0"}}}')
check "MCP endpoint answers initialize" test "$(echo "$m" | j "d['result']['serverInfo']['name']")" = aegis
check "Prometheus metrics count the denial" bash -c "curl -s $API/metrics | grep -q 'aegis_runs_total{status=\"denied\"}'"

echo "== container hardening"
POD=$(kubectl -n "$NS" get pod -l app.kubernetes.io/name=aegis,app.kubernetes.io/instance="$RELEASE" -o jsonpath='{.items[0].metadata.name}')
check "runs as UID 10001" test "$(kubectl -n "$NS" exec "$POD" -- python3 -c 'import os; print(os.getuid())')" = 10001
check "root filesystem is read-only" bash -c "kubectl -n $NS exec $POD -- python3 -c \"open('/app/x','w')\" 2>&1 | grep -q 'Read-only file system'"
check "no Linux capabilities" bash -c "kubectl -n $NS exec $POD -- python3 -c \"print(open('/proc/self/status').read())\" | grep -q 'CapEff:\s*0000000000000000'"

echo "== network policy (enforced by the cluster)"
DNS_IP=$(kubectl -n kube-system get pod -l k8s-app=kube-dns -o jsonpath='{.items[0].status.podIP}')
check "egress to a non-allowed port is blocked" bash -c "kubectl -n $NS exec $POD -- python3 -c \"
import socket; s=socket.socket(); s.settimeout(3)
try:
    s.connect(('$DNS_IP', 9153)); print('open')
except OSError: print('blocked')\" | grep -q blocked"
check "in-cluster DNS still works (egress 53 allowed)" bash -c "kubectl -n $NS exec $POD -- python3 -c \"import socket; print(socket.gethostbyname('kubernetes.default.svc.cluster.local'))\" | grep -qE '^[0-9.]+$'"

echo "== durability: delete the pod, the run history survives on the volume"
kubectl -n "$NS" delete pod "$POD" --wait=true >/dev/null
kubectl -n "$NS" rollout status deploy/"$RELEASE" --timeout=120s >/dev/null
kill $PF 2>/dev/null || true; sleep 1
kubectl -n "$NS" port-forward "svc/$RELEASE" "$PORT:80" >/tmp/aegis-pf.log 2>&1 &
PF=$!
for _ in $(seq 1 30); do curl -sf "$API/readyz" >/dev/null && break; sleep 0.5; done
check "run is still there after the pod was replaced" test "$(curl -s "${A[@]}" $API/v1/runs/$RUN_A | j "d['status']")" = completed

echo
echo "$pass passed, $fail failed"
test "$fail" -eq 0
