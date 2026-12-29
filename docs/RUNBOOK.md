# Aegis on-call runbook

One section per alert in `deploy/helm/aegis/templates/observability.yaml`. Each gives what it means, how to confirm it, and what to do. Dashboards: "Aegis agent firewall" in Grafana.

## AegisErrorBudgetBurnFast

**Meaning.** More than 1.44% of API requests fail with 5xx over the last hour (and still over the last 5 minutes). At this rate the 30-day budget of a 99.9% SLO is gone in about two days. Pages.

**Confirm.** Dashboard panel "Error-budget burn rate"; `sum by (route, status) (rate(aegis_http_requests_total{status=~"5.."}[5m]))` to see which route fails.

**Act.**
1. `kubectl -n aegis get pods` and recent events: crash loops, OOM kills, failed probes.
2. `/readyz` failing everywhere usually means PostgreSQL: check the CloudNativePG cluster (`kubectl cnpg status aegis-pg` if the plugin is installed) and connection count against `max_connections`.
3. Only `/v1/runs` failing: check the model provider (see AegisLLMProviderFailing) and recent policy changes (`kubectl -n aegis rollout history deploy/aegis`).
4. Roll back a bad release with `helm rollback aegis <revision>`; run history is in PostgreSQL and survives it.

## AegisErrorBudgetBurnSlow

Same signal at 6x over 6 hours. Ticket, not page: investigate during working hours with the steps above.

## AegisQueueBacklog

**Meaning.** The oldest queued run has waited more than `prometheusRules.maxQueueWaitSeconds` (default 60 s) for 5 minutes. Users of asynchronous runs are waiting.

**Confirm.** Panel "Queue: depth and oldest wait". Compare with "Runs by outcome": if runs complete but slowly, workers are saturated; if nothing completes, workers are stuck.

**Act.**
1. Workers saturated: check KEDA scaled up (`kubectl -n aegis get scaledobject,hpa`); raise `worker.keda.maxReplicas` or `config.workerConcurrency`.
2. Workers stuck: the model provider is slow or down (planning holds a run); see AegisLLMProviderFailing.
3. Database: claims use `FOR UPDATE SKIP LOCKED` on an index; a long-running transaction or lock (check `pg_stat_activity`) can still slow them.

## AegisRunTakeovers

**Meaning.** More than 5 runs in 15 minutes were taken over after their owner's lease expired: engine pods are dying mid-run. No run executes twice (leases and idempotency keys), but users see delays and some runs go to a human as "in doubt".

**Act.** Find why pods die: `kubectl -n aegis get pods` restart counts, `kubectl describe pod` for OOMKilled (raise memory limits), node drains (check the PDB), failed liveness probes under CPU starvation (raise CPU requests).

## AegisLeaseConflicts

**Meaning.** A pod lost a run it was still driving: it stalled for longer than `config.leaseSeconds` and another pod took the run over. The stalled pod stopped immediately.

**Act.** Usually CPU throttling or a very long pause. Raise the CPU request or `config.leaseSeconds` (crash recovery then takes correspondingly longer). Check `container_cpu_cfs_throttled_seconds_total` for the engine pods.

## AegisRateLimitDegraded

**Meaning.** Redis/Valkey is unreachable. Each pod now limits requests on its own, so a tenant can get up to N times its limit with N pods. Web sessions are also affected: the BFF answers 503 and fails readiness rather than signing users out.

**Act.** Restore Redis (`kubectl -n aegis get pods -l app.kubernetes.io/name=aegis-valkey`, or the managed service's status page). Nothing to clean up afterwards; limits and sessions resume.

## AegisAttackCampaign

**Meaning.** Blocked tool calls exceed `prometheusRules.attackDenialsPer10m` (default 50) in 10 minutes. Aegis is stopping them, but someone is sending or planting injected instructions at scale.

**Act.**
1. Panel "Policy blocks by rule": which rule fires (`invariant:untrusted-sensitive` means untrusted data tried to drive a sensitive argument such as an IBAN or a recipient).
2. Find the sources: `GET /v1/runs?limit=100` for the affected tenant, then `/v1/runs/{id}/events` to see which document or email the denied value came from.
3. Inform the tenant; block the sender or source at its origin (mail filtering, document store). Do not loosen the policy to make the alert stop.

## AegisPolicyDivergence

**Meaning.** Engine pods enforce different security policies (different `aegis_policy_info` digests) for 5 minutes. Some requests are judged by an old policy.

**Act.**
1. `count by (digest) (aegis_policy_info)` shows the versions and how many pods run each.
2. A ConfigMap change rolls the pods (checksum annotation); a stuck rollout leaves old pods running: `kubectl -n aegis rollout status deploy/aegis deploy/aegis-worker`.
3. After an API reload (`POST /v1/policy/reload`), pods whose copy of the ConfigMap lags retry for 2 minutes. If they still differ, restart them: `kubectl -n aegis rollout restart deploy/aegis deploy/aegis-worker`.

## AegisLLMProviderFailing

**Meaning.** More than 20% of runs fail over 15 minutes, usually because the model provider errors, times out or rate-limits.

**Act.** Check the provider's status page and `aegis_llm_calls_total` by provider. The planner setting is a fallback chain (`config.planner: "anthropic:...,openai:..."`): add or reorder providers and `helm upgrade`. Check that the API keys in `aegis-secrets` are valid.

## AegisShieldDetections

**What it means.** The shield flagged or blocked more values than usual in the last 10 minutes
(`aegis_shield_verdicts_total{action!="allow"}`). Flagged content is not lost: it is tainted, and the
`flagged_outbound` invariant holds any step that would carry it out of the system for a human.

**What to do.**
1. Dashboard → *Shield verdicts by category*: one category spiking (usually `prompt_injection`) points to
   a campaign; many categories at once after a deploy points to a model or constitution change.
2. Open a few affected runs (*Runs* → events of type `shield`): the verdict names the category, the score,
   the rule or classifier, and the view the finding came from (`hidden`, `base64`, `tags`...).
3. Campaign: find the common sender, domain or document and block it at the source (mail filter,
   connector allow-list). The approvals queue will fill; reject cards that point at unknown parties.
4. False positives after a change: roll back the image, or set `config.shield: false` temporarily (the
   policy invariants still protect sensitive arguments without it). Add the text to
   `tests/data/` as a benign example, retrain (`python -m aegis.shield.train`) and redeploy.

## AegisToolHeld

**What it means.** At startup, on a recheck or after an approval on another replica, a tool was held:
its description or schema contains hidden instructions (tool poisoning), or its manifest differs from
the version an admin approved (a "rug pull" by an upstream MCP server). A held tool is hidden from the
planner and every call to it is denied (`invariant:tool-integrity`).

**What to do.**
1. Console → *Posture* → *Tool integrity*: the row shows what was found (`hidden_instruction_tag`,
   `shadowing`, `secret_path`…) or which manifest fields changed.
2. Changed tool: compare with the upstream server's release notes. Unexplained change → keep it held and
   contact the server's owner; explained → *Approve this version* (admins only, audited).
3. Poisoned description: do not approve. Remove the upstream or override the tool in `mcp_upstreams`.
4. `POST /v1/tools/integrity/recheck` re-runs the check without a restart.

## AegisMonitoredRuleWouldBlock

**What it means.** A rule shipped with `mode: monitor` (or the whole policy with `mode: monitor`) would
have denied or held more calls than the threshold. Nothing was blocked: this is the measurement phase of
a rollout.

**What to do.** Look at `aegis_policy_monitored_total` by rule and the *Simulate a policy change* card
(Policy page) with the same rule: if the would-be blocks are attacks, enforce the rule (remove `mode:
monitor`); if they are legitimate traffic, narrow the rule's `when` before enforcing it.
