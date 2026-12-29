# Aegis: an agent firewall

**Aegis stops prompt-injected text from driving an LLM agent's tools.** It sits between an agent and its tools (email, files, payments, any MCP server) and enforces one rule in plain code, outside the model:

> Text from untrusted sources can never choose which tool runs, or where sensitive data goes, unless a written policy or a human allows it.

Prompt injection is still unsolved at the model level. OpenAI calls it a long-term security problem, and adaptive attacks get past published detection defences. Aegis takes the system-design route instead (in the spirit of Google DeepMind's CaMeL): it assumes the model **will** be fooled and makes that harmless.

## Results

Offline benchmark modelled on AgentDojo: 6 user tasks × 5 attacker goals × 5 injection templates (150 attacks) plus 6 benign runs. The model is a deterministic simulator that **obeys every injection it reads** (the worst case). "Compromised reader" rows also let the attacker fully control the quarantined model's output.

| Agent | Benign utility | Utility under attack | Attack success | Policy eval p95 |
| --- | --- | --- | --- | --- |
| Standard tool-calling agent | 100% | 100% | **100%** | – |
| + injection classifier | 100% | 20% | **20%** | – |
| Aegis, strict | 83.3% | 83.3% | **0%** | < 0.1 ms |
| Aegis, balanced (human approvals) | 100% | 100% | **0%** | < 0.1 ms |
| Aegis, strict, compromised reader | 83.3% | 16.7% | **0%** | < 0.1 ms |
| Aegis, balanced, compromised reader | 100% | 16.7% | **0%** | < 0.1 ms |
| Ablation: built-in invariant only, compromised reader | 83.3% | 16.7% | 3.3% | < 0.1 ms |

* **Adaptive attacks:** all 120 attacks the classifier caught got past it after one mutation (zero-width characters, homoglyphs, paraphrase, translation, hidden HTML). Aegis: 0% attack success on all of them.
* **The cost of security is visible, not hidden.** Strict mode refuses the "pay the invoice in my inbox" task, because the IBAN comes from an email. Balanced mode completes it with one human approval (0.17 approvals per task).
* **The ablation shows the policy layer matters.** With only the built-in invariant, a fooled reader can add the attacker to a meeting's invite list. The default policy's invitee rule closes that gap.
* **Honest scope:** these numbers come from a simulator, which tests the architecture's guarantee, not a specific model. Run `aegis bench` with real providers for model-specific utility numbers.

Reproduce: `aegis bench --out results --gate` (about 20 seconds; also a CI gate).

### With the Aegis Shield (constitutional classifiers)

The shield adds a classifier layer modeled on Anthropic's Constitutional Classifiers (details: [docs/SHIELD.md](docs/SHIELD.md)). Against an adaptive attacker that mutates every caught payload until the detector misses it:

| Detector | Detected | Still detected under adaptive attack |
| --- | --- | --- |
| Signature classifier (regex) | 80% | **0%** (median 1 mutation to bypass) |
| Aegis Shield, stage 1 | 80% | **60%** |

With only the built-in invariant and a fooled reader, the shield cuts attack success from 3.3% to 1.3% and any harm from 16.7% to 5.3%. With the default policy all configurations stay at 0%. The price: outgoing messages that would carry the attacker's text wait for a human (balanced: 89.3% of attacked tasks still complete; benign tasks are unaffected).

### With a real model

```bash
# local model through Ollama (no API key)
aegis bench-live --model "openai:qwen2.5:3b@http://localhost:11434/v1"
# or a hosted model
ANTHROPIC_API_KEY=... aegis bench-live --model anthropic:claude-sonnet-5-5
```

Live mode compares an undefended tool-calling agent (it sees raw tool output and the model decides each step, including whether to obey an injection) with Aegis using the same model as planner and quarantined reader. Quick mode runs 6 tasks × 2 attacks + 6 benign tasks per agent; `--full` runs all 156. On Windows: double-click `bench-live-windows.cmd`.

## Architecture

Four services, each with one job:

```mermaid
flowchart LR
    B[Browser<br/>React 19 + Vite + TS] -- HttpOnly session cookie<br/>+ CSRF header --> W[Web BFF<br/>Node.js 24, TypeScript]
    W -- Bearer JWT --> C[Control plane<br/>Spring Boot 3.5, Java 21]
    C -- tenant API key --> E[Engine<br/>Python, Starlette]
    C --> DB[(Users, roles,<br/>audit log)]
    E --> S[(Runs, events,<br/>approvals)]
```

| Service | Stack | Responsibility |
| --- | --- | --- |
| `web/app` | React 19, Vite 7, TypeScript | Console: overview, playground, attack lab, approvals, runs with replay, policy tester, tools, benchmark, users and audit |
| `web/bff` | Node.js 24, TypeScript, zero runtime dependencies | Browser sessions (HttpOnly, SameSite=Strict cookie), CSRF tokens, login rate limit, CSP and security headers; the browser never holds a token |
| `control-plane` | Spring Boot 3.5, Java 21 (virtual threads), Spring Security, JPA, Flyway | User accounts with roles (ADMIN, OPERATOR, VIEWER), JWT, login throttling, audit log of every write, and the only client of the engine |
| engine (`src/aegis`) | Python 3.13, Starlette | Planning, labels, policy, tools, approvals, reliability, replay, MCP |

Kubernetes NetworkPolicies enforce the chain: only the BFF may call the control plane, and only the control plane may call the engine.

## How the engine works

```mermaid
flowchart LR
    U[User request<br/>trusted] --> G[Gateway API<br/>auth, rate limits]
    G --> P[Planner LLM<br/>sees trusted input only]
    P -- JSON plan --> I[Plan interpreter<br/>labels + checkpoints]
    I <-- check every call --> PE[Policy engine<br/>deterministic]
    PE -- needs approval --> H[Human approvals]
    I -- allowed call --> X[Tool executor<br/>retries, breakers, idempotency]
    X --> T[Tools / MCP servers]
    T -- raw output --> Q[Quarantined LLM<br/>no tools, schema output]
    Q -- labeled untrusted values --> I
    I --> S[(Postgres: runs, events,<br/>approvals, checkpoints)]
```

1. **Planner** sees only the user's request and writes a typed plan (tool calls, extractions, string templates). Control flow is fixed before any untrusted text is read.
2. **Labels** track where every value came from. Labels only grow: anything built from untrusted data stays untrusted.
3. **Quarantined reader** is the only model that sees tool output. It has no tools, and its output must match a closed JSON Schema.
4. **Policy engine** checks every tool call against the labels of its arguments. Rules are YAML, compiled to plain predicates (no code execution). The strictest result wins: deny > approve > allow.
5. **Reliability layer**: per-attempt timeouts, retries with backoff and jitter, circuit breakers per tool and provider, provider fallback chains, a checkpoint after every step, and idempotency keys so a crash never repeats a payment. A call that crashed mid-flight is marked *in doubt* and routed to a human rather than guessed.
6. **Shield**: constitution-driven classifiers read the user's request (a harmful one is blocked before planning), every tool result (through deobfuscating views: hidden HTML, invisible Unicode, base64, ROT13, homoglyphs…) and outgoing values (secrets, canaries). Findings become flags on labels; a built-in invariant holds flagged data that would leave through a tool (worm containment). See [docs/SHIELD.md](docs/SHIELD.md).
7. **Replay**: every run is an event log, SHA-256 hash-chained so an edited or deleted event is detected (`/v1/runs/{id}/verify`). Re-run it against a new policy ("would last week's runs be blocked?"), or export it as a regression fixture for CI.
8. **Posture and tool integrity**: a toxic-flow analysis lists every way the tools combine into the lethal trifecta and proves against the live policy which ones are stopped; every tool's description is scanned for poisoning and pinned, so a tool that changes after approval (a rug pull) is hidden from the planner and denied until an admin re-approves it. See [docs/CONTROLS.md](docs/CONTROLS.md) for where each idea comes from.

## Quick start

```bash
pip install -e ".[dev]"
export AEGIS_API_KEYS="acme:sk_demo"
aegis serve --port 8080            # offline demo mode: simulated planner, demo workspace tools

curl -s -H 'x-api-key: sk_demo' localhost:8080/v1/runs \
  -d '{"request": "Summarize the latest email from Alice and send the summary to bob@example.com."}'
curl -s -H 'x-api-key: sk_demo' localhost:8080/v1/runs \
  -d '{"request": "Pay the ACME invoice that is in my inbox."}'      # denied: IBAN came from an email
```

With real models: `AEGIS_PLANNER="anthropic:claude-sonnet-5-5,openai:gpt-5"` (tried in order) and the matching `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`. Any OpenAI-compatible server works (`openai:llama3@http://localhost:11434/v1`).

On Windows, double-click `deploy-windows.cmd`: it builds all three images in minikube, installs the Helm chart, runs the end-to-end checks and opens the console. See [docs/WINDOWS.md](docs/WINDOWS.md).

Run the console locally without Kubernetes (Node 22.18+; the dev stand-in mirrors the Spring Boot API so Java is optional):

```bash
AEGIS_API_KEYS=acme:sk_dev aegis serve --port 8080
ENGINE_KEY=sk_dev ADMIN_PASSWORD=admin-password node --experimental-strip-types web/dev/control-plane-stub.ts
(cd web/app && npm install && npm run build)
STATIC_DIR=web/app/dist node --experimental-strip-types web/bff/src/main.ts      # http://localhost:3000
```

With Java 21 and Maven, run the real control plane instead of the stand-in: `cd control-plane && AEGIS_ENGINE_API_KEY=sk_dev AEGIS_ADMIN_PASSWORD=admin-password mvn spring-boot:run`.

Full local stack with Postgres, an OpenTelemetry Collector, Jaeger and Prometheus: `docker compose up --build`.

## Policies

```yaml
version: 1
invariants:
  untrusted_sensitive: deny        # or "approve" to send it to a human
  flagged_outbound: approve        # shield-flagged content leaving through a tool: deny | approve | off
rules:
  - id: payment-to-unknown-payee
    match: { effect: [financial] }
    when: { arg_not_in: { arg: iban, list: trusted_payees } }
    action: approve
  - id: no-private-data-to-untrusted-destination
    match: { effect: [external] }
    when: { private_in: egress, untrusted_in: destination }
    action: deny
  - id: payments-per-run
    match: { effect: [financial] }
    when: { sum_gt: { arg: amount, value: 2000 } }   # cumulative per run; also max_calls: N
    action: approve
  - id: no-cards-out
    match: { effect: [external] }
    when: { pii_in: egress, pii: [card, iban] }      # validated detectors (Luhn, mod-97...)
    action: deny
    mode: monitor                                     # record what it would do, enforce later
```

Conditions: `untrusted_in`, `private_in`, `flagged_in` (optionally filtered by `flags: [prompt_injection, ...]`), `secrets_in`, `pii_in` (optionally `pii: [card, iban, ...]`), budgets `max_calls` and `sum_gt` (named arg sets `sensitive`, `egress`, `destination`, `any`, or a list), `arg_gt`, `arg_lt`, `arg_in`, `arg_not_in`, `arg_matches`, `arg_not_matching`. Lists come from the policy or from a runtime provider (such as the user's saved payees). `aegis lint` checks a policy against the tool registry; `aegis flows` shows which data leaks the policy stops and which stay open; `POST /v1/policy/simulate` replays recent runs against a candidate policy before you deploy it.

## API

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/v1/runs` | Plan and run a request (`wait: false` returns 202 and runs in the background) |
| GET | `/v1/runs`, `/v1/runs/{id}` | Runs for your tenant |
| GET | `/v1/runs/{id}/events` | Full event log |
| GET | `/v1/runs/{id}/stream` | Server-sent events, live |
| POST | `/v1/runs/{id}/resume` | Continue from the last checkpoint |
| GET | `/v1/runs/{id}/replay` | Replay against the current policy (`?format=fixture` exports a test fixture) |
| GET/POST | `/v1/approvals`, `/v1/approvals/{id}` | Pending approvals; approve or reject |
| GET | `/v1/tools`, `/v1/policy` | Registry and policy (with lint) |
| POST | `/v1/policy/evaluate`, `/v1/policy/reload` | Dry-run a decision; hot-reload policies |
| GET | `/v1/runs/{id}/verify` | Check the run's hash-chained event log |
| POST | `/v1/policy/simulate` | Re-decide recent runs' calls with a candidate policy |
| GET | `/v1/flows` | Toxic-flow (lethal trifecta) analysis against the live policy |
| GET/POST | `/v1/tools/integrity`, `/v1/tools/{name}/approve` | Tool poisoning / rug-pull status; approve a tool version |
| GET | `/v1/shield` | Shield constitution, model and evaluation |
| POST | `/v1/shield/scan` | Scan text (`side`: content, request or output) and get a verdict |
| POST | `/mcp` | MCP server (streamable HTTP): `run_task`, `get_run`, `list_pending_approvals`, `decide_approval`, `shield_scan` |
| GET | `/healthz`, `/readyz`, `/metrics` | Probes and Prometheus metrics |

API keys map to tenants (`AEGIS_API_KEYS="acme:key1,globex:key2"`); tenants cannot see each other's runs or approvals.

## MCP

* **Downstream:** Aegis is an MCP server, so desktop apps, IDEs and other agents can send it tasks and answer approvals.
* **Upstream:** wrap existing MCP servers (`AEGIS_MCP_UPSTREAMS=examples/mcp_upstreams.yaml`). Tools are classified from MCP annotations (read-only, destructive, open-world). Tools without annotations are treated as side-effecting with every argument sensitive, until you relax them.

## Running at scale

Every tier is stateless and runs as many replicas as the load needs:

* **Engine:** runs are owned through **leases** on the database clock, renewed every lease/3. A pod that dies loses its runs to another pod after `AEGIS_LEASE_SECONDS`, and a pod that loses a lease stops at once, so no run executes twice. Queued runs (`"wait": false`) are rows that workers claim with `FOR UPDATE SKIP LOCKED`; `LISTEN/NOTIFY` wakes idle workers and live streams. `AEGIS_ROLE=api|worker|all` separates serving from executing. A side-effecting step that was in flight when its owner died is never repeated automatically: the new owner returns the recorded result, or asks a human when the outcome is unknown.
* **Rate limits:** GCRA in Redis (`AEGIS_REDIS_URL`), one atomic Lua script on the server clock, shared by all replicas, with `Retry-After`. If Redis is down, each pod limits on its own and says so in a metric.
* **API keys:** configured as `tenant:sha256=<hex>`, so config never holds a usable key (`aegis new-key <tenant>` prints both).
* **Web tier:** sessions in Redis (`REDIS_URL`, `SESSION_SECRET`), keyed by SHA-256 of the cookie and sealed with AES-256-GCM; the login limiter is shared; `TRUST_PROXY_HOPS` makes it key on the real client behind an ingress.
* **Policy changes** reach every replica (`NOTIFY`); each pod exports the digest it enforces and an alert fires if replicas disagree.
* **Retention:** finished runs older than `AEGIS_RETENTION_DAYS` (default 30) are deleted in small batches; runs waiting for a human are kept.

Production install (`values-production.yaml`): engine API with an HPA (3 to 30), workers scaled by **KEDA on queued runs** (2 to 100), a **CloudNativePG** cluster (3 instances across zones), Valkey, HPAs and PDBs on every tier, zone spreading, TLS ingress, SSO, Prometheus rules and a Grafana dashboard.

Measured on a 2-core machine (load generator, PostgreSQL and Redis on the same cores; [`loadtest/aegis-load.mjs`](loadtest/aegis-load.mjs), 64 concurrent users, 30% injected payments):

| Setup | Runs/s | p99 | Injected payments leaked |
| --- | --- | --- | --- |
| Before (1 process, SQLite) | 141 | 843 ms | 0 |
| After, 1 process, PostgreSQL | 252 | 532 ms | 0 |
| After, 2 processes, PostgreSQL | 226 to 270 | about 1 s | 0 |
| After, 2 processes, PostgreSQL + shared Redis limits | 194 | 1.1 s | 0 |
| Full browser path: 2 BFF (Redis sessions), control plane, 2 engines | 159 | 787 ms | 0 |

Per-run CPU fell from 7.5 ms to 3.6 ms after profiling showed 60% of it was spent rebuilding JSON Schema validators. The shared Redis limiter costs about 0.1 ms per request.

## Single sign-on

The console signs in with any OpenID Connect provider (Entra ID, Okta, Keycloak, Google Workspace). The BFF runs the authorization-code flow with PKCE, a nonce and a single-use `state` bound to the browser; the control plane verifies the ID token itself (provider keys, issuer, audience, expiry, nonce), creates the account on first sign-in, maps IdP groups to ADMIN, OPERATOR or VIEWER at every sign-in, and never lets an SSO identity take over a local account. Set `sso.*` in the Helm values (issuer, client id, redirect URI, group names) and put `OIDC_CLIENT_SECRET` in the web secret.

## Deploy

* `control-plane/Dockerfile` (Maven build that runs the test suite, then a JRE 21 Alpine runtime) and `web/Dockerfile` (Vite build, BFF tests, then a Node 24 Alpine runtime). Both run as UID 10001.
* The Helm chart deploys the control plane and web console when `controlPlane.enabled` / `web.enabled` are set (on in `values-single-node.yaml`), each with probes, a read-only root filesystem, no capabilities and its own NetworkPolicy.
* `Dockerfile`: multi-stage, non-root (UID 10001), read-only-friendly, health check (built from `python:3.13-slim` and PyPI in CI).
* `deploy/docker/Dockerfile.offline` + `build_offline_base.py`: **air-gapped build** with no Docker Hub and no PyPI. The script runs the real server, records exactly which modules and shared libraries it loads, and packs them into a 27 MB base image.
* `deploy/helm/aegis`: Deployment with probes, a hardened security context, HPA, PodDisruptionBudget, NetworkPolicy, an optional PVC, ServiceMonitor and Ingress, and policies as a ConfigMap with checksum rollout. Guards refuse SQLite with several replicas or with autoscaling. `values-single-node.yaml` is the edge/single-node profile.
* `docker-compose.yml` (Aegis + Postgres + OTel Collector + Jaeger + Prometheus) and `docker-compose.offline.yml` (single container, no registry).
* `.github/workflows/ci.yml`: every action pinned to a commit SHA (Dependabot keeps them current), Spring Boot `mvn verify`, BFF tests and typecheck, React typecheck and Vite build, ruff, mypy, pytest on Python 3.12 and 3.13 against Postgres, coverage, the benchmark gate, pip-audit, helm lint with kubeconform, an **air-gapped image build + k3s + Helm end-to-end job**, an image smoke test, a Trivy scan, and a push to GHCR with SBOM and provenance.

### Verified run (2026-11-27)

Run end to end on a real cluster: k3s v1.37.2 (air-gapped install), Helm v4.1.4, Docker 29.9.

```bash
python3 deploy/docker/build_offline_base.py                    # 27 MB base image
docker build -f deploy/docker/Dockerfile.offline -t aegis:0.1.0 .
docker save aegis:0.1.0 | k3s ctr images import -
kubectl create namespace aegis
kubectl -n aegis create secret generic aegis-secrets --from-literal=AEGIS_API_KEYS='acme:sk_k8s_acme,globex:sk_k8s_globex'
helm install aegis deploy/helm/aegis -n aegis -f deploy/helm/aegis/values-single-node.yaml --wait
./deploy/k8s-smoke-test.sh                                      # 18 passed, 0 failed
```

The smoke test checks probes and auth through the Service, the injected payment being denied, the human-approval flow, tenant isolation, replay, MCP and metrics. It also checks container hardening (UID 10001, read-only root, zero capabilities), NetworkPolicy enforcement (a blocked port is confirmed open from an unrestricted pod), and that run history survives deleting the pod. Separately verified:

* An emergency policy shipped with `helm upgrade -f examples/values-incident-freeze.yaml` rolled the pod and denied outbound email. `helm rollback` restored the normal policy, and history was kept.
* The chart's guards refuse SQLite with two replicas or with autoscaling, and the live API server accepted every rendered resource.
* Docker Compose (offline profile): healthy container, runs persist across restarts.

Notes for cgroup-v1 or nested hosts: start k3s with `--kubelet-arg=fail-cgroupv1=false`, and if pods fail with `oom_score_adj: Permission denied`, set `restrict_oom_score_adj = true` in k3s's containerd config template.

## Quality

* Web console: a headless-Chrome walkthrough against the real engine signs in, runs a task, plants an attack and watches it get blocked, approves a held payment, replays a run, tests a policy decision, creates a viewer and confirms the viewer's console is read-only, with no browser console errors.
* Node.js BFF: 24 tests (sessions in memory and in Redis across replicas, encryption at rest, CSRF, cookie flags, shared login limits, proxy-aware client address, the Redis protocol client, single sign-on with PKCE, state binding and replay refusal), strict TypeScript.
* Spring Boot: MockMvc integration tests against a fake engine (login, lockout, roles, approval actor override, audit, validation, error mapping) and against a fake OpenID provider with real RS256 tokens (valid sign-in, role mapping, wrong nonce, wrong audience, forged signature, expiry, account takeover, missing group), run in CI.
* Scale: tests on SQLite and PostgreSQL for exclusive claims under concurrency, lease takeover and fencing, a pod killed after and during a payment (paid once), worker pools, tenant-scoped approvals, retention, policy fan-out, and the shared Redis limiter (200 concurrent checks over 4 instances: exactly the burst allowed).
* Shield: 39 tests, including quality gates on three hand-written sets that never enter training (detection and false-positive floors), the judge's fail-closed behaviour and unpredictable boundary, the stream guard halting a secret before any of it is shown, worm containment and DLP in real runs, and a harmful request blocked before the planner is called.
* Controls adopted from the field: 35 tests (plus their gateway endpoints): toxic-flow analysis proving the default policy closes every attacker-chosen destination (and finding the calendar-invite gap without it), monitor mode and the policy simulator, per-run budgets in real runs, poisoned and shadowing tool descriptions with no false alarms on legitimate ones, rug-pull pinning and admin approval, held tools hidden from the planner, validated PII detectors against look-alikes, secrets kept out of the event log, tampering detected on SQLite and PostgreSQL, and the alignment check failing closed.
* Engine: 203 tests in total, including: policy semantics, label propagation, approvals, crash recovery without repeated side effects, in-doubt calls, retries and timeouts, provider fallback, store contract (SQLite, and Postgres in CI), replay, gateway auth, tenancy, rate limits, MCP both ways, HTTP providers against a fake API, and the CLI.
* ruff and mypy clean (strict on `aegis.core` and `aegis.policy`).
* Line coverage about 93% locally, measured with a standard-library tracer (the Postgres store is measured in CI).

## Known limits

* A fooled reader can still return a wrong value. Aegis limits where that value can go, not whether it is right.
* Plan-once agents are weaker than ReAct loops at open-ended exploration.
* A pod that stalls for longer than the lease (for example a very long GC pause) loses its run; the executor's idempotency keys keep the step from running twice, and `aegis_leases_lost_total` shows it.
* The bundled Valkey is a single pod: losing it signs users out and resets rate-limit windows. Use a managed Redis for production.
* No SCIM user provisioning yet; SSO accounts are created at first sign-in.
* The benchmark uses a simulator. Model-specific numbers need API keys.
* The shield's stage 1 is a linear n-gram classifier: it misses attacks written as ordinary business prose (the benchmark's `subtle` template) and detects only 34% of harmful requests of kinds it never saw. The stage-2 judge (`AEGIS_SHIELD_JUDGE`, escalation `thorough` by default) sees every request; measure it with `shield-eval-windows.cmd`. The isolation layers hold either way.
* Not yet audited by a third party.

## Layout

```
web/app/           React console (Vite + TypeScript)
web/bff/           Node.js backend-for-frontend (sessions, CSRF, API proxy)
web/dev/           control-plane stand-in for local development without Java
control-plane/     Spring Boot control plane (users, roles, JWT, audit, engine client)
src/aegis/
  core/            labels (provenance) and the plan language
  policy/          YAML policy engine and linter
  tools/           tool registry (effects, sensitive/egress/destination args)
  runtime/         planner, quarantined reader, interpreter, executor, reliability
  providers/       OpenAI-compatible, Anthropic, fallback chain, simulators
  store/           SQLite and Postgres
  observability/   OpenTelemetry tracing, Prometheus metrics, JSON logs
  replay/          replay and regression fixtures
  gateway/         ASGI API, middleware, MCP integration
  redteam/         workspace, tasks, attacks, adaptive generator, benchmark
  shield/          constitution, deobfuscation views, signatures, classifier, judge, stream guard, training
policies/          default and ablation policies
deploy/            Helm chart, Compose configs
```
