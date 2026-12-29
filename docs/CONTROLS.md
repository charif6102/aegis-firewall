# Controls adopted from the field (December 2026)

What other agent-security tools do well, what Aegis took from each, and how it was adapted to Aegis's
design: a planner that never reads untrusted data, provenance labels on every value, and a policy engine
that decides every tool call.

| Idea | Where it comes from | What Aegis does with it |
| --- | --- | --- |
| Lethal trifecta | Simon Willison: untrusted content + private data + external communication = data theft | `aegis flows`, `GET /v1/flows`, console *Posture*: every combination of tools in the inventory is enumerated |
| Toxic flow analysis | Invariant Labs / Snyk (mcp-scan): predict the tool sequences that can leak, before runtime | Each flow is **replayed against the live policy engine** with attacker-controlled labels and values, so "blocked" is proven, not assumed; open flows come with the rule that would close them |
| Tool poisoning scan | Invariant Labs: hidden instructions in MCP tool descriptions | Every tool's description and schema strings are scanned (hidden tags, secret paths with an order, "don't tell the user", orders about other tools = shadowing, plus the shield's signatures) |
| Rug-pull detection | mcp-scan pins tool descriptions by hash | The full manifest (description, schema, effect, argument roles) is pinned in the store; a changed or poisoned tool is **hidden from the planner and denied** until an admin approves that exact version (audited) |
| Detect / monitor mode | Lakera Guard *Detect* mode, AI-gateway "monitor first, then enforce" rollouts | `mode: monitor` on a rule or a whole policy: decisions are recorded (`would_be`, `aegis_policy_monitored_total`) and nothing is blocked; built-in invariants always enforce |
| Policy impact simulator | Lakera's Policy Impact Simulator | `POST /v1/policy/simulate`, Policy page: a candidate policy re-decides the recorded calls of the last runs, **with their provenance labels**, and lists every decision that would change and the rule causing it |
| Runtime limits | Guardrail practice: budgets and rate limits on agent actions | Policy conditions `max_calls` (per run, per matched tools) and `sum_gt` (cumulative argument total per run, e.g. money paid) |
| Validated PII detection | LLM Guard *Anonymize*, Lakera PII, PII proxies | `pii_in` condition with detectors that validate (IBAN mod-97, card Luhn + issuer, French NIR key, SSN ranges, phone formats): 13/13 real identifiers found, 0/12 look-alikes |
| Log hygiene | Audit-log practice: secrets must not live on in logs | Credentials (optionally personal data) are masked in the stored event log (`AEGIS_REDACT_EVENTS`) |
| Tamper-evident audit trail | Signed/chained event logs in agent governance tools | Every run's events are SHA-256 hash-chained in both stores; `GET /v1/runs/{id}/verify` reports an edited, deleted or reordered event |
| Alignment check | Meta LlamaFirewall *AlignmentCheck* (AgentDojo ASR 17.6% → 2.9%) | Run only where Aegis still has a gap: a side-effect call the policy allowed whose arguments came from untrusted data. The judge sees the request and the action with provenance, no raw tool output, behind a random boundary; misaligned or judge failure → a person decides (`AEGIS_ALIGNMENT_JUDGE`) |
| Canary words | Rebuff | Already in the shield: a per-call canary in the quarantined reader's instructions |

## What each control found or measured here

- **Flow analysis** on the demo inventory: with the default policy, 0 open critical flows (every
  attacker-chosen destination is denied by an invariant or a rule). With only the built-in invariants it
  finds the real gap: `create_event` attendees aren't a "sensitive" argument, so a calendar invite to an
  attacker would carry private data out; the default pack's `no-private-data-to-untrusted-destination`
  rule closes it. The 84 remaining open flows are *content injection*: the user's own recipient receives
  text shaped by an attacker. That is the shield's `flagged_outbound` invariant (when detected) and the
  alignment check's job.
- **Tool scan**: the published `add`-tool poisoning example triggers four independent signatures; the 13
  demo tools and six realistic legitimate descriptions trigger none (a tool that says it *reads .env* is
  flagged once for review: approving it pins it).
- **Cost**: the new controls add about 0.9 ms per run in-process (11.1 → 12.0 ms), mostly the event-log
  scan and hashing.

## Limits

- The alignment check needs a model and has not been measured here: its value depends on the judge.
  Without `AEGIS_ALIGNMENT_JUDGE` it is off.
- Tool pins are checked at startup, on `POST /v1/tools/integrity/recheck` and after an approval; a server
  that changes its tools while connected is caught at the next check, not instantly.
- The hash chain is per run: deleting a whole run (retention does this on purpose) is not detected by
  it. Export run heads to a write-once store if that matters for your audit.
- `max_calls` / `sum_gt` count the calls of one run, not across runs; cross-run limits belong in the
  rate limiter or in the tool itself.
