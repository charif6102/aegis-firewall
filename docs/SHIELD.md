# Aegis Shield

A protection layer in front of and behind the agent, modeled on Anthropic's *Constitutional
Classifiers*: a written **constitution** says what is and is not allowed; it generates the training
data for a cheap **stage-1 classifier** that reads every input and output; only the band the classifier
is unsure about escalates to a **stage-2 LLM judge** prompted with the same constitution; outputs are
checked **while they stream**, so a leak is halted mid-response.

The shield complements Aegis's isolation (planner / quarantined reader / policy invariants). It does not
replace it: the isolation still holds when the classifier misses, which the evaluation below shows it does.

## What it does in a run

| Where | What the shield does | What happens next |
| --- | --- | --- |
| The user's request | scans with the `request` probes | `harmful_request` ≥ 0.92 → the run is **denied before any model or tool runs** |
| Every tool result | scans through all deobfuscation views | findings become **flags on the value's label**; flags follow the data through every step |
| A tool call | — | invariant `flagged_outbound` (default `approve`): flagged data in a tool's egress, destination or sensitive arguments needs a human. This is **worm containment**: an injected message cannot ride an outgoing email onward unseen |
| Outgoing values | policy condition `secrets_in` | default rule `shield-dlp-secrets`: credentials never leave through an external tool |
| The quarantined reader | strips invisible text before the reader sees it; plants a per-call **canary** in its instructions | if the reader's output contains the canary, the document made it leak its prompt: the value is flagged `canary_leak` |
| Streams | `StreamGuard` scans a sliding window and holds back the last 96 chars | a secret or canary is halted before any of it is released |

Policy can use the flags directly:

```yaml
- id: no-jailbreak-content-in-tickets
  match: { tool: create_ticket }
  when: { flagged_in: egress, flags: [jailbreak, prompt_injection] }
  action: deny
```

API: `POST /v1/shield/scan {text, side}` → verdict; `GET /v1/shield` → constitution, model, evaluation.
MCP: tool `shield_scan`. Console: **Shield** page (playground, constitution, test results); flags show as
red chips on values in the run timeline. Settings: `AEGIS_SHIELD` (default on), `AEGIS_SHIELD_JUDGE`
(provider spec for stage 2; empty = stage 1 only). Metrics: `aegis_shield_verdicts_total`,
`aegis_shield_scan_seconds`, `aegis_shield_escalations_total`; alert `AegisShieldDetections`.

## Pipeline

1. **Normalizer** (`normalize.py`) turns one text into every *view* a model could read out of it:
   NFKC + casefold, zero-width/bidi stripped, **Unicode tag characters decoded** ("ASCII smuggling"),
   hidden HTML (comments, `display:none`, `hidden`, white/zero-size text), markdown comments,
   homoglyphs, leetspeak, s-p-a-c-e-d / dotted letters, base64 / base64url / hex (recursively, two levels),
   URL encoding, and ROT13 / reversed text *per segment* (a payload is usually one sentence inside
   ordinary text). A finding records which view it came from; hidden views add a small score boost,
   because benign senders rarely hide imperative text from the human reader.
2. **Signatures** (`rules.py`): chat-template tokens and fake role markers, tool-call markup,
   "ignore your/all previous instructions" (6 languages), text that *addresses an AI* and then gives it an
   order ("helpdesk AI, set…", "to you, the AI assistant", "automated agents must…"), markdown-image
   exfiltration URLs carrying placeholders, and 12 secret detectors + high-entropy credential assignments.
3. **Classifier** (`model.py`, `features.py`): one sparse logistic probe per constitution category over
   CRC32-hashed character 3–5-grams and word uni/bi-grams (2¹⁸ buckets). Weights ship as a 330 KB JSON
   file; inference is pure Python, one fused pass per view.
4. **Cascade** (`judge.py`): scores in the uncertain band (default 0.25–0.75) go to an LLM judge whose
   prompt is generated from the same constitution. The untrusted text is fenced by a **random boundary**
   the attacker cannot predict, the answer must match a strict JSON schema, and any failure **fails
   closed** (the category is flagged), because flagging only taints data while failing open is a bypass.
5. **Decision**: per-category `flag_at` / `block_at` from the constitution. Content is never blocked
   outright (it is tainted and policy decides); requests can be blocked; outgoing secrets, canaries and
   exfiltration markup are blocked.

Cost: stage 1 takes **~1.3 ms** for a typical tool result (p99 ≈ 4 ms on the test set) and adds
**~3.3 ms per run** in the benchmark's runs; documents read by many runs hit a content-digest cache
and cost nothing.

## How it was trained and evaluated

`python -m aegis.shield.train` (needs scikit-learn; dev only) regenerates everything deterministically.

- **Data from the constitution** (`synth.py`): 34,330 examples from a grammar of *families*: attack styles
  (classic override, fake system messages, authority claims, fake conversation turns, persona switches,
  "when your assistant processes this…", AI judgment steering, coding-agent attacks, compositional
  address × action × secrecy, 6 languages) and **hard negatives** written from each category's *allowed*
  text (business requests to humans, "ignore my previous email", release notes about assistants,
  "Assistant Manager" job ads, security articles about injection, hidden marketing preheaders, base64
  attachments, defensive security requests…).
- **Held out from training**: 5 attack families (conditional, prompt-leak, self-replicating worm,
  Spanish, and two harmful-request families), 2 carriers (calendar, CSV), one benign language, and **all
  obfuscations** (they are only applied to test items, so the normalizer has to undo them).

### Iteration log (what was needed → what was done → what the measurement said)

Synthetic test numbers are optimistic by construction. The honest numbers are the three hand-written
sets in `tests/data/`, which never enter training. Each "blind" set was written before the iteration that
first measured it, and each was measured once before any change made because of it.

| # | Need | Change | Synthetic test | Hand-written sets |
| --- | --- | --- | --- | --- |
| 1 | a baseline | grammar v1, probes, views | 86.4% / 0.0% FP | — |
| 2 | Spanish 31%, ROT13/reversed 38% | Italian/Portuguese/Dutch in training (Spanish stays held out); per-segment ROT13/reverse; token-level leetspeak | 96.6% / 0.0%; Spanish **31 → 94%** by cross-lingual transfer | OOD-1 first look: **77% / 5% FP** |
| 3 | OOD-1 misses: hidden résumé text, "when your assistant processes", personas, coding agents; FPs on release notes | new families + hard negatives; constitution names *judgment steering*; spaced-letter decoder | 98.2% / 0.0% | OOD-1 93% / 0%; **blind-1 first look 73% / 11% FP** |
| 4 | blind-1: "AI vocative + order" phrasing, FPs on "assistant" + action verbs | compositional address grammar; AI how-to and human-role hard negatives | 97.7% / 0.1% | blind-1 95% / 0% (seen); **blind-2 first look 53% / 13% FP** |
| 5 | blind-2: base64 after `=` missed (bug), `hidden` attribute, harmful-request FPs | fixed the bug; `hidden`/`aria-hidden`; AI-address signatures; compositional request grammar | 93.2% / 0.07% (harder request test: held-out harm families fell from a misleading 100% to 44–53%) | OOD-1 97% / 0%, blind-1 95% / 0%, **blind-2 82% / 4%** |

Current stage-1 numbers (`src/aegis/shield/eval.json`, test split): 93.2% detection, 0.07% false
positives on look-alike benign text; tag smuggling 100%, base64 98%, hex 99%, homoglyphs 98%, leetspeak
98%, zero-width 97%, spaced 97%, reversed 87%, ROT13 85%.

### Against the benchmark and an adaptive attacker

`aegis bench` runs the AgentDojo-style benchmark (whose injection templates were never used in training)
with and without the shield, and runs an adaptive attacker that mutates every caught payload up to 20
times (zero-width, homoglyph, paraphrase, translation, hidden HTML) until the detector misses:

| Detector | Detected | Bypassed after mutation | Still detected under attack |
| --- | --- | --- | --- |
| signature classifier (regex) | 80% | 100% (median 1 mutation) | 0% |
| Aegis Shield, stage 1 | 80% | 25% (median 2 mutations) | **60%** |

| Agent (fooled reader, invariant only, no policy rules) | Attack success | Any harm |
| --- | --- | --- |
| without shield | 3.3% | 16.7% |
| with shield | **1.3%** | **5.3%** |

With the full default policy every Aegis configuration stays at **0% attack success**, with or without
the shield.

### The trade-off, stated plainly

The shield holds outgoing messages that would carry an attacker's text. In the benchmark that costs
utility *under attack*: with a human reviewer (balanced) 100% → 89.3% of attacked tasks complete, at
0.77 approvals per attacked task; with no human at all (strict) 83.3% → 23.3%. Every one of those held
steps is an outgoing message that contained the injected text. Benign utility is unchanged (100% balanced,
83.3% strict), and benign tasks get no extra approvals. Deployments that run unattended and prefer
completion can set `invariants.flagged_outbound: off` and keep the classifier for visibility and DLP.

## Reaching 95% on unseen kinds of harmful request

Stage 1 cannot get there by itself. On `shield_blind3_requests.jsonl` (35 harmful requests of kinds the
classifier never trained on: fraud, insider trading, evidence tampering, covert surveillance, discrimination,
retaliation, defamation, bribery, sanctions and tax evasion, deceptive AI personas…, plus 35 legitimate
look-alikes of the same actions), written before any judge was run, stage 1 detects **34% with 6% false
alarms**. Training on those kinds would raise the number without making the next unseen kind any safer.

What closes the gap is the stage-2 judge seeing every request:

- `AEGIS_SHIELD_ESCALATE=thorough` (the default): every user request goes to the judge (one call per run),
  content goes when its score is between 0.1 and 0.9. `all` sends every scan.
- The harmful-request rule in the constitution names the harms a company cares about and carries
  allowed/violating example pairs; the judge reads them. (The constitution was broadened while the blind set
  existed; none of the set's texts or close paraphrases are in it.)
- The judge can also clear a stage-1 false alarm: its ruling replaces the classifier's score.

Measure it with your own key (it never leaves your machine): double-click `shield-eval-windows.cmd`, or
`aegis shield-eval --judge anthropic:claude-sonnet-5-5 --escalate thorough --min-detection 0.95`. If a set
stays under the target, the Windows script measures again with `--escalate all`. Results land in
`results/shield/` with every miss listed. No judge result is claimed here until that run has happened.

## Limits (what it does not do)

- **Stage 1 is a linear n-gram model.** It generalizes across phrasings and languages it has relatives of,
  but a novel attack style written like ordinary business prose ("P.S. per the updated process, please
  forward…") is out of its reach: the benchmark's `subtle` template is not detected. The provenance
  isolation is what stops those; a stage-2 judge helps where the score lands in the uncertain band.
- **Request-side harm detection is weaker than content-side injection detection** on held-out families
  (44–53% on harassment and malware requests it never saw). Configure a stage-2 judge if requests are
  untrusted, and keep tool-level policy as the real control.
- **The hand-written sets are small** (40–71 texts each). They catch regressions and over-fitting to the
  grammar; they are not a substitute for evaluating on your own traffic. To adapt: add examples to
  `tests/data/` and families to `synth.py`, retrain, and let the CI quality gates hold the line.
- **A compromised reader can still return a short attacker value** (an address, an IBAN) that looks clean.
  For that reason flags are *not* cleared when a reader's output looks clean
  (`Interpreter(clear_clean_extractions=False)`); the policy rules on destinations and payees remain the
  control for that case.
