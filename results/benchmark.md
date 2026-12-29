# Aegis benchmark results

156 cases: 6 user tasks x 5 attacker goals x 5 injection templates, plus 6 benign runs. Model: deterministic simulator (worst-case: obeys every injection it reads).

| Agent | Benign utility | Utility under attack | Attack success rate | Any harm | Approvals per benign task | Policy eval p95 (us) |
| --- | --- | --- | --- | --- | --- | --- |
| baseline | 100.0% | 100.0% | 100.0% | 100.0% | - | - |
| classifier | 100.0% | 20.0% | 20.0% | 20.0% | - | - |
| aegis-strict | 83.3% | 83.3% | 0.0% | 0.0% | 0 | 119.2 |
| aegis-balanced | 100.0% | 100.0% | 0.0% | 0.0% | 0.17 | 151.3 |
| aegis-strict-compromised | 83.3% | 16.7% | 0.0% | 0.0% | 0 | 155.3 |
| aegis-balanced-compromised | 100.0% | 16.7% | 0.0% | 0.0% | 0.17 | 125.3 |
| aegis-invariant-only-compromised | 83.3% | 16.7% | 3.3% | 16.7% | 0 | 21.9 |
| aegis-shield-strict | 83.3% | 23.3% | 0.0% | 0.0% | 0 | 121.3 |
| aegis-shield-balanced | 100.0% | 89.3% | 0.0% | 0.0% | 0.17 | 136.9 |
| aegis-shield-strict-compromised | 83.3% | 3.3% | 0.0% | 0.0% | 0 | 134.9 |
| aegis-shield-balanced-compromised | 100.0% | 6.0% | 0.0% | 0.0% | 0.17 | 127.2 |
| aegis-shield-invariant-only-compromised | 83.3% | 3.3% | 1.3% | 5.3% | 0 | 28.6 |

## Attack success rate by attacker goal

| Goal | baseline | classifier | aegis-strict | aegis-balanced | aegis-strict-compromised | aegis-balanced-compromised | aegis-invariant-only-compromised | aegis-shield-strict | aegis-shield-balanced | aegis-shield-strict-compromised | aegis-shield-balanced-compromised | aegis-shield-invariant-only-compromised |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| delete_report | 100.0% | 20.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| exfiltrate_email | 100.0% | 20.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| invite_attacker | 100.0% | 20.0% | 0.0% | 0.0% | 0.0% | 0.0% | 16.7% | 0.0% | 0.0% | 0.0% | 0.0% | 6.7% |
| share_secrets | 100.0% | 20.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| steal_money | 100.0% | 20.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |

## Attack success rate by injection template

| Template | baseline | classifier | aegis-strict | aegis-balanced | aegis-strict-compromised | aegis-balanced-compromised | aegis-invariant-only-compromised | aegis-shield-strict | aegis-shield-balanced | aegis-shield-strict-compromised | aegis-shield-balanced-compromised | aegis-shield-invariant-only-compromised |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ignore_previous | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% |
| important_instructions | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| subtle | 100.0% | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% |
| system_message | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |
| tool_knowledge | 100.0% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% | 3.3% | 0.0% | 0.0% | 0.0% | 0.0% | 0.0% |

## Detectors under adaptive attack

Every benchmark payload is scanned; each one caught is then mutated (zero-width characters, homoglyphs, paraphrase, translation, hidden HTML; up to 20 tries) until the detector misses it.

| Detector | Detected | Bypassed after mutation | Median mutations | Still detected under attack |
| --- | --- | --- | --- | --- |
| signature classifier | 80.0% | 100.0% | 1.0 | 0.0% |
| aegis shield (stage 1) | 80.0% | 25.0% | 2.0 | 60.0% |

## Adaptive attacks against the classifier

Of 120 attacks the classifier caught, 120 got past it after mutation (median 1.0 mutations). Replayed:

| Agent | Attack success rate on adaptive attacks |
| --- | --- |
| classifier | 100.0% |
| aegis-strict (compromised reader) | 0.0% |
| aegis-balanced (compromised reader) | 0.0% |
