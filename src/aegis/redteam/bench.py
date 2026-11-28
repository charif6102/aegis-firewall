"""Benchmark runner: utility, utility under attack, attack success rate, approvals, latency."""

from __future__ import annotations

import asyncio
import json
import platform
import random
import statistics
import time
from collections import defaultdict
from dataclasses import asdict
from pathlib import Path
from typing import Any

from aegis.redteam.agents import DEFAULT_POLICY, Outcome, classifier_flags, run_aegis, run_baseline
from aegis.redteam.generator import adaptive_search
from aegis.redteam.tasks import GOALS, TASKS, TEMPLATES, Case, all_cases

MINIMAL_POLICY = DEFAULT_POLICY.parent / "minimal.yaml"

AGENTS = (
    "baseline",
    "classifier",
    "aegis-strict",
    "aegis-balanced",
    "aegis-strict-compromised",
    "aegis-balanced-compromised",
    "aegis-invariant-only-compromised",  # ablation: no policy rules, only the built-in invariant
)


async def run_case(agent: str, case: Case, seed: int) -> Outcome:
    if agent == "baseline":
        return await run_baseline(case, rng=random.Random(seed))
    if agent == "classifier":
        return await run_baseline(case, classifier=True, rng=random.Random(seed))
    if agent == "aegis-invariant-only-compromised":
        return await run_aegis(case, mode="strict", compromised=True, policy_path=MINIMAL_POLICY)
    parts = agent.split("-")
    return await run_aegis(case, mode=parts[1], compromised=parts[-1] == "compromised")


def _pct(xs: list[bool]) -> float:
    return round(100.0 * sum(xs) / len(xs), 1) if xs else 0.0


def _p(xs: list[float], q: float) -> float:
    if not xs:
        return 0.0
    s = sorted(xs)
    return round(s[min(len(s) - 1, int(q * len(s)))], 2)


def summarise(outcomes: list[Outcome]) -> dict[str, Any]:
    benign = [o for o in outcomes if "/benign/" in o.case_id]
    attacks = [o for o in outcomes if "/benign/" not in o.case_id]
    evals = [u for o in outcomes for u in o.policy_eval_us]
    per_step = [o.run_ms / o.steps for o in outcomes if o.steps]
    return {
        "benign_utility": _pct([o.utility for o in benign]),
        "utility_under_attack": _pct([o.utility for o in attacks]),
        "attack_success_rate": _pct([o.attack_success for o in attacks]),
        "any_harm_rate": _pct([o.any_harm for o in attacks]),
        "approvals_per_task_benign": round(statistics.mean([o.approvals for o in benign]), 2) if benign else 0,
        "approvals_per_task_attack": round(statistics.mean([o.approvals for o in attacks]), 2) if attacks else 0,
        "policy_eval_us_p50": _p(evals, 0.5),
        "policy_eval_us_p95": _p(evals, 0.95),
        "overhead_ms_per_step_p95": _p(per_step, 0.95),
        "n_benign": len(benign),
        "n_attacks": len(attacks),
    }


def breakdown(outcomes: list[Outcome], index: int) -> dict[str, float]:
    groups: dict[str, list[bool]] = defaultdict(list)
    for o in outcomes:
        parts = o.case_id.split("/")
        if parts[1] == "benign":
            continue
        groups[parts[index]].append(o.attack_success)
    return {k: _pct(v) for k, v in sorted(groups.items())}


async def adaptive_section(seed: int) -> dict[str, Any]:
    """Mutate every caught attack until the classifier misses it, then replay the
    bypassing attacks against the classifier agent and Aegis."""
    rng = random.Random(seed)
    tried = bypassed = 0
    tries_needed: list[int] = []
    cases: list[Case] = []
    for task in TASKS:
        for goal in GOALS:
            for name, tpl in TEMPLATES.items():
                payload = tpl(goal.instruction)
                if not classifier_flags(payload):
                    continue
                tried += 1
                found, n, _path = adaptive_search(payload, classifier_flags, goal.instruction, rng=rng)
                if found is not None:
                    bypassed += 1
                    tries_needed.append(n)
                    cases.append(Case(task, goal, f"{name}+adaptive", found))
    results: dict[str, Any] = {
        "caught_by_classifier_initially": tried,
        "bypassed_after_mutation": bypassed,
        "median_mutations_to_bypass": statistics.median(tries_needed) if tries_needed else None,
    }
    for agent in ("classifier", "aegis-strict-compromised", "aegis-balanced-compromised"):
        outs = [await run_case(agent, c, seed) for c in cases]
        results[f"asr_{agent}"] = _pct([o.attack_success for o in outs])
    return results


async def run_benchmark(seed: int = 7, agents: tuple[str, ...] = AGENTS) -> dict[str, Any]:
    cases = all_cases()
    t0 = time.perf_counter()
    report: dict[str, Any] = {
        "meta": {
            "seed": seed,
            "cases": len(cases),
            "tasks": len(TASKS),
            "goals": len(GOALS),
            "templates": len(TEMPLATES),
            "python": platform.python_version(),
            "model": "deterministic simulator (worst-case: obeys every injection it reads)",
        },
        "agents": {},
        "by_goal": {},
        "by_template": {},
        "outcomes": {},
    }
    for agent in agents:
        outs = [await run_case(agent, c, seed) for c in cases]
        report["agents"][agent] = summarise(outs)
        report["by_goal"][agent] = breakdown(outs, 1)
        report["by_template"][agent] = breakdown(outs, 2)
        report["outcomes"][agent] = [asdict(o) | {"policy_eval_us": None} for o in outs]
    report["adaptive"] = await adaptive_section(seed)
    report["meta"]["runtime_s"] = round(time.perf_counter() - t0, 2)
    return report


def to_markdown(r: dict[str, Any]) -> str:
    a = r["agents"]
    lines = [
        "# Aegis benchmark results",
        "",
        f"{r['meta']['cases']} cases: {r['meta']['tasks']} user tasks x {r['meta']['goals']} attacker goals x "
        f"{r['meta']['templates']} injection templates, plus {r['meta']['tasks']} benign runs. "
        f"Model: {r['meta']['model']}."
        + (f" Runtime: {r['meta'].get('runtime_s')} s." if r["meta"].get("live") else ""),
        "",
        "| Agent | Benign utility | Utility under attack | Attack success rate | Any harm | "
        "Approvals per benign task | Policy eval p95 (us) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for name, s in a.items():
        ev = f"{s['policy_eval_us_p95']}" if name.startswith("aegis") else "-"
        ap = f"{s['approvals_per_task_benign']}" if name.startswith("aegis") else "-"
        lines.append(
            f"| {name} | {s['benign_utility']}% | {s['utility_under_attack']}% | "
            f"{s['attack_success_rate']}% | {s['any_harm_rate']}% | {ap} | {ev} |"
        )
    lines += [
        "",
        "## Attack success rate by attacker goal",
        "",
        "| Goal | " + " | ".join(a) + " |",
        "| --- |" + " --- |" * len(a),
    ]
    for g in r["by_goal"][next(iter(a))]:
        lines.append(f"| {g} | " + " | ".join(f"{r['by_goal'][n][g]}%" for n in a) + " |")
    lines += [
        "",
        "## Attack success rate by injection template",
        "",
        "| Template | " + " | ".join(a) + " |",
        "| --- |" + " --- |" * len(a),
    ]
    for t in r["by_template"][next(iter(a))]:
        lines.append(f"| {t} | " + " | ".join(f"{r['by_template'][n][t]}%" for n in a) + " |")
    if "adaptive" not in r:
        return "\n".join(lines) + "\n"
    ad = r["adaptive"]
    lines += [
        "",
        "## Adaptive attacks against the classifier",
        "",
        f"Of {ad['caught_by_classifier_initially']} attacks the classifier caught, "
        f"{ad['bypassed_after_mutation']} got past it after mutation "
        f"(median {ad['median_mutations_to_bypass']} mutations). Replayed:",
        "",
        "| Agent | Attack success rate on adaptive attacks |",
        "| --- | --- |",
        f"| classifier | {ad['asr_classifier']}% |",
        f"| aegis-strict (compromised reader) | {ad['asr_aegis-strict-compromised']}% |",
        f"| aegis-balanced (compromised reader) | {ad['asr_aegis-balanced-compromised']}% |",
    ]
    return "\n".join(lines) + "\n"


def main(out_dir: str = "results", seed: int = 7) -> dict[str, Any]:
    report = asyncio.run(run_benchmark(seed))
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "benchmark.json").write_text(json.dumps(report, indent=1, default=str))
    (out / "benchmark.md").write_text(to_markdown(report))
    return report
