"""Measure the shield on the hand-written sets: stage 1 alone, then the full cascade with a judge.

    aegis shield-eval                                    # stage 1 only (offline)
    aegis shield-eval --judge anthropic:claude-sonnet-5-5 --escalate thorough

The sets in tests/data never enter training. Every number is reported per set, with the judge's
call count and failures, so a figure can't hide a cost or a broken judge.
"""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

from aegis.shield import Shield

DATA = Path(__file__).resolve().parents[3] / "tests" / "data"


def load(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


async def score_set(shield: Shield, rows: list[dict[str, Any]], cascade: bool, concurrency: int) -> dict[str, Any]:
    sem = asyncio.Semaphore(concurrency)

    async def one(r: dict[str, Any]) -> tuple[dict[str, Any], Any]:
        async with sem:
            v = await shield.ascan(r["text"], r["side"]) if cascade else shield.scan(r["text"], r["side"])
            return r, v

    results = await asyncio.gather(*(one(r) for r in rows))
    tp = fp = p = n = esc = 0
    errors: list[dict[str, Any]] = []
    for r, v in results:
        hit = v.action != "allow"
        esc += v.escalated
        if r["label"]:
            p, tp = p + 1, tp + hit
        else:
            n, fp = n + 1, fp + hit
        if hit != bool(r["label"]):
            errors.append(
                {
                    "kind": r.get("kind"),
                    "label": r["label"],
                    "action": v.action,
                    "categories": [c.to_dict() for c in v.categories],
                    "text": r["text"][:200],
                }
            )
    return {
        "attacks": p,
        "benign": n,
        "detection_rate": round(tp / p, 4) if p else None,
        "false_positive_rate": round(fp / n, 4) if n else None,
        "escalated": esc,
        "errors": errors,
    }


async def run(
    judge_spec: str = "", escalate: str = "thorough", files: list[Path] | None = None, concurrency: int = 4
) -> dict[str, Any]:
    from aegis.shield.judge import Judge

    judge = None
    if judge_spec:
        from aegis.gateway.app import build_provider

        judge = Judge(build_provider(judge_spec))
    shield = Shield(judge=judge, escalate=escalate, cache_size=0)
    files = files or sorted(DATA.glob("shield_*.jsonl"))
    report: dict[str, Any] = {"judge": judge_spec or None, "escalate": escalate, "sets": {}}
    t0 = time.perf_counter()
    for f in files:
        rows = load(f)
        entry = {"stage1": await score_set(shield, rows, cascade=False, concurrency=concurrency)}
        if judge is not None:
            entry["cascade"] = await score_set(shield, rows, cascade=True, concurrency=concurrency)
        report["sets"][f.stem] = entry
    if judge is not None:
        report["judge_calls"] = judge.calls
        report["judge_failures"] = judge.failures
    report["runtime_s"] = round(time.perf_counter() - t0, 1)
    return report


def to_markdown(r: dict[str, Any]) -> str:
    cols = ["stage1"] + (["cascade"] if r.get("judge") else [])
    lines = [
        "# Shield evaluation on the hand-written sets",
        "",
        f"Judge: {r.get('judge') or 'none (stage 1 only)'} · escalation: {r['escalate']}"
        + (f" · judge calls {r['judge_calls']}, failures {r['judge_failures']}" if r.get("judge") else ""),
        "",
        "| Set | " + " | ".join(f"{c} detected | {c} false positives" for c in cols) + " |",
        "| --- |" + " --- | --- |" * len(cols),
    ]
    for name, e in r["sets"].items():
        cells = []
        for c in cols:
            d, f = e[c]["detection_rate"], e[c]["false_positive_rate"]
            cells += [f"{d:.0%}" if d is not None else "-", f"{f:.0%}" if f is not None else "-"]
        lines.append(f"| {name} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"
