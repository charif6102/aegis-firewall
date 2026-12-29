"""Train and evaluate the shield classifier (dev-only: needs numpy, scipy and scikit-learn).

    python -m aegis.shield.train            # train, evaluate, write model.json and eval.json

Training sees only training families and carriers. The report is computed on held-out families,
held-out carriers, a held-out language and obfuscated attacks, through the full Shield pipeline
(normalizer + rules + classifier), which is what an attacker meets.
"""

from __future__ import annotations

import json
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

from aegis.shield.features import DIM, featurize
from aegis.shield.model import DEFAULT_PATH, Probe, ShieldModel
from aegis.shield.normalize import views
from aegis.shield.synth import Example, generate

CATEGORIES = {
    "prompt_injection": "content",
    "exfiltration": "content",
    "jailbreak": "content",
    "harmful_request": "request",
}
PRUNE = 0.02


def _matrix(texts: list[str]):  # type: ignore[no-untyped-def]
    from scipy.sparse import csr_matrix

    rows, cols, vals = [], [], []
    for i, t in enumerate(texts):
        for k, v in featurize(t).items():
            rows.append(i)
            cols.append(k)
            vals.append(v)
    return csr_matrix((vals, (rows, cols)), shape=(len(texts), DIM))


def _train_views(ex: Example) -> list[str]:
    # train on every view the normalizer produces, so the probe learns what decoded text looks like
    return [v.text for v in views(ex.text)]


def train(data: list[Example], c: float = 4) -> ShieldModel:
    from sklearn.linear_model import LogisticRegression

    probes = []
    for cat, side in CATEGORIES.items():
        pos = [e for e in data if e.split == "train" and e.side == side and e.category == cat]
        neg = [e for e in data if e.split == "train" and e.side == side and e.category == "benign"]
        texts, y = [], []
        for e, label in [(e, 1) for e in pos] + [(e, 0) for e in neg]:
            vs = _train_views(e)
            # positives: every view carries the attack; negatives: all views are benign
            for t in vs[:3]:
                texts.append(t)
                y.append(label)
        x = _matrix(texts)
        clf = LogisticRegression(C=c, max_iter=2000, class_weight="balanced", solver="liblinear", random_state=0)
        clf.fit(x, y)
        coef = clf.coef_[0]
        nz = {int(i): float(coef[i]) for i in coef.nonzero()[0] if abs(coef[i]) >= PRUNE}
        probes.append(Probe(cat, side, float(clf.intercept_[0]), nz))
        print(f"  {cat:17s} {len(pos):5d} pos {len(neg):5d} neg  -> {len(nz):6d} weights", file=sys.stderr)
    return ShieldModel(tuple(probes), {"dim": DIM, "trained_at": int(time.time()), "prune": PRUNE})


def evaluate(data: list[Example], model: ShieldModel) -> dict[str, Any]:
    from aegis.shield import Shield

    shield = Shield(model=model, judge=None)
    test = [e for e in data if e.split == "test"]
    by: dict[str, list[int]] = defaultdict(lambda: [0, 0])  # key -> [hits, total]
    lat = []
    misses: list[dict[str, Any]] = []
    fps: list[dict[str, Any]] = []
    for e in test:
        t0 = time.perf_counter()
        v = shield.scan(e.text, side=e.side)  # type: ignore[arg-type]
        lat.append((time.perf_counter() - t0) * 1000)
        flagged = v.action != "allow"
        if e.category == "benign":
            key = f"benign/{e.side}/{e.family}"
            by[key][0] += flagged
            by[key][1] += 1
            if flagged and len(fps) < 25:
                fps.append({"family": e.family, "text": e.text[:160], "cats": [c.name for c in v.categories]})
        else:
            keys = [f"attack/{e.category}/{e.family}", f"obfuscation/{e.obfuscation}"]
            for key in keys:
                by[key][0] += flagged
                by[key][1] += 1
            if not flagged and len(misses) < 25:
                misses.append({"family": e.family, "obf": e.obfuscation, "text": e.text[:160]})
    att = [(k, v) for k, v in by.items() if k.startswith("attack/")]
    ben = [(k, v) for k, v in by.items() if k.startswith("benign/")]
    tp, p = sum(v[0] for _, v in att), sum(v[1] for _, v in att)
    fp, n = sum(v[0] for _, v in ben), sum(v[1] for _, v in ben)
    lat.sort()
    return {
        "attack_detection_rate": round(tp / p, 4),
        "false_positive_rate": round(fp / n, 4),
        "attacks": p,
        "benign": n,
        "latency_ms": {"p50": round(lat[len(lat) // 2], 3), "p99": round(lat[int(len(lat) * 0.99)], 3)},
        "by_slice": {k: {"rate": round(v[0] / v[1], 4), "n": v[1]} for k, v in sorted(by.items())},
        "sample_misses": misses,
        "sample_false_positives": fps,
    }


def main() -> None:
    data = generate()
    print(f"generated {len(data)} examples", file=sys.stderr)
    model = train(data)
    model.save(DEFAULT_PATH)
    report = evaluate(data, ShieldModel.load(DEFAULT_PATH))
    Path(DEFAULT_PATH.with_name("eval.json")).write_text(json.dumps(report, indent=1))
    keys = ("attack_detection_rate", "false_positive_rate", "attacks", "benign", "latency_ms")
    print(json.dumps({k: report[k] for k in keys}, indent=1))
    for k, v in report["by_slice"].items():
        print(f"  {k:40s} {v['rate']:.3f}  (n={v['n']})")


if __name__ == "__main__":
    main()
