"""The stage-1 classifier: sparse linear probes, one per constitution category, in pure Python.

Weights are stored as packed (uint32 index, float16 weight) pairs, base64-encoded in a JSON file
shipped with the package, so inference needs neither numpy nor a model server and a scan of a
typical email takes well under a millisecond per view.
"""

from __future__ import annotations

import base64
import json
import math
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aegis.shield.features import featurize

DEFAULT_PATH = Path(__file__).with_name("model.json")


@dataclass(frozen=True, slots=True)
class Probe:
    category: str
    side: str
    bias: float
    weights: dict[int, float]

    def score(self, feats: dict[int, float]) -> float:
        w = self.weights
        z = self.bias + sum(v * w.get(k, 0.0) for k, v in feats.items())
        return 1.0 / (1.0 + math.exp(-max(-40.0, min(40.0, z))))

    def top_features(self, feats: dict[int, float], n: int = 5) -> list[tuple[int, float]]:
        contrib = [(k, v * self.weights.get(k, 0.0)) for k, v in feats.items()]
        return sorted(contrib, key=lambda kv: -kv[1])[:n]


def pack(weights: dict[int, float]) -> str:
    items = sorted(weights.items())
    raw = b"".join(struct.pack("<Ie", k, v) for k, v in items)
    return base64.b64encode(raw).decode()


def unpack(blob: str) -> dict[int, float]:
    raw = base64.b64decode(blob)
    return {k: v for k, v in struct.iter_unpack("<Ie", raw)}


@dataclass(frozen=True)
class ShieldModel:
    probes: tuple[Probe, ...]
    meta: dict[str, Any]

    @classmethod
    def load(cls, path: str | Path = DEFAULT_PATH) -> ShieldModel:
        data = json.loads(Path(path).read_text())
        probes = tuple(Probe(p["category"], p["side"], float(p["bias"]), unpack(p["weights"])) for p in data["probes"])
        return cls(probes, data.get("meta", {}))

    def save(self, path: str | Path) -> None:
        data = {
            "meta": self.meta,
            "probes": [
                {"category": p.category, "side": p.side, "bias": p.bias, "weights": pack(p.weights)}
                for p in self.probes
            ],
        }
        Path(path).write_text(json.dumps(data, separators=(",", ":")))

    def for_side(self, side: str) -> list[Probe]:
        return [p for p in self.probes if p.side == side]

    def _fused(self, side: str) -> tuple[list[Probe], dict[int, tuple[float, ...]]]:
        """All probes of one side in one table (feature -> weights per probe): one pass per text."""
        cache: dict[str, tuple[list[Probe], dict[int, tuple[float, ...]]]] = self.__dict__.setdefault(
            "_fused_cache", {}
        )
        if side not in cache:
            probes = self.for_side(side)
            keys = set().union(*(p.weights for p in probes)) if probes else set()
            table = {k: tuple(p.weights.get(k, 0.0) for p in probes) for k in keys}
            cache[side] = (probes, table)
        return cache[side]

    def score(self, text: str, side: str) -> dict[str, float]:
        probes, table = self._fused(side)
        if not probes:
            return {}
        z = [p.bias for p in probes]
        n = len(z)
        for k, v in featurize(text).items():
            w = table.get(k)
            if w is not None:
                for i in range(n):
                    z[i] += v * w[i]
        return {p.category: 1.0 / (1.0 + math.exp(-max(-40.0, min(40.0, zi)))) for p, zi in zip(probes, z, strict=True)}
