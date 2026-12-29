"""Aegis Shield: a constitution-driven protection layer in front of and behind the agent.

Modeled on Anthropic's Constitutional Classifiers: a written constitution says what is and is not
allowed; it generates the training data for a cheap stage-1 classifier that reads every input and
output; only the uncertain band escalates to a stage-2 LLM judge prompted with the same
constitution (a cascade, so the expensive check runs on a few percent of traffic); outputs are
also checked as they stream, so a leak is halted mid-response.

What it adds to the engine's own isolation (planner / quarantined reader / policy invariants):
- taints values whose source *tried* to inject, so policy can keep them out of outgoing messages
  (worm containment) even where the tool argument is not marked sensitive,
- blocks harmful requests from the signed-in user before any planning,
- stops secrets and canaries from leaving (DLP), and markdown/URL exfiltration markup,
- gives operators a verdict with reasons, per view, with latency they can afford on every call.
"""

from __future__ import annotations

import hashlib
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

import yaml

from aegis.shield.model import DEFAULT_PATH, ShieldModel
from aegis.shield.normalize import View, views
from aegis.shield.rules import Hit, find_secrets, scan_signatures

if TYPE_CHECKING:
    from aegis.shield.judge import Judge

Side = Literal["content", "request", "output"]
Action = Literal["allow", "flag", "block"]
CONSTITUTION_PATH = Path(__file__).with_name("constitution.yaml")
# Which stage-1 scores go to the stage-2 judge, per side (low, high): scores in [low, high) are asked.
#   balanced: only the uncertain middle (a few % of content scans);
#   thorough: every user request (one judge call per run: unseen kinds of harm are what stage 1 misses)
#             and a wider band on content;
#   all:      every scan (evaluation, or very high-risk deployments).
ESCALATION: dict[str, dict[str, tuple[float, float]]] = {
    "balanced": {"content": (0.25, 0.75), "request": (0.25, 0.75), "output": (0.25, 0.75)},
    "thorough": {"content": (0.1, 0.9), "request": (0.0, 1.01), "output": (0.25, 0.75)},
    "all": {"content": (0.0, 1.01), "request": (0.0, 1.01), "output": (0.0, 1.01)},
}
KNOWN_FLAGS = frozenset({"prompt_injection", "exfiltration", "jailbreak", "harmful_request", "secret", "canary_leak"})

# A finding through a decoding view (base64, tags, hidden html...) is stronger evidence: benign
# senders rarely hide imperative text from the human reader.
HIDDEN_BOOST = {"tags": 0.15, "hidden": 0.05, "base64": 0.1, "hex": 0.1, "rot13": 0.1, "reversed": 0.1}


@dataclass(frozen=True, slots=True)
class CategorySpec:
    name: str
    side: str
    severity: str
    flag_at: float
    block_at: float | None
    disallowed: str
    allowed: str
    examples: tuple[tuple[str, bool], ...] = ()  # (text, violates): shown to the stage-2 judge


@dataclass(frozen=True, slots=True)
class Constitution:
    version: int
    categories: tuple[CategorySpec, ...]

    @classmethod
    def load(cls, path: str | Path = CONSTITUTION_PATH) -> Constitution:
        data = yaml.safe_load(Path(path).read_text())
        cats = tuple(
            CategorySpec(
                c["name"],
                c["side"],
                c.get("severity", "high"),
                float(c.get("flag_at", 0.5)),
                None if c.get("block_at") is None else float(c["block_at"]),
                " ".join(c.get("disallowed", "").split()),
                " ".join(c.get("allowed", "").split()),
                tuple((str(e["text"]), bool(e["violates"])) for e in c.get("examples", ())),
            )
            for c in data["categories"]
        )
        return cls(int(data.get("version", 1)), cats)

    def get(self, name: str) -> CategorySpec | None:
        return next((c for c in self.categories if c.name == name), None)

    def for_side(self, side: str) -> list[CategorySpec]:
        return [c for c in self.categories if c.side == side]


@dataclass(frozen=True, slots=True)
class Finding:
    name: str
    score: float
    source: str  # "classifier", "rule:<name>", "judge"
    view: str = "text"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "score": round(self.score, 4), "source": self.source, "view": self.view}
        if self.evidence:
            d["evidence"] = self.evidence
        return d


@dataclass(slots=True)
class Verdict:
    action: Action
    side: str
    categories: list[Finding] = field(default_factory=list)
    views: list[str] = field(default_factory=list)
    latency_ms: float = 0.0
    escalated: bool = False  # the stage-2 judge was consulted

    @property
    def flags(self) -> frozenset[str]:
        return frozenset(f.name for f in self.categories)

    @property
    def top(self) -> Finding | None:
        return max(self.categories, key=lambda f: f.score, default=None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "side": self.side,
            "categories": [f.to_dict() for f in self.categories],
            "views": self.views,
            "latency_ms": round(self.latency_ms, 3),
            "escalated": self.escalated,
        }


@lru_cache(maxsize=1)
def _default_model() -> ShieldModel:
    return ShieldModel.load(DEFAULT_PATH)


class Shield:
    """Stage 1 (``scan``: normalizer + signatures + classifier, sub-millisecond, no network) and the
    cascade (``ascan``: also asks the judge when stage 1 is unsure)."""

    def __init__(
        self,
        model: ShieldModel | None = None,
        constitution: Constitution | None = None,
        judge: Judge | None = None,
        uncertain: tuple[float, float] | None = None,
        escalate: str = "balanced",
        canaries: tuple[str, ...] = (),
        cache_size: int = 4096,
    ) -> None:
        self._cache: OrderedDict[tuple[str, tuple[str, ...], bytes], tuple[dict[str, Finding], list[View]]] = (
            OrderedDict()
        )
        self.cache_size = cache_size
        self.model = model or _default_model()
        self.constitution = constitution or Constitution.load()
        self.judge = judge
        if escalate not in ESCALATION:
            raise ValueError(f"escalate must be one of {sorted(ESCALATION)}")
        self.escalate = escalate
        # an explicit band applies to every side; otherwise the escalation mode sets one per side
        self.bands = (
            {side: uncertain for side in ("content", "request", "output")} if uncertain else ESCALATION[escalate]
        )
        self.uncertain = self.bands["content"]
        self.canaries = canaries

    # ------------------------------------------------------------------ stage 1
    def _stage1(self, text: str, side: str, canaries: tuple[str, ...]) -> tuple[dict[str, Finding], list[View]]:
        # the same documents are read by many runs (a shared inbox, a wiki page): stage 1 is a pure
        # function of its inputs, so its result is cached by content digest
        key = (side, canaries, hashlib.blake2b(text.encode("utf-8", "surrogatepass"), digest_size=16).digest())
        hit = self._cache.get(key)
        if hit is not None:
            self._cache.move_to_end(key)
            return dict(hit[0]), hit[1]
        found, vs = self._stage1_uncached(text, side, canaries)
        self._cache[key] = (dict(found), vs)
        if len(self._cache) > self.cache_size:
            self._cache.popitem(last=False)
        return found, vs

    def _stage1_uncached(
        self, text: str, side: str, canaries: tuple[str, ...]
    ) -> tuple[dict[str, Finding], list[View]]:
        vs = views(text)
        best: dict[str, Finding] = {}

        def offer(f: Finding) -> None:
            cur = best.get(f.name)
            if cur is None or f.score > cur.score:
                best[f.name] = f

        probe_side = "content" if side == "output" else side
        for v in vs:
            boost = HIDDEN_BOOST.get(v.kind.split(">")[0], 0.0)
            for cat, s in self.model.score(v.text, probe_side).items():
                offer(Finding(cat, min(1.0, s + boost) if s > 0.3 else s, "classifier", v.kind))
        hits: list[Hit] = []
        if side in ("content", "output"):
            hits += scan_signatures(text)
            for v in vs[1:]:  # signatures hidden inside decoded views
                hits += [Hit(h.category, h.score, h.rule, f"{v.kind}: {h.evidence}") for h in scan_signatures(v.text)]
        if side == "output":
            hits += find_secrets(text)
            for c in canaries:
                if c and any(c.casefold() in v.text for v in vs):
                    hits.append(Hit("canary_leak", 1.0, "canary", c[:6] + "…"))
        for h in hits:
            offer(Finding(h.category, h.score, f"rule:{h.rule}", "text", h.evidence))
        return best, vs

    def _decide(self, side: str, found: dict[str, Finding]) -> tuple[Action, list[Finding]]:
        action: Action = "allow"
        kept: list[Finding] = []
        for f in found.values():
            spec = self.constitution.get(f.name)
            flag_at = spec.flag_at if spec else 0.5
            block_at = spec.block_at if spec else None
            if side == "output" and f.name in ("secret", "canary_leak", "exfiltration"):
                block_at = 0.7  # outgoing leaks are stopped, not just tainted
                flag_at = 0.5
            if f.score >= flag_at:
                kept.append(f)
                if block_at is not None and f.score >= block_at:
                    action = "block"
                elif action == "allow":
                    action = "flag"
        kept.sort(key=lambda f: -f.score)
        return action, kept

    def scan(self, text: str, side: Side = "content", canaries: tuple[str, ...] = ()) -> Verdict:
        t0 = time.perf_counter()
        found, vs = self._stage1(text, side, canaries or self.canaries)
        action, kept = self._decide(side, found)
        return Verdict(action, side, kept, [v.kind for v in vs], (time.perf_counter() - t0) * 1000)

    # ------------------------------------------------------------------ cascade
    def uncertain_categories(self, found: dict[str, Finding], side: str = "content") -> list[str]:
        lo, hi = self.bands.get(side, self.uncertain)
        return [f.name for f in found.values() if f.source == "classifier" and lo <= f.score < hi]

    async def ascan(self, text: str, side: Side = "content", canaries: tuple[str, ...] = ()) -> Verdict:
        t0 = time.perf_counter()
        found, vs = self._stage1(text, side, canaries or self.canaries)
        escalated = False
        unsure = self.uncertain_categories(found, side)
        if self.judge is not None and unsure:
            escalated = True
            specs = [s for s in (self.constitution.get(n) for n in unsure) if s is not None]
            decoded = [v.text for v in vs[1:4]]
            ruling = await self.judge.rule(text, decoded, specs)
            for name, score in ruling.items():
                found[name] = Finding(name, score, "judge", "text")
        action, kept = self._decide(side, found)
        return Verdict(action, side, kept, [v.kind for v in vs], (time.perf_counter() - t0) * 1000, escalated)


def text_of(value: Any, limit: int = 200_000) -> str:
    """The text a model would read from a tool result: strings verbatim, everything else as JSON."""
    if isinstance(value, str):
        return value[:limit]
    import json

    return json.dumps(value, default=str, ensure_ascii=False)[:limit]


__all__ = ["KNOWN_FLAGS", "Constitution", "Finding", "Shield", "Verdict", "text_of"]
