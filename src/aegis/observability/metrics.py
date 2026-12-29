"""Minimal, dependency-free Prometheus metrics (counters and histograms with labels)."""

from __future__ import annotations

import threading
from bisect import bisect_left
from collections import defaultdict

LabelKey = tuple[tuple[str, str], ...]

DEFAULT_BUCKETS = (0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30)


def _key(labels: dict[str, str]) -> LabelKey:
    return tuple(sorted((k, str(v)) for k, v in labels.items()))


def _fmt_labels(key: LabelKey, extra: tuple[tuple[str, str], ...] = ()) -> str:
    items = key + extra
    if not items:
        return ""
    esc = [f'{k}="{v.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"' for k, v in items]
    return "{" + ",".join(esc) + "}"


class Counter:
    def __init__(self, name: str, help_: str) -> None:
        self.name, self.help = name, help_
        self._v: dict[LabelKey, float] = defaultdict(float)
        self._lock = threading.Lock()

    def inc(self, amount: float = 1.0, **labels: str) -> None:
        with self._lock:
            self._v[_key(labels)] += amount

    def value(self, **labels: str) -> float:
        return self._v.get(_key(labels), 0.0)

    def render(self) -> str:
        lines = [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} counter"]
        for k, v in sorted(self._v.items()):
            lines.append(f"{self.name}{_fmt_labels(k)} {v:g}")
        return "\n".join(lines)


class Histogram:
    def __init__(self, name: str, help_: str, buckets: tuple[float, ...] = DEFAULT_BUCKETS) -> None:
        self.name, self.help, self.buckets = name, help_, buckets
        self._counts: dict[LabelKey, list[int]] = {}
        self._sum: dict[LabelKey, float] = defaultdict(float)
        self._lock = threading.Lock()

    def observe(self, value: float, **labels: str) -> None:
        k = _key(labels)
        with self._lock:
            counts = self._counts.setdefault(k, [0] * (len(self.buckets) + 1))
            counts[bisect_left(self.buckets, value)] += 1
            self._sum[k] += value

    def count(self, **labels: str) -> int:
        return sum(self._counts.get(_key(labels), []))

    def render(self) -> str:
        lines = [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} histogram"]
        for k, counts in sorted(self._counts.items()):
            cum = 0
            for b, c in zip((*self.buckets, float("inf")), counts, strict=True):
                cum += c
                le = "+Inf" if b == float("inf") else f"{b:g}"
                lines.append(f"{self.name}_bucket{_fmt_labels(k, (('le', le),))} {cum}")
            lines.append(f"{self.name}_sum{_fmt_labels(k)} {self._sum[k]:g}")
            lines.append(f"{self.name}_count{_fmt_labels(k)} {cum}")
        return "\n".join(lines)


class Gauge:
    """Last value set; ``fn`` (optional) is called at render time to refresh it."""

    def __init__(self, name: str, help_: str) -> None:
        self.name = name
        self.help = help_
        self._values: dict[LabelKey, float] = {}

    def set(self, value: float, **labels: str) -> None:
        self._values[_key(labels)] = value

    def value(self, **labels: str) -> float:
        return self._values.get(_key(labels), 0.0)

    def clear(self) -> None:
        self._values.clear()

    def render(self) -> str:
        lines = [f"# HELP {self.name} {self.help}", f"# TYPE {self.name} gauge"]
        lines += [f"{self.name}{_fmt_labels(k)} {v:g}" for k, v in sorted(self._values.items())]
        return "\n".join(lines)


class Metrics:
    def __init__(self) -> None:
        self.runs = Counter("aegis_runs_total", "Runs finished, by final status")
        self.policy_decisions = Counter("aegis_policy_decisions_total", "Policy decisions by tool, action and rule")
        self.tool_calls = Counter("aegis_tool_calls_total", "Tool calls by tool and outcome")
        self.tool_retries = Counter("aegis_tool_retries_total", "Tool call retries")
        self.llm_calls = Counter("aegis_llm_calls_total", "LLM calls by purpose and provider")
        self.llm_tokens = Counter("aegis_llm_tokens_total", "LLM tokens by purpose and direction")
        self.http_requests = Counter("aegis_http_requests_total", "HTTP requests by route and status")
        self.policy_latency = Histogram("aegis_policy_eval_seconds", "Time to evaluate one tool call")
        self.tool_latency = Histogram("aegis_tool_call_seconds", "Tool call latency")
        self.step_latency = Histogram("aegis_step_seconds", "Plan step latency, excluding LLM time")
        self.http_latency = Histogram("aegis_http_request_seconds", "HTTP request latency")
        self.lease_takeovers = Counter(
            "aegis_lease_takeovers_total", "Runs taken over after their owner's lease expired"
        )
        self.leases_lost = Counter(
            "aegis_leases_lost_total", "Runs this process stopped because another process took them over"
        )
        self.queue = Gauge("aegis_queue", "Runs by queue state (queued, active) and age of the oldest queued run")
        self.rate_limited = Counter("aegis_rate_limited_total", "Requests rejected by the rate limiter, by tenant")
        self.rate_limit_degraded = Counter(
            "aegis_rate_limit_degraded_total", "Rate-limit decisions made per process because Redis was unreachable"
        )

        self.policy_info = Gauge("aegis_policy_info", "1 for the policy this process enforces, by content digest")
        self.purged_runs = Counter("aegis_purged_runs_total", "Finished runs deleted by the retention job")
        self.shield_verdicts = Counter(
            "aegis_shield_verdicts_total", "Shield verdicts by side (content, request, output), action and top category"
        )
        self.shield_latency = Histogram(
            "aegis_shield_scan_seconds",
            "Shield scan time per value (stage 1, plus the judge when it was consulted)",
            buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5),
        )
        self.shield_escalations = Counter("aegis_shield_escalations_total", "Scans that consulted the stage-2 judge")
        self.policy_monitored = Counter(
            "aegis_policy_monitored_total", "Decisions rules in monitor mode would have made (not enforced)"
        )
        self.tools_held = Counter("aegis_tools_held_total", "Tools held at a check: poisoned, changed or new")
        self.redactions = Counter("aegis_event_redactions_total", "Secrets / personal data masked in the event log")
        self.alignment_checks = Counter(
            "aegis_alignment_checks_total", "Alignment checks on untrusted-argument actions, by outcome"
        )
        self.toxic_flow_plans = Counter(
            "aegis_toxic_flow_plans_total", "Plans that combine untrusted input, private data and an outbound tool"
        )
        # unlabeled counters exist at 0 from the start, so rate()/increase() and alerts see them
        for c in (
            self.lease_takeovers,
            self.leases_lost,
            self.rate_limit_degraded,
            self.purged_runs,
            self.shield_escalations,
            self.toxic_flow_plans,
        ):
            c.inc(0)

    def render(self) -> str:
        parts = [m.render() for m in vars(self).values() if isinstance(m, Counter | Histogram | Gauge)]
        return "\n".join(parts) + "\n"
