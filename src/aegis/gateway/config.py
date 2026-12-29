"""Settings from environment variables (12-factor)."""

from __future__ import annotations

import importlib
import os
from dataclasses import dataclass, field
from typing import Any


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _bool(name: str, default: bool) -> bool:
    v = _env(name)
    return default if not v else v.lower() in ("1", "true", "yes", "on")


@dataclass
class Settings:
    store_url: str = "sqlite:///./aegis.db"
    policy_path: str = "policies/default.yaml"
    tools: str = "aegis.redteam.env:demo_registry"  # "module:callable" returning a ToolRegistry
    lists: str = "aegis.redteam.env:demo_lists"  # "module:callable(tenant)" returning named lists
    planner: str = "simulator"  # comma list of provider specs, tried in order
    quarantine: str = ""  # defaults to the planner's providers
    api_keys: dict[str, str] = field(default_factory=dict)  # key -> tenant
    require_auth: bool = True
    metrics_public: bool = True
    rate_limit_rps: float = 20.0
    rate_limit_burst: int = 40
    max_body_bytes: int = 1_000_000
    mcp_enabled: bool = True
    mcp_allowed_hosts: list[str] = field(default_factory=list)
    mcp_upstreams_file: str = ""
    log_level: str = "INFO"
    json_logs: bool = True
    resume_on_start: bool = True  # kept for compatibility: takeover of dead owners' runs is continuous now
    role: str = "all"  # all: serve the API and work the queue; api: serve only; worker: work the queue only
    worker_concurrency: int = 16  # runs one process drives at the same time
    lease_seconds: float = 30.0  # how long a silent owner keeps a run before another process takes it over
    redis_url: str = ""  # shared rate limiting across replicas (redis:// or rediss://); empty = per process
    retention_days: float = 30.0  # finished runs older than this are deleted (0 = keep forever)
    results_dir: str = "results"  # benchmark reports shown in the dashboard
    shield: bool = True  # constitution-driven classifiers on requests, tool results and outgoing values
    shield_judge: str = ""  # provider spec for the stage-2 judge; empty = stage 1 only
    shield_escalate: str = "thorough"  # balanced | thorough | all: which scans the judge sees (see aegis.shield)
    # tofu: clean new tools are pinned automatically | strict: new tools wait for an admin | off
    tool_pinning: str = "tofu"
    redact_events: str = "secrets"  # off | secrets | secrets+pii: masked in the stored event log
    alignment_judge: str = ""  # provider spec: check actions whose arguments came from untrusted data
    demo: bool | None = None  # demo endpoints (inject an attack, reset); default: on with the demo tools

    @property
    def demo_enabled(self) -> bool:
        return self.demo if self.demo is not None else self.tools.startswith("aegis.redteam.env:")

    @classmethod
    def from_env(cls) -> Settings:
        keys: dict[str, str] = {}
        for item in filter(None, (x.strip() for x in _env("AEGIS_API_KEYS").split(","))):
            tenant, sep, key = item.partition(":")
            keys[key if sep else tenant] = tenant if sep else "default"
        return cls(
            store_url=_env("AEGIS_STORE_URL", cls.store_url),
            policy_path=_env("AEGIS_POLICY_PATH", cls.policy_path),
            tools=_env("AEGIS_TOOLS", cls.tools),
            lists=_env("AEGIS_LISTS", cls.lists),
            planner=_env("AEGIS_PLANNER", cls.planner),
            quarantine=_env("AEGIS_QUARANTINE"),
            api_keys=keys,
            require_auth=_bool("AEGIS_REQUIRE_AUTH", True),
            metrics_public=_bool("AEGIS_METRICS_PUBLIC", True),
            rate_limit_rps=float(_env("AEGIS_RATE_LIMIT_RPS", "20")),
            rate_limit_burst=int(_env("AEGIS_RATE_LIMIT_BURST", "40")),
            max_body_bytes=int(_env("AEGIS_MAX_BODY_BYTES", "1000000")),
            mcp_enabled=_bool("AEGIS_MCP_ENABLED", True),
            mcp_allowed_hosts=[h for h in _env("AEGIS_MCP_ALLOWED_HOSTS").split(",") if h],
            mcp_upstreams_file=_env("AEGIS_MCP_UPSTREAMS"),
            log_level=_env("AEGIS_LOG_LEVEL", "INFO"),
            json_logs=_bool("AEGIS_JSON_LOGS", True),
            resume_on_start=_bool("AEGIS_RESUME_ON_START", True),
            role=_env("AEGIS_ROLE", "all"),
            worker_concurrency=int(_env("AEGIS_WORKER_CONCURRENCY", "16")),
            lease_seconds=float(_env("AEGIS_LEASE_SECONDS", "30")),
            redis_url=_env("AEGIS_REDIS_URL"),
            shield=_bool("AEGIS_SHIELD", True),
            shield_judge=_env("AEGIS_SHIELD_JUDGE"),
            shield_escalate=_env("AEGIS_SHIELD_ESCALATE", "thorough"),
            tool_pinning=_env("AEGIS_TOOL_PINNING", "tofu"),
            redact_events=_env("AEGIS_REDACT_EVENTS", "secrets"),
            alignment_judge=_env("AEGIS_ALIGNMENT_JUDGE"),
            retention_days=float(_env("AEGIS_RETENTION_DAYS", "30")),
            results_dir=_env("AEGIS_RESULTS_DIR", cls.results_dir),
            demo=(_bool("AEGIS_DEMO", False) if _env("AEGIS_DEMO") else None),
        )


def load_object(path: str) -> Any:
    """Import ``package.module:attribute``."""
    mod, _, attr = path.partition(":")
    if not mod or not attr:
        raise ValueError(f"expected 'module:attribute', got '{path}'")
    return getattr(importlib.import_module(mod), attr)
