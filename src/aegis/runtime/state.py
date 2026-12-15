"""Run state: everything needed to resume a run after a crash or an approval."""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from aegis.core.labels import Labeled
from aegis.core.plan import Plan


class RunStatus(StrEnum):
    QUEUED = "queued"  # accepted, waiting for a worker
    PLANNING = "planning"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    DENIED = "denied"  # a policy blocked a step; the run stopped
    REJECTED = "rejected"  # a human rejected an approval
    FAILED = "failed"

    @property
    def terminal(self) -> bool:
        return self in {RunStatus.COMPLETED, RunStatus.DENIED, RunStatus.REJECTED, RunStatus.FAILED}


class ApprovalStatus(StrEnum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


@dataclass
class Approval:
    id: str
    run_id: str
    step_id: str
    tool: str
    args: dict[str, Any]  # labeled args as dicts, shown to the reviewer
    reasons: list[dict[str, str]]
    status: ApprovalStatus = ApprovalStatus.PENDING
    actor: str | None = None
    created_at: float = field(default_factory=time.time)
    resolved_at: float | None = None
    tenant: str = "default"  # copied from the run, so listing approvals is one indexed query per tenant

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "tenant": self.tenant,
            "run_id": self.run_id,
            "step_id": self.step_id,
            "tool": self.tool,
            "args": self.args,
            "reasons": self.reasons,
            "status": self.status.value,
            "actor": self.actor,
            "created_at": self.created_at,
            "resolved_at": self.resolved_at,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> Approval:
        return cls(**{**d, "status": ApprovalStatus(d["status"])})


@dataclass
class RunState:
    id: str
    request: str
    tenant: str = "default"
    status: RunStatus = RunStatus.PLANNING
    plan: Plan | None = None
    values: dict[str, Labeled] = field(default_factory=dict)
    next_step: int = 0
    approved_steps: list[str] = field(default_factory=list)
    pending_approval: str | None = None
    error: str | None = None
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    @property
    def result(self) -> Labeled | None:
        if self.plan is None or self.status is not RunStatus.COMPLETED:
            return None
        return self.values.get(self.plan.steps[-1].id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "request": self.request,
            "tenant": self.tenant,
            "status": self.status.value,
            "plan": self.plan.model_dump(mode="json") if self.plan else None,
            "values": {k: v.to_dict() for k, v in self.values.items()},
            "next_step": self.next_step,
            "approved_steps": list(self.approved_steps),
            "pending_approval": self.pending_approval,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> RunState:
        return cls(
            id=d["id"],
            request=d["request"],
            tenant=d.get("tenant", "default"),
            status=RunStatus(d["status"]),
            plan=Plan.model_validate(d["plan"]) if d.get("plan") else None,
            values={k: Labeled.from_dict(v) for k, v in d.get("values", {}).items()},
            next_step=d.get("next_step", 0),
            approved_steps=list(d.get("approved_steps", [])),
            pending_approval=d.get("pending_approval"),
            error=d.get("error"),
            created_at=d.get("created_at", time.time()),
            updated_at=d.get("updated_at", time.time()),
        )

    def public_view(self) -> dict[str, Any]:
        d = self.to_dict()
        d["result"] = self.result.to_dict() if self.result else None
        return d
