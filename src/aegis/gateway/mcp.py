"""Model Context Protocol integration.

1. Upstream: wrap existing MCP servers. Their tools join the Aegis registry,
   classified from MCP tool annotations (read-only, destructive, open-world).
   A tool with no annotations is treated as side-effecting with every argument
   sensitive: secure by default, relaxed per tool in config.
2. Downstream: expose Aegis itself as an MCP server, so any MCP client (desktop
   apps, IDEs, other agents) can submit tasks and answer approvals.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from aegis.tools.registry import Effect, ToolError, ToolRegistry, ToolSpec, TransientToolError

if TYPE_CHECKING:
    from aegis.runtime.agent import Aegis

# Set by the gateway middleware from the authenticated API key. MCP tools never take a
# tenant from the client: a caller can only see and act on its own tenant's runs.
CURRENT_TENANT: ContextVar[str] = ContextVar("aegis_tenant", default="default")


@dataclass
class ToolOverride:
    effect: Effect | None = None
    sensitive_args: list[str] | None = None
    egress_args: list[str] | None = None
    destination_args: list[str] | None = None
    output_private: bool | None = None
    timeout_s: float | None = None


@dataclass
class Upstream:
    name: str
    target: Any  # URL string, StdioServerParameters, or an in-process MCPServer
    prefix: str = ""
    overrides: dict[str, ToolOverride] = field(default_factory=dict)


def effect_from_annotations(ann: Any) -> tuple[Effect, bool]:
    """Returns (effect, annotated). Follows the MCP defaults: destructive and
    open-world are assumed true unless the server says otherwise."""
    if ann is None:
        return Effect.EXTERNAL, False
    if getattr(ann, "read_only_hint", None):
        return Effect.READ, True
    if getattr(ann, "destructive_hint", None) is not False:
        return Effect.DESTRUCTIVE, True
    if getattr(ann, "open_world_hint", None) is not False:
        return Effect.EXTERNAL, True
    return Effect.WRITE, True


def _result_value(res: Any, output_schema: dict[str, Any] | None = None) -> Any:
    if getattr(res, "is_error", False):
        text = " ".join(getattr(c, "text", "") for c in res.content)
        raise ToolError(text or "upstream tool error")
    sc = getattr(res, "structured_content", None)
    if sc is not None:
        # MCP servers wrap non-object return values as {"result": value}
        wrapped = set((output_schema or {}).get("properties", {})) == {"result"}
        if wrapped and isinstance(sc, dict) and set(sc) == {"result"}:
            return sc["result"]
        return sc
    texts: list[str] = [t for c in res.content if (t := getattr(c, "text", None)) is not None]
    if len(texts) == 1:
        try:
            return json.loads(texts[0])
        except (json.JSONDecodeError, TypeError):
            return texts[0]
    return texts


async def attach_upstream(registry: ToolRegistry, up: Upstream, stack: AsyncExitStack) -> list[str]:
    """Connect to an MCP server and register its tools. The connection lives on ``stack``."""
    from mcp import Client

    client = await stack.enter_async_context(Client(up.target))
    listed = await client.list_tools()
    names: list[str] = []
    for tool in listed.tools:
        effect, annotated = effect_from_annotations(tool.annotations)
        props = list((tool.input_schema or {}).get("properties", {}))
        sensitive = set() if effect is Effect.READ else (set(props) if not annotated else set())
        ov = up.overrides.get(tool.name, ToolOverride())
        name = up.prefix + tool.name

        async def call(_t: str = tool.name, _out: Any = tool.output_schema, **kwargs: Any) -> Any:
            try:
                res = await client.call_tool(_t, kwargs)
            except (ConnectionError, TimeoutError) as e:
                raise TransientToolError(str(e)) from e
            return _result_value(res, _out)

        registry.register(
            ToolSpec(
                name=name,
                description=(tool.description or "")[:1000],
                parameters=tool.input_schema or {"type": "object", "properties": {}},
                effect=ov.effect or effect,
                sensitive_args=frozenset(ov.sensitive_args if ov.sensitive_args is not None else sensitive),
                egress_args=frozenset(ov.egress_args or []),
                destination_args=frozenset(ov.destination_args or []),
                output_private=ov.output_private if ov.output_private is not None else True,
                timeout_s=ov.timeout_s or 30.0,
                fn=call,
            )
        )
        names.append(name)
    return names


def build_mcp_server(get_aegis: Any) -> Any:
    """An MCP server exposing Aegis. ``get_aegis`` returns the live Aegis instance."""
    from mcp.server.mcpserver import MCPServer
    from mcp.types import ToolAnnotations

    server = MCPServer(
        name="aegis",
        instructions="Run agent tasks through the Aegis firewall. Side-effecting steps may need approval.",
    )

    @server.tool(
        description="Plan and run a task safely. Returns the run's status and result.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True),
    )
    async def run_task(request: str) -> dict[str, Any]:
        aegis: Aegis = get_aegis()
        state = await aegis.run(request, tenant=CURRENT_TENANT.get())
        view: dict[str, Any] = state.public_view()
        return view

    @server.tool(description="Get a run by id.", annotations=ToolAnnotations(read_only_hint=True))
    async def get_run(run_id: str) -> dict[str, Any]:
        state = await get_aegis().store.get_run(run_id)
        if state is None or state.tenant != CURRENT_TENANT.get():
            raise ValueError(f"no run {run_id}")
        view: dict[str, Any] = state.public_view()
        return view

    @server.tool(description="List approvals waiting for a decision.", annotations=ToolAnnotations(read_only_hint=True))
    async def list_pending_approvals() -> list[dict[str, Any]]:
        from aegis.runtime.state import ApprovalStatus

        store = get_aegis().store
        out = []
        for a in await store.list_approvals(ApprovalStatus.PENDING):
            run = await store.get_run(a.run_id)
            if run is not None and run.tenant == CURRENT_TENANT.get():
                out.append(a.to_dict())
        return out

    @server.tool(
        description="Approve or reject a pending step.",
        annotations=ToolAnnotations(read_only_hint=False, destructive_hint=False),
    )
    async def decide_approval(approval_id: str, approved: bool, actor: str = "mcp-client") -> dict[str, Any]:
        aegis = get_aegis()
        appr = await aegis.store.get_approval(approval_id)
        run = await aegis.store.get_run(appr.run_id) if appr else None
        if appr is None or run is None or run.tenant != CURRENT_TENANT.get():
            raise ValueError(f"no approval {approval_id}")
        state = await aegis.decide(approval_id, approved, f"{actor} (mcp:{CURRENT_TENANT.get()})")
        view: dict[str, Any] = state.public_view()
        return view

    @server.tool(
        description=(
            "Scan text with the Aegis Shield before your agent reads it or sends it. side: 'content' for data an "
            "agent reads (email, web page, file, tool output), 'request' for a user's request, 'output' for what an "
            "agent is about to send. Returns action allow|flag|block with categories, scores and where they were found."
        ),
        annotations=ToolAnnotations(read_only_hint=True),
    )
    async def shield_scan(text: str, side: str = "content") -> dict[str, Any]:
        aegis = get_aegis()
        if aegis.shield is None:
            raise ValueError("the shield is turned off on this engine")
        if side not in ("content", "request", "output"):
            raise ValueError("side must be content, request or output")
        verdict: dict[str, Any] = (await aegis.shield.ascan(text[:200_000], side)).to_dict()
        return verdict

    return server
