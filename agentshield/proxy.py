"""The MCP proxy: AgentShield presents itself to the agent as an MCP server and
relays every request to the real (upstream) server after inspection.

    agent  <-- stdio -->  AgentShield proxy  <-- stdio -->  real MCP server

Configure your agent to launch:
    agentshield proxy -- <command that starts the real MCP server>
"""
from __future__ import annotations

import uuid
from typing import Any

import anyio
import mcp_types as types
from mcp import Client
from mcp.server.lowlevel import Server

from .engine import Shield, ToolSpec
from .models import Action, ToolCall, ToolResult


def _text_of(result: types.CallToolResult) -> str:
    parts = []
    for c in result.content or []:
        if getattr(c, "type", None) == "text":
            parts.append(c.text)
        else:
            parts.append(f"[{getattr(c, 'type', 'contenu')} non textuel]")
    return "\n".join(parts)


def _error(text: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=True)


def build_proxy(shield: Shield, upstream: Client, server_key: str, session_id: str | None = None) -> Server:
    """Create the proxy server. `upstream` must already be entered (connected)."""
    sid = session_id or f"mcp-{uuid.uuid4().hex[:8]}"
    visible: set[str] = set()
    shield.store.add_event(sid, "info", summary=f"Proxy connecté à {server_key}")

    async def on_list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        res = await upstream.list_tools()
        specs = [ToolSpec(t.name, t.description or "", dict(t.input_schema or {})) for t in res.tools]
        allowed = set(shield.inspect_tools(server_key, specs, session_id=sid))
        visible.clear()
        visible.update(allowed)
        return types.ListToolsResult(tools=[t for t in res.tools if t.name in allowed])

    async def on_call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        name, args = params.name, dict(params.arguments or {})
        call = ToolCall(session_id=sid, tool=name, arguments=args)
        if visible and name not in visible:
            shield.store.add_event(sid, "call", tool=name, action="block", severity="high",
                                   summary=f"Appel d'un outil masqué par AgentShield : {name}")
            return _error(f"[AgentShield] L'outil {name} a été masqué pour raison de sécurité.")

        decision, eid = shield.inspect_call(call)
        if decision.action == Action.ASK:
            aid = shield.request_approval(call, decision, eid)
            if not await shield.await_approval(call, aid):
                return _error(f"[AgentShield] Action non approuvée : {decision.findings[0].title}. "
                              "Demandez à l'utilisateur avant de réessayer.")
        elif decision.action == Action.BLOCK:
            return _error(f"[AgentShield] Action bloquée : {decision.findings[0].title}. "
                          "Cette action n'a pas été demandée par l'utilisateur.")

        result = await upstream.call_tool(name, args)
        text = _text_of(result)
        # the injection judge may call an API: keep the event loop free
        rdec, text_out, _ = await anyio.to_thread.run_sync(
            shield.inspect_result, ToolResult(session_id=sid, tool=name, text=text, is_error=bool(result.is_error)), eid)
        if rdec.action == Action.BLOCK:
            return _error(text_out)
        return result

    return Server("agentshield", version="0.1.0",
                  instructions="AgentShield inspecte chaque appel d'outil avant de le relayer.",
                  on_list_tools=on_list_tools, on_call_tool=on_call_tool)


async def run_stdio_proxy(shield: Shield, command: str, args: list[str], env: dict[str, str] | None = None) -> None:
    from mcp import StdioServerParameters
    from mcp.server.stdio import stdio_server

    params = StdioServerParameters(command=command, args=args, env=env)
    server_key = " ".join([command, *args])
    async with Client(params) as upstream:
        proxy = build_proxy(shield, upstream, server_key)
        async with stdio_server() as (read, write):
            await proxy.run(read, write, proxy.create_initialization_options())
