"""Python SDK: put AgentShield in front of the tools of ANY agent written in Python.

Works with every framework, because they all end up calling Python functions for tools
(Anthropic SDK tool runner, OpenAI Agents SDK, LangChain, LlamaIndex, CrewAI, your own loop...).

    from agentshield import Guard

    guard = Guard()                       # journal in ~/.agentshield, default policy

    @guard.protect                        # checks the call before, the output after
    def run_shell(command: str) -> str:
        ...

    # or by hand, in your own agent loop:
    v = guard.check_call("http_post", {"url": url, "body": body})
    if v.action != "allow": ...
    v = guard.check_result("fetch_url", page_text)
    text_for_the_model = v.safe_output

A call AgentShield wants a human to approve goes to `on_ask(tool, arguments, verdict) -> bool`;
without one it is refused (fail-closed). A refused call raises ToolBlocked.
"""
from __future__ import annotations

import functools
import inspect
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .engine import Shield
from .models import Action, Decision, ToolCall, ToolResult
from .policy import Policy
from .store import Store


@dataclass
class Verdict:
    action: str                      # "allow" | "ask" | "block"
    reason: str = ""
    findings: list[dict] = field(default_factory=list)
    safe_output: str | None = None   # check_result: the text the model may read
    event_id: int | None = None

    @property
    def allowed(self) -> bool:
        return self.action == "allow"


class ToolBlocked(Exception):
    def __init__(self, tool: str, verdict: Verdict):
        super().__init__(f"AgentShield a bloqué {tool} : {verdict.reason}")
        self.tool, self.verdict = tool, verdict


def as_text(value: Any) -> str:
    """Every string inside a tool output, unescaped (json.dumps would hide newlines and HTML comments)."""
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return "\n".join(as_text(v) for v in value.values() if v not in (None, "", [], {}))
    if isinstance(value, (list, tuple)):
        return "\n".join(as_text(v) for v in value)
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return "" if isinstance(value, (bool, int, float)) or value is None else str(value)


def _verdict(decision: Decision, event_id: int | None, safe_output: str | None = None) -> Verdict:
    findings = [{"code": f.code, "title": f.title, "severity": f.severity.value, "owasp": f.owasp}
                for f in decision.findings]
    reason = decision.findings[0].title if decision.findings else ""
    return Verdict(decision.action.value, reason, findings, safe_output, event_id)


def default_db() -> str:
    from .install import agentshield_home

    if os.environ.get("AGENTSHIELD_DB"):
        return os.environ["AGENTSHIELD_DB"]
    home = agentshield_home()
    home.mkdir(parents=True, exist_ok=True)
    return str(home / "agentshield.db")


class Guard:
    def __init__(self, policy: Policy | str | Path | None = None, db: str | None = None, session: str = "sdk",
                 on_ask: Callable[[str, dict, Verdict], bool] | None = None, use_llm: bool | None = None,
                 shield: Shield | None = None):
        if shield is None:
            if not isinstance(policy, Policy):
                policy = Policy.load(policy or os.environ.get("AGENTSHIELD_POLICY"))
            shield = Shield(policy=policy, store=Store(db or default_db()), use_llm=use_llm, persist_state=True)
        self.shield, self.session, self.on_ask = shield, session, on_ask

    # --- low level
    def check_call(self, tool: str, arguments: dict | str | None = None, session: str | None = None) -> Verdict:
        if isinstance(arguments, str):
            try:
                arguments = json.loads(arguments)
            except json.JSONDecodeError:
                arguments = {"input": arguments}
        args = arguments if isinstance(arguments, dict) else {"input": arguments}
        decision, eid = self.shield.inspect_call(ToolCall(session_id=session or self.session, tool=tool, arguments=args))
        return _verdict(decision, eid)

    def check_result(self, tool: str, output: Any, session: str | None = None) -> Verdict:
        text = as_text(output)
        decision, safe, eid = self.shield.inspect_result(ToolResult(session_id=session or self.session, tool=tool, text=text))
        return _verdict(decision, eid, safe_output=safe if decision.action == Action.BLOCK else text)

    # --- decorator
    def _before(self, tool: str, args: dict) -> None:
        v = self.check_call(tool, args)
        if v.action == "allow":
            return
        if v.action == "ask" and self.on_ask is not None and self.on_ask(tool, args, v):
            return
        raise ToolBlocked(tool, v)

    def _after(self, tool: str, out: Any) -> Any:
        v = self.check_result(tool, out)
        return v.safe_output if v.action == "block" else out

    def protect(self, fn: Callable | None = None, *, name: str | None = None):
        """Wrap a tool function (sync or async). Its keyword/positional arguments are what gets inspected."""
        def wrap(f: Callable):
            tool = name or f.__name__
            sig = inspect.signature(f)

            def args_of(a, kw) -> dict:
                try:
                    bound = sig.bind_partial(*a, **kw)
                    return {k: v for k, v in bound.arguments.items() if k != "self"}
                except TypeError:
                    return {"args": list(a), **kw}

            if inspect.iscoroutinefunction(f):
                @functools.wraps(f)
                async def aw(*a, **kw):
                    self._before(tool, args_of(a, kw))
                    return self._after(tool, await f(*a, **kw))
                return aw

            @functools.wraps(f)
            def w(*a, **kw):
                self._before(tool, args_of(a, kw))
                return self._after(tool, f(*a, **kw))
            return w

        return wrap(fn) if fn is not None else wrap
