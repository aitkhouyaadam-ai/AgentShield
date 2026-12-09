"""Hook entry point for coding agents: `python -m agentshield.hook [--agent NAME] [--event pre|post] [--global]`.

The agent runs this once per tool call, with the call (before) or its output (after) as JSON on stdin.
Before a call, AgentShield can refuse it or hand it to the agent's own approval prompt; it never answers
"allow", so the user's normal permission rules stay in charge. After a call, an output that carries a prompt
injection is replaced before the model reads it. The formats of each agent live in adapters.py.

Each hook is a separate process, so session memory is persisted in the SQLite journal (secrets as
fingerprints only). `agentshield install` writes the configuration for each agent.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import adapters
from .engine import Shield
from .guard import Guard
from .policy import Policy
from .store import Store


def _project_dir() -> Path:
    for var in ("CLAUDE_PROJECT_DIR", "GEMINI_PROJECT_DIR"):
        if os.environ.get(var):
            return Path(os.environ[var])
    return Path.cwd()


def _shield(global_mode: bool = False) -> Shield:
    """Project mode: journal and policy in the project. Global mode (`--global`, set by `agentshield install`):
    one journal in ~/.agentshield, and the project's agentshield.yaml if it has one, else ~/.agentshield's."""
    base = _project_dir()
    if global_mode:
        from .install import agentshield_home

        home = agentshield_home()
        home.mkdir(parents=True, exist_ok=True)
        db_default = home / "agentshield.db"
        policy_default = base / "agentshield.yaml" if (base / "agentshield.yaml").exists() else home / "agentshield.yaml"
    else:
        db_default, policy_default = base / "agentshield.db", base / "agentshield.yaml"
    db = os.environ.get("AGENTSHIELD_DB") or str(db_default)
    policy = os.environ.get("AGENTSHIELD_POLICY") or str(policy_default)
    return Shield(policy=Policy.load(policy), store=Store(db), persist_state=True)


def handle(agent: str, event: dict, shield: Shield, phase: str | None = None) -> dict | None:
    ev = adapters.parse(agent, event, phase)
    if ev is None:
        return None
    guard = Guard(shield=shield, session=ev.session)
    if ev.phase == "pre":
        v = guard.check_call(ev.tool, ev.args)
        if v.action == "ask":
            shield.store.add_event(ev.session, "approval", tool=ev.tool, action="ask", severity="medium",
                                   summary=f"Approbation demandée dans l'agent ({agent}) : {v.reason}",
                                   payload={"event_id": v.event_id})
    else:
        v = guard.check_result(ev.tool, ev.output)
    return adapters.respond(ev, v)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="agentshield.hook")
    ap.add_argument("--agent", choices=adapters.AGENTS, default="claude-code")
    ap.add_argument("--event", choices=("pre", "post"), help="phase, for agents whose payload does not name it")
    ap.add_argument("--global", dest="global_mode", action="store_true")
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)

    raw = sys.stdin.buffer.read().decode("utf-8", errors="replace")
    try:
        event = json.loads(raw)
    except json.JSONDecodeError:
        print("AgentShield : entrée de hook illisible", file=sys.stderr)
        sys.exit(1)
    phase = adapters._phase(event.get("hook_event_name") or event.get("hookEventName") or event.get("event"), args.event)
    try:
        out = handle(args.agent, event, _shield(args.global_mode), args.event)
    except Exception as e:  # never fail open on a call we could not inspect
        print(f"AgentShield : erreur {type(e).__name__}: {e}", file=sys.stderr)
        out = adapters.on_error(args.agent, phase, e)
    if out:
        sys.stdout.buffer.write(json.dumps(out, ensure_ascii=False).encode("utf-8"))
    sys.exit(0)


if __name__ == "__main__":
    main()
