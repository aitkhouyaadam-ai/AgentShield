"""`agentshield install` / `agentshield uninstall`: add or remove AgentShield's hooks in a coding agent's settings.

Agents (--agent): claude-code (default), gemini, copilot, or all (every agent whose config folder exists).
- claude-code: ~/.claude/settings.json (or $CLAUDE_CONFIG_DIR), or ./.claude/settings.json with --project
- gemini:      ~/.gemini/settings.json, or ./.gemini/settings.json with --project
- copilot:     ~/.copilot/hooks/agentshield.json (or $COPILOT_HOME/hooks), or ./.github/hooks/agentshield.json

The hooks run `<this python> -m agentshield.hook --global`: journal and policy live in ~/.agentshield
(override with AGENTSHIELD_HOME), unless the project has its own agentshield.yaml.
Everything else in settings.json is kept as is, and a backup is written before any change.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from .policy import Policy

MATCHER = "^(?!mcp__agentshield-lab__)"   # tools of the lab server already go through the MCP proxy
EVENTS = ("PreToolUse", "PostToolUse")
MARK = "agentshield.hook"


def agentshield_home() -> Path:
    return Path(os.environ.get("AGENTSHIELD_HOME") or Path.home() / ".agentshield")


def user_settings_path() -> Path:
    base = os.environ.get("CLAUDE_CONFIG_DIR")
    return (Path(base) if base else Path.home() / ".claude") / "settings.json"


def gemini_settings_path() -> Path:
    return Path.home() / ".gemini" / "settings.json"


def copilot_hooks_path() -> Path:
    base = os.environ.get("COPILOT_HOME")
    return (Path(base) if base else Path.home() / ".copilot") / "hooks" / "agentshield.json"


def target_for(agent: str, project: bool) -> Path:
    cwd = Path.cwd()
    if agent == "gemini":
        return cwd / ".gemini" / "settings.json" if project else gemini_settings_path()
    if agent == "copilot":
        return cwd / ".github" / "hooks" / "agentshield.json" if project else copilot_hooks_path()
    return cwd / ".claude" / "settings.json" if project else user_settings_path()


def detected_agents() -> list[str]:
    found = []
    if user_settings_path().parent.exists():
        found.append("claude-code")
    if gemini_settings_path().parent.exists():
        found.append("gemini")
    if copilot_hooks_path().parent.parent.exists():
        found.append("copilot")
    return found


def _shell_cmd(python: str, *args: str) -> str:
    exe = f'"{python}"' if " " in python else python
    return " ".join([exe, *args])


def hook_entry(python: str) -> dict:
    return {"matcher": MATCHER,
            "hooks": [{"type": "command", "command": python, "args": ["-m", MARK, "--global"], "timeout": 30}]}


def _is_ours(group: dict) -> bool:
    for h in group.get("hooks") or []:
        text = " ".join([str(h.get("command", ""))] + [str(a) for a in h.get("args") or []])
        if MARK in text:
            return True
    return False


def _load(path: Path) -> dict:
    if not path.exists() or not path.read_text(encoding="utf-8").strip():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        raise SystemExit(f"{path} n'est pas un JSON valide ({e}). Corrigez-le, puis relancez la commande.")
    if not isinstance(data, dict):
        raise SystemExit(f"{path} doit contenir un objet JSON.")
    return data


GEMINI_EVENTS = ("BeforeTool", "AfterTool")
GEMINI_MATCHER = "^(?!mcp_agentshield-lab_).*"


def gemini_entry(python: str) -> dict:
    return {"matcher": GEMINI_MATCHER,
            "hooks": [{"name": "agentshield", "type": "command", "timeout": 30000,
                       "command": _shell_cmd(python, "-m", MARK, "--agent", "gemini", "--global")}]}


def copilot_file(python: str) -> dict:
    def entry(phase: str) -> dict:
        return {"type": "command", "exec": python, "timeoutSec": 30,
                "args": ["-m", MARK, "--agent", "copilot", "--event", phase, "--global"]}
    return {"version": 1, "hooks": {"preToolUse": [entry("pre")], "postToolUse": [entry("post")]}}


def with_hooks(settings: dict, python: str, agent: str = "claude-code") -> dict:
    out = json.loads(json.dumps(settings))
    hooks = out.setdefault("hooks", {})
    events, entry = (GEMINI_EVENTS, gemini_entry) if agent == "gemini" else (EVENTS, hook_entry)
    for event in events:
        groups = [g for g in hooks.get(event) or [] if not _is_ours(g)]
        groups.append(entry(python))
        hooks[event] = groups
    return out


def without_hooks(settings: dict) -> dict:
    out = json.loads(json.dumps(settings))
    hooks = out.get("hooks") or {}
    for event in EVENTS + GEMINI_EVENTS:
        if event in hooks:
            hooks[event] = [g for g in hooks[event] if not _is_ours(g)]
            if not hooks[event]:
                del hooks[event]
    if "hooks" in out and not out["hooks"]:
        del out["hooks"]
    return out


def _write(path: Path, data: dict) -> Path | None:
    backup = None
    if path.exists():
        backup = path.with_name(path.name + ".agentshield-backup")
        shutil.copy2(path, backup)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return backup


def _ensure_home() -> Path:
    home = agentshield_home()
    home.mkdir(parents=True, exist_ok=True)
    policy = home / "agentshield.yaml"
    if not policy.exists():
        import yaml
        policy.write_text("# Politique AgentShield. Modifiez-la, elle est relue à chaque appel.\n"
                          + yaml.safe_dump(Policy().model_dump(mode="json"), sort_keys=False, allow_unicode=True),
                          encoding="utf-8")
    return home


NAMES = {"claude-code": "Claude Code", "gemini": "Gemini CLI", "copilot": "GitHub Copilot CLI"}


def install(settings_path: Path | None = None, dry_run: bool = False, python: str | None = None,
            agent: str = "claude-code") -> str:
    python = python or sys.executable
    path = settings_path or target_for(agent, project=False)
    new = copilot_file(python) if agent == "copilot" else with_hooks(_load(path), python, agent)
    if dry_run:
        return f"Contenu prévu pour {path} :\n{json.dumps(new, indent=2, ensure_ascii=False)}"
    home = _ensure_home()
    backup = _write(path, new)
    lines = [f"AgentShield protège maintenant {NAMES[agent]} : {path}.",
             f"Journal et politique : {home}",
             f"Redémarrez {NAMES[agent]} pour que les hooks soient pris en compte."]
    if agent == "gemini":
        lines.append("Gemini CLI n'a pas de fenêtre d'approbation dans ses hooks : les actions à approuver sont refusées, avec la raison.")
    if backup:
        lines.insert(1, f"Ancienne version sauvegardée dans {backup}.")
    return "\n".join(lines)


def uninstall(settings_path: Path | None = None, dry_run: bool = False, agent: str = "claude-code") -> str:
    path = settings_path or target_for(agent, project=False)
    if not path.exists():
        return f"Rien à retirer pour {NAMES[agent]} : {path} n'existe pas."
    if agent == "copilot":
        if dry_run:
            return f"{path} serait supprimé."
        path.unlink()
        return f"Les hooks AgentShield ont été retirés de {NAMES[agent]} ({path} supprimé)."
    current = _load(path)
    new = without_hooks(current)
    if new == current:
        return f"Rien à retirer : aucun hook AgentShield dans {path}."
    if dry_run:
        return f"Contenu prévu pour {path} :\n{json.dumps(new, indent=2, ensure_ascii=False)}"
    backup = _write(path, new)
    return (f"Les hooks AgentShield ont été retirés de {path} (sauvegarde : {backup}). "
            f"Le journal et la politique restent dans {agentshield_home()}.")
