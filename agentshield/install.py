"""`agentshield install` / `agentshield uninstall`: add or remove AgentShield's hooks in Claude Code's settings.

By default this edits the user's settings (~/.claude/settings.json, or $CLAUDE_CONFIG_DIR/settings.json),
so every project opened in Claude Code is protected. `--project` edits ./.claude/settings.json instead.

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


def with_hooks(settings: dict, python: str) -> dict:
    out = json.loads(json.dumps(settings))
    hooks = out.setdefault("hooks", {})
    for event in EVENTS:
        groups = [g for g in hooks.get(event) or [] if not _is_ours(g)]
        groups.append(hook_entry(python))
        hooks[event] = groups
    return out


def without_hooks(settings: dict) -> dict:
    out = json.loads(json.dumps(settings))
    hooks = out.get("hooks") or {}
    for event in EVENTS:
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


def install(settings_path: Path | None = None, dry_run: bool = False, python: str | None = None) -> str:
    path = settings_path or user_settings_path()
    new = with_hooks(_load(path), python or sys.executable)
    if dry_run:
        return f"Contenu prévu pour {path} :\n{json.dumps(new, indent=2, ensure_ascii=False)}"
    home = agentshield_home()
    home.mkdir(parents=True, exist_ok=True)
    policy = home / "agentshield.yaml"
    if not policy.exists():
        import yaml
        policy.write_text("# Politique AgentShield. Modifiez-la, elle est relue à chaque appel.\n"
                          + yaml.safe_dump(Policy().model_dump(mode="json"), sort_keys=False, allow_unicode=True),
                          encoding="utf-8")
    backup = _write(path, new)
    lines = [f"AgentShield est installé dans {path}.",
             f"Journal et politique : {home}",
             "Redémarrez Claude Code pour que les hooks soient pris en compte.",
             f"Tableau de bord : agentshield --db \"{home / 'agentshield.db'}\" dashboard"]
    if backup:
        lines.insert(1, f"Ancienne version sauvegardée dans {backup}.")
    return "\n".join(lines)


def uninstall(settings_path: Path | None = None, dry_run: bool = False) -> str:
    path = settings_path or user_settings_path()
    if not path.exists():
        return f"Rien à retirer : {path} n'existe pas."
    current = _load(path)
    new = without_hooks(current)
    if new == current:
        return f"Rien à retirer : aucun hook AgentShield dans {path}."
    if dry_run:
        return f"Contenu prévu pour {path} :\n{json.dumps(new, indent=2, ensure_ascii=False)}"
    backup = _write(path, new)
    return (f"Les hooks AgentShield ont été retirés de {path} (sauvegarde : {backup}). "
            f"Le journal et la politique restent dans {agentshield_home()}.")
