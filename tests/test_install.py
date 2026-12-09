"""`agentshield install` / `uninstall`: Claude Code settings are edited safely, and the global hook works."""
import json
import os
import subprocess
import sys

from agentshield import install as inst
from agentshield.cli import main


def run_cli(args, env):
    p = subprocess.run([sys.executable, "-m", "agentshield.cli", *args], capture_output=True,
                       env={**os.environ, **env, "PYTHONIOENCODING": "utf-8"}, timeout=60)
    assert p.returncode == 0, p.stderr.decode(errors="replace")
    return p.stdout.decode("utf-8")


def test_install_keeps_existing_settings_and_is_idempotent(tmp_path):
    cfg, home = tmp_path / "claude", tmp_path / "ashome"
    cfg.mkdir()
    other_hook = {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo hi"}]}
    (cfg / "settings.json").write_text(json.dumps({"model": "opus", "hooks": {"PreToolUse": [other_hook]}}))
    env = {"CLAUDE_CONFIG_DIR": str(cfg), "AGENTSHIELD_HOME": str(home)}

    out = run_cli(["install"], env)
    assert "AgentShield protège maintenant Claude Code" in out
    run_cli(["install"], env)  # twice: still one AgentShield entry per event
    s = json.loads((cfg / "settings.json").read_text())
    assert s["model"] == "opus"
    assert s["hooks"]["PreToolUse"][0] == other_hook
    for event in ("PreToolUse", "PostToolUse"):
        ours = [g for g in s["hooks"][event] if inst._is_ours(g)]
        assert len(ours) == 1 and ours[0]["hooks"][0]["args"] == ["-m", "agentshield.hook", "--global"]
    assert (cfg / "settings.json.agentshield-backup").exists()
    assert (home / "agentshield.yaml").exists()

    out = run_cli(["uninstall"], env)
    s = json.loads((cfg / "settings.json").read_text())
    assert s == {"model": "opus", "hooks": {"PreToolUse": [other_hook]}}


def test_dry_run_writes_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("AGENTSHIELD_HOME", str(tmp_path / "h"))
    main(["install", "--dry-run"])
    assert "agentshield.hook" in capsys.readouterr().out
    assert not (tmp_path / "settings.json").exists() and not (tmp_path / "h").exists()


def test_invalid_settings_are_not_overwritten(tmp_path, monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(tmp_path))
    (tmp_path / "settings.json").write_text("{ broken")
    try:
        inst.install()
        raise AssertionError("should have stopped")
    except SystemExit as e:
        assert "JSON" in str(e)
    assert (tmp_path / "settings.json").read_text() == "{ broken"


def test_global_hook_uses_agentshield_home(tmp_path):
    project, home = tmp_path / "proj", tmp_path / "ashome"
    project.mkdir()
    env = {**os.environ, "CLAUDE_PROJECT_DIR": str(project), "AGENTSHIELD_HOME": str(home),
           "AGENTSHIELD_LLM": "off", "PYTHONIOENCODING": "utf-8"}
    event = {"session_id": "s1", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}
    p = subprocess.run([sys.executable, "-m", "agentshield.hook", "--global"], input=json.dumps(event).encode(),
                       capture_output=True, env=env, timeout=60)
    assert p.returncode == 0, p.stderr.decode(errors="replace")
    assert json.loads(p.stdout)["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert (home / "agentshield.db").exists() and not (project / "agentshield.db").exists()
