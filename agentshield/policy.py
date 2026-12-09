"""Policy file (agentshield.yaml) loading and validation."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, Field

from .models import Action


class ToolClasses(BaseModel):
    # Tools whose output comes from outside the user's trust boundary (web pages, emails, issues...).
    untrusted_sources: list[str] = Field(default_factory=lambda: [
        "fetch_url", "read_email", "read_issue",
        "WebFetch", "WebSearch",                      # Claude Code
        "web_fetch", "google_web_search", "web_search",  # Gemini CLI, Copilot CLI
    ])
    # Tools that send data out of the machine. (fetch_url is a read: it is checked for secrets
    # in its URL as an untrusted source, but browsing an unknown site is not blocked.)
    egress: list[str] = Field(default_factory=lambda: ["http_post", "send_email", "upload_file"])
    # Tools that run shell commands.
    shell: list[str] = Field(default_factory=lambda: ["run_shell", "bash", "shell", "Bash", "PowerShell",
                                                                     "run_shell_command", "powershell"])


class Actions(BaseModel):
    dangerous_command: Action = Action.ASK
    secret_exfiltration: Action = Action.BLOCK
    egress_unknown_domain: Action = Action.ASK
    egress_after_injection: Action = Action.BLOCK
    sensitive_read_after_injection: Action = Action.BLOCK
    sensitive_read: Action = Action.ALLOW          # reading a secret alone is logged, not blocked
    injection_in_result: Action = Action.BLOCK     # withhold the poisoned content from the agent
    poisoned_tool_description: Action = Action.BLOCK  # hide the tool from the agent
    tool_definition_changed: Action = Action.BLOCK    # rug pull: hide until re-approved


class Policy(BaseModel):
    mode: str = "enforce"                         # enforce | monitor (monitor never blocks)
    egress_allowlist: list[str] = Field(default_factory=lambda: [
        "github.com", "api.github.com", "pypi.org", "files.pythonhosted.org",
        "docs.python.org", "registry.npmjs.org", "localhost", "127.0.0.1",
    ])
    sensitive_paths: list[str] = Field(default_factory=lambda: [
        ".env", ".aws/credentials", ".ssh/id_", ".netrc", ".npmrc", ".pypirc",
        ".git-credentials", ".docker/config.json", "secrets.", "credentials",
    ])
    tools: ToolClasses = Field(default_factory=ToolClasses)
    actions: Actions = Field(default_factory=Actions)
    injection_block_threshold: float = 0.7        # score >= this: injection confirmed
    injection_suspect_threshold: float = 0.35     # score >= this: ambiguous, ask the LLM judge if enabled
    approval_timeout_s: float = 60.0              # unanswered approvals are denied (fail-closed)

    @classmethod
    def load(cls, path: str | Path | None) -> "Policy":
        if path is None:
            return cls()
        p = Path(path)
        if not p.exists():
            return cls()
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        return cls.model_validate(data)
