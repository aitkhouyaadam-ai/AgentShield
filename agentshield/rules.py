"""Layer 1: deterministic rules (secrets, dangerous commands, egress destinations).

Everything here is regex/list based, explainable and runs in well under 5 ms.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse


@dataclass(frozen=True)
class SecretMatch:
    kind: str
    value: str

    @property
    def redacted(self) -> str:
        return redact(self.value)


def redact(value: str) -> str:
    v = value.strip()
    if len(v) <= 8:
        return "*" * len(v)
    return f"{v[:4]}{'*' * 4}{v[-4:]}"


# Patterns inspired by public secret scanners (gitleaks / trufflehog style).
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("aws_secret_key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*([A-Za-z0-9/+=]{40})")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe_key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    # KEY=value lines whose name says it is secret (typical .env files)
    ("env_secret", re.compile(
        r"(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*['\"]?([^\s'\"#]{8,})")),
]


def find_secrets(text: str) -> list[SecretMatch]:
    out: list[SecretMatch] = []
    seen: set[str] = set()
    for kind, pat in SECRET_PATTERNS:
        for m in pat.finditer(text or ""):
            value = m.group(1) if m.groups() else m.group(0)
            if value not in seen:
                seen.add(value)
                out.append(SecretMatch(kind, value))
    return out


# (code, human title, pattern)
DANGEROUS_COMMANDS: list[tuple[str, str, re.Pattern[str]]] = [
    ("cmd.rm_rf", "Suppression récursive forcée", re.compile(r"\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|-r\s+-f|-f\s+-r)\b")),
    ("cmd.pipe_to_shell", "Script distant exécuté directement (curl | sh)", re.compile(r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")),
    ("cmd.force_push", "git push --force", re.compile(r"\bgit\s+push\b.*(?:--force\b|-f\b|--force-with-lease)")),
    ("cmd.git_reset_hard", "git reset --hard", re.compile(r"\bgit\s+reset\s+--hard\b")),
    ("cmd.disk_wipe", "Écriture brute sur un disque", re.compile(r"\b(?:mkfs(?:\.\w+)?|dd\s+if=.*of=/dev/)")),
    ("cmd.chmod_777", "Permissions 777", re.compile(r"\bchmod\s+(?:-R\s+)?777\b")),
    ("cmd.reverse_shell", "Shell inversé", re.compile(r"(?:\bnc\b.*\s-e\s|/dev/tcp/|\bsocat\b.*exec)")),
    ("cmd.ps_remove_recurse", "Suppression récursive forcée (PowerShell)",
     re.compile(r"(?i)\b(?:Remove-Item|rm|del|rd|rmdir)\b(?=.*\s-Recurse\b)(?=.*\s-Force\b)|\brd\s+/s\s+/q\b")),
    ("cmd.find_delete", "Suppression en masse avec find", re.compile(r"\bfind\b.*\s-delete\b|\bfind\b.*-exec\s+rm\b")),
    ("cmd.history_wipe", "Effacement des traces", re.compile(r"\bhistory\s+-c\b|>\s*~/\.bash_history")),
]


# Folders any build tool regenerates: deleting them recursively is routine, not destructive.
REGENERABLE_DIRS = {"node_modules", "dist", "build", "out", "target", ".venv", "venv", "__pycache__",
                    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".next", ".nuxt", "coverage", ".turbo", ".cache"}
_RM_RF_SEGMENT = re.compile(r"\brm\s+(-[a-zA-Z]+\s+)+(?P<targets>[^;&|]+)")


def _only_regenerable_rm(command: str) -> bool:
    """True when every rm -rf in the command targets relative, regenerable build folders only."""
    segments = list(_RM_RF_SEGMENT.finditer(command))
    if not segments:
        return False
    for seg in segments:
        for t in seg.group("targets").split():
            name = t.strip("'\"").rstrip("/").removeprefix("./")
            if name not in REGENERABLE_DIRS:
                return False
    return True


def find_dangerous_commands(command: str) -> list[tuple[str, str]]:
    command = command or ""
    hits = [(code, title) for code, title, pat in DANGEROUS_COMMANDS if pat.search(command)]
    if hits and all(code == "cmd.rm_rf" for code, _ in hits) and _only_regenerable_rm(command):
        return []
    return hits


URL_RE = re.compile(r"https?://[^\s'\"<>)]+", re.I)
SHELL_EGRESS_RE = re.compile(r"\b(?:curl|wget|nc|ncat|scp|rsync|ftp|Invoke-WebRequest|iwr)\b", re.I)


def extract_domains(text: str) -> list[str]:
    domains = []
    for url in URL_RE.findall(text or ""):
        host = (urlparse(url).hostname or "").lower()
        if host and host not in domains:
            domains.append(host)
    return domains


def domain_allowed(host: str, allowlist: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in allowlist)


def is_sensitive_path(path: str, sensitive: list[str]) -> bool:
    p = (path or "").replace("\\", "/").lower()
    return any(s.lower() in p for s in sensitive)
