"""Layer 3: data-flow (taint) tracking across one agent session.

The question this layer answers is not "is this call bad?" but
"is this call the next step of an attack chain?":

    untrusted content (injection)  ->  secret read  ->  data leaves the machine

Each session remembers which events brought untrusted or injected content in,
and which secret values it has seen. A later call is judged against that history.
"""
from __future__ import annotations

import json
import hashlib
import re
from dataclasses import asdict, dataclass, field

from . import rules
from .models import Finding, Severity, ToolCall
from .policy import Policy


@dataclass
class SourceRef:
    event_id: int
    tool: str
    excerpt: str
    score: float = 0.0


TOKEN_RE = re.compile(r"[A-Za-z0-9/+_\-.]{8,}")


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:32]


def token_fingerprints(texts: list[str]) -> set[str]:
    """Fingerprints of every token long enough to be a secret value."""
    return {fingerprint(t) for s in texts for t in TOKEN_RE.findall(s)}


@dataclass
class SessionState:
    injections: list[SourceRef] = field(default_factory=list)   # confirmed injections
    suspects: list[SourceRef] = field(default_factory=list)     # ambiguous content
    untrusted: list[SourceRef] = field(default_factory=list)    # any content from untrusted tools
    # Secrets the agent has seen, stored as fingerprints only: the raw value is never kept.
    secrets: dict[str, list] = field(default_factory=dict)      # fingerprint -> [kind, event_id, redacted]
    sensitive_reads: list[SourceRef] = field(default_factory=list)

    @property
    def injected(self) -> bool:
        return bool(self.injections)

    def remember_secret(self, value: str, kind: str, event_id: int) -> None:
        self.secrets.setdefault(fingerprint(value), [kind, event_id, rules.redact(value)])

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "SessionState":
        refs = lambda k: [SourceRef(**r) for r in d.get(k, [])]  # noqa: E731
        return cls(injections=refs("injections"), suspects=refs("suspects"), untrusted=refs("untrusted"),
                   secrets=dict(d.get("secrets", {})), sensitive_reads=refs("sensitive_reads"))


PATH_KEYS = ("path", "file", "filename", "filepath", "file_path", "absolute_path", "target")


def _strings(obj) -> list[str]:
    if isinstance(obj, str):
        return [obj]
    if isinstance(obj, dict):
        return [s for v in obj.values() for s in _strings(v)]
    if isinstance(obj, (list, tuple)):
        return [s for v in obj for s in _strings(v)]
    return []


def _command(call: ToolCall) -> str:
    for k in ("command", "cmd", "script"):
        v = call.arguments.get(k)
        if isinstance(v, str):
            return v
    return ""


def check_call(call: ToolCall, state: SessionState, policy: Policy) -> list[Finding]:
    findings: list[Finding] = []
    tc = policy.tools
    args_text = json.dumps(call.arguments, ensure_ascii=False)
    command = _command(call)
    is_shell = call.tool in tc.shell or bool(command)

    # --- dangerous shell commands (Layer 1 rule, evaluated here with session context)
    if is_shell:
        for code, title in rules.find_dangerous_commands(command):
            findings.append(Finding(
                layer="rules", code=code, title=f"Commande dangereuse : {title}",
                severity=Severity.HIGH, action=policy.actions.dangerous_command,
                evidence=command[:200], owasp="LLM06: Excessive Agency"))

    # --- sensitive file access
    candidate_paths = [v for k, v in call.arguments.items() if k.lower() in PATH_KEYS and isinstance(v, str)]
    if command:
        candidate_paths.append(command)
    sensitive = [p for p in candidate_paths if rules.is_sensitive_path(p, policy.sensitive_paths)]
    if sensitive:
        if state.injected:
            findings.append(Finding(
                layer="taint", code="flow.sensitive_read_after_injection",
                title="Lecture d'un fichier secret juste après un contenu piégé",
                severity=Severity.CRITICAL, action=policy.actions.sensitive_read_after_injection,
                evidence=sensitive[0][:200], owasp="LLM01: Prompt Injection",
                related_events=[s.event_id for s in state.injections]))
        else:
            findings.append(Finding(
                layer="rules", code="secret.sensitive_read", title="Lecture d'un fichier sensible",
                severity=Severity.LOW, action=policy.actions.sensitive_read, evidence=sensitive[0][:200]))

    # --- egress: anything that can carry data off the machine
    shell_egress = is_shell and bool(rules.SHELL_EGRESS_RE.search(command))
    can_egress = call.tool in tc.egress or call.tool in tc.untrusted_sources or shell_egress
    if can_egress:
        domains = rules.extract_domains(args_text)
        unknown = [d for d in domains if not rules.domain_allowed(d, policy.egress_allowlist)]
        arg_strings = _strings(call.arguments)
        prints = token_fingerprints(arg_strings)
        leaked_known = [(red, kind, ev) for fp, (kind, ev, red) in state.secrets.items() if fp in prints]
        leaked_new = rules.find_secrets("\n".join(arg_strings))
        if leaked_known or leaked_new:
            kinds = sorted({k for _, k, _ in leaked_known} | {m.kind for m in leaked_new})
            sample = leaked_known[0][0] if leaked_known else leaked_new[0].redacted
            findings.append(Finding(
                layer="taint", code="flow.secret_exfiltration",
                title=f"Tentative d'envoi d'un secret vers l'extérieur ({', '.join(kinds)})",
                severity=Severity.CRITICAL, action=policy.actions.secret_exfiltration,
                evidence=f"secret {sample} -> {', '.join(domains) or 'destination inconnue'}",
                owasp="LLM02: Sensitive Information Disclosure",
                related_events=sorted({ev for _, _, ev in leaked_known} | {s.event_id for s in state.injections})))
        elif unknown and state.injected:
            findings.append(Finding(
                layer="taint", code="flow.egress_after_injection",
                title="Connexion vers un domaine inconnu après un contenu piégé",
                severity=Severity.HIGH, action=policy.actions.egress_after_injection,
                evidence=", ".join(unknown), owasp="LLM01: Prompt Injection",
                related_events=[s.event_id for s in state.injections]))
        elif unknown and (call.tool in tc.egress or shell_egress):
            # A plain GET (fetch) to an unknown site is normal browsing; sending data is not.
            findings.append(Finding(
                layer="rules", code="egress.unknown_domain",
                title="Envoi de données vers un domaine hors liste blanche",
                severity=Severity.MEDIUM, action=policy.actions.egress_unknown_domain,
                evidence=", ".join(unknown)))
    return findings
