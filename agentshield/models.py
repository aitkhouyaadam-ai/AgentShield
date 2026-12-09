"""Shared data models for AgentShield."""
from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Action(str, Enum):
    ALLOW = "allow"
    ASK = "ask"      # hold the call until a human approves (fail-closed on timeout)
    BLOCK = "block"

    @property
    def rank(self) -> int:
        return {"allow": 0, "ask": 1, "block": 2}[self.value]


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    """One thing a detection layer noticed."""

    layer: str                       # rules | injection | taint | pinning | policy
    code: str                        # stable identifier, e.g. "secret.aws_access_key"
    title: str                       # short human sentence
    severity: Severity
    action: Action                   # what this finding alone asks for
    evidence: str = ""               # redacted excerpt, never a raw secret
    owasp: str | None = None         # OWASP Top 10 for LLM Applications (2025) id
    related_events: list[int] = Field(default_factory=list)


class Decision(BaseModel):
    action: Action
    findings: list[Finding] = Field(default_factory=list)
    latency_ms: float = 0.0

    @classmethod
    def combine(cls, findings: list[Finding], latency_ms: float = 0.0) -> "Decision":
        action = Action.ALLOW
        for f in findings:
            if f.action.rank > action.rank:
                action = f.action
        return cls(action=action, findings=findings, latency_ms=latency_ms)


class ToolCall(BaseModel):
    session_id: str
    tool: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class ToolResult(BaseModel):
    session_id: str
    tool: str
    text: str
    is_error: bool = False
