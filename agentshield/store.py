"""SQLite journal shared by the proxy, the scenario runner and the dashboard.

Only redacted data is ever written here: secrets are masked before storage.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    session_id TEXT NOT NULL,
    kind TEXT NOT NULL,            -- call | result | tools | approval | incident | info
    tool TEXT,
    action TEXT,                   -- allow | ask | block
    severity TEXT,
    summary TEXT,
    payload TEXT,                  -- JSON, redacted
    findings TEXT,                 -- JSON list of Finding
    latency_ms REAL
);
CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id INTEGER,
    session_id TEXT NOT NULL,
    tool TEXT,
    summary TEXT,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending | approved | denied | expired
    created REAL NOT NULL,
    decided REAL
);
CREATE TABLE IF NOT EXISTS pins (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    hash TEXT NOT NULL,
    description TEXT,
    first_seen REAL NOT NULL,
    PRIMARY KEY (server, tool)
);
CREATE TABLE IF NOT EXISTS session_state (
    session_id TEXT PRIMARY KEY,
    state TEXT NOT NULL,           -- JSON SessionState; secrets as fingerprints only
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    created REAL NOT NULL,
    title TEXT,
    report TEXT                    -- JSON IncidentReport
);
"""


class Store:
    def __init__(self, path: str | Path = "agentshield.db"):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)

    # ------------------------------------------------------------ events
    def add_event(self, session_id: str, kind: str, *, tool: str | None = None, action: str | None = None,
                  severity: str | None = None, summary: str = "", payload: Any = None,
                  findings: list[dict] | None = None, latency_ms: float | None = None) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO events(ts, session_id, kind, tool, action, severity, summary, payload, findings, latency_ms)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (time.time(), session_id, kind, tool, action, severity, summary,
                 json.dumps(payload, ensure_ascii=False, default=str) if payload is not None else None,
                 json.dumps(findings or [], ensure_ascii=False), latency_ms))
            return int(cur.lastrowid)

    def events(self, after_id: int = 0, session_id: str | None = None, limit: int = 500) -> list[dict]:
        q = "SELECT * FROM events WHERE id > ?"
        args: list[Any] = [after_id]
        if session_id:
            q += " AND session_id = ?"
            args.append(session_id)
        q += " ORDER BY id LIMIT ?"
        args.append(limit)
        with self._lock:
            rows = self._db.execute(q, args).fetchall()
        return [self._event_row(r) for r in rows]

    @staticmethod
    def _event_row(r: sqlite3.Row) -> dict:
        d = dict(r)
        d["payload"] = json.loads(d["payload"]) if d["payload"] else None
        d["findings"] = json.loads(d["findings"]) if d["findings"] else []
        return d

    # ------------------------------------------------------------ approvals
    def create_approval(self, session_id: str, tool: str, summary: str, event_id: int | None = None) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO approvals(event_id, session_id, tool, summary, created) VALUES (?,?,?,?,?)",
                (event_id, session_id, tool, summary, time.time()))
            return int(cur.lastrowid)

    def decide_approval(self, approval_id: int, approved: bool) -> bool:
        with self._lock:
            cur = self._db.execute(
                "UPDATE approvals SET status=?, decided=? WHERE id=? AND status='pending'",
                ("approved" if approved else "denied", time.time(), approval_id))
            return cur.rowcount == 1

    def approval_status(self, approval_id: int) -> str:
        with self._lock:
            row = self._db.execute("SELECT status FROM approvals WHERE id=?", (approval_id,)).fetchone()
        return row["status"] if row else "denied"

    def expire_approval(self, approval_id: int) -> None:
        with self._lock:
            self._db.execute("UPDATE approvals SET status='expired', decided=? WHERE id=? AND status='pending'",
                             (time.time(), approval_id))

    def pending_approvals(self) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM approvals WHERE status='pending' ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------ tool pinning
    def get_pin(self, server: str, tool: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT * FROM pins WHERE server=? AND tool=?", (server, tool)).fetchone()
        return dict(row) if row else None

    def set_pin(self, server: str, tool: str, digest: str, description: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO pins(server, tool, hash, description, first_seen) VALUES (?,?,?,?,?)"
                " ON CONFLICT(server, tool) DO UPDATE SET hash=excluded.hash, description=excluded.description",
                (server, tool, digest, description, time.time()))

    # ------------------------------------------------------------ session memory
    def load_state(self, session_id: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT state FROM session_state WHERE session_id=?", (session_id,)).fetchone()
        return json.loads(row["state"]) if row else None

    def save_state(self, session_id: str, state: dict) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO session_state(session_id, state, updated) VALUES (?,?,?)"
                " ON CONFLICT(session_id) DO UPDATE SET state=excluded.state, updated=excluded.updated",
                (session_id, json.dumps(state, ensure_ascii=False), time.time()))

    # ------------------------------------------------------------ incidents
    def add_incident(self, session_id: str, title: str, report: dict) -> int:
        with self._lock:
            cur = self._db.execute("INSERT INTO incidents(session_id, created, title, report) VALUES (?,?,?,?)",
                                   (session_id, time.time(), title, json.dumps(report, ensure_ascii=False)))
            return int(cur.lastrowid)

    def incidents(self, limit: int = 50) -> list[dict]:
        with self._lock:
            rows = self._db.execute("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["report"] = json.loads(d["report"])
            out.append(d)
        return out

    def reset(self) -> None:
        with self._lock:
            self._db.executescript("DELETE FROM events; DELETE FROM approvals; DELETE FROM incidents; DELETE FROM pins; DELETE FROM session_state;")
