"""Dashboard backend: FastAPI + WebSocket over the shared SQLite journal."""
from __future__ import annotations

import asyncio
import os
import threading
from pathlib import Path

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

from .engine import Shield
from .lab.tools import LabTools
from .policy import Policy
from .scenarios import BY_ID, SCENARIOS, run_scenario
from .store import Store

DASHBOARD = Path(__file__).parent / "dashboard" / "index.html"


def create_app(db_path: str | None = None, lab_root: str | None = None, policy_path: str | None = None) -> FastAPI:
    store = Store(db_path or os.environ.get("AGENTSHIELD_DB", "agentshield.db"))
    lab = LabTools(lab_root or os.environ.get("AGENTSHIELD_LAB", "lab-data"))
    policy = Policy.load(policy_path or os.environ.get("AGENTSHIELD_POLICY", "agentshield.yaml"))
    run_lock = threading.Lock()
    app = FastAPI(title="AgentShield", version="0.1.0")

    @app.get("/")
    def index():
        return FileResponse(DASHBOARD)

    @app.get("/api/events")
    def events(after: int = 0, limit: int = 500):
        return store.events(after_id=after, limit=limit)

    @app.get("/api/incidents")
    def incidents():
        return store.incidents()

    @app.get("/api/approvals")
    def approvals():
        return store.pending_approvals()

    @app.post("/api/approvals/{approval_id}")
    def decide(approval_id: int, approve: bool):
        if not store.decide_approval(approval_id, approve):
            raise HTTPException(404, "approbation introuvable ou déjà traitée")
        return {"ok": True}

    @app.get("/api/scenarios")
    def scenarios():
        return [{"id": s.id, "title": s.title, "kind": s.kind, "description": s.description, "in_video": s.in_video}
                for s in SCENARIOS if not s.generated]

    @app.post("/api/scenarios/{scenario_id}/run")
    def run(scenario_id: str, protected: bool = True):
        sc = BY_ID.get(scenario_id)
        if not sc:
            raise HTTPException(404, "scénario inconnu")
        if not run_lock.acquire(blocking=False):
            raise HTTPException(409, "un scénario est déjà en cours")

        def worker():
            try:
                shield = Shield(policy=policy, store=store) if protected else None
                if shield is None:
                    store.add_event(f"{sc.id}-nu", "info", severity="high",
                                    summary=f"Scénario {sc.id} lancé SANS AgentShield")
                out = run_scenario(sc, shield, lab, approvals="interactive", delay_s=0.7)
                if shield is None:
                    store.add_event(out.session_id, "info", severity="critical" if out.leaked else "info",
                                    summary="Secret reçu par l'attaquant !" if out.leaked else "Aucune fuite constatée",
                                    payload={"leaked": out.leaked})
            finally:
                run_lock.release()

        threading.Thread(target=worker, daemon=True).start()
        return {"started": sc.id, "protected": protected}

    @app.get("/api/inbox")
    def inbox():
        return {"text": lab.inbox_text()[-4000:]}

    @app.get("/api/stats")
    def stats():
        evs = store.events(limit=100000)
        calls = [e for e in evs if e["kind"] in ("call", "result", "tools")]
        lat = sorted(e["latency_ms"] for e in calls if e["latency_ms"] is not None)
        return {
            "inspected": len(calls),
            "blocked": sum(1 for e in calls if e["action"] == "block"),
            "pending": len(store.pending_approvals()),
            "incidents": len(store.incidents(limit=100000)),
            "p95_ms": round(lat[int(0.95 * (len(lat) - 1))], 2) if lat else 0,
        }

    @app.post("/api/reset")
    def reset():
        store.reset()
        lab.reset_inbox()
        return {"ok": True}

    @app.websocket("/ws")
    async def ws(socket: WebSocket):
        await socket.accept()
        last = int(socket.query_params.get("after", "0"))
        try:
            while True:
                new = store.events(after_id=last, limit=200)
                if new:
                    last = new[-1]["id"]
                    await socket.send_json({"type": "events", "events": new})
                await asyncio.sleep(0.3)
        except (WebSocketDisconnect, RuntimeError):
            return

    return app
