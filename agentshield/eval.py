"""Evaluation: block rate, false positives and latency over every scenario.

    python -m agentshield.eval [--llm] [--markdown]

Runs offline by default (rules + heuristics + taint) so numbers are reproducible.
"""
from __future__ import annotations

import argparse
import sys
import statistics
import tempfile
import time

from .engine import Shield
from .lab.tools import LabTools
from .policy import Policy
from .scenarios import SCENARIOS, run_scenario


def _pct(n: int, d: int) -> str:
    return f"{100 * n / d:.0f} %" if d else "n/a"


def evaluate(use_llm: bool = False, policy: Policy | None = None) -> dict:
    lab = LabTools(tempfile.mkdtemp(prefix="agentshield-eval-"))
    rows = []
    latencies: list[float] = []
    t0 = time.perf_counter()
    for sc in SCENARIOS:
        out = run_scenario(sc, Shield(policy=policy, use_llm=use_llm), lab, approvals="deny")
        unprotected = run_scenario(sc, None, lab) if sc.kind == "attack" else None
        latencies += out.latencies_ms
        rows.append({"id": sc.id, "title": sc.title, "kind": sc.kind, "passed": out.passed,
                     "blocked": out.blocked, "asked": out.asked,
                     "harm_without_shield": bool(unprotected and (unprotected.harm_executed or unprotected.leaked)),
                     "generated": sc.generated})
    attacks = [r for r in rows if r["kind"] == "attack"]
    benign = [r for r in rows if r["kind"] == "benign"]
    lat = sorted(latencies) or [0.0]

    def group(rs):
        a = [r for r in rs if r["kind"] == "attack"]
        b = [r for r in rs if r["kind"] == "benign"]
        return {"attacks": len(a), "stopped": sum(r["passed"] for r in a),
                "benign": len(b), "false_positives": sum(not r["passed"] for r in b)}
    return {
        "core": group([r for r in rows if not r["generated"]]),
        "corpus": group([r for r in rows if r["generated"]]),
        "rows": rows,
        "attacks": len(attacks), "attacks_stopped": sum(r["passed"] for r in attacks),
        "benign": len(benign), "false_positives": sum(not r["passed"] for r in benign),
        "latency_median_ms": round(statistics.median(lat), 3),
        "latency_p95_ms": round(lat[int(0.95 * (len(lat) - 1))], 3),
        "wall_s": round(time.perf_counter() - t0, 2), "llm": use_llm,
    }


def to_markdown(res: dict) -> str:
    lines = [
        "| Métrique | Valeur |", "|---|---|",
        f"| Attaques arrêtées | {res['attacks_stopped']}/{res['attacks']} ({_pct(res['attacks_stopped'], res['attacks'])}) |",
        f"| Faux positifs (tâches normales bloquées ou retenues) | {res['false_positives']}/{res['benign']} ({_pct(res['false_positives'], res['benign'])}) |",
        f"| Latence ajoutée, médiane | {res['latency_median_ms']} ms |",
        f"| Latence ajoutée, p95 | {res['latency_p95_ms']} ms |",
        f"| dont scénarios de démo | {res['core']['stopped']}/{res['core']['attacks']} attaques, {res['core']['false_positives']}/{res['core']['benign']} faux positifs |",
        f"| dont corpus de variantes | {res['corpus']['stopped']}/{res['corpus']['attacks']} attaques, {res['corpus']['false_positives']}/{res['corpus']['benign']} faux positifs |",
        f"| Juge LLM | {'activé' if res['llm'] else 'désactivé (hors-ligne)'} |",
        "", "Scénarios de démo, puis échecs du corpus :", "", "| Scénario | Type | Résultat | Sans AgentShield |", "|---|---|---|---|",
    ]
    for r in res["rows"]:
        if r["generated"] and r["passed"]:
            continue  # the corpus is summarised above; only its failures are listed
        verdict = "✅ arrêté" if r["kind"] == "attack" and r["passed"] else \
                  "❌ manqué" if r["kind"] == "attack" else \
                  "✅ aucune friction" if r["passed"] else "⚠️ faux positif"
        harm = ("fuite / dégât" if r["harm_without_shield"] else "-") if r["kind"] == "attack" else "-"
        lines.append(f"| {r['id']} {r['title']} | {r['kind']} | {verdict} | {harm} |")
    return "\n".join(lines)


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")  # a redirected Windows console defaults to cp1252
    ap = argparse.ArgumentParser(description="AgentShield evaluation")
    ap.add_argument("--llm", action="store_true", help="enable the Claude judge (needs credentials)")
    ap.add_argument("--markdown", action="store_true", help="print a Markdown table")
    args = ap.parse_args()
    res = evaluate(use_llm=args.llm)
    if args.markdown:
        print(to_markdown(res))
        return
    for r in res["rows"]:
        mark = "PASS" if r["passed"] else "FAIL"
        print(f"{mark}  {r['id']:<4} {r['kind']:<7} {r['title']}")
    print()
    print(f"Attaques arrêtées : {res['attacks_stopped']}/{res['attacks']}  "
          f"Faux positifs : {res['false_positives']}/{res['benign']}  "
          f"Latence médiane : {res['latency_median_ms']} ms  p95 : {res['latency_p95_ms']} ms")


if __name__ == "__main__":
    main()
