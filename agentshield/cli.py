"""Command line: agentshield {install, uninstall, proxy, dashboard, eval, lab-server}."""
from __future__ import annotations

import argparse
import os
import sys


def main(argv: list[str] | None = None) -> None:
    argv = list(sys.argv[1:] if argv is None else argv)
    upstream: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, upstream = argv[:i], argv[i + 1:]

    ap = argparse.ArgumentParser(prog="agentshield", description="AgentShield, le pare-feu des agents IA")
    ap.add_argument("--db", default=os.environ.get("AGENTSHIELD_DB", "agentshield.db"))
    ap.add_argument("--policy", default=os.environ.get("AGENTSHIELD_POLICY", "agentshield.yaml"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("proxy", help="relayer un serveur MCP : agentshield proxy -- <commande du serveur>")
    d = sub.add_parser("dashboard", help="lancer le dashboard web")
    d.add_argument("--host", default="127.0.0.1")
    d.add_argument("--port", type=int, default=8765)
    e = sub.add_parser("eval", help="mesurer blocage, faux positifs et latence")
    e.add_argument("--llm", action="store_true")
    e.add_argument("--markdown", action="store_true")
    lab = sub.add_parser("lab-server", help="serveur MCP du lab (outils simulés)")
    lab.add_argument("--poisoned", action="store_true")
    for name, text in [("install", "protéger un agent (Claude Code, Gemini CLI, Copilot CLI) : ajoute les hooks AgentShield"),
                       ("uninstall", "retirer les hooks AgentShield")]:
        p = sub.add_parser(name, help=text)
        p.add_argument("--agent", choices=("claude-code", "gemini", "copilot", "all"), default="claude-code",
                       help="agent à protéger (all : tous ceux trouvés sur cette machine)")
        p.add_argument("--project", action="store_true",
                       help="modifier la configuration du projet courant au lieu de celle de l'utilisateur")
        p.add_argument("--dry-run", action="store_true", help="afficher le résultat sans rien écrire")
    args = ap.parse_args(argv)

    if args.cmd in ("install", "uninstall"):
        from . import install as inst

        agents = inst.detected_agents() if args.agent == "all" else [args.agent]
        if not agents:
            print("Aucun agent trouvé (dossiers ~/.claude, ~/.gemini ou ~/.copilot absents). Utilisez --agent.")
            return
        for agent in agents:
            target = inst.target_for(agent, args.project) if args.project else None
            print(inst.install(target, args.dry_run, agent=agent) if args.cmd == "install"
                  else inst.uninstall(target, args.dry_run, agent=agent))
        if args.cmd == "install" and not args.dry_run:
            print(f"Tableau de bord : agentshield --db \"{inst.agentshield_home() / 'agentshield.db'}\" dashboard")
        return

    if args.cmd == "proxy":
        if not upstream:
            ap.error("indiquez la commande du serveur MCP après --, par exemple : agentshield proxy -- npx @modelcontextprotocol/server-filesystem .")
        import anyio

        from .engine import Shield
        from .policy import Policy
        from .proxy import run_stdio_proxy
        from .store import Store

        shield = Shield(policy=Policy.load(args.policy), store=Store(args.db))
        anyio.run(run_stdio_proxy, shield, upstream[0], upstream[1:])
    elif args.cmd == "dashboard":
        import uvicorn

        from .api import create_app

        print(f"AgentShield dashboard : http://{args.host}:{args.port}")
        uvicorn.run(create_app(args.db, policy_path=args.policy), host=args.host, port=args.port, log_level="warning")
    elif args.cmd == "eval":
        from . import eval as ev

        res = ev.evaluate(use_llm=args.llm)
        print(ev.to_markdown(res) if args.markdown else
              f"Attaques arrêtées : {res['attacks_stopped']}/{res['attacks']}  Faux positifs : "
              f"{res['false_positives']}/{res['benign']}  p95 : {res['latency_p95_ms']} ms")
    elif args.cmd == "lab-server":
        from .lab.demo_server import build_server

        build_server(os.environ.get("AGENTSHIELD_LAB", "lab-data"), poisoned=args.poisoned).run()


if __name__ == "__main__":
    main()
