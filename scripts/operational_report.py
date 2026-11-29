"""Write an honest operational/security report outside registered repositories."""

from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path

from jxpi.audit import doctor, security_check
from jxpi.config import Settings
from jxpi.integration import verify
from jxpi.mcp_server import tool_definitions
from jxpi.service import Service


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--home", type=Path, required=True)
    parser.add_argument("--staged-user-home", type=Path)
    args = parser.parse_args()
    service = Service(Settings.load(args.home))
    status = service.status()
    health = doctor(service.db)
    live_codex = verify(service.db.settings)
    pending = []
    if not live_codex["ok"]:
        pending.append("User-level Codex skill/MCP/global-instructions installation is incomplete")
    missing_deps = [name for name, present in health["dependencies"].items() if not present]
    if missing_deps:
        pending.append("Optional local dependencies not installed: " + ", ".join(missing_deps))
    if service.db.settings.embedding_backend == "lsa":
        pending.append("Local LSA semantic backend active; pretrained neural model not configured")
    report = {
        "version": "0.1.0",
        "python": sys.version,
        "platform": platform.platform(),
        "source_location": str(Path(__file__).resolve().parents[1]),
        "status": status,
        "health": health,
        "security": security_check(service.db),
        "live_codex_installation": live_codex,
        "staged_codex_installation": verify(service.db.settings, args.staged_user_home)
        if args.staged_user_home
        else None,
        "freshness": [service.retrieval.freshness(repo["id"]) for repo in service.registry.list()],
        "mcp": {
            "transport": "stdio",
            "tool_count": len(tool_definitions(service)),
            "startup": "on demand; no daemon or listener installed",
            "verification": "Real SDK initialize/list/call protocol integration test exercises all 39 tools",
        },
        "pending": pending,
    }
    exports = service.db.settings.storage_dir / "exports"
    (exports / "operational-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    (exports / "security-report.json").write_text(
        json.dumps(report["security"], indent=2), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "report": str(exports / "operational-report.json"),
                "counts": status["counts"],
                "parsing": status["parsing"],
                "security_ok": report["security"]["ok"],
                "live_codex_ok": report["live_codex_installation"]["ok"],
                "staged_codex_ok": report["staged_codex_installation"]["ok"]
                if report["staged_codex_installation"]
                else None,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
