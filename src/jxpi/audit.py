"""Local security and operational verification; unknowns are reported honestly."""

from __future__ import annotations

import importlib.util
import json
import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path

from .db import Database
from .registry import Registry, git
from .security import has_secret, redact, validate_storage


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return json.dumps(
            {
                "time": self.formatTime(record),
                "level": record.levelname,
                "event": redact(record.getMessage()),
            }
        )


def configure_logging(db: Database) -> None:
    logger = logging.getLogger("jxpi")
    expected = str((db.settings.storage_dir / "logs/jxpi.log").resolve())
    for existing in list(logger.handlers):
        if getattr(existing, "baseFilename", None) != expected:
            existing.close()
            logger.removeHandler(existing)
    if not logger.handlers:
        handler = RotatingFileHandler(expected, encoding="utf-8", maxBytes=1_048_576, backupCount=3)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
        logger.setLevel(db.settings.log_level)
        logger.propagate = False


def doctor(db: Database) -> dict:
    return {
        "database": str(db.path),
        "integrity": db.integrity(),
        "dependencies": {
            name: bool(importlib.util.find_spec(name))
            for name in (
                "pydantic",
                "numpy",
                "mcp",
                "typer",
                "tree_sitter_language_pack",
                "watchdog",
                "sentence_transformers",
                "psutil",
            )
        },
        "transport": db.settings.mcp_transport,
        "network_access": False,
        "telemetry": False,
        "permissions": "Windows inherited per-user directory ACL; administrator override remains possible"
        if os.name == "nt"
        else "directories 0700, database/backups 0600",
    }


def security_check(db: Database) -> dict:
    repositories = Registry(db).list()
    checks = []
    try:
        validate_storage(db.settings.storage_dir, [Path(r["root"]) for r in repositories])
        checks.append({"check": "external_storage_and_models", "ok": True})
    except ValueError as exc:
        checks.append({"check": "external_storage_and_models", "ok": False, "detail": str(exc)})
    artifacts = []
    for repo in repositories:
        tracked = git(Path(repo["root"]), "ls-files", "-z")
        for path in (tracked or "").split("\0"):
            lower = path.lower()
            if (
                Path(path).name in {"knowledge.db", "vectors.db", "jxpi.log", "jxpi.lock"}
                or lower.startswith((".jxpi/", "jxpi-data/"))
                or lower.endswith((".db-wal", ".db-shm"))
            ):
                artifacts.append({"repository": repo["name"], "path": path})
    checks.append(
        {"check": "no_git_tracked_intelligence", "ok": not artifacts, "artifacts": artifacts}
    )
    secret_locations = []
    # Inspect every user/source-derived textual column, including durable memory.
    tables = {
        "knowledge_documents": ["title", "body"],
        "knowledge_chunks": ["body"],
        "symbols": ["name", "signature", "documentation"],
        "investigations": ["title", "problem", "details"],
        "architecture_decisions": ["title", "context", "details"],
        "investigation_findings": ["claim", "evidence"],
        "solutions": ["approach", "tests"],
        "bug_reports": ["symptoms", "root_cause"],
        "api_endpoints": ["path", "details"],
        "database_columns": ["name", "constraints"],
        "dependencies": ["name", "version"],
        "index_errors": ["error"],
    }
    with db.connect() as conn:
        for table, columns in tables.items():
            for row in conn.execute(f"SELECT id,{','.join(columns)} FROM {table}"):
                if any(has_secret(str(row[column])) for column in columns):
                    secret_locations.append({"table": table, "id": row["id"]})
    checks.append(
        {
            "check": "no_detected_secret_values",
            "ok": not secret_locations,
            "locations": secret_locations,
            "limitation": "Pattern detection cannot prove absence of all possible secrets",
        }
    )
    checks.append({"check": "stdio_transport", "ok": db.settings.mcp_transport == "stdio"})
    listeners = []
    listener_error = None
    try:
        import psutil

        process = psutil.Process()
        for candidate in [process, *process.children(recursive=True)]:
            for connection in candidate.net_connections(kind="inet"):
                if connection.status == psutil.CONN_LISTEN:
                    listeners.append({"pid": candidate.pid, "address": str(connection.laddr)})
    except Exception as exc:  # psutil.AccessDenied/NoSuchProcess are not OSError
        listener_error = type(exc).__name__
    checks.append(
        {
            "check": "no_listener_in_jxpi_process_tree",
            "ok": not listeners and listener_error is None,
            "listeners": listeners,
            "verification_error": listener_error,
            "scope": "Current JXPI process and children; unrelated applications are outside scope",
        }
    )
    return {
        "ok": all(c["ok"] for c in checks),
        "checks": checks,
        "privacy": {"uploads": False, "telemetry": False, "external_ai": False},
        "backup_encryption": "Not implemented; backups rely on local filesystem permissions and optional OS disk encryption",
    }
