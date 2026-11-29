"""Typed Typer CLI with an argparse fallback for dependency-restricted bootstraps."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import inspect
import json
import sqlite3
import sys
from pathlib import Path
from typing import Optional

from .architecture import Architecture
from .audit import doctor, security_check
from .config import Settings
from .embeddings import Embeddings
from .indexer import Indexer
from .integration import install, verify
from .memory import Decision, Investigation
from .security import redact
from .service import Service
from .watcher import synchronize, watch

# Argument metadata is shared by both CLI frontends. (name, type, default, help)
# Ellipsis marks a positional argument; other entries are named options.
REPO = ("repository", str, ..., "Registered repository ID, name or root")
LIMIT = ("limit", int, 10, "Maximum results (1–100)")
OFFSET = ("offset", int, 0, "Pagination offset")
SPECS = {
    "init": [],
    "doctor": [],
    "security-check": [],
    "status": [],
    "repositories": [],
    "register": [("path", Path, ..., "Repository directory")],
    "discover": [
        ("path", Path, ..., "Parent directory"),
        ("register", bool, False, "Register discovered projects"),
    ],
    "unregister": [REPO],
    "scan": [REPO],
    "scan-all": [],
    "reindex": [REPO],
    "reindex-all": [],
    "sync": [],
    "watch": [
        ("poll", bool, False, "Use reconciliation polling"),
        ("once", bool, False, "Synchronize once and exit"),
    ],
    "search": [
        ("query", str, ..., "Search query"),
        ("repository", Optional[str], None, "Optional project"),
        LIMIT,
        OFFSET,
        ("language", Optional[str], None, "Language filter"),
        ("framework", Optional[str], None, "Framework filter"),
        ("path", Optional[str], None, "Path substring"),
    ],
    "semantic": [
        ("query", str, ..., "Semantic query"),
        ("repository", Optional[str], None, "Optional project"),
        LIMIT,
        OFFSET,
    ],
    "symbol": [
        ("query", str, ..., "Symbol name"),
        ("repository", Optional[str], None, "Optional project"),
        LIMIT,
        OFFSET,
    ],
    "architecture": [REPO],
    "graph": [REPO, LIMIT, OFFSET],
    "impact": [
        ("node", str, ..., "File path or symbol"),
        REPO,
        ("depth", int, 3, "Traversal depth"),
    ],
    "investigate": [
        ("title", str, ..., "Investigation title"),
        REPO,
        ("problem", str, "", "Problem description"),
    ],
    "investigations": [
        ("query", str, "", "Search query"),
        ("repository", Optional[str], None, "Optional project"),
        LIMIT,
        OFFSET,
    ],
    "decisions": [
        ("query", str, "", "Search query"),
        ("repository", Optional[str], None, "Optional project"),
        LIMIT,
        OFFSET,
        ("record", Optional[Path], None, "Save a validated decision JSON file"),
    ],
    "save-investigation": [("record", Path, ..., "Validated investigation JSON file")],
    "status-project": [REPO],
    "freshness": [REPO],
    "context": [
        REPO,
        ("task", str, ..., "Task description"),
        ("max_chars", int, 16000, "Character budget"),
    ],
    "embeddings": [("retrain", bool, False, "Explicitly retrain the local model")],
    "backup": [],
    "restore": [
        ("backup", Path, ..., "Backup file in JXPI backups"),
        ("confirm", bool, False, "Explicitly authorize replacing intelligence data"),
    ],
    "mcp": [],
    "codex install": [
        ("user_home", Optional[Path], None, "Override user home for isolated installation"),
        ("allow_config_update", bool, False, "Authorize additive config update with backup"),
    ],
    "codex verify": [("user_home", Optional[Path], None, "Override user home")],
}


def execute(command: str, home: Path | None, values: dict):
    settings = Settings.load(home)
    if command == "mcp":
        from .mcp_server import serve

        asyncio.run(serve(settings))
        return None
    service = Service(settings)
    db = service.db
    if command == "init":
        return {"ok": True, "storage": str(settings.storage_dir), "database": str(db.path)}
    if command == "doctor":
        return doctor(db)
    if command == "security-check":
        return security_check(db)
    if command == "status":
        return service.status()
    if command == "repositories":
        return service.registry.list()
    if command == "register":
        return service.registry.register(values["path"])
    if command == "discover":
        return service.registry.discover(values["path"], values["register"])
    if command == "unregister":
        service.registry.unregister(values["repository"])
        return {"ok": True, "source_files_modified": False}
    if command in {"scan", "reindex"}:
        return Indexer(db).scan(values["repository"], force=command == "reindex")
    if command in {"scan-all", "reindex-all", "sync"}:
        return synchronize(db, force=command == "reindex-all")
    if command == "watch":
        return synchronize(db) if values["once"] else watch(db, poll_only=values["poll"])
    if command in {"search", "semantic"}:
        return service.retrieval.search(
            mode="semantic" if command == "semantic" else "hybrid", **values
        )
    if command == "symbol":
        return service.retrieval.symbols(**values)
    if command == "architecture":
        return Architecture(db).analyze(values["repository"])
    if command == "graph":
        return service.graph.edges(**values)
    if command == "impact":
        return service.graph.impact(**values)
    if command == "investigate":
        return service.memory.save_investigation(
            Investigation(
                repository=values["repository"],
                title=values["title"],
                problem=values["problem"] or values["title"],
            )
        )
    if command == "investigations":
        return service.memory.search("investigations", **values)
    if command == "save-investigation":
        return service.memory.save_investigation(
            Investigation.model_validate_json(values["record"].read_text("utf-8"))
        )
    if command == "decisions":
        record = values.pop("record")
        return (
            service.memory.save_decision(Decision.model_validate_json(record.read_text("utf-8")))
            if record
            else service.memory.search("architecture_decisions", **values)
        )
    if command == "status-project":
        return service.status(values["repository"])
    if command == "freshness":
        return service.retrieval.freshness(values["repository"])
    if command == "context":
        return service.context(**values)
    if command == "embeddings":
        from .locking import writer_lock

        with writer_lock(settings.storage_dir):
            return Embeddings(db).build(values["retrain"])
    if command == "backup":
        return {"backup": str(db.backup())}
    if command == "restore":
        from .locking import writer_lock

        with writer_lock(settings.storage_dir):
            return {
                "ok": True,
                "safety_backup": str(db.restore(values["backup"], confirm=values["confirm"])),
            }
    if command == "codex install":
        return install(settings, **values)
    if command == "codex verify":
        return verify(settings, **values)
    raise ValueError("Unknown command")


def _run(command: str, home: Path | None, values: dict) -> None:
    try:
        result = execute(command, home, values)
        if result is not None:
            print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        if command in {"security-check", "codex verify"} and not result["ok"]:
            raise SystemExit(3)
    except (ValueError, OSError, TimeoutError, RuntimeError, sqlite3.Error) as exc:
        from pydantic import ValidationError

        message = (
            json.dumps(exc.errors(include_input=False, include_url=False), default=str)
            if isinstance(exc, ValidationError)
            else str(exc)
        )
        print(
            json.dumps({"ok": False, "error": type(exc).__name__, "message": redact(message)}),
            file=sys.stderr,
        )
        raise SystemExit(2 if isinstance(exc, ValueError) else 1)
    except KeyboardInterrupt:
        raise SystemExit(130)


def argparse_main() -> None:
    parser = argparse.ArgumentParser(
        prog="jxpi",
        description="Local project intelligence. JSON output; stdio MCP. Use --home before the command.",
    )
    parser.add_argument("--home", type=Path, help="External intelligence storage directory")
    parser.add_argument("--version", action="version", version="jxpi 0.1.0")
    sub = parser.add_subparsers(dest="command", required=True)
    codex = None
    for name, arguments in SPECS.items():
        if name.startswith("codex "):
            if codex is None:
                codex = sub.add_parser("codex").add_subparsers(dest="codex_command", required=True)
            target = codex.add_parser(name.split()[1])
        else:
            target = sub.add_parser(name)
        for key, type_, default, help_ in arguments:
            if default is ...:
                target.add_argument(key, type=type_, help=help_)
            elif type_ is bool:
                target.add_argument("--" + key.replace("_", "-"), action="store_true", help=help_)
            else:
                actual_type = (
                    Path if type_ == Optional[Path] else str if type_ == Optional[str] else type_
                )
                target.add_argument(
                    "--" + key.replace("_", "-"), type=actual_type, default=default, help=help_
                )
    args = vars(parser.parse_args())
    home = args.pop("home")
    command = args.pop("command")
    if command == "codex":
        command += " " + args.pop("codex_command")
    _run(command, home, args)


def typer_main() -> None:
    import typer

    app = typer.Typer(
        no_args_is_help=True, add_completion=False, help="Local project intelligence; JSON output."
    )
    codex = typer.Typer(no_args_is_help=True)
    app.add_typer(codex, name="codex")
    state = {"home": None}

    def _version_callback(value: bool) -> None:
        if value:
            print("jxpi 0.1.0")
            raise typer.Exit()

    @app.callback()
    def root(
        home: Optional[Path] = typer.Option(None, help="External intelligence storage directory"),
        version: bool = typer.Option(
            False,
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show JXPI version and exit",
        ),
    ):
        state["home"] = home

    def handler_for(name, arguments):
        def handler(**kwargs):
            _run(name, state["home"], kwargs)

        parameters = []
        for key, type_, default, help_ in arguments:
            marker = (
                typer.Argument(..., help=help_)
                if default is ...
                else typer.Option(default, help=help_)
            )
            parameters.append(
                inspect.Parameter(
                    key, inspect.Parameter.KEYWORD_ONLY, annotation=type_, default=marker
                )
            )
        handler.__signature__ = inspect.Signature(parameters)
        handler.__name__ = name.replace(" ", "_").replace("-", "_")
        return handler

    for name, arguments in SPECS.items():
        target = codex if name.startswith("codex ") else app
        target.command(name.split()[-1])(handler_for(name, arguments))
    app()


def main() -> None:
    if importlib.util.find_spec("typer") is None:
        argparse_main()
    else:
        typer_main()
