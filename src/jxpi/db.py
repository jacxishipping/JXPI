"""Connection-per-operation SQLite with WAL, bounded lock waits and atomic backups."""

from __future__ import annotations

import contextlib
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .config import Settings
from .security import SafetyError, no_links, validate_storage

SCHEMA_VERSION = 2


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, settings: Settings):
        self.settings = settings
        settings.initialize()
        self.path = no_links(settings.database)
        self.migrate()

    @contextlib.contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=15000")
        try:
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def migrate(self) -> None:
        with self.connect() as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise RuntimeError("Database is newer than this JXPI version")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            if version == SCHEMA_VERSION:
                return
            tables = {
                row["name"]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if tables and "schema_migrations" not in tables:
                raise SafetyError("Existing knowledge.db is not a recognized JXPI database")
            # executescript owns the migration transaction; never use it for ordinary writes.
            schema = Path(__file__).with_name("schema.sql").read_text("utf-8")
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(files)")}
            upgrade = (
                "ALTER TABLE files ADD COLUMN seen_job INTEGER;\n"
                if version == 1 and "seen_job" not in columns
                else ""
            )
            conn.executescript(
                "BEGIN IMMEDIATE;\n"
                + schema
                + "\n"
                + upgrade
                + "CREATE INDEX IF NOT EXISTS files_seen_job ON files(repository_id,seen_job);\n"
                + "INSERT OR IGNORE INTO schema_migrations VALUES(1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));\n"
                + "INSERT OR IGNORE INTO schema_migrations VALUES(2, strftime('%Y-%m-%dT%H:%M:%fZ','now'));\nPRAGMA user_version=2;\nCOMMIT;"
            )
        if os.name != "nt":
            self.path.chmod(0o600)

    def rows(self, sql: str, args: tuple = ()) -> list[dict]:
        with self.connect() as conn:
            return [dict(row) for row in conn.execute(sql, args)]

    def integrity(self) -> dict:
        with self.connect() as conn:
            result = [row[0] for row in conn.execute("PRAGMA integrity_check")]
            foreign = [tuple(row) for row in conn.execute("PRAGMA foreign_key_check")]
            conn.execute("INSERT INTO chunks_fts(chunks_fts, rank) VALUES('integrity-check', 1)")
        return {
            "ok": result == ["ok"] and not foreign,
            "integrity": result,
            "foreign_key_errors": foreign,
            "fts5": "ok",
            "schema_version": SCHEMA_VERSION,
        }

    def backup(self) -> Path:
        destination = no_links(
            self.settings.storage_dir
            / "backups"
            / (datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f") + ".db")
        )
        with self.connect() as source, contextlib.closing(sqlite3.connect(destination)) as target:
            source.backup(target)
        if os.name != "nt":
            destination.chmod(0o600)
        return destination

    def restore(self, backup: Path, *, confirm: bool = False) -> Path:
        if not confirm:
            raise SafetyError("Restore replaces intelligence data; pass --confirm explicitly")
        backup = no_links(backup)
        if (
            backup.parent != (self.settings.storage_dir / "backups").resolve()
            or not backup.is_file()
        ):
            raise SafetyError("Restore accepts only files in this JXPI backup directory")
        # Validate schema and isolation BEFORE touching the current database.
        with contextlib.closing(sqlite3.connect(f"{backup.as_uri()}?mode=ro", uri=True)) as source:
            if source.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise SafetyError("Backup integrity check failed")
            if source.execute("PRAGMA user_version").fetchone()[0] not in {1, SCHEMA_VERSION}:
                raise SafetyError("Unsupported backup schema")
            roots = [Path(row[0]) for row in source.execute("SELECT root FROM repositories")]
            validate_storage(self.settings.storage_dir, roots)
            safety_backup = self.backup()
            with self.connect() as target:
                source.backup(target)
        self.migrate()
        return safety_backup
