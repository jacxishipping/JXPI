"""Connection-per-operation SQLite with WAL, bounded lock waits and atomic backups."""

from __future__ import annotations

import contextlib
import os
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .config import Settings
from .security import SafetyError, no_links, validate_storage

SCHEMA_VERSION = 2

# Additive kind indexes (run-010 e09, authorized 23 Dec 2026). The
# stray-IMPLEMENTS check and the arch-docs sweep delete filter by
# (repository_id, kind); without these indexes both scan the whole
# repository prefix / table. schema.sql carries the same definitions
# for fresh and migrating databases; migrate() ensures them on
# existing v2 databases, which never re-run schema.sql. No schema
# version bump and no schema_migrations row: built once on the first
# open after upgrade, a no-op thereafter.
_KIND_INDEXES = (
    (
        "graph_kind",
        "architecture_relationships",
        ("repository_id", "kind", "file_id"),
        "CREATE INDEX graph_kind ON architecture_relationships(repository_id,kind,file_id)",
    ),
    (
        "docs_repo_kind",
        "knowledge_documents",
        ("repository_id", "kind"),
        "CREATE INDEX docs_repo_kind ON knowledge_documents(repository_id,kind)",
    ),
)

# e12 SEC-D: a recognized JXPI database carries the core table set.
# A foreign database that merely has a schema_migrations table (a
# common name) and a plausible user_version is refused untouched
# instead of having schema.sql applied into it. Fresh (no tables),
# v1, v2, and restored databases all carry the core set.
_CORE_TABLES = {
    "schema_migrations",
    "repositories",
    "files",
    "symbols",
    "architecture_relationships",
    "knowledge_documents",
    "knowledge_chunks",
    "index_jobs",
}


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
            tables = {
                row["name"]
                for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            # Recognition is checked before any pragma or index work so a
            # foreign database is refused untouched, whatever its
            # user_version claims. e12 SEC-D: schema_migrations alone
            # does not recognize a database; the core JXPI table set
            # must be present (fresh databases have no tables at all).
            if tables and not _CORE_TABLES <= tables:
                raise SafetyError("Existing knowledge.db is not a recognized JXPI database")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            if version == SCHEMA_VERSION and tables:
                # Recognized current database (including a restored
                # backup): ensure the additive kind indexes.
                self._ensure_kind_indexes(conn)
            else:
                # executescript owns the migration transaction; never use it for ordinary writes.
                schema = Path(__file__).with_name("schema.sql").read_text("utf-8")
                columns = {row["name"] for row in conn.execute("PRAGMA table_info(files)")}
                upgrade = (
                    "ALTER TABLE files ADD COLUMN seen_job INTEGER;\n"
                    if version == 1 and "seen_job" not in columns
                    else ""
                )
                try:
                    conn.executescript(
                        "BEGIN IMMEDIATE;\n"
                        + schema
                        + "\n"
                        + upgrade
                        + "CREATE INDEX IF NOT EXISTS files_seen_job ON files(repository_id,seen_job);\n"
                        + "INSERT OR IGNORE INTO schema_migrations VALUES(1, strftime('%Y-%m-%dT%H:%M:%fZ','now'));\n"
                        + "INSERT OR IGNORE INTO schema_migrations VALUES(2, strftime('%Y-%m-%dT%H:%M:%fZ','now'));\nPRAGMA user_version=2;\nCOMMIT;"
                    )
                except sqlite3.OperationalError as exc:
                    # e12 SEC-E: wrong-column core tables / name
                    # collisions fail closed with a clear error, not a
                    # raw OperationalError on every open. The connect
                    # context rolls the migration transaction back.
                    raise SafetyError(
                        f"Existing knowledge.db cannot be migrated safely: {exc}"
                    ) from exc
                # schema.sql uses CREATE INDEX IF NOT EXISTS, so a
                # pre-existing wrong-definition kind index (v1 path)
                # still needs validation/repair.
                self._ensure_kind_indexes(conn)
        # e12 SEC-F: re-tighten the DB file on every open (cheap
        # stat; chmod only when looser than 0600), not only when the
        # migration changed something. Best-effort on read-only
        # filesystems; the 0700 storage tree remains the outer barrier.
        if os.name != "nt":
            try:
                if self.path.stat().st_mode & 0o077:
                    self.path.chmod(0o600)
            except OSError:
                pass

    @classmethod
    def _kind_index_state(cls, conn: sqlite3.Connection) -> dict[str, str]:
        """Classify each kind index: ok / missing / wrong / blocked.

        e12 SEC-E: definition is validated (table, columns in order,
        non-unique, non-partial), not just the name. ``blocked``
        means a non-index object (e.g. a table) owns the name.
        """
        state = {}
        objects = {
            row[0]: (row[1], row[2])
            for row in conn.execute(
                "SELECT name, type, tbl_name FROM sqlite_master "
                "WHERE name IN ('graph_kind', 'docs_repo_kind')"
            )
        }
        for name, table, columns, _statement in _KIND_INDEXES:
            found = objects.get(name)
            if found is None:
                state[name] = "missing"
                continue
            object_type, tbl_name = found
            if object_type != "index":
                state[name] = "blocked"
                continue
            actual_columns = tuple(row[2] for row in conn.execute(f"PRAGMA index_info({name})"))
            unique = partial = None
            for row in conn.execute(f"PRAGMA index_list({table})"):
                if row[1] == name:
                    unique, partial = row[2], row[4]
            if tbl_name == table and actual_columns == columns and not unique and not partial:
                state[name] = "ok"
            else:
                state[name] = "wrong"
        return state

    @classmethod
    def _ensure_kind_indexes(cls, conn: sqlite3.Connection) -> bool:
        """Create/repair the kind indexes once; lock-free no-op when correct.

        The definition check is a plain read, so steady-state opens
        (including read-only use while another process holds a write
        transaction) never take a write lock. When an index is
        missing or wrong-definition (e12 SEC-E), it is dropped and
        rebuilt in one BEGIN IMMEDIATE transaction; a table owning
        an index name, or wrong-column underlying tables, raise a
        clear SafetyError instead of a raw OperationalError. The
        one-time build can far outlast busy_timeout (measured ~58s
        total at 50k-file scale vs the 15s timeout), so a concurrent
        opener that loses the race would otherwise fail with
        "database is locked"; instead it retries, re-checking state
        each time, until the builder commits and the check passes.
        The deadline only bounds a genuinely stuck lock.
        """
        deadline = time.monotonic() + 600
        while True:
            state = cls._kind_index_state(conn)
            blocked = [name for name, value in state.items() if value == "blocked"]
            if blocked:
                raise SafetyError(
                    "Existing knowledge.db has a non-index object named "
                    + ", ".join(sorted(blocked))
                    + "; refusing to open until it is removed"
                )
            if all(value == "ok" for value in state.values()):
                return False
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    state = cls._kind_index_state(conn)
                    blocked = [name for name, value in state.items() if value == "blocked"]
                    if blocked:
                        raise SafetyError(
                            "Existing knowledge.db has a non-index object named "
                            + ", ".join(sorted(blocked))
                            + "; refusing to open until it is removed"
                        )
                    for name, _table, _columns, statement in _KIND_INDEXES:
                        if state[name] == "wrong":
                            conn.execute(f"DROP INDEX {name}")
                        if state[name] in {"missing", "wrong"}:
                            conn.execute(statement)
                    conn.execute("COMMIT")
                except BaseException:
                    conn.rollback()
                    raise
                return True
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) and "busy" not in str(exc):
                    raise SafetyError(
                        f"Existing knowledge.db kind indexes cannot be ensured safely: {exc}"
                    ) from exc
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.25)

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
