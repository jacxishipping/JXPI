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

SCHEMA_VERSION = 3

# Schema v3 (run-009, Option A): symbols gain start_column and the
# uniqueness key becomes (file_id, qualified_name, start_line,
# start_column), so same-line overloads/redefinitions are stored instead
# of silently collapsing to the first. Fresh databases are born at v3
# from schema.sql; v1/v2 databases rebuild the symbols table in
# migrate() (backup-first, one transaction, ids preserved verbatim so
# FK children in symbol_locations/interfaces/tests keep their targets).
# A1 (t12): this DDL duplicates the symbols definition in schema.sql
# (table name aside); keep the two in sync -- fresh-vs-migrated shape
# equivalence is pinned by test_run009_schema_v3.py.
_SYMBOLS_V3_DDL = """
CREATE TABLE symbols_new(
 id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,
 name TEXT NOT NULL,qualified_name TEXT NOT NULL,kind TEXT NOT NULL,signature TEXT NOT NULL DEFAULT '',
 documentation TEXT NOT NULL DEFAULT '',start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,
 start_column INTEGER NOT NULL DEFAULT 0,
 confidence REAL NOT NULL,UNIQUE(file_id,qualified_name,start_line,start_column))
"""

# Additive kind indexes (run-010 e09, authorized 23 Dec 2026). The
# stray-IMPLEMENTS check and the arch-docs sweep delete filter by
# (repository_id, kind); without these indexes both scan the whole
# repository prefix / table. schema.sql carries the same definitions
# for fresh and migrating databases; migrate() ensures them on
# existing databases, which never re-run schema.sql. No schema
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
# v1, v2, v3, and restored databases all carry the core set.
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

# Symbols shape validation (run-009 return loops 1-2). SEC-009-2: the
# v1/v2 rebuild recreates symbols from the known column set, so any
# unknown column/index/trigger on the old table would be silently
# dropped with its data; phase 1 refuses such databases untouched
# (fail-closed, before any backup) for manual repair instead of
# preserving objects the code does not understand. SEC-009-3: a
# database claiming v3 must actually carry the v3 key and column
# shape, or same-line inserts fail at scan time -- the defect v3
# exists to fix. A1 (return loop 2): the refusal covers unknown
# columns/indexes/triggers and bad start_column shape only; other
# table-definition shape (CHECK constraints, FK actions, column
# defaults, STRICT / WITHOUT ROWID) is normalized to the canonical
# v3 DDL by the rebuild -- row data is preserved and the
# pre-migration backup retains the original definition.
_KNOWN_SYMBOL_COLUMNS = frozenset(
    {
        "id",
        "file_id",
        "name",
        "qualified_name",
        "kind",
        "signature",
        "documentation",
        "start_line",
        "end_line",
        "start_column",
        "confidence",
    }
)
_V2_UNIQUE_KEY = ("file_id", "qualified_name", "start_line")
_V3_UNIQUE_KEY = ("file_id", "qualified_name", "start_line", "start_column")


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Database:
    def __init__(self, settings: Settings):
        self.settings = settings
        settings.initialize()
        self.path = no_links(settings.database)
        # Path of the automatic pre-migration backup taken by the most
        # recent migrate() rebuild, if any (run-009 backup-first).
        self.last_migration_backup: Path | None = None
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

    def _migration_state(self, conn: sqlite3.Connection) -> tuple[int, set, set]:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        tables = {
            row["name"] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        # table_xinfo, not table_info: generated/hidden columns must
        # count as unknown columns for the SEC-009-2 refusal below.
        symbol_columns = (
            {row["name"] for row in conn.execute("PRAGMA table_xinfo(symbols)")}
            if "symbols" in tables
            else set()
        )
        return version, tables, symbol_columns

    @staticmethod
    def _symbols_indexes(conn: sqlite3.Connection) -> list[tuple]:
        """(name, unique, origin, partial, key_columns, canonical) per index.

        ``canonical`` means every key column is a plain ascending
        BINARY-collated table column (no expression/DESC/collation
        variants the rebuild or the v3 key check would misread).
        """
        indexes = []
        for row in conn.execute("PRAGMA index_list(symbols)"):
            name = row[1]
            quoted = '"' + name.replace('"', '""') + '"'
            xinfo = [entry for entry in conn.execute(f"PRAGMA index_xinfo({quoted})") if entry[5]]
            columns = tuple(entry[2] for entry in xinfo)
            canonical = all(
                entry[1] >= 0 and entry[3] == 0 and entry[4] == "BINARY" for entry in xinfo
            )
            indexes.append((name, bool(row[2]), row[3], bool(row[4]), columns, canonical))
        return indexes

    @classmethod
    def _validate_symbols_shape(
        cls, conn: sqlite3.Connection, version: int, label: str = "Existing knowledge.db"
    ) -> None:
        """Symbols shape refusal checks (read-only).

        Phase 1 runs this before any write or backup, so a static
        refusal leaves the database byte-identical; return loop 2 R1
        re-runs it inside the rebuild transaction to catch mutations
        that landed in the backup window (that refusal rolls back).
        ``label`` names the database in errors ("Existing
        knowledge.db" on open, "Backup" on restore).
        """
        info = {
            row[1]: (row[2] or "", bool(row[3]))
            for row in conn.execute("PRAGMA table_xinfo(symbols)")
        }
        indexes = cls._symbols_indexes(conn)
        if version == SCHEMA_VERSION:
            # SEC-009-3: claiming v3 is not enough; the 4-part unique
            # key must be the only unique index (a UNIQUE symbols_name
            # or a leftover 3-part key rejects valid same-line rows)
            # and start_column must be INTEGER NOT NULL (a nullable
            # TEXT column stores NULLs the key cannot distinguish).
            start_column = info.get("start_column")
            if start_column is None:
                raise SafetyError(
                    f"{label} claims schema v3 but symbols lacks start_column; refusing to open"
                )
            problems = []
            if start_column[0].upper() != "INTEGER" or not start_column[1]:
                problems.append("start_column must be INTEGER NOT NULL")
            # R2 (return loop 2): missing known columns refuse here
            # instead of failing later at scan time; extra columns
            # remain allowed on a genuine v3 database.
            missing = sorted(_KNOWN_SYMBOL_COLUMNS - set(info))
            if missing:
                problems.append(f"missing columns {missing}")
            unique_indexes = [index for index in indexes if index[1]]
            if (
                len(unique_indexes) != 1
                or unique_indexes[0][4] != _V3_UNIQUE_KEY
                or unique_indexes[0][3]
                or not unique_indexes[0][5]
            ):
                problems.append(
                    "the only unique index must be "
                    "UNIQUE(file_id,qualified_name,start_line,start_column)"
                )
            if problems:
                raise SafetyError(
                    f"{label} claims schema v3 but symbols shape is invalid "
                    f"({'; '.join(problems)}); refusing to open"
                )
            return
        # Rebuild path (v1/v2, SEC-009-2): refuse unknown
        # columns/indexes/triggers the create-copy-drop-rename rebuild
        # would silently drop (CHECK/FK/default/STRICT/WITHOUT-ROWID
        # shape is normalized instead -- see A1 note above).
        unknown = sorted(set(info) - _KNOWN_SYMBOL_COLUMNS)
        missing = sorted((_KNOWN_SYMBOL_COLUMNS - {"start_column"}) - set(info))
        if unknown or missing:
            detail = []
            if unknown:
                detail.append(f"unknown columns {unknown}")
            if missing:
                detail.append(f"missing columns {missing}")
            raise SafetyError(
                f"{label} symbols has {'; '.join(detail)}; refusing to migrate "
                "rather than silently dropping data (repair manually; "
                "database untouched)"
            )
        # R2 (return loop 2): a v1/v2 database already carrying
        # start_column must declare it INTEGER NOT NULL (same check as
        # the v3 branch), or text/NULL values would be carried into
        # the v3 INTEGER column by the rebuild copy.
        start_column = info.get("start_column")
        if start_column is not None and (
            start_column[0].upper() != "INTEGER" or not start_column[1]
        ):
            raise SafetyError(
                f"{label} symbols start_column must be INTEGER NOT NULL "
                "before migration; refusing to migrate rather than "
                "carrying invalid values into the v3 column (repair "
                "manually; database untouched)"
            )
        triggers = [
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name='symbols'"
            )
        ]
        if triggers:
            raise SafetyError(
                f"{label} symbols has unknown triggers {sorted(triggers)}; "
                "refusing to migrate rather than silently dropping them "
                "(repair manually; database untouched)"
            )
        unique_constraints = 0
        for name, unique, origin, partial, columns, canonical in indexes:
            if name == "symbols_name":
                known = (
                    origin == "c"
                    and not unique
                    and not partial
                    and columns == ("name",)
                    and canonical
                )
            elif origin == "u" and unique and not partial and canonical:
                # The v2 3-part key, or the 4-part key on a v2
                # database that already carries start_column values.
                known = columns in (_V2_UNIQUE_KEY, _V3_UNIQUE_KEY)
                unique_constraints += 1
            else:
                known = False
            if not known:
                raise SafetyError(
                    f"{label} symbols has unknown index {name!r}; refusing to "
                    "migrate rather than silently dropping it (repair "
                    "manually; database untouched)"
                )
        if unique_constraints > 1:
            raise SafetyError(
                f"{label} symbols has multiple unique constraints; refusing "
                "to migrate rather than silently dropping one (repair "
                "manually; database untouched)"
            )

    def migrate(self) -> None:
        # Phase 1 (read-only): classify the database and run every
        # refusal check before any write, so a foreign or newer
        # database is refused untouched whatever its user_version
        # claims (e12 SEC-D: schema_migrations alone does not recognize
        # a database; the core JXPI table set must be present, and a
        # fresh database has no tables at all).
        with self.connect() as conn:
            version, tables, symbol_columns = self._migration_state(conn)
            if version <= SCHEMA_VERSION and tables and _CORE_TABLES <= tables:
                # SEC-009-2/3: shape refusals are phase-1, read-only,
                # before any backup or write (byte-identical refusal).
                self._validate_symbols_shape(conn, version)
        if version > SCHEMA_VERSION:
            raise RuntimeError("Database is newer than this JXPI version")
        if tables and not _CORE_TABLES <= tables:
            raise SafetyError("Existing knowledge.db is not a recognized JXPI database")
        # A rebuild is needed when an existing symbols table predates
        # v3. Legacy rows backfill start_column=0; their keys stay
        # unique because v2 enforced uniqueness on the first three
        # parts. Overloads already lost under v2 recover on the next
        # scan (the jxpi-6 parser revision changes the cache key).
        rebuild = version < SCHEMA_VERSION and "symbols" in tables
        backup_path: Path | None = None
        if rebuild:
            # Backup-first (run-009): snapshot before the rebuild
            # transaction opens, so any failure leaves a restorable
            # pre-migration backup beside the intact old database.
            # A3 (t12, documented not fixed): a concurrent opener
            # during a >15s rebuild fails closed with a locked
            # SafetyError naming its backup and succeeds on caller
            # retry (unlike the kind-index ensure, migration has no
            # retry loop -- retry would re-take backups and re-run
            # classification); duplicate backups from concurrent
            # openers are harmless 0600 snapshots, and a backup may
            # predate intervening v2 writes, which the rebuild itself
            # still reads inside its transaction.
            backup_path = self.backup()
            self.last_migration_backup = backup_path
        with self.connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            if version == SCHEMA_VERSION and tables:
                # Recognized current database (including a restored
                # backup): ensure the additive kind indexes.
                self._ensure_kind_indexes(conn)
            else:
                self._migrate_to_v3(conn, version, rebuild, symbol_columns, backup_path)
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

    def _migrate_to_v3(
        self,
        conn: sqlite3.Connection,
        version: int,
        rebuild: bool,
        symbol_columns: set,
        backup_path: Path | None,
    ) -> None:
        """Create/migrate to schema v3 in one transaction.

        Fresh databases (no symbols table) are born at v3 from
        schema.sql. Existing v1/v2 databases chain: schema.sql creates
        any missing tables (its symbols CREATE is a no-op), the v1
        seen_job ALTER runs, then the symbols table is rebuilt to the
        v3 shape. Child tables reference the name ``symbols``
        textually, so create-copy-drop-rename never rewrites their FK
        references; ids are copied verbatim.
        """
        schema = Path(__file__).with_name("schema.sql").read_text("utf-8")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(files)")}
        upgrade = (
            "ALTER TABLE files ADD COLUMN seen_job INTEGER;\n"
            if version == 1 and "seen_job" not in columns
            else ""
        )
        # foreign_keys is a no-op inside a transaction, so it is
        # switched off before BEGIN IMMEDIATE for the rebuild (DROP
        # TABLE symbols would otherwise cascade into FK children) and
        # restored after COMMIT.
        if rebuild:
            conn.execute("PRAGMA foreign_keys=OFF")
        try:
            # executescript owns the migration transaction; never use
            # it for ordinary writes. The script opens BEGIN IMMEDIATE
            # and deliberately does not commit: the rebuild steps and
            # the in-transaction count assertion run from Python
            # inside the same transaction.
            conn.executescript(
                "BEGIN IMMEDIATE;\n"
                + schema
                + "\n"
                + upgrade
                + "CREATE INDEX IF NOT EXISTS files_seen_job ON files(repository_id,seen_job);\n"
            )
            # Re-check inside the write transaction: a concurrent
            # opener may have completed the migration while this one
            # was taking its backup. R1 (return loop 2): only
            # current==3 is that concurrent success; current>3 is a
            # newer database that must be refused, not opened. The
            # phase-1 shape validation and symbol_columns capture also
            # predate the backup window, so both are redone here --
            # an extra column added during backup refuses (rollback
            # to intact v2, backup named) instead of being silently
            # dropped, and start_column values added during backup
            # are copied instead of backfilled 0 from stale columns.
            current = conn.execute("PRAGMA user_version").fetchone()[0]
            if current > SCHEMA_VERSION:
                conn.execute("ROLLBACK")
                detail = "Database is newer than this JXPI version"
                if backup_path is not None:
                    detail += f"; pre-migration backup at {backup_path}"
                raise RuntimeError(detail)
            if current == SCHEMA_VERSION:
                conn.execute("ROLLBACK")
            else:
                if rebuild:
                    try:
                        self._validate_symbols_shape(conn, current)
                    except SafetyError as exc:
                        raise SafetyError(
                            f"{exc}; rolling back to the intact "
                            "pre-migration database; pre-migration "
                            f"backup at {backup_path}"
                        ) from exc
                    symbol_columns = {row[1] for row in conn.execute("PRAGMA table_xinfo(symbols)")}
                    self._rebuild_symbols(conn, symbol_columns)
                for applied in (1, 2, 3):
                    conn.execute(
                        "INSERT OR IGNORE INTO schema_migrations VALUES(?, "
                        "strftime('%Y-%m-%dT%H:%M:%fZ','now'))",
                        (applied,),
                    )
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                if rebuild:
                    # SEC-009-1/QA-009-1/R1 (return loop 1): FK and
                    # integrity gates run pre-commit, inside the
                    # rebuild transaction. Post-commit gates failed
                    # open: a pre-existing FK orphan committed v3,
                    # raised, and the next plain open silently
                    # accepted the violation. Here a gate failure
                    # rolls back to the intact v1/v2 database beside
                    # its pre-migration backup, and a retry after
                    # repair migrates cleanly.
                    integrity = [row[0] for row in conn.execute("PRAGMA integrity_check")]
                    foreign = [tuple(row) for row in conn.execute("PRAGMA foreign_key_check")]
                    if integrity != ["ok"] or foreign:
                        raise SafetyError(
                            "Schema v3 migration failed pre-commit integrity gates "
                            f"(integrity={integrity}, foreign_key_errors={foreign}); "
                            "rolling back to the intact pre-migration database; "
                            f"pre-migration backup at {backup_path}"
                        )
                conn.execute("COMMIT")
        except SafetyError:
            conn.rollback()
            raise
        except sqlite3.Error as exc:
            # e12 SEC-E: wrong-column core tables / name collisions
            # fail closed with a clear error, not a raw sqlite error
            # on every open. The transaction rolls back, leaving the
            # old database intact beside its pre-migration backup.
            conn.rollback()
            detail = f"Existing knowledge.db cannot be migrated safely: {exc}"
            if backup_path is not None:
                detail += f"; pre-migration backup at {backup_path}"
            raise SafetyError(detail) from exc
        finally:
            if rebuild:
                conn.execute("PRAGMA foreign_keys=ON")

    @staticmethod
    def _rebuild_symbols(conn: sqlite3.Connection, symbol_columns: set) -> None:
        before = conn.execute("SELECT count(*) FROM symbols").fetchone()[0]
        conn.execute(_SYMBOLS_V3_DDL)
        column_expr = "start_column" if "start_column" in symbol_columns else "0"
        conn.execute(
            "INSERT INTO symbols_new(id,file_id,name,qualified_name,kind,signature,"
            "documentation,start_line,end_line,start_column,confidence) "
            "SELECT id,file_id,name,qualified_name,kind,signature,documentation,"
            f"start_line,end_line,{column_expr},confidence FROM symbols"
        )
        after = conn.execute("SELECT count(*) FROM symbols_new").fetchone()[0]
        if after != before:
            raise SafetyError(
                f"Schema v3 rebuild row-count mismatch: {before} symbols before, "
                f"{after} after; rolling back"
            )
        conn.execute("DROP TABLE symbols")
        conn.execute("ALTER TABLE symbols_new RENAME TO symbols")
        conn.execute("CREATE INDEX symbols_name ON symbols(name)")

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
            backup_version = source.execute("PRAGMA user_version").fetchone()[0]
            if backup_version not in {1, 2, SCHEMA_VERSION}:
                raise SafetyError("Unsupported backup schema")
            # A5/security low (return loop 1): core-table and symbols
            # shape validation of the backup itself, before the
            # overwrite -- previously a foreign-shaped or bad-claimant
            # backup replaced the current database and only then
            # refused in migrate(), leaving manual file recovery.
            backup_tables = {
                row[0]
                for row in source.execute("SELECT name FROM sqlite_master WHERE type='table'")
            }
            if not _CORE_TABLES <= backup_tables:
                raise SafetyError("Backup is not a recognized JXPI database; refusing to restore")
            self._validate_symbols_shape(source, backup_version, label="Backup")
            # A2 (return loop 2): foreign_key_check before the
            # overwrite, so an FK-orphan backup is refused with the
            # current database untouched instead of replacing it and
            # only then failing the migration gate. Runs after the
            # core/shape checks so a foreign-shaped backup (missing
            # parent tables) refuses above, not with a raw FK error.
            foreign = [tuple(row) for row in source.execute("PRAGMA foreign_key_check")]
            if foreign:
                raise SafetyError(
                    f"Backup foreign key check failed ({foreign}); refusing to restore"
                )
            roots = [Path(row[0]) for row in source.execute("SELECT root FROM repositories")]
            validate_storage(self.settings.storage_dir, roots)
            safety_backup = self.backup()
            with self.connect() as target:
                source.backup(target)
        try:
            self.migrate()
        except Exception as exc:
            # A5: name the safety backup so the pre-restore database
            # is recoverable without hunting the backups directory.
            raise SafetyError(
                f"Restored backup could not be opened/migrated ({exc}); "
                f"safety backup of the pre-restore database at {safety_backup}"
            ) from exc
        return safety_backup
