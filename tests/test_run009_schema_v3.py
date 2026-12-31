"""run-009 schema v3 tests (t06, tests first, Phase 5 Implementation).

Binding design: schema-v3-execution-scope.md Option A as re-verified on
post-run-008 main (8 emission sites, proto declarator column, D1-A
grouped-location start_column). Every test fails on base 29d7701 unless
its name/docstring marks it a guard; guards pin behaviour v3 must not
change. Tree-sitter tests skip cleanly when the language pack is absent.

Fixture DBs are genuine-shaped: a populated database is downgraded in
place to the v2 (or v1) table shape with INSERT OR IGNORE collapsing
same-line duplicates exactly as v2 storage would have, user_version set
back, and the v3 migration row removed. Reopening with v3 code then
exercises the real migration path.
"""

import importlib.util
import os
import sqlite3
from pathlib import Path

import pytest

from jxpi.config import Settings
from jxpi.db import SCHEMA_VERSION, Database
from jxpi.indexer import Indexer
from jxpi.parsers import Parsed, _collapse_duplicate_symbols, heuristic, parse, parser_revision
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval
from jxpi.security import SafetyError

CPP_FIXTURE = (
    "struct S { void f(int); void f(double); };\n"
    "void g(int); void g(double);\n"
    "void h(int), h(double);\n"
    "struct T {\n  void m(int);\n  void m(double);\n};\n"
)
GO_FIXTURE = "package p\ntype S struct{}\nfunc (s S) f(int) {}; func (s S) f(string) {}\n"
PY_FIXTURE = "FOO = 1; FOO = 2\nBAR: int = 1; BAR: int = 2\n"


def _require_pack():
    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")


def _scan_files(db, sandbox, files, name="repo"):
    root = sandbox / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    repository = Registry(db).register(root)
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    return root, repository, result


def _counts(path):
    raw = sqlite3.connect(f"{Path(path).resolve().as_uri()}?mode=ro", uri=True)
    try:
        tables = [
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' AND name NOT LIKE 'chunks_fts%'"
            )
        ]
        return {
            table: raw.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables
        }
    finally:
        raw.close()


def _raw(path, sql, args=()):
    raw = sqlite3.connect(path)
    try:
        rows = raw.execute(sql, args).fetchall()
        raw.commit()
        return rows
    finally:
        raw.close()


def _downgrade_to_v2(path):
    """Rewrite symbols to the v2 shape in place; collapse same-line dups."""
    raw = sqlite3.connect(path)
    try:
        raw.execute("PRAGMA foreign_keys=OFF")
        columns = [row[1] for row in raw.execute("PRAGMA table_info(symbols)")]
        has_column = "start_column" in columns
        raw.execute(
            "CREATE TABLE symbols_v2("
            " id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,"
            " name TEXT NOT NULL,qualified_name TEXT NOT NULL,kind TEXT NOT NULL,"
            " signature TEXT NOT NULL DEFAULT '',documentation TEXT NOT NULL DEFAULT '',"
            " start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,"
            " confidence REAL NOT NULL,UNIQUE(file_id,qualified_name,start_line))"
        )
        # INSERT OR IGNORE in id order: the first same-line row wins,
        # exactly the loss v2 storage imposed. Child rows pointing at a
        # collapsed symbol are removed first so FK stays clean.
        kept = {}
        rows = raw.execute(
            "SELECT id,file_id,qualified_name,start_line FROM symbols ORDER BY id"
        ).fetchall()
        for symbol_id, file_id, qualified, line in rows:
            kept.setdefault((file_id, qualified, line), symbol_id)
        kept_ids = set(kept.values())
        for child in ("symbol_locations", "interfaces", "tests"):
            ids = [row[0] for row in raw.execute(f"SELECT symbol_id FROM {child}")]
            for symbol_id in ids:
                if symbol_id is not None and symbol_id not in kept_ids:
                    raw.execute(f"DELETE FROM {child} WHERE symbol_id=?", (symbol_id,))
        raw.execute(
            "INSERT OR IGNORE INTO symbols_v2"
            "(id,file_id,name,qualified_name,kind,signature,documentation,"
            "start_line,end_line,confidence) "
            "SELECT id,file_id,name,qualified_name,kind,signature,documentation,"
            "start_line,end_line,confidence FROM symbols ORDER BY id"
        )
        raw.execute("DROP TABLE symbols")
        raw.execute("ALTER TABLE symbols_v2 RENAME TO symbols")
        raw.execute("CREATE INDEX symbols_name ON symbols(name)")
        if has_column:
            raw.execute("UPDATE symbol_locations SET column_number=0")
        raw.execute("DELETE FROM schema_migrations WHERE version=3")
        # A genuine v2 database was scanned by jxpi-5 code; the current
        # revision bump is what forces the recovery rescan to reparse.
        raw.execute(
            "UPDATE files SET parser_version="
            "replace(replace(parser_version,'jxpi-7','jxpi-5'),'jxpi-6','jxpi-5')"
        )
        raw.execute("PRAGMA user_version=2")
        raw.commit()
        assert raw.execute("PRAGMA foreign_key_check").fetchall() == []
    finally:
        raw.close()


def _downgrade_to_v1(path):
    _downgrade_to_v2(path)
    raw = sqlite3.connect(path)
    try:
        raw.execute("DROP INDEX IF EXISTS files_seen_job")
        columns = [row[1] for row in raw.execute("PRAGMA table_info(files)")]
        if "seen_job" in columns:
            raw.execute("ALTER TABLE files DROP COLUMN seen_job")
        raw.execute("DELETE FROM schema_migrations WHERE version IN (2, 3)")
        raw.execute("PRAGMA user_version=1")
        raw.commit()
    finally:
        raw.close()


def _populated_v2(db, sandbox):
    """Scan fixtures, then downgrade the DB to a genuine v2 shape."""
    _require_pack()
    root, repository, _ = _scan_files(
        db, sandbox, {"a.cpp": CPP_FIXTURE, "b.go": GO_FIXTURE, "c.py": PY_FIXTURE}
    )
    _downgrade_to_v2(db.path)
    return root, repository


def _backups(db):
    directory = db.settings.storage_dir / "backups"
    return sorted(directory.glob("*.db")) if directory.exists() else []


def _seeded_v2(db, sandbox):
    """Seed repo/file/symbols+children by hand (no parser pack needed),
    then downgrade to a genuine v2 shape. Returns the seeded ids."""
    root = sandbox / "seedrepo"
    root.mkdir(exist_ok=True)
    with db.connect() as conn:
        repo_id = conn.execute(
            "INSERT INTO repositories(name, root) VALUES('seed', ?)", (str(root),)
        ).lastrowid
        file_id = conn.execute(
            "INSERT INTO files(repository_id,path,language,size,mtime_ns,content_hash,"
            "parser,parser_version,parse_status,confidence,indexed_at) "
            "VALUES(?, 'a.py','python',1,1,'h','p','jxpi-6','parsed',1.0,"
            "'2026-12-24T00:00:00Z')",
            (repo_id,),
        ).lastrowid
        symbol_ids = []
        for name, line in (("alpha", 1), ("beta", 5)):
            symbol_ids.append(
                conn.execute(
                    "INSERT INTO symbols(file_id,name,qualified_name,kind,signature,"
                    "documentation,start_line,end_line,start_column,confidence) "
                    "VALUES(?,?,?,?,?,?,?, ?,0,1.0)",
                    (file_id, name, f"S.{name}", "method", f"def {name}()", "", line, line + 2),
                ).lastrowid
            )
        for symbol_id, line in zip(symbol_ids, (1, 5)):
            conn.execute(
                "INSERT INTO symbol_locations(symbol_id,line,end_line,column_number) "
                "VALUES(?,?,?,0)",
                (symbol_id, line, line + 2),
            )
        conn.execute("INSERT INTO interfaces(symbol_id,name) VALUES(?, 'Iface')", (symbol_ids[0],))
        conn.execute(
            "INSERT INTO tests(file_id,symbol_id,name,framework,line) "
            "VALUES(?, ?, 'test_alpha', 'pytest', 20)",
            (file_id, symbol_ids[0]),
        )
    _downgrade_to_v2(db.path)
    return {"repo_id": repo_id, "file_id": file_id, "symbol_ids": symbol_ids, "root": root}


def _checkpointed_bytes(path):
    raw = sqlite3.connect(path)
    try:
        raw.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        raw.commit()
    finally:
        raw.close()
    return Path(path).read_bytes()


def _reshape_symbols(path, start_column_decl, unique_clause, *, symbols_name_unique=False):
    """Rewrite symbols with a claimant shape (start_column decl + UNIQUE)."""
    raw = sqlite3.connect(path)
    try:
        raw.execute("PRAGMA foreign_keys=OFF")
        columns = [row[1] for row in raw.execute("PRAGMA table_info(symbols)")]
        column_expr = "start_column" if "start_column" in columns else "0"
        raw.execute(
            "CREATE TABLE symbols_claimant("
            " id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,"
            " name TEXT NOT NULL,qualified_name TEXT NOT NULL,kind TEXT NOT NULL,"
            " signature TEXT NOT NULL DEFAULT '',documentation TEXT NOT NULL DEFAULT '',"
            " start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,"
            f" start_column {start_column_decl},"
            f" confidence REAL NOT NULL,UNIQUE({unique_clause}))"
        )
        raw.execute(
            "INSERT INTO symbols_claimant(id,file_id,name,qualified_name,kind,signature,"
            "documentation,start_line,end_line,start_column,confidence) "
            "SELECT id,file_id,name,qualified_name,kind,signature,documentation,"
            f"start_line,end_line,{column_expr},confidence FROM symbols"
        )
        raw.execute("DROP TABLE symbols")
        raw.execute("ALTER TABLE symbols_claimant RENAME TO symbols")
        unique = "UNIQUE " if symbols_name_unique else ""
        raw.execute(f"CREATE {unique}INDEX symbols_name ON symbols(name)")
        raw.commit()
    finally:
        raw.close()


# ---------------------------------------------------------------- revision


def test_parser_revision_is_jxpi7():
    revision = parser_revision("cpp")
    assert revision.startswith("jxpi-7;"), revision
    assert "jxpi-6" not in revision


def test_schema_version_is_3(db):
    assert SCHEMA_VERSION == 3
    assert db.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert [
        row["version"] for row in db.rows("SELECT version FROM schema_migrations ORDER BY version")
    ] == [1, 2, 3]


# ------------------------------------------------------------- fresh v3 DB


def test_fresh_database_born_v3_without_backup(db):
    columns = {row["name"]: row for row in db.rows("PRAGMA table_info(symbols)")}
    assert "start_column" in columns
    assert columns["start_column"]["notnull"] == 1
    unique = []
    for index in db.rows("PRAGMA index_list(symbols)"):
        if index["unique"]:
            unique.append([row["name"] for row in db.rows(f"PRAGMA index_info({index['name']})")])
    assert ["file_id", "qualified_name", "start_line", "start_column"] in unique
    assert _backups(db) == [], "fresh creation must not take a migration backup"
    assert db.integrity()["ok"]
    assert db.integrity()["schema_version"] == 3


def test_fresh_v3_unique_key_distinguishes_column_only(db, project):
    with db.connect() as conn:
        file_id = conn.execute(
            "INSERT INTO files(repository_id,path,language,size,mtime_ns,content_hash,"
            "parser,parser_version,parse_status,confidence,indexed_at) "
            "VALUES(?, 'x.cpp','cpp',1,1,'h','p','1','parsed',1.0,'2026-12-24T00:00:00Z')",
            (project["id"],),
        ).lastrowid
        insert = (
            "INSERT INTO symbols(file_id,name,qualified_name,kind,start_line,end_line,"
            "start_column,confidence) VALUES(?,'f','S.f','method',1,1,?,1.0)"
        )
        conn.execute(insert, (file_id, 11))
        conn.execute(insert, (file_id, 24))  # same line, distinct column: stores
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, (file_id, 11))  # exact key duplicate: rejected


# --------------------------------------------------------------- migration


def test_v2_to_v3_migration_proof(db, sandbox):
    _root, _repository = _populated_v2(db, sandbox)
    before_counts = _counts(db.path)
    before_ids = [row[0] for row in _raw(db.path, "SELECT id FROM symbols ORDER BY id")]
    assert before_counts["symbols"] >= 8
    assert _backups(db) == []

    migrated = Database(db.settings)

    assert migrated.rows("PRAGMA user_version")[0]["user_version"] == 3
    expected = dict(before_counts, schema_migrations=before_counts["schema_migrations"] + 1)
    assert _counts(db.path) == expected, "per-table counts preserved (+ migration row 3)"
    assert [row[0] for row in _raw(db.path, "SELECT id FROM symbols ORDER BY id")] == before_ids
    assert _raw(db.path, "PRAGMA foreign_key_check") == []
    assert _raw(db.path, "PRAGMA integrity_check") == [("ok",)]
    assert [
        row[0] for row in _raw(db.path, "SELECT version FROM schema_migrations ORDER BY version")
    ] == [1, 2, 3]
    # Legacy rows backfilled honestly at column 0.
    assert _raw(db.path, "SELECT DISTINCT start_column FROM symbols") == [(0,)]
    # Backup-first: exactly one pre-migration backup, still v2-shaped.
    backups = _backups(db)
    assert len(backups) == 1
    assert _raw(backups[0], "PRAGMA user_version") == [(2,)]
    assert _counts(backups[0]) == before_counts
    # Kind indexes present on the migrated database.
    names = {row[0] for row in _raw(db.path, "SELECT name FROM sqlite_master WHERE type='index'")}
    assert {"graph_kind", "docs_repo_kind", "symbols_name"} <= names
    assert migrated.integrity()["ok"]


def test_second_migrate_is_noop_without_new_backup(db, sandbox):
    _populated_v2(db, sandbox)
    Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]
    backups = _backups(db)
    assert len(backups) == 1
    migrations = _raw(db.path, "SELECT version, applied_at FROM schema_migrations ORDER BY version")
    Database(db.settings)
    Database(db.settings).migrate()
    assert _backups(db) == backups
    assert (
        _raw(db.path, "SELECT version, applied_at FROM schema_migrations ORDER BY version")
        == migrations
    )


def test_v1_to_v3_chained_migration(db, sandbox):
    _require_pack()
    _scan_files(db, sandbox, {"a.cpp": CPP_FIXTURE, "c.py": PY_FIXTURE})
    _downgrade_to_v1(db.path)
    before_counts = _counts(db.path)
    before_ids = [row[0] for row in _raw(db.path, "SELECT id FROM symbols ORDER BY id")]

    migrated = Database(db.settings)

    assert migrated.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert "seen_job" in {row["name"] for row in migrated.rows("PRAGMA table_info(files)")}
    assert "start_column" in {row["name"] for row in migrated.rows("PRAGMA table_info(symbols)")}
    expected = dict(before_counts, schema_migrations=before_counts["schema_migrations"] + 2)
    assert _counts(db.path) == expected
    assert [row[0] for row in _raw(db.path, "SELECT id FROM symbols ORDER BY id")] == before_ids
    assert _raw(db.path, "PRAGMA foreign_key_check") == []
    assert _raw(db.path, "PRAGMA integrity_check") == [("ok",)]
    assert [
        row[0] for row in _raw(db.path, "SELECT version FROM schema_migrations ORDER BY version")
    ] == [1, 2, 3]
    backups = _backups(db)
    assert len(backups) == 1
    assert _raw(backups[0], "PRAGMA user_version") == [(1,)]


def test_migration_failure_leaves_v2_intact_with_backup(db, sandbox):
    """Guard-adjacent: a blocked rebuild fails closed, v2 + backup survive."""
    _populated_v2(db, sandbox)
    before_counts = _counts(db.path)
    _raw(db.path, "CREATE TABLE symbols_new(blocker INTEGER)")
    with pytest.raises((SafetyError, RuntimeError)) as excinfo:
        Database(db.settings)
    assert "backup" in str(excinfo.value).lower()
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]
    assert _counts(db.path)["symbols"] == before_counts["symbols"]
    assert len(_backups(db)) == 1
    # Removing the blocker lets the same database migrate cleanly.
    _raw(db.path, "DROP TABLE symbols_new")
    Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]


def test_kind_indexes_ensured_on_migrated_and_reopened_v3(db, sandbox):
    _populated_v2(db, sandbox)
    _raw(db.path, "DROP INDEX graph_kind")
    _raw(db.path, "DROP INDEX docs_repo_kind")
    migrated = Database(db.settings)  # migration path ensures them
    names = {
        row["name"] for row in migrated.rows("SELECT name FROM sqlite_master WHERE type='index'")
    }
    assert {"graph_kind", "docs_repo_kind"} <= names
    with migrated.connect() as conn:
        conn.execute("DROP INDEX graph_kind")
        conn.execute("DROP INDEX docs_repo_kind")
    reopened = Database(db.settings)  # steady-state v3 open ensures them
    names = {
        row["name"] for row in reopened.rows("SELECT name FROM sqlite_master WHERE type='index'")
    }
    assert {"graph_kind", "docs_repo_kind"} <= names
    assert reopened.rows("PRAGMA user_version")[0]["user_version"] == 3


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_db_chmod_0600_reapplied_on_v3_open(db):
    """Guard: chmod tightening (e12 SEC-F) still applies, now at v3."""
    os.chmod(db.path, 0o644)
    reopened = Database(db.settings)
    assert reopened.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert os.stat(db.path).st_mode & 0o077 == 0


# ----------------------------------------------------------------- refusal


def test_future_version_refused_guard(db):
    """Guard: newer-than-code databases are refused (v2 code vs v3 DB class)."""
    with db.connect() as conn:
        conn.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError, match="newer"):
        Database(db.settings)


@pytest.mark.parametrize("user_version", [1, 2, 3])
def test_foreign_db_claiming_any_version_refused_untouched(sandbox, user_version):
    """Guard extended: foreign claimants refused incl. user_version=3."""
    settings = Settings(storage_dir=sandbox / "data")
    settings.initialize()
    raw = sqlite3.connect(settings.database)
    try:
        raw.execute("CREATE TABLE schema_migrations(version INTEGER, applied_at TEXT)")
        raw.execute("CREATE TABLE victim(id INTEGER)")
        raw.execute("INSERT INTO victim VALUES(1)")
        raw.execute(f"PRAGMA user_version={user_version}")
        raw.commit()
    finally:
        raw.close()
    before = settings.database.read_bytes()
    with pytest.raises(SafetyError):
        Database(settings)
    assert settings.database.read_bytes() == before


# ----------------------------------------------------------------- restore


def test_restore_v3_backup_round_trip(db, sandbox):
    _require_pack()
    _scan_files(db, sandbox, {"a.cpp": CPP_FIXTURE})
    backup = db.backup()
    assert _raw(backup, "PRAGMA user_version") == [(3,)]
    before = _counts(db.path)
    db.restore(backup, confirm=True)
    assert db.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert _counts(db.path) == before
    assert db.integrity()["ok"]


def test_restore_v2_backup_migrates_to_v3(db, sandbox):
    _require_pack()
    _scan_files(db, sandbox, {"a.cpp": CPP_FIXTURE, "c.py": PY_FIXTURE})
    backup = db.backup()
    _downgrade_to_v2(backup)
    assert _raw(backup, "PRAGMA user_version") == [(2,)]
    v2_counts = _counts(backup)
    db.restore(backup, confirm=True)
    assert db.rows("PRAGMA user_version")[0]["user_version"] == 3
    expected = dict(v2_counts, schema_migrations=v2_counts["schema_migrations"] + 1)
    assert _counts(db.path) == expected
    assert _raw(db.path, "SELECT DISTINCT start_column FROM symbols") == [(0,)]
    assert db.integrity()["ok"]


def test_restore_v1_backup_migrates_to_v3(db, sandbox):
    _require_pack()
    _scan_files(db, sandbox, {"c.py": PY_FIXTURE})
    backup = db.backup()
    _downgrade_to_v1(backup)
    assert _raw(backup, "PRAGMA user_version") == [(1,)]
    db.restore(backup, confirm=True)
    assert db.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert "start_column" in {row["name"] for row in db.rows("PRAGMA table_info(symbols)")}
    assert db.integrity()["ok"]


def test_restore_unsupported_backup_version_refused(db):
    backup = db.backup()
    _raw(backup, "PRAGMA user_version=4")
    with pytest.raises(SafetyError, match="Unsupported backup"):
        db.restore(backup, confirm=True)


# ------------------------------------------------------- column emission


def _cols(result, qualified):
    return sorted(
        (s["start_line"], s["start_column"])
        for s in result.symbols
        if s["qualified_name"] == qualified
    )


def test_python_column_emission_all_sites():
    result = parse(
        Path("m.py"),
        "FOO = 1; FOO = 2\n"
        "FOO = FOO = 3\n"
        "(FOO, FOO) = (1, 2)\n"
        "__all__ = []; __all__ = ['x']\n"
        "BAR: int = 1; BAR: int = 2\n"
        "class C:\n"
        "    LIMIT = 5; LIMIT = 6\n"
        "    def m(self): pass\n",
        "python",
    )
    assert result.errors == []
    assert _cols(result, "FOO") == [(1, 0), (1, 9), (2, 0), (2, 6), (3, 1), (3, 6)]
    assert _cols(result, "__all__") == [(4, 0), (4, 14)]
    assert _cols(result, "BAR") == [(5, 0), (5, 14)]
    assert _cols(result, "C") == [(6, 0)]
    assert _cols(result, "C.LIMIT") == [(7, 4), (7, 15)]
    assert _cols(result, "C.m") == [(8, 4)]


def test_cpp_column_emission_proto_friend_generic():
    _require_pack()
    result = parse(
        Path("a.cpp"),
        "struct S { void f(int); void f(double); };\n"
        "void g(int); void g(double);\n"
        "void h(int), h(double);\n"
        "void k(int),\n     k(double);\n"
        "struct T { friend class A; };\n"
        "struct U { void m(int) {} void m(double) {} };\n",
        "cpp",
    )
    assert result.parser == "tree-sitter", result.errors
    assert _cols(result, "S.f") == [(1, 16), (1, 29)]  # declarator columns
    assert _cols(result, "g") == [(2, 5), (2, 18)]
    # One declaration node, two declarators: declarator start distinguishes.
    assert _cols(result, "h") == [(3, 5), (3, 13)]
    # Multi-line multi-declarator: declarator line+column distinguishes.
    assert _cols(result, "k") == [(4, 5), (5, 5)]
    assert _cols(result, "A") == [(6, 11)]  # friend node column
    assert _cols(result, "U.m") == [(7, 11), (7, 26)]  # generic node column


def test_go_column_emission_generic():
    _require_pack()
    result = parse(Path("a.go"), GO_FIXTURE, "go")
    assert result.parser == "tree-sitter", result.errors
    assert _cols(result, "S.f") == [(3, 0), (3, 22)]


def test_heuristic_column_emission():
    result = Parsed()
    heuristic("\tfn a() {}\n  fn b() {}\nfn c() {}\n", "rust", result)
    assert [(s["name"], s["start_line"], s["start_column"]) for s in result.symbols] == [
        ("a", 1, 1),  # keyword char offset; tab counts as one char
        ("b", 2, 2),
        ("c", 3, 0),
    ]


def test_collapse_guards_same_node_duplicates():
    """Guard: exact-key duplicates collapse first-wins; column-distinct kept."""
    base = dict(name="f", qualified_name="S.f", kind="method", start_line=1, end_line=1)
    first = dict(base, start_column=16, signature="void f(int);")
    same_node = dict(base, start_column=16, signature="duplicate emission")
    overload = dict(base, start_column=29, signature="void f(double);")
    kept = _collapse_duplicate_symbols([first, same_node, overload])
    assert [s["signature"] for s in kept] == ["void f(int);", "void f(double);"]


# ------------------------------------------------- same-line storage/rescan


def test_same_line_overloads_stored_cpp_go_python(db, sandbox):
    _require_pack()
    _root, repository, _ = _scan_files(
        db, sandbox, {"a.cpp": CPP_FIXTURE, "b.go": GO_FIXTURE, "c.py": PY_FIXTURE}
    )
    rows = db.rows(
        "SELECT f.path,s.qualified_name,s.start_line,s.start_column,s.signature "
        "FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.repository_id=? "
        "ORDER BY f.path,s.qualified_name,s.start_line,s.start_column",
        (repository["id"],),
    )
    by_qualified = {}
    for row in rows:
        if row["path"] == "b.go":
            continue  # Go S.f asserted separately below
        by_qualified.setdefault(row["qualified_name"], []).append(
            (row["start_line"], row["start_column"])
        )
    assert by_qualified["S.f"] == [(1, 16), (1, 29)]
    assert by_qualified["g"] == [(2, 5), (2, 18)]
    assert by_qualified["h"] == [(3, 5), (3, 13)]
    assert by_qualified["T.m"] == [(5, 7), (6, 7)]  # declarator column  # distinct-line unchanged
    assert by_qualified["FOO"] == [(1, 0), (1, 9)]
    assert by_qualified["BAR"] == [(2, 0), (2, 14)]
    go_rows = [row for row in rows if row["path"] == "b.go" and row["qualified_name"] == "S.f"]
    assert [(row["start_line"], row["start_column"]) for row in go_rows] == [(3, 0), (3, 22)]
    # symbol_locations.column_number populated from the same value.
    locations = db.rows(
        "SELECT s.qualified_name,s.start_column,l.column_number,l.line,s.start_line "
        "FROM symbols s JOIN symbol_locations l ON l.symbol_id=s.id"
    )
    assert locations
    assert all(row["column_number"] == row["start_column"] for row in locations)
    assert all(row["line"] == row["start_line"] for row in locations)
    assert any(row["column_number"] > 0 for row in locations)


def test_rescan_after_migration_recovers_lost_overloads(db, sandbox):
    """Populated v2 DB -> migrate -> current-revision rescan stores both overloads."""
    root, repository = _populated_v2(db, sandbox)
    v2_qualified = [
        row[0] for row in _raw(db.path, "SELECT qualified_name FROM symbols ORDER BY id")
    ]
    # v2 storage lost the second same-line overload of each pair.
    assert v2_qualified.count("S.f") == 2  # a.cpp S.f once + b.go S.f once
    assert v2_qualified.count("FOO") == 1

    migrated = Database(db.settings)
    assert migrated.rows("PRAGMA user_version")[0]["user_version"] == 3
    result = Indexer(migrated).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    assert result["changed"] >= 3, "revision bump must force reparse"

    rows = migrated.rows(
        "SELECT f.path,s.qualified_name,s.start_line,s.start_column FROM symbols s "
        "JOIN files f ON f.id=s.file_id ORDER BY f.path,s.qualified_name,s.start_column"
    )
    cpp_sf = [
        (r["start_line"], r["start_column"])
        for r in rows
        if r["path"] == "a.cpp" and r["qualified_name"] == "S.f"
    ]
    assert cpp_sf == [(1, 16), (1, 29)]
    assert [(r["start_line"], r["start_column"]) for r in rows if r["qualified_name"] == "FOO"] == [
        (1, 0),
        (1, 9),
    ]
    # Symbol-loss diff: nothing stored under v2 is lost after rescan.
    after_qualified = [row["qualified_name"] for row in rows]
    for qualified in set(v2_qualified):
        assert after_qualified.count(qualified) >= v2_qualified.count(qualified)
    assert root.exists()


# ------------------------------------------------------------- D1-A grouped


def test_grouped_locations_carry_start_column(db, sandbox):
    _require_pack()
    _scan_files(db, sandbox, {"a.cpp": CPP_FIXTURE})
    entries = Retrieval(db).symbols("S.f", grouped=True)
    entry = next(item for item in entries if item["qualified_name"] == "S.f")
    assert entry["locations_total"] == 2
    assert [(loc["start_line"], loc["start_column"]) for loc in entry["locations"]] == [
        (1, 16),
        (1, 29),
    ]
    flat = Retrieval(db).symbols("S.f")
    assert sorted(row["start_column"] for row in flat if row["qualified_name"] == "S.f") == [16, 29]


# ------------------------------------------- return loop 1 (t10/t11/t12)
#
# SEC-009-1/QA-009-1/R1: FK/integrity gates must run pre-commit inside
# the rebuild transaction. SEC-009-2: unknown symbols columns/indexes/
# triggers refuse in phase 1 instead of being silently dropped.
# SEC-009-3: v3 claimants validate the 4-part unique key and
# start_column NOT NULL/type. R2: span tie-break, v3-claimant refusal,
# child-row identity, fresh-vs-migrated shape equivalence. A2:
# symbol() requires start_column. A5: restore names its safety backup
# and validates backup shape before overwriting.


def test_fk_orphan_v2_rolls_back_to_intact_v2_and_retry_after_repair(db, sandbox):
    """SEC-009-1: gate failure must not commit v3 (fail-open on reopen)."""
    _seeded_v2(db, sandbox)
    _raw(
        db.path,
        "INSERT INTO symbol_locations(symbol_id,line,end_line,column_number) VALUES(999999,1,1,0)",
    )
    before_counts = _counts(db.path)
    with pytest.raises((SafetyError, RuntimeError)) as excinfo:
        Database(db.settings)
    backups = _backups(db)
    assert backups, "pre-migration backup must exist"
    assert any(backup.name in str(excinfo.value) for backup in backups), excinfo.value
    # Rolled back: still v2, v2 shape, every row (orphan included) intact.
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]
    assert "start_column" not in {row[1] for row in _raw(db.path, "PRAGMA table_info(symbols)")}
    assert _counts(db.path) == before_counts
    assert _raw(backups[-1], "PRAGMA user_version") == [(2,)]
    # A plain reopen must fail the same way, not silently accept v3.
    with pytest.raises((SafetyError, RuntimeError)):
        Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]
    # Repair the orphan: the same database now migrates cleanly.
    _raw(db.path, "DELETE FROM symbol_locations WHERE symbol_id=999999")
    migrated = Database(db.settings)
    assert migrated.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert migrated.integrity()["ok"]


def test_extra_symbols_column_refused_byte_identical(db, sandbox):
    """SEC-009-2: populated unknown column must not be silently dropped."""
    _seeded_v2(db, sandbox)
    _raw(db.path, "ALTER TABLE symbols ADD COLUMN secret_note TEXT")
    _raw(db.path, "UPDATE symbols SET secret_note='keep-me'")
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError, match="secret_note"):
        Database(db.settings)
    assert db.path.read_bytes() == before, "phase-1 refusal must be byte-identical"
    assert _backups(db) == [], "refusal happens before any backup"
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]
    assert _raw(db.path, "SELECT DISTINCT secret_note FROM symbols") == [("keep-me",)]
    # Removing the unknown column lets the same database migrate.
    _raw(db.path, "ALTER TABLE symbols DROP COLUMN secret_note")
    Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]


@pytest.mark.parametrize(
    "setup_sql",
    [
        "CREATE INDEX symbols_extra ON symbols(kind)",
        "CREATE UNIQUE INDEX symbols_extra_unique ON symbols(name)",
        "CREATE TRIGGER symbols_extra_trigger AFTER INSERT ON symbols BEGIN SELECT 1; END",
        "DROP INDEX symbols_name; CREATE UNIQUE INDEX symbols_name ON symbols(name)",
    ],
    ids=["extra-index", "extra-unique-index", "extra-trigger", "unique-symbols-name"],
)
def test_unknown_symbols_index_or_trigger_refused_byte_identical(db, sandbox, setup_sql):
    """SEC-009-2: unknown indexes/triggers on symbols refuse in phase 1."""
    _seeded_v2(db, sandbox)
    raw = sqlite3.connect(db.path)
    try:
        raw.executescript(setup_sql)
        raw.commit()
    finally:
        raw.close()
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError):
        Database(db.settings)
    assert db.path.read_bytes() == before
    assert _backups(db) == []
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]


def test_v3_claimant_missing_start_column_refused_byte_identical(db, sandbox):
    """R2/SEC-009-3: v3 claim with the v2 shape fails closed, untouched."""
    _seeded_v2(db, sandbox)
    _raw(db.path, "PRAGMA user_version=3")
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError, match="start_column"):
        Database(db.settings)
    assert db.path.read_bytes() == before
    assert _backups(db) == []


@pytest.mark.parametrize(
    "start_column_decl,unique_clause,symbols_name_unique",
    [
        # Old 3-part UNIQUE: the exact defect v3 exists to fix.
        ("INTEGER NOT NULL DEFAULT 0", "file_id,qualified_name,start_line", False),
        # Nullable TEXT start_column (NULLs stored, key unenforced).
        ("TEXT", "file_id,qualified_name,start_line,start_column", False),
        # Right type, still nullable.
        ("INTEGER DEFAULT 0", "file_id,qualified_name,start_line,start_column", False),
        # Canonical key but symbols_name wrongly UNIQUE (duplicate
        # names rejected at scan time).
        ("INTEGER NOT NULL DEFAULT 0", "file_id,qualified_name,start_line,start_column", True),
        # Wrong unique key (missing line/column parts).
        ("INTEGER NOT NULL DEFAULT 0", "file_id,qualified_name", False),
    ],
    ids=["old-3-part-unique", "nullable-text", "nullable-integer", "unique-name", "wrong-key"],
)
def test_v3_claimant_bad_shape_refused_byte_identical(
    db, sandbox, start_column_decl, unique_clause, symbols_name_unique
):
    """SEC-009-3: unique-key definition + start_column shape validated."""
    _seeded_v2(db, sandbox)
    _reshape_symbols(
        db.path,
        start_column_decl,
        unique_clause,
        symbols_name_unique=symbols_name_unique,
    )
    _raw(db.path, "PRAGMA user_version=3")
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError):
        Database(db.settings)
    assert db.path.read_bytes() == before, "claimant refusal must be byte-identical"
    assert _backups(db) == []
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]


def test_span_lookup_tie_breaks_by_start_column(db, sandbox):
    """R2: same-span symbols resolve to the first declaration column,
    even when the later-column row was inserted first (smaller id)."""
    _scan_files(db, sandbox, {"a.py": "FOO = 1; BAR = 2\n"})
    file_row = db.rows(
        "SELECT f.id AS file_id, f.path, f.content_hash, f.parse_status, "
        "r.id AS repository_id, r.name AS repository, r.root "
        "FROM files f JOIN repositories r ON r.id=f.repository_id"
    )[0]
    with db.connect() as conn:
        conn.execute("DELETE FROM symbols WHERE file_id=?", (file_row["file_id"],))
        insert = (
            "INSERT INTO symbols(file_id,name,qualified_name,kind,start_line,end_line,"
            "start_column,confidence) VALUES(?,?,?,'constant',1,1,?,1.0)"
        )
        conn.execute(insert, (file_row["file_id"], "BAR", "BAR", 9))  # smaller id
        conn.execute(insert, (file_row["file_id"], "FOO", "FOO", 0))
    row = dict(
        file_row,
        start_line=1,
        end_line=1,
        confidence=1.0,
    )
    hit = Retrieval(db)._hit(row, 1.0, False, {})
    assert hit is not None
    assert hit.symbol == "FOO"


def test_migration_preserves_child_row_identity(db, sandbox):
    """R2: child rows (locations/interfaces/tests) survive verbatim."""
    _seeded_v2(db, sandbox)
    children = ("symbol_locations", "interfaces", "tests")
    before = {table: _raw(db.path, f"SELECT * FROM {table} ORDER BY id") for table in children}
    before_symbols = _raw(
        db.path,
        "SELECT id,file_id,name,qualified_name,kind,signature,documentation,"
        "start_line,end_line,confidence FROM symbols ORDER BY id",
    )
    assert all(before[table] for table in children)
    Database(db.settings)
    for table in children:
        assert _raw(db.path, f"SELECT * FROM {table} ORDER BY id") == before[table], table
    assert (
        _raw(
            db.path,
            "SELECT id,file_id,name,qualified_name,kind,signature,documentation,"
            "start_line,end_line,confidence FROM symbols ORDER BY id",
        )
        == before_symbols
    )
    assert _raw(db.path, "SELECT DISTINCT start_column FROM symbols") == [(0,)]


def _symbols_shape(path):
    columns = [
        (row[1], row[2].upper(), row[3], row[4], row[5])
        for row in _raw(path, "PRAGMA table_xinfo(symbols)")
    ]
    indexes = []
    for _seq, name, unique, origin, partial in _raw(path, "PRAGMA index_list(symbols)"):
        # A4 (return loop 2): index_xinfo, not index_info, so DESC and
        # collation (and expression columns, cid=-2) are compared too.
        cols = tuple(
            (row[2], row[1], row[3], row[4])
            for row in _raw(path, f"PRAGMA index_xinfo({name})")
            if row[5]
        )
        indexes.append((name, unique, origin, partial, cols))
    return columns, sorted(indexes)


def test_fresh_vs_migrated_symbols_shape_equivalence(db, sandbox):
    """R2/A1: _SYMBOLS_V3_DDL rebuild must match schema.sql fresh shape."""
    fresh_shape = _symbols_shape(db.path)
    _seeded_v2(db, sandbox)
    Database(db.settings)
    assert _symbols_shape(db.path) == fresh_shape


def test_symbol_requires_start_column_kwarg():
    """A2: a future emission site cannot silently default to column 0."""
    from jxpi.parsers import symbol

    with pytest.raises(TypeError):
        symbol("f", "S.f", "method", 1, 1)
    assert symbol("f", "S.f", "method", 1, 1, start_column=7)["start_column"] == 7


def test_restore_foreign_shaped_backup_refused_before_overwrite(db, sandbox):
    """A5/security low: shape validation precedes replacing the DB."""
    _seeded_v2(db, sandbox)
    Database(db.settings)  # current DB: genuine v3 with seeded symbols
    backup = db.backup()
    raw = sqlite3.connect(backup)
    try:
        raw.execute("PRAGMA foreign_keys=OFF")
        for table in ("symbols", "files", "knowledge_documents", "knowledge_chunks"):
            raw.execute(f"DROP TABLE {table}")
        raw.execute("PRAGMA user_version=2")
        raw.commit()
    finally:
        raw.close()
    before_counts = _counts(db.path)
    backups_before = _backups(db)
    with pytest.raises(SafetyError):
        db.restore(backup, confirm=True)
    assert _counts(db.path) == before_counts, "current database must be untouched"
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]
    assert _backups(db) == backups_before, "no safety backup needed pre-validation"


def test_restore_migration_failure_names_safety_backup(db, sandbox):
    """A5: restore-then-migrate failure names the pre-restore safety
    backup, and that backup restores the pre-restore v3 database.

    Return loop 2 A2 moved the FK-orphan case to a pre-overwrite
    refusal (below), so the migrate-failure pin uses a blocker table
    that passes every pre-overwrite check and fails the rebuild."""
    _seeded_v2(db, sandbox)
    Database(db.settings)
    backup = db.backup()
    _downgrade_to_v2(backup)
    _raw(backup, "CREATE TABLE symbols_new(blocker INTEGER)")
    backups_before = set(_backups(db))
    with pytest.raises((SafetyError, RuntimeError)) as excinfo:
        db.restore(backup, confirm=True)
    new_backups = [path for path in _backups(db) if path not in backups_before]
    assert new_backups
    assert any(path.name in str(excinfo.value) for path in new_backups), excinfo.value
    # The restored (blocked) database is left intact at v2, not half-v3.
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]
    safety = next(path for path in new_backups if _raw(path, "PRAGMA user_version") == [(3,)])
    db.restore(safety, confirm=True)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]
    assert db.integrity()["ok"]


def test_v2_with_start_column_values_preserved_guard(db, sandbox):
    """Guard: a v2 database already carrying start_column values keeps
    them through the rebuild (security t11 passing path)."""
    seeded = _seeded_v2(db, sandbox)
    _raw(db.path, "ALTER TABLE symbols ADD COLUMN start_column INTEGER NOT NULL DEFAULT 0")
    _raw(db.path, "UPDATE symbols SET start_column=3 WHERE id=?", (seeded["symbol_ids"][0],))
    _raw(db.path, "UPDATE symbols SET start_column=9 WHERE id=?", (seeded["symbol_ids"][1],))
    Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]
    assert _raw(db.path, "SELECT start_column FROM symbols ORDER BY id") == [(3,), (9,)]


def test_generated_symbols_column_refused_byte_identical(db, sandbox):
    """SEC-009-2: generated columns (invisible to table_info) refuse too."""
    _seeded_v2(db, sandbox)
    _raw(
        db.path,
        "ALTER TABLE symbols ADD COLUMN gen_name TEXT GENERATED ALWAYS AS (name) VIRTUAL",
    )
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError, match="gen_name"):
        Database(db.settings)
    assert db.path.read_bytes() == before
    assert _backups(db) == []


# ------------------------------------------- return loop 2 (t12 re-review)
#
# R1: phase-1 validation / symbol_columns capture happens before the
# backup snapshot, so a mutation landing in the backup window must be
# caught by in-transaction revalidation (current==3 proceed, current>3
# newer-version refusal, shape re-checked, columns recomputed).
# R2: shape asymmetry -- rebuild path requires INTEGER NOT NULL
# start_column when present; v3 branch refuses missing known columns
# (extra columns still allowed). A2: restore foreign_key_check runs
# before the overwrite. A4: _symbols_shape compares DESC/collation.


def _execscript(path, script):
    raw = sqlite3.connect(path)
    try:
        raw.executescript(script)
        raw.commit()
    finally:
        raw.close()


def _mutate_after_backup(monkeypatch, path, script):
    """Deterministic backup-window race: snapshot first, then mutate."""
    original = Database.backup

    def backup_then_mutate(self):
        backup_path = original(self)
        _execscript(path, script)
        return backup_path

    monkeypatch.setattr(Database, "backup", backup_then_mutate)


def test_backup_window_version_bump_to_future_refused(db, sandbox, monkeypatch):
    """R1(a): user_version 2->4 during backup must not open as v3."""
    _seeded_v2(db, sandbox)
    before_counts = _counts(db.path)
    with monkeypatch.context() as context:
        _mutate_after_backup(context, db.path, "PRAGMA user_version=4;")
        with pytest.raises(RuntimeError, match="newer") as excinfo:
            Database(db.settings)
    backups = _backups(db)
    assert len(backups) == 1
    assert backups[0].name in str(excinfo.value), excinfo.value
    assert _raw(backups[0], "PRAGMA user_version") == [(2,)]
    # Rolled back intact: still the mutated v4 database, rows preserved.
    assert _raw(db.path, "PRAGMA user_version") == [(4,)]
    assert _counts(db.path) == before_counts
    assert "start_column" not in {row[1] for row in _raw(db.path, "PRAGMA table_info(symbols)")}
    # Back at v2, the same database migrates cleanly.
    _raw(db.path, "PRAGMA user_version=2")
    Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]


def test_backup_window_extra_column_refused_intact_v2(db, sandbox, monkeypatch):
    """R1(b): populated column added during backup must not be dropped."""
    _seeded_v2(db, sandbox)
    with monkeypatch.context() as context:
        _mutate_after_backup(
            context,
            db.path,
            "ALTER TABLE symbols ADD COLUMN secret_note TEXT;"
            "UPDATE symbols SET secret_note='keep-me';",
        )
        with pytest.raises(SafetyError, match="secret_note") as excinfo:
            Database(db.settings)
    backups = _backups(db)
    assert len(backups) == 1
    assert backups[0].name in str(excinfo.value), excinfo.value
    assert _raw(backups[0], "PRAGMA user_version") == [(2,)]
    # In-transaction refusal rolls back to the intact (mutated) v2.
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]
    assert _raw(db.path, "SELECT DISTINCT secret_note FROM symbols") == [("keep-me",)]
    assert "start_column" not in {row[1] for row in _raw(db.path, "PRAGMA table_info(symbols)")}
    # Removing the unknown column lets the same database migrate.
    _raw(db.path, "ALTER TABLE symbols DROP COLUMN secret_note")
    Database(db.settings)
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]


def test_backup_window_start_column_values_preserved(db, sandbox, monkeypatch):
    """R1(c): start_column+values added during backup must survive the
    rebuild (stale phase-1 symbol_columns backfilled 0 before)."""
    _seeded_v2(db, sandbox)
    with monkeypatch.context() as context:
        _mutate_after_backup(
            context,
            db.path,
            "ALTER TABLE symbols ADD COLUMN start_column INTEGER NOT NULL DEFAULT 0;"
            "UPDATE symbols SET start_column=42 WHERE name='alpha';"
            "UPDATE symbols SET start_column=7 WHERE name='beta';",
        )
        migrated = Database(db.settings)
    assert migrated.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert _raw(db.path, "SELECT start_column FROM symbols ORDER BY id") == [(42,), (7,)]
    backups = _backups(db)
    assert len(backups) == 1
    assert _raw(backups[0], "PRAGMA user_version") == [(2,)]
    assert migrated.integrity()["ok"]


@pytest.mark.parametrize(
    "decl,value",
    [("TEXT", "'abc'"), ("INTEGER DEFAULT 0", "NULL")],
    ids=["text-abc", "nullable-integer"],
)
def test_v2_bad_start_column_decl_refused_byte_identical(db, sandbox, decl, value):
    """R2(a): rebuild path requires INTEGER NOT NULL start_column, so
    text/NULL values are never carried into the v3 INTEGER column."""
    _seeded_v2(db, sandbox)
    _execscript(
        db.path,
        f"ALTER TABLE symbols ADD COLUMN start_column {decl};"
        f"UPDATE symbols SET start_column={value};",
    )
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError, match="start_column"):
        Database(db.settings)
    assert db.path.read_bytes() == before, "phase-1 refusal must be byte-identical"
    assert _backups(db) == [], "refusal happens before any backup"
    assert _raw(db.path, "PRAGMA user_version") == [(2,)]


def test_v3_claimant_missing_known_column_refused_byte_identical(db, sandbox):
    """R2(b): v3 claimant missing signature fails closed, untouched,
    instead of opening and failing later at scan time."""
    _seeded_v2(db, sandbox)
    _execscript(
        db.path,
        "PRAGMA foreign_keys=OFF;"
        "CREATE TABLE symbols_claimant("
        " id INTEGER PRIMARY KEY,file_id INTEGER NOT NULL REFERENCES files ON DELETE CASCADE,"
        " name TEXT NOT NULL,qualified_name TEXT NOT NULL,kind TEXT NOT NULL,"
        " documentation TEXT NOT NULL DEFAULT '',"
        " start_line INTEGER NOT NULL,end_line INTEGER NOT NULL,"
        " start_column INTEGER NOT NULL DEFAULT 0,"
        " confidence REAL NOT NULL,"
        " UNIQUE(file_id,qualified_name,start_line,start_column));"
        "INSERT INTO symbols_claimant(id,file_id,name,qualified_name,kind,documentation,"
        "start_line,end_line,start_column,confidence) "
        "SELECT id,file_id,name,qualified_name,kind,documentation,"
        "start_line,end_line,0,confidence FROM symbols;"
        "DROP TABLE symbols;"
        "ALTER TABLE symbols_claimant RENAME TO symbols;"
        "CREATE INDEX symbols_name ON symbols(name);"
        "PRAGMA user_version=3;",
    )
    before = _checkpointed_bytes(db.path)
    with pytest.raises(SafetyError, match="signature"):
        Database(db.settings)
    assert db.path.read_bytes() == before, "claimant refusal must be byte-identical"
    assert _backups(db) == []
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]


def test_v3_extra_column_allowed_guard(db, sandbox):
    """R2 guard: extra columns on a genuine v3 database stay allowed
    (only missing known columns refuse) and their data is preserved."""
    _seeded_v2(db, sandbox)
    Database(db.settings)
    _execscript(
        db.path,
        "ALTER TABLE symbols ADD COLUMN extra_note TEXT;UPDATE symbols SET extra_note='keep-me';",
    )
    reopened = Database(db.settings)
    assert reopened.rows("PRAGMA user_version")[0]["user_version"] == 3
    assert _raw(db.path, "SELECT DISTINCT extra_note FROM symbols") == [("keep-me",)]


def test_restore_fk_orphan_backup_refused_before_overwrite(db, sandbox):
    """A2: foreign_key_check on the backup runs pre-overwrite, so an
    orphan backup never replaces the current database."""
    _seeded_v2(db, sandbox)
    Database(db.settings)  # current DB: genuine v3 with seeded symbols
    backup = db.backup()
    _downgrade_to_v2(backup)
    _raw(
        backup,
        "INSERT INTO symbol_locations(symbol_id,line,end_line,column_number) VALUES(999999,1,1,0)",
    )
    before_counts = _counts(db.path)
    backups_before = _backups(db)
    with pytest.raises(SafetyError, match="(?i)foreign"):
        db.restore(backup, confirm=True)
    assert _counts(db.path) == before_counts, "current database must be untouched"
    assert _raw(db.path, "PRAGMA user_version") == [(3,)]
    assert _backups(db) == backups_before, "no safety backup needed pre-validation"
    assert db.integrity()["ok"]
