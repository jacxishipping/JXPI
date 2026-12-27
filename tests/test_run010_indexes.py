"""run-010 e09 index amendment: additive kind indexes, delivered idempotently.

MINJESCU authorized 23 Dec 2026: ``CREATE INDEX IF NOT EXISTS`` in
``Database.migrate()`` plus ``schema.sql``, for
``architecture_relationships(repository_id, kind, file_id)``
(``graph_kind``) and ``knowledge_documents(repository_id, kind)``
(``docs_repo_kind``). Additive only: no schema version bump, no data
rewrite, no ``schema_migrations`` row. The stray-IMPLEMENTS check and
the arch-docs sweep delete keep running unconditionally; these tests
pin that their semantics are unchanged and that both statements now
plan as index lookups instead of scans.
"""

import sqlite3
import threading

import pytest

from jxpi.config import Settings
from jxpi.db import SCHEMA_VERSION, Database
from jxpi.indexer import Indexer
from jxpi.security import SafetyError

INDEX_COLUMNS = {
    "graph_kind": ("architecture_relationships", ["repository_id", "kind", "file_id"]),
    "docs_repo_kind": ("knowledge_documents", ["repository_id", "kind"]),
}


def _index_rows(db):
    return {
        row["name"]: row
        for row in db.rows(
            "SELECT name, tbl_name, sql, rootpage FROM sqlite_master "
            "WHERE type='index' AND name IN ('graph_kind', 'docs_repo_kind')"
        )
    }


def _drop_indexes(db):
    with db.connect() as conn:
        conn.execute("DROP INDEX IF EXISTS graph_kind")
        conn.execute("DROP INDEX IF EXISTS docs_repo_kind")
    assert _index_rows(db) == {}


def _seed_repo_files(db):
    """Two repositories with two files each; returns (repo1, repo2, file_ids)."""
    with db.connect() as conn:
        repo1 = conn.execute(
            "INSERT INTO repositories(name, root) VALUES('one', '/tmp/jxpi-e09-one')"
        ).lastrowid
        repo2 = conn.execute(
            "INSERT INTO repositories(name, root) VALUES('two', '/tmp/jxpi-e09-two')"
        ).lastrowid
        file_ids = {}
        for repo, label in ((repo1, "one"), (repo2, "two")):
            for name in ("a.py", "b.py"):
                file_ids[(label, name)] = conn.execute(
                    "INSERT INTO files(repository_id, path, language, size, mtime_ns, "
                    "content_hash, parser, parser_version, parse_status, confidence, "
                    "indexed_at) VALUES(?, ?, 'python', 1, 1, 'h', 'p', '1', 'parsed', "
                    "1.0, '2026-12-23T00:00:00Z')",
                    (repo, name),
                ).lastrowid
    return repo1, repo2, file_ids


def _add_relationship(db, repo, file_id, kind):
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO architecture_relationships(repository_id, file_id, source, "
            "target, kind, line, confidence) VALUES(?, ?, 'src', 'dst', ?, 1, 1.0)",
            (repo, file_id, kind),
        )


def test_fresh_database_has_both_indexes_with_exact_columns(db):
    rows = _index_rows(db)
    assert set(rows) == set(INDEX_COLUMNS)
    for name, (table, columns) in INDEX_COLUMNS.items():
        assert rows[name]["tbl_name"] == table
        info = db.rows(f"PRAGMA index_info({name})")
        assert [row["name"] for row in info] == columns


def test_existing_v2_database_without_indexes_gains_both_on_open(db):
    _drop_indexes(db)
    reopened = Database(db.settings)
    assert set(_index_rows(reopened)) == set(INDEX_COLUMNS)


def test_second_open_is_a_noop(db):
    _drop_indexes(db)
    first = Database(db.settings)
    before = {name: (row["sql"], row["rootpage"]) for name, row in _index_rows(first).items()}
    assert set(before) == set(INDEX_COLUMNS)
    second = Database(db.settings)
    after = {name: (row["sql"], row["rootpage"]) for name, row in _index_rows(second).items()}
    # Identical definition and rootpage: the indexes were not rebuilt.
    assert after == before


def test_index_ensure_does_not_bump_version_or_touch_migrations(db):
    _drop_indexes(db)
    migrations_before = db.rows(
        "SELECT version, applied_at FROM schema_migrations ORDER BY version"
    )
    reopened = Database(db.settings)
    assert (
        reopened.rows("PRAGMA user_version")[0]["user_version"] == SCHEMA_VERSION == 3
    )  # schema v3 (run-009)
    assert (
        reopened.rows("SELECT version, applied_at FROM schema_migrations ORDER BY version")
        == migrations_before
    )


def test_v1_upgrade_gains_both_indexes(db):
    _drop_indexes(db)
    with db.connect() as conn:
        conn.execute("DROP INDEX files_seen_job")
        conn.execute("ALTER TABLE files DROP COLUMN seen_job")
        conn.execute("DELETE FROM schema_migrations WHERE version=2")
        conn.execute("PRAGMA user_version=1")
    upgraded = Database(db.settings)
    assert upgraded.rows("PRAGMA user_version")[0]["user_version"] == 3  # v1 chains to v3 (run-009)
    assert set(_index_rows(upgraded)) == set(INDEX_COLUMNS)


def test_restore_of_legacy_backup_gains_both_indexes(db):
    backup = db.backup()
    # Simulate a backup taken before the amendment existed.
    raw = sqlite3.connect(backup)
    try:
        raw.execute("DROP INDEX IF EXISTS graph_kind")
        raw.execute("DROP INDEX IF EXISTS docs_repo_kind")
        raw.commit()
    finally:
        raw.close()
    _drop_indexes(db)
    db.restore(backup, confirm=True)
    assert set(_index_rows(db)) == set(INDEX_COLUMNS)


@pytest.mark.parametrize(
    "setup,expected",
    [
        ("none", False),
        ("affected_only", False),
        ("unaffected", True),
        ("other_repo", False),
        ("other_kind_unaffected", False),
        ("null_file", True),
    ],
)
def test_stray_implements_exactness_with_indexes(db, setup, expected):
    repo1, repo2, file_ids = _seed_repo_files(db)
    affected = {file_ids[("one", "a.py")]}
    if setup == "affected_only":
        _add_relationship(db, repo1, file_ids[("one", "a.py")], "IMPLEMENTS")
    elif setup == "unaffected":
        _add_relationship(db, repo1, file_ids[("one", "b.py")], "IMPLEMENTS")
    elif setup == "other_repo":
        _add_relationship(db, repo2, file_ids[("two", "b.py")], "IMPLEMENTS")
    elif setup == "other_kind_unaffected":
        _add_relationship(db, repo1, file_ids[("one", "b.py")], "CALLS")
    elif setup == "null_file":
        _add_relationship(db, repo1, None, "IMPLEMENTS")
    with db.connect() as conn:
        assert Indexer._has_stray_implements(conn, repo1, affected) is expected


def test_arch_docs_delete_semantics_unchanged(db):
    repo1, repo2, _ = _seed_repo_files(db)
    with db.connect() as conn:
        for repo, kind in (
            (repo1, "architecture"),
            (repo1, "summary"),
            (repo2, "architecture"),
        ):
            conn.execute(
                "INSERT INTO knowledge_documents(repository_id, file_id, kind, title, "
                "body, created_at) VALUES(?, NULL, ?, 't', 'b', '2026-12-23T00:00:00Z')",
                (repo, kind),
            )
        # The exact statement indexer.py runs in the arch-docs sweep.
        conn.execute(
            "DELETE FROM knowledge_documents WHERE repository_id=? AND kind='architecture'",
            (repo1,),
        )
    remaining = {
        (row["repository_id"], row["kind"])
        for row in db.rows("SELECT repository_id, kind FROM knowledge_documents")
    }
    assert remaining == {(repo1, "summary"), (repo2, "architecture")}


def _plan_details(db, sql, args):
    return [row["detail"] for row in db.rows(f"EXPLAIN QUERY PLAN {sql}", args)]


def test_stray_check_plans_as_graph_kind_lookup(db):
    repo1, _, _ = _seed_repo_files(db)
    details = _plan_details(
        db,
        "SELECT file_id FROM architecture_relationships "
        "WHERE repository_id=? AND kind='IMPLEMENTS'",
        (repo1,),
    )
    assert any("graph_kind" in detail for detail in details), details
    assert not any(detail.startswith("SCAN architecture_relationships") for detail in details)


def test_arch_docs_delete_plans_as_docs_repo_kind_lookup(db):
    repo1, _, _ = _seed_repo_files(db)
    details = _plan_details(
        db,
        "DELETE FROM knowledge_documents WHERE repository_id=? AND kind='architecture'",
        (repo1,),
    )
    assert any("docs_repo_kind" in detail for detail in details), details
    assert not any(detail.startswith("SCAN knowledge_documents") for detail in details)


def test_newer_version_database_refused_without_creating_indexes(db):
    _drop_indexes(db)
    with db.connect() as conn:
        conn.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError):
        Database(db.settings)
    raw = sqlite3.connect(db.path)
    try:
        names = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name IN ('graph_kind', 'docs_repo_kind')"
            )
        }
    finally:
        raw.close()
    assert names == set()


@pytest.mark.parametrize("user_version", [0, 2])
def test_unrecognized_database_refused_without_creating_indexes(sandbox, user_version):
    settings = Settings(storage_dir=sandbox / "data")
    settings.initialize()
    # A foreign database that happens to carry look-alike tables but no
    # schema_migrations: it must be refused and left untouched.
    raw = sqlite3.connect(settings.database)
    try:
        raw.execute(
            "CREATE TABLE architecture_relationships"
            "(repository_id INTEGER, kind TEXT, file_id INTEGER)"
        )
        raw.execute("CREATE TABLE knowledge_documents(repository_id INTEGER, kind TEXT)")
        raw.execute(f"PRAGMA user_version={user_version}")
        raw.commit()
    finally:
        raw.close()
    with pytest.raises(SafetyError):
        Database(settings)
    raw = sqlite3.connect(settings.database)
    try:
        names = {
            row[0]
            for row in raw.execute(
                "SELECT name FROM sqlite_master WHERE type='index' "
                "AND name IN ('graph_kind', 'docs_repo_kind')"
            )
        }
    finally:
        raw.close()
    assert names == set()


def test_concurrent_opens_of_legacy_database_both_succeed(db):
    repo1, _, file_ids = _seed_repo_files(db)
    # Enough rows that the one-time build is real work, so the two
    # opens genuinely overlap on a legacy (index-less) database.
    with db.connect() as conn:
        conn.executemany(
            "INSERT INTO architecture_relationships(repository_id, file_id, source, "
            "target, kind, line, confidence) VALUES(?, ?, ?, 'dst', 'CALLS', 1, 1.0)",
            [(repo1, file_ids[("one", "a.py")], f"src{i}") for i in range(20000)],
        )
    _drop_indexes(db)
    barrier = threading.Barrier(2)
    errors = []

    def open_database():
        try:
            barrier.wait(timeout=10)
            Database(db.settings)
        except BaseException as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=open_database) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not any(thread.is_alive() for thread in threads)
    assert errors == []
    assert set(_index_rows(db)) == set(INDEX_COLUMNS)
