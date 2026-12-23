import shutil
import sqlite3
import subprocess
import threading
import time
from pathlib import Path

import pytest

from jxpi.indexer import Indexer
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval
from jxpi.security import SafetyError, read_source
from jxpi.watcher import watch


def run_git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], capture_output=True, check=True, stdin=subprocess.DEVNULL
    )


def test_git_branch_and_uncommitted_freshness(db, sandbox):
    if not shutil.which("git"):
        pytest.skip("Git unavailable")
    root = sandbox / "gitproject"
    root.mkdir()
    run_git(root, "init")
    (root / "main.py").write_text("def first():\n    return 1\n")
    repo = Registry(db).register(root)
    Indexer(db).scan(repo["id"])
    assert Retrieval(db).freshness(repo["id"])["fresh"]
    run_git(root, "symbolic-ref", "HEAD", "refs/heads/fixture-feature")
    assert not Retrieval(db).freshness(repo["id"])["fresh"]
    (root / "main.py").write_text("def second():\n    return 2\n")
    Indexer(db).scan(repo["id"])
    assert Registry(db).get(repo["id"])["branch"] == "fixture-feature"
    assert Retrieval(db).symbols("second")


def test_watcher_polling_reconciles_created_changed_deleted(db, project):
    db.settings.reconciliation_seconds = 1
    db.settings.debounce_seconds = 0.1
    stopped = threading.Event()
    results = []
    thread = threading.Thread(
        target=lambda: results.append(watch(db, stop=stopped, poll_only=True))
    )
    thread.start()

    def eventually(predicate, timeout=8):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if predicate():
                return
            time.sleep(0.1)
        raise AssertionError("Reconciliation did not converge")

    root = Path(project["root"])
    try:
        eventually(lambda: bool(db.rows("SELECT * FROM files WHERE path='app.py'")))
        (root / "new.py").write_text("def worker():\n    return True\n")
        eventually(lambda: bool(db.rows("SELECT * FROM symbols WHERE name='worker'")))
        (root / "new.py").rename(root / "renamed.py")
        eventually(
            lambda: (
                bool(db.rows("SELECT * FROM files WHERE path='renamed.py'"))
                and not db.rows("SELECT * FROM files WHERE path='new.py'")
            )
        )
        (root / "renamed.py").unlink()
        eventually(lambda: not db.rows("SELECT * FROM files WHERE path='renamed.py'"))
    finally:
        stopped.set()
        thread.join(timeout=10)
    assert not thread.is_alive()
    assert results[0]["scans"] >= 3


def test_sql_usage_import_edges_and_atomic_failure(db, project, monkeypatch):
    root = Path(project["root"])
    (root / "queries.py").write_text(
        'def query(db):\n    db.execute("SELECT * FROM users")\n    db.execute("UPDATE users SET name = ?", ("demo",))\n'
    )
    (root / "use.py").write_text("from queries import query\ndef invoke(db):\n    query(db)\n")
    indexer = Indexer(db)
    indexer.scan(project["id"])
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE source='queries.py::query' AND target='table:users' AND kind='READS_FROM'"
    )
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE source='queries.py::query' AND target='table:users' AND kind='WRITES_TO'"
    )
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE source='use.py' AND target='queries.py' AND kind='IMPORTS'"
    )
    old = db.rows("SELECT content_hash FROM files WHERE path='queries.py'")[0]["content_hash"]
    (root / "queries.py").write_text("def replacement():\n    return 5\n")
    original = indexer._store

    def crash(conn, *args, **kwargs):
        original(conn, *args, **kwargs)
        raise RuntimeError("forced transaction interruption")

    monkeypatch.setattr(indexer, "_store", crash)
    with pytest.raises(RuntimeError):
        indexer.scan(project["id"])
    assert (
        db.rows("SELECT content_hash FROM files WHERE path='queries.py'")[0]["content_hash"] == old
    )
    assert db.integrity()["ok"]


def _atomic_batch_project(db, sandbox):
    """Two-file project whose batch starts with a changed file.

    The SEC-1 repro shape: with no unchanged file ahead of them, the
    first processed result is "changed", which used to make the B4
    savepoint outermost so its RELEASE committed mid-batch.
    """
    root = sandbox / "atomic"
    root.mkdir()
    (root / "a_first.py").write_text("def a_v1():\n    return 1\n")
    (root / "z_second.py").write_text("def z_v1():\n    return 1\n")
    repo = Registry(db).register(root)
    indexer = Indexer(db)
    indexer.scan(repo["id"], embeddings=False)
    (root / "a_first.py").write_text("def a_v2():\n    return 2\n")
    (root / "z_second.py").write_text("def z_v2():\n    return 2\n")
    return root, repo, indexer


def _file_hash(db, path):
    return db.rows("SELECT content_hash FROM files WHERE path=?", (path,))[0]["content_hash"]


def _file_symbols(db, path):
    return {
        r["name"]
        for r in db.rows(
            "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path=?",
            (path,),
        )
    }


def test_scan_atomic_failure_rolls_back_earlier_changed_file(db, sandbox, monkeypatch):
    # SEC-1: a_first stores successfully, then z_second raises an
    # unguarded RuntimeError. The whole batch must roll back: a_first
    # keeps its last-good hash/symbols and the job is marked failed.
    root, repo, indexer = _atomic_batch_project(db, sandbox)
    old_hash = _file_hash(db, "a_first.py")
    original = indexer._store

    def crash(conn, repo_, job, path, *args, **kwargs):
        original(conn, repo_, job, path, *args, **kwargs)
        if path == "z_second.py":
            raise RuntimeError("forced transaction interruption")

    monkeypatch.setattr(indexer, "_store", crash)
    with pytest.raises(RuntimeError):
        indexer.scan(repo["id"], embeddings=False)
    monkeypatch.undo()

    assert _file_hash(db, "a_first.py") == old_hash
    assert _file_symbols(db, "a_first.py") == {"a_v1"}
    assert _file_symbols(db, "z_second.py") == {"z_v1"}
    job = db.rows("SELECT status FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert job["status"] == "failed"
    assert db.integrity()["ok"]

    # Recovery: the next scan applies both files.
    result = indexer.scan(repo["id"], embeddings=False)
    assert result["errors"] == 0, result
    assert _file_symbols(db, "a_first.py") == {"a_v2"}
    assert _file_symbols(db, "z_second.py") == {"z_v2"}


def test_scan_atomic_batch_integrity_error_still_recovers_per_file(db, sandbox, monkeypatch):
    # SEC-1 companion: in the same changed-first batch, an
    # IntegrityError on the second file still recovers per-file --
    # a_first stays applied, z_second keeps last-good, job completes.
    root, repo, indexer = _atomic_batch_project(db, sandbox)
    old_hash = _file_hash(db, "z_second.py")
    original = indexer._store

    def flaky(conn, repo_, job, path, *args, **kwargs):
        original(conn, repo_, job, path, *args, **kwargs)
        if path == "z_second.py":
            raise sqlite3.IntegrityError(
                "UNIQUE constraint failed: symbols.file_id, "
                "symbols.qualified_name, symbols.start_line"
            )

    monkeypatch.setattr(indexer, "_store", flaky)
    result = indexer.scan(repo["id"], embeddings=False)
    monkeypatch.undo()

    assert result["errors"] == 1, result
    assert _file_symbols(db, "a_first.py") == {"a_v2"}
    assert _file_hash(db, "z_second.py") == old_hash
    assert _file_symbols(db, "z_second.py") == {"z_v1"}
    job = db.rows("SELECT status,errors FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert job["status"] == "complete"
    assert job["errors"] == 1
    assert db.integrity()["ok"]


def test_scan_commit_units_roll_back_only_the_uncommitted_tail(db, sandbox, monkeypatch):
    # t12 Fix 1: scan commits every _COMMIT_BATCH_FILES files. With
    # the cadence forced to 2, files a-d land in two committed units;
    # an unguarded failure on f rolls back only the (e, f) unit.
    # Earlier units persist, and the deletion sweep never runs on
    # the partial seen_job state (the deleted file's row survives).
    import jxpi.indexer as indexer_module

    root = sandbox / "units"
    root.mkdir()
    names = ["a.py", "b.py", "c.py", "d.py", "e.py", "f.py"]
    for name in names:
        (root / name).write_text(f"def {name[0]}_v1():\n    return 1\n")
    (root / "gone.py").write_text("def gone_v1():\n    return 1\n")
    repo = Registry(db).register(root)
    indexer = Indexer(db)
    indexer.scan(repo["id"], embeddings=False)

    for name in names:
        (root / name).write_text(f"def {name[0]}_v2():\n    return 2\n")
    (root / "gone.py").unlink()

    monkeypatch.setattr(indexer_module, "_COMMIT_BATCH_FILES", 2)
    original = indexer._store

    def crash(conn, repo_, job, path, *args, **kwargs):
        original(conn, repo_, job, path, *args, **kwargs)
        if path == "f.py":
            raise RuntimeError("forced transaction interruption")

    monkeypatch.setattr(indexer, "_store", crash)
    with pytest.raises(RuntimeError):
        indexer.scan(repo["id"], embeddings=False)
    monkeypatch.undo()

    for name in ["a.py", "b.py", "c.py", "d.py"]:
        assert _file_symbols(db, name) == {f"{name[0]}_v2"}, name
    for name in ["e.py", "f.py"]:
        assert _file_symbols(db, name) == {f"{name[0]}_v1"}, name
    # Sweep never ran: the deleted file's row is still indexed.
    assert db.rows("SELECT * FROM files WHERE path='gone.py'")
    job = db.rows("SELECT status FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert job["status"] == "failed"
    assert db.integrity()["ok"]

    # Recovery: the next scan applies e/f and sweeps gone.py.
    result = indexer.scan(repo["id"], embeddings=False)
    assert result["errors"] == 0, result
    assert _file_symbols(db, "e.py") == {"e_v2"}
    assert _file_symbols(db, "f.py") == {"f_v2"}
    assert not db.rows("SELECT * FROM files WHERE path='gone.py'")


def _index_state(db, repository_id):
    """Comparable index snapshot: per-file hash + symbols, directories."""
    files = {
        row["path"]: row["content_hash"]
        for row in db.rows(
            "SELECT path,content_hash FROM files WHERE repository_id=?", (repository_id,)
        )
    }
    symbols = {}
    for row in db.rows(
        "SELECT f.path,s.qualified_name,s.kind FROM symbols s "
        "JOIN files f ON f.id=s.file_id WHERE f.repository_id=?",
        (repository_id,),
    ):
        symbols.setdefault(row["path"], set()).add((row["qualified_name"], row["kind"]))
    directories = {
        row["path"]
        for row in db.rows("SELECT path FROM directories WHERE repository_id=?", (repository_id,))
    }
    chunks = db.rows(
        "SELECT count(*) n FROM knowledge_chunks c JOIN knowledge_documents d "
        "ON d.id=c.document_id WHERE d.repository_id=?",
        (repository_id,),
    )[0]["n"]
    return files, symbols, directories, chunks


def test_interrupted_scan_resumes_to_uninterrupted_state(db, sandbox, monkeypatch):
    # t12 Fix 1 durability proof (a): a scan interrupted after at
    # least one commit unit, then re-run, converges to exactly the
    # state of an uninterrupted scan of the same tree. The dead job
    # is marked interrupted, the recovery job complete.
    import shutil

    import jxpi.indexer as indexer_module
    from jxpi.config import Settings
    from jxpi.db import Database

    def build(root):
        (root / "pkg").mkdir(parents=True)
        for name in ["a", "b", "c", "d", "e", "f"]:
            (root / f"{name}.py").write_text(f"def {name}_v1():\n    return 1\n")
        (root / "pkg" / "g.py").write_text("def g_v1():\n    return 1\n")
        (root / "gone.py").write_text("def gone_v1():\n    return 1\n")

    def mutate(root):
        for name in ["a", "b", "c", "d", "e", "f"]:
            (root / f"{name}.py").write_text(f"def {name}_v2():\n    return 2\n")
        (root / "pkg" / "g.py").write_text("def g_v2():\n    return 2\n")
        (root / "pkg" / "h.py").write_text("def h_v2():\n    return 2\n")
        (root / "gone.py").unlink()

    # Reference: uninterrupted.
    ref_root = sandbox / "ref"
    build(ref_root)
    ref_db = Database(Settings(storage_dir=sandbox / "ref-data"))
    ref_repo = Registry(ref_db).register(ref_root)
    Indexer(ref_db).scan(ref_repo["id"], embeddings=False)
    mutate(ref_root)
    Indexer(ref_db).scan(ref_repo["id"], embeddings=False)
    reference = _index_state(ref_db, ref_repo["id"])

    # Interrupted: identical tree, crash in the last commit unit.
    root = sandbox / "live"
    shutil.copytree(sandbox / "ref", root)  # mutated tree; rebuild v1 first
    # Restore v1 state, scan, then re-apply the same mutation.
    (root / "gone.py").write_text("def gone_v1():\n    return 1\n")
    (root / "pkg" / "h.py").unlink()
    for name in ["a", "b", "c", "d", "e", "f"]:
        (root / f"{name}.py").write_text(f"def {name}_v1():\n    return 1\n")
    (root / "pkg" / "g.py").write_text("def g_v1():\n    return 1\n")
    repo = Registry(db).register(root)
    indexer = Indexer(db)
    indexer.scan(repo["id"], embeddings=False)
    first_job = db.rows("SELECT id FROM index_jobs ORDER BY id DESC LIMIT 1")[0]["id"]
    mutate(root)

    monkeypatch.setattr(indexer_module, "_COMMIT_BATCH_FILES", 2)
    original = indexer._store

    def interrupt(conn, repo_, job, path, *args, **kwargs):
        original(conn, repo_, job, path, *args, **kwargs)
        if path == "pkg/g.py":
            raise KeyboardInterrupt

    monkeypatch.setattr(indexer, "_store", interrupt)
    with pytest.raises(KeyboardInterrupt):
        indexer.scan(repo["id"], embeddings=False)
    monkeypatch.undo()

    dead = db.rows("SELECT id,status FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert dead["status"] == "interrupted"
    # (b) Rolled-back tail files keep the first job's seen mark, not
    # the dead job's; committed units carry the dead job's mark.
    seen = {
        row["path"]: row["seen_job"]
        for row in db.rows("SELECT path,seen_job FROM files WHERE repository_id=?", (repo["id"],))
    }
    assert seen["a.py"] == dead["id"]
    assert seen["f.py"] == dead["id"]
    # The (pkg/g.py, pkg/h.py) unit rolled back: g keeps the first
    # job's seen mark and last-good symbols; new file h is absent.
    assert seen["pkg/g.py"] == first_job
    assert _file_symbols(db, "pkg/g.py") == {"g_v1"}
    assert "pkg/h.py" not in seen
    # Sweep never ran: gone.py still indexed, no live file deleted.
    assert "gone.py" in seen
    assert db.integrity()["ok"]

    result = indexer.scan(repo["id"], embeddings=False)
    assert result["errors"] == 0, result
    job = db.rows("SELECT status FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert job["status"] == "complete"
    assert _index_state(db, repo["id"]) == reference


# --- run-007 G1 resilience (t06, tests first; design B4/B5) -----------------
# Fault injection mirrors test_sql_usage_import_edges_and_atomic_failure:
# _store delegates to the original (fully writing the file) and then raises
# sqlite3.IntegrityError for one chosen path, proving the per-file
# SAVEPOINT rollback undoes a fully-written file. On 279f44a the
# IntegrityError escapes scan() and these tests fail.


def _flaky_store(indexer, fail_path):
    original = indexer._store

    def flaky(conn, repo, job, path, *args, **kwargs):
        original(conn, repo, job, path, *args, **kwargs)
        if path == fail_path:
            raise sqlite3.IntegrityError(
                "UNIQUE constraint failed: symbols.file_id, "
                "symbols.qualified_name, symbols.start_line"
            )

    return flaky


def test_scan_storage_failure_is_per_file_and_keeps_last_good(db, project, monkeypatch):
    root = Path(project["root"])
    (root / "target.py").write_text("def old_symbol():\n    return 1\n")
    (root / "sibling.py").write_text("def sibling_v1():\n    return 1\n")
    indexer = Indexer(db)
    first = indexer.scan(project["id"], embeddings=False)
    assert first["errors"] == 0
    old_hash = db.rows("SELECT content_hash FROM files WHERE path='target.py'")[0]["content_hash"]

    (root / "target.py").write_text("def new_symbol():\n    return 2\n")
    (root / "sibling.py").write_text("def sibling_v2():\n    return 2\n")
    monkeypatch.setattr(indexer, "_store", _flaky_store(indexer, "target.py"))
    result = indexer.scan(project["id"], embeddings=False)
    monkeypatch.undo()

    # The scan completes with the failure recorded, not raised.
    assert result["errors"] == 1, result
    error_rows = db.rows("SELECT path,error FROM index_errors WHERE path='target.py'")
    assert len(error_rows) == 1
    assert "IntegrityError" in error_rows[0]["error"]
    job = db.rows("SELECT id,status,errors FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert job["status"] == "complete"
    assert job["errors"] == 1

    # Last-good is kept: old symbols and cache key retained, seen_job
    # touched so the deletion sweep does not remove the file.
    target_row = db.rows("SELECT content_hash,seen_job FROM files WHERE path='target.py'")[0]
    assert target_row["content_hash"] == old_hash
    assert target_row["seen_job"] == job["id"]
    target_symbols = {
        r["name"]
        for r in db.rows(
            "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path='target.py'"
        )
    }
    assert target_symbols == {"old_symbol"}

    # The sibling changed file in the same batch is stored.
    assert db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='sibling.py' AND s.name='sibling_v2'"
    )

    # Cache key not advanced: the next scan retries and applies the file.
    retry = indexer.scan(project["id"], embeddings=False)
    assert retry["errors"] == 0, retry
    assert db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='target.py' AND s.name='new_symbol'"
    )


def test_scan_storage_failure_new_file_recorded(db, project, monkeypatch):
    root = Path(project["root"])
    (root / "fresh.py").write_text("def fresh_symbol():\n    return 1\n")
    indexer = Indexer(db)
    monkeypatch.setattr(indexer, "_store", _flaky_store(indexer, "fresh.py"))
    result = indexer.scan(project["id"], embeddings=False)
    monkeypatch.undo()

    # A brand-new file has no last-good row: it stays absent, the error
    # is recorded, and the rest of the scan still lands.
    assert result["errors"] == 1, result
    assert not db.rows("SELECT * FROM files WHERE path='fresh.py'")
    error_rows = db.rows("SELECT error FROM index_errors WHERE path='fresh.py'")
    assert len(error_rows) == 1
    assert "IntegrityError" in error_rows[0]["error"]
    assert db.rows("SELECT * FROM files WHERE path='app.py'")

    retry = indexer.scan(project["id"], embeddings=False)
    assert retry["errors"] == 0, retry
    assert db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='fresh.py' AND s.name='fresh_symbol'"
    )


def test_watcher_survives_sqlite_error(db, project, monkeypatch):
    # B5: the watcher catch tuple gains sqlite3.Error; a storage fault
    # escaping the scan guard increments failures instead of killing
    # the watch thread. On 279f44a the exception escapes watch().
    calls = {"count": 0}
    original_scan = Indexer.scan

    def flaky_scan(self, *args, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise sqlite3.OperationalError("database is locked")
        return original_scan(self, *args, **kwargs)

    monkeypatch.setattr(Indexer, "scan", flaky_scan)
    db.settings.reconciliation_seconds = 1
    db.settings.debounce_seconds = 0.1
    stopped = threading.Event()
    results = []
    thread = threading.Thread(
        target=lambda: results.append(watch(db, stop=stopped, poll_only=True))
    )
    thread.start()

    def eventually(predicate, timeout=10):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if predicate():
                return True
            time.sleep(0.1)
        return False

    try:
        converged = eventually(
            lambda: (
                bool(db.rows("SELECT * FROM files WHERE path='app.py'")) or not thread.is_alive()
            )
        )
        assert converged
        assert thread.is_alive(), "watch thread died on sqlite3.Error"
        assert db.rows("SELECT * FROM files WHERE path='app.py'"), (
            "later scan must succeed after the transient storage fault"
        )
    finally:
        stopped.set()
        thread.join(timeout=10)
    assert not thread.is_alive()
    assert results[0]["failures"] == 1
    assert results[0]["scans"] >= 1


def test_watcher_live_observer_create_modify_delete(db, project):
    # run-007 V1 (B14, verify-only): exercise the real Watchdog Observer
    # path. Large reconciliation keeps polling from masking Observer
    # failure; the backend assertion proves the live path ran.
    pytest.importorskip("watchdog")
    db.settings.reconciliation_seconds = 3600
    db.settings.debounce_seconds = 0.25
    stopped = threading.Event()
    results = []
    thread = threading.Thread(target=lambda: results.append(watch(db, stop=stopped)))
    thread.start()

    def eventually(predicate, timeout=15):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if predicate():
                return
            time.sleep(0.1)
        raise AssertionError("Live Observer did not converge within 15s")

    root = Path(project["root"])
    try:
        # Baseline: the first-loop full scan indexes the fixture.
        eventually(lambda: bool(db.rows("SELECT * FROM files WHERE path='app.py'")))
        (root / "new.py").write_text("def worker():\n    return True\n")
        eventually(lambda: bool(db.rows("SELECT * FROM symbols WHERE name='worker'")))
        (root / "new.py").write_text("def worker2():\n    return False\n")
        eventually(
            lambda: (
                bool(db.rows("SELECT * FROM symbols WHERE name='worker2'"))
                and not db.rows("SELECT * FROM symbols WHERE name='worker'")
            )
        )
        (root / "new.py").unlink()
        eventually(lambda: not db.rows("SELECT * FROM files WHERE path='new.py'"))
    finally:
        stopped.set()
        thread.join(timeout=10)
    assert not thread.is_alive()
    assert results[0]["backend"] == "watchdog", results
    assert results[0]["failures"] == 0, results
    assert results[0]["scans"] >= 3, results


def test_watcher_first_loop_reconciles_on_low_uptime(db, project, monkeypatch):
    # OBS-5: with monotonic (host uptime) below reconciliation_seconds,
    # watch() must still full-scan on its first loop iteration, so the
    # baseline is indexed before any filesystem event. The watcher's
    # clock is stubbed to start at 100s and advance in real time; the
    # pre-fix last_full=0.0 would defer the scan for ~3500s.
    import types

    import jxpi.watcher as watcher_module

    db.settings.reconciliation_seconds = 3600
    db.settings.debounce_seconds = 0.1
    real_monotonic = time.monotonic
    base = real_monotonic()
    stub_time = types.SimpleNamespace(monotonic=lambda: 100.0 + (real_monotonic() - base))
    monkeypatch.setattr(watcher_module, "time", stub_time)
    stopped = threading.Event()
    results = []
    thread = threading.Thread(
        target=lambda: results.append(watch(db, stop=stopped, poll_only=True))
    )
    thread.start()
    try:
        end = real_monotonic() + 10
        while real_monotonic() < end:
            if db.rows("SELECT * FROM files WHERE path='app.py'"):
                break
            time.sleep(0.1)
        assert db.rows("SELECT * FROM files WHERE path='app.py'"), (
            "first-loop reconciliation must index the baseline without any file event"
        )
        assert db.rows("SELECT * FROM symbols WHERE name='authorize'"), (
            "baseline symbols must appear from the first-loop scan"
        )
    finally:
        stopped.set()
        thread.join(timeout=10)
    assert not thread.is_alive()
    assert results[0]["failures"] == 0, results
    assert results[0]["scans"] >= 1, results


def test_symlink_protection(db, project, sandbox):
    root = Path(project["root"])
    outside = sandbox / "outside.py"
    outside.write_text("secret data")
    link = root / "linked.py"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("Windows token does not permit symlink creation")
    with pytest.raises(SafetyError):
        read_source(root, "linked.py", 1024)


def test_size_protection(project):
    root = Path(project["root"])
    (root / "large.py").write_text("a" * 2048)
    with pytest.raises(SafetyError):
        read_source(root, "large.py", 1024)
