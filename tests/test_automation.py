import shutil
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
