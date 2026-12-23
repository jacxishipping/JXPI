"""run-010 e11: fix both e10 failures, exactness preserved.

Parent decision (board run_log 198): (a) FTS planner regression from
``docs_repo_kind`` -- the keyword-branch filter join plans as a
50k-document index scan instead of chunk-PK lookups; fix exactly,
keeping the index so the arch-docs delete stays an index SEARCH.
(b) ``_compute_affected`` scan price 9.4-17.2 s wall at 50k -- trim
redundant repo-wide loads with identical affected-set output; plus
the sweep/directory-construction residual on the same code path.

Tests-first: the plan, capped-count, no-repo-wide-files-load, and
no-directories-rebuild tests fail on the e10 tree; the equivalence
pins (ranking, majority fallback, directory/delete/rename outcomes)
pass before and after.
"""

import contextlib
import json
import sqlite3

from jxpi.indexer import Indexer
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval


def _make_repo(db, sandbox, files, name="repo"):
    root = sandbox / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root, Registry(db).register(root)["id"]


def _traced(db):
    """Wrap db.connect to record every statement; returns the list."""
    statements: list[str] = []
    orig_connect = db.connect

    @contextlib.contextmanager
    def traced_connect():
        with orig_connect() as conn:
            conn.set_trace_callback(statements.append)
            yield conn

    db.connect = traced_connect
    return statements


def _directories(db, repo_id):
    return {
        row["path"]
        for row in db.rows("SELECT path FROM directories WHERE repository_id=?", (repo_id,))
    }


def _latest_details(db):
    row = db.rows("SELECT details FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    return json.loads(row["details"])


# --- (a) FTS filter join: chunk-PK plan, docs_repo_kind kept --------------


def _seed_documents(db, n=600):
    """One repository with n files/documents/chunks (FTS-populated)."""
    with db.connect() as conn:
        repo_id = conn.execute(
            "INSERT INTO repositories(name, root) VALUES('r', '/tmp/jxpi-e11-r')"
        ).lastrowid
        conn.executemany(
            "INSERT INTO files(id, repository_id, path, language, size, mtime_ns,"
            " content_hash, parser, parser_version, parse_status, confidence,"
            " indexed_at) VALUES(?, ?, ?, 'python', 1, 1, 'h', 'p', '1',"
            " 'parsed', 1.0, '2026-12-23T00:00:00Z')",
            [(i, repo_id, f"pkg/sub/mod_{i}.py") for i in range(1, n + 1)],
        )
        conn.executemany(
            "INSERT INTO knowledge_documents(id, repository_id, file_id, kind,"
            " title, body, created_at) VALUES(?, ?, ?, 'code', 't', ?,"
            " '2026-12-23T00:00:00Z')",
            [(i, repo_id, i, "render widget body " * 5) for i in range(1, n + 1)],
        )
        conn.executemany(
            "INSERT INTO knowledge_chunks(id, document_id, ordinal, start_line,"
            " end_line, body, content_hash) VALUES(?, ?, 0, 1, 2, ?, 'h')",
            [(i, i, "render widget body " * 5) for i in range(1, n + 1)],
        )
    return repo_id


def test_keyword_filter_join_plans_chunk_pk_not_docs_repo_kind(db):
    repo_id = _seed_documents(db)
    statements = _traced(db)
    ids = Retrieval(db)._fts_candidate_ids('"render"', 80, repo_id, None, None, None, False)
    assert len(ids) == 80
    filter_sql = [s for s in statements if s.startswith("SELECT c.id FROM knowledge_chunks c")]
    assert filter_sql, statements
    with db.connect() as conn:
        for sql in filter_sql:
            plan = [row[3] for row in conn.execute("EXPLAIN QUERY PLAN " + sql)]
            assert not any("docs_repo_kind" in detail for detail in plan), plan
            assert any("SEARCH c USING INTEGER PRIMARY KEY" in detail for detail in plan), plan
            assert any("SEARCH d USING INTEGER PRIMARY KEY" in detail for detail in plan), plan


def test_arch_docs_delete_still_plans_docs_repo_kind_search(db):
    repo_id = _seed_documents(db, n=50)
    with db.connect() as conn:
        plan = [
            row[3]
            for row in conn.execute(
                "EXPLAIN QUERY PLAN DELETE FROM knowledge_documents"
                " WHERE repository_id=? AND kind='architecture'",
                (repo_id,),
            )
        ]
    assert any("docs_repo_kind" in detail for detail in plan), plan


def test_keyword_ranking_and_repo_filter_equivalence(db, sandbox):
    """Keyword results identical to the full-join reference ordering."""
    root1, repo1 = _make_repo(
        db,
        sandbox,
        {
            "a.py": '"""render widget render widget."""\n\ndef alpha():\n    return 1\n',
            "b.py": '"""render."""\n\ndef beta():\n    return 2\n',
            "c.py": '"""unrelated text."""\n\ndef gamma():\n    return 3\n',
        },
        name="one",
    )
    _root2, repo2 = _make_repo(
        db,
        sandbox,
        {"d.py": '"""render widget render widget render."""\n\ndef delta():\n    return 4\n'},
        name="two",
    )
    indexer = Indexer(db)
    indexer.scan(repo1, embeddings=False)
    indexer.scan(repo2, embeddings=False)
    retrieval = Retrieval(db)
    hits = retrieval.search("render widget", repository=repo1, mode="keyword")
    assert [h["file_path"] for h in hits] == ["a.py", "b.py"]
    assert all(h["repository_id"] == repo1 for h in hits)
    hits2 = retrieval.search("render widget", repository=repo2, mode="keyword")
    assert [h["file_path"] for h in hits2] == ["d.py"]


# --- (b) _compute_affected: no repo-wide loads, capped majority count -----


def _scan_import_graph(db, sandbox):
    files = {"mod.py": "def helper():\n    return 1\n"}
    for i in range(6):
        files[f"user_{i}.py"] = f"import mod\n\ndef use_{i}():\n    return mod.helper()\n"
    files["lonely.py"] = "def alone():\n    return 0\n"
    root, repo_id = _make_repo(db, sandbox, files)
    Indexer(db).scan(repo_id, embeddings=False)
    return root, repo_id


def test_compute_affected_loads_no_repo_wide_files(db, sandbox):
    _root, repo_id = _scan_import_graph(db, sandbox)
    indexer = Indexer(db)
    statements = _traced(db)
    with db.connect() as conn:
        computed = indexer._compute_affected(conn, repo_id, {"mod.py"}, 8)
    # Seed + every importer of mod; lonely.py untouched.
    assert computed["affected_paths"] == {"mod.py"} | {f"user_{i}.py" for i in range(6)}
    assert computed["file_count"] == 8
    normalized = [" ".join(s.split()) for s in statements]
    assert not any(
        s.startswith("SELECT id,path FROM files WHERE repository_id=") and "IN (" not in s
        for s in normalized
    ), normalized


def test_compute_affected_deleted_seed_path_excluded(db, sandbox):
    _root, repo_id = _scan_import_graph(db, sandbox)
    indexer = Indexer(db)
    with db.connect() as conn:
        computed = indexer._compute_affected(conn, repo_id, {"mod.py", "gone.py"}, 8)
    assert "gone.py" not in computed["affected_paths"]
    assert computed["affected_paths"] == {"mod.py"} | {f"user_{i}.py" for i in range(6)}


def test_rows_all_capped_preserves_majority_decision(db, sandbox):
    """Capped count: exact below the cap, decision-equal above it."""
    _root, repo_id = _scan_import_graph(db, sandbox)
    indexer = Indexer(db)
    with db.connect() as conn:
        exact_all = conn.execute(
            "SELECT (SELECT count(*) FROM imports i JOIN files f"
            " ON f.id=i.file_id WHERE f.repository_id=?)"
            "+(SELECT count(*) FROM calls c JOIN files f"
            " ON f.id=c.file_id WHERE f.repository_id=?)"
            "+(SELECT count(*) FROM inheritance i JOIN files f"
            " ON f.id=i.file_id WHERE f.repository_id=?) AS n",
            (repo_id, repo_id, repo_id),
        ).fetchone()["n"]
        # Small affected set: capped value still proves no majority.
        small = indexer._compute_affected(conn, repo_id, {"lonely.py"}, 8)
        assert 2 * small["rows_affected"] <= exact_all
        assert (2 * small["rows_affected"] > small["rows_all_capped"]) == (
            2 * small["rows_affected"] > exact_all
        )
        assert small["rows_all_capped"] <= exact_all
        # Majority affected set: capped value is exact, fallback fires.
        big = indexer._compute_affected(conn, repo_id, {"mod.py"}, 8)
        assert 2 * big["rows_affected"] > exact_all
        assert big["rows_all_capped"] == exact_all


def test_majority_fallback_and_incremental_modes_unchanged(db, sandbox):
    root, repo_id = _scan_import_graph(db, sandbox)
    indexer = Indexer(db)
    # Touching lonely.py: affected = 1, incremental.
    (root / "lonely.py").write_text("def alone():\n    return 1\n", encoding="utf-8")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental"
    assert details["affected_files"] == 1
    # Touching mod.py: 7 of 8 files affected, majority fallback.
    (root / "mod.py").write_text("def helper():\n    return 2\n", encoding="utf-8")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "full-fallback"
    assert details["resolve_reason"] in (
        "affected_rows_majority",
        "affected_files_majority",
    )


# --- sweep: directories rebuild only when the path set can shrink ---------


def test_modify_only_scan_skips_directories_rebuild(db, sandbox):
    root, repo_id = _make_repo(
        db,
        sandbox,
        {
            "pkg/sub/a.py": "def a():\n    return 1\n",
            "pkg/b.py": "def b():\n    return 2\n",
            "top.py": "def t():\n    return 3\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    before = _directories(db, repo_id)
    assert before == {".", "pkg", "pkg/sub"}
    statements = _traced(db)
    (root / "pkg/sub/a.py").write_text("def a():\n    return 10\n", encoding="utf-8")
    indexer.scan(repo_id, embeddings=False)
    assert _directories(db, repo_id) == before
    normalized = [" ".join(s.split()).upper() for s in statements]
    assert not any(s.startswith("DELETE FROM DIRECTORIES") for s in normalized), normalized
    # The deleted-file sweep no longer scans files by seen_job either.
    assert not any("SEEN_JOB IS NULL OR SEEN_JOB<>" in s for s in normalized), normalized


def test_added_file_directories_inserted_without_rebuild(db, sandbox):
    root, repo_id = _make_repo(db, sandbox, {"pkg/a.py": "def a():\n    return 1\n"})
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _directories(db, repo_id) == {".", "pkg"}
    new = root / "new/deep/b.py"
    new.parent.mkdir(parents=True)
    new.write_text("def b():\n    return 2\n", encoding="utf-8")
    indexer.scan(repo_id, embeddings=False)
    assert _directories(db, repo_id) == {".", "pkg", "new", "new/deep"}


def test_deleted_file_directories_and_rows_removed(db, sandbox):
    root, repo_id = _make_repo(
        db,
        sandbox,
        {
            "pkg/sub/a.py": "def a():\n    return 1\n",
            "pkg/b.py": "def b():\n    return 2\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _directories(db, repo_id) == {".", "pkg", "pkg/sub"}
    (root / "pkg/sub/a.py").unlink()
    result = indexer.scan(repo_id, embeddings=False)
    assert result["deleted"] == 1
    assert _directories(db, repo_id) == {".", "pkg"}
    paths = {
        row["path"] for row in db.rows("SELECT path FROM files WHERE repository_id=?", (repo_id,))
    }
    assert paths == {"pkg/b.py"}
    changes = db.rows(
        "SELECT path, kind FROM git_file_changes WHERE repository_id=? AND kind<>'created'",
        (repo_id,),
    )
    assert [(c["path"], c["kind"]) for c in changes] == [("pkg/sub/a.py", "deleted")]


def test_rename_detection_preserved(db, sandbox):
    root, repo_id = _make_repo(
        db,
        sandbox,
        {
            "old/a.py": "def a():\n    return 1\n",
            "keep.py": "def k():\n    return 2\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    moved = root / "new/a.py"
    moved.parent.mkdir(parents=True)
    (root / "old/a.py").rename(moved)
    result = indexer.scan(repo_id, embeddings=False)
    assert result["deleted"] == 1
    assert _directories(db, repo_id) == {".", "new"}
    changes = db.rows(
        "SELECT path, previous_path, kind FROM git_file_changes"
        " WHERE repository_id=? AND kind<>'created'",
        (repo_id,),
    )
    assert [(c["path"], c["previous_path"], c["kind"]) for c in changes] == [
        ("new/a.py", "old/a.py", "renamed_by_identical_hash")
    ]


def test_unchanged_rescan_skips_directories_rebuild(db, sandbox):
    _root, repo_id = _make_repo(db, sandbox, {"pkg/a.py": "def a():\n    return 1\n"})
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    statements = _traced(db)
    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 0
    assert _directories(db, repo_id) == {".", "pkg"}
    normalized = [" ".join(s.split()).upper() for s in statements]
    assert not any(s.startswith("DELETE FROM DIRECTORIES") for s in normalized), normalized


def test_sqlite_version_supports_cross_join():
    # CROSS JOIN join-order guarantee is core SQLite; pin the assumption.
    assert sqlite3.sqlite_version_info >= (3, 8, 0)
