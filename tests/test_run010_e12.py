"""run-008 return loop e12: SEC-A..F + R1/R2/R3 + cheap advisories.

Tests-first: each test pins a bound/behaviour the t14 security audit or
t15 review probe showed missing on the e11 tree (grouped locations
unbounded + discarded-row freshness, per-parse repo-scope union copy,
scope-path length amplification + unbounded sidecar, scope-truncation
limitation lost on cache hit, foreign-DB schema application, index
name-only ensure, steady-state chmod). Guards are named as such.
"""

import importlib.util
import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

import jxpi.indexer as indexer_module
import jxpi.retrieval as retrieval_module
from jxpi.config import Settings
from jxpi.db import Database
from jxpi.indexer import Indexer
from jxpi.parsers import collect_scopes, parse
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval
from jxpi.security import SafetyError

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _require_pack():
    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")


def _seed_symbols(db, sandbox, repos):
    """repos: list of (repo_name, [(qualified, kind, count), ...]).

    Each location gets its own file row. Returns {repo_name: repo_id}.
    """
    ids = {}
    with db.connect() as conn:
        for repo_name, groups in repos:
            root = sandbox / repo_name
            root.mkdir(parents=True, exist_ok=True)
            repo_id = conn.execute(
                "INSERT INTO repositories(name, root) VALUES(?, ?)",
                (repo_name, str(root)),
            ).lastrowid
            ids[repo_name] = repo_id
            serial = 0
            for qualified, kind, count in groups:
                for _ in range(count):
                    serial += 1
                    file_id = conn.execute(
                        "INSERT INTO files(repository_id, path, language, size, "
                        "mtime_ns, content_hash, parser, parser_version, "
                        "parse_status, confidence, indexed_at) VALUES"
                        "(?, ?, 'cpp', 1, 1, 'h', 'p', '1', 'parsed', 1.0, "
                        "'2026-12-23T00:00:00Z')",
                        (repo_id, f"f{serial}.cpp"),
                    ).lastrowid
                    conn.execute(
                        "INSERT INTO symbols(file_id, name, qualified_name, kind, "
                        "start_line, end_line, confidence) VALUES(?, ?, ?, ?, 1, 1, 1.0)",
                        (file_id, qualified.rsplit(".", 1)[-1], qualified, kind),
                    )
    return ids


def _counting_freshness(monkeypatch):
    calls = []

    def fake_read_source(root, path, *args, **kwargs):
        calls.append((str(root), path))
        raise OSError("absent in probe")

    monkeypatch.setattr(retrieval_module, "read_source", fake_read_source)
    return calls


# ---------------------------------------------------------------- SEC-A/R2


def test_e12_grouped_locations_capped_per_group_and_labelled(db, sandbox, monkeypatch):
    _seed_symbols(db, sandbox, [("r1", [("main", "function", 300)])])
    calls = _counting_freshness(monkeypatch)
    entries = Retrieval(db).symbols("main", limit=1, grouped=True)
    assert len(entries) == 1
    entry = entries[0]
    assert entry["locations_total"] == 300
    assert entry["locations_truncated"] is True
    assert 1 <= len(entry["locations"]) <= 50
    assert entry["locations_returned"] == len(entry["locations"])
    # Freshness reads are bounded by the retained locations.
    assert len(calls) <= len(entry["locations"])


def test_e12_grouped_total_locations_capped_across_page(db, sandbox, monkeypatch):
    groups = [(f"g{i}.main", "function", 40) for i in range(20)]
    _seed_symbols(db, sandbox, [("r1", groups)])
    calls = _counting_freshness(monkeypatch)
    entries = Retrieval(db).symbols("main", limit=20, grouped=True)
    assert len(entries) == 20
    assert sum(len(e["locations"]) for e in entries) <= 500
    assert all(len(e["locations"]) >= 1 for e in entries)
    assert sum(e["locations_total"] for e in entries) == 800
    assert any(e["locations_truncated"] for e in entries)
    assert len(calls) <= 500


def test_e12_grouped_no_freshness_for_rows_outside_page_pairs(db, sandbox, monkeypatch):
    # R2 probe: 3 repositories each define helper; limit=1 must not
    # freshness-check the two discarded repositories' rows.
    _seed_symbols(
        db,
        sandbox,
        [(name, [("helper", "function", 1)]) for name in ("r1", "r2", "r3")],
    )
    calls = _counting_freshness(monkeypatch)
    entries = Retrieval(db).symbols("helper", limit=1, grouped=True)
    assert len(entries) == 1
    assert len(entries[0]["locations"]) == 1
    assert len(calls) == 1, calls


def test_e12_grouped_kinds_cover_truncated_locations(db, sandbox, monkeypatch):
    # Kinds describe the whole group, not only retained locations.
    _seed_symbols(db, sandbox, [("r1", [("main", "function", 60), ("main", "method", 60)])])
    _counting_freshness(monkeypatch)
    entry = Retrieval(db).symbols("main", limit=1, grouped=True)[0]
    assert entry["locations_total"] == 120
    assert entry["locations_truncated"] is True
    assert set(entry["kinds"]) == {"function", "method"}


def test_e12_grouped_ranking_matches_flat_guard(db, sandbox, monkeypatch):
    _seed_symbols(
        db,
        sandbox,
        [
            (
                "r1",
                [
                    ("zmain", "function", 2),
                    ("main", "function", 2),
                    ("a.main", "function", 2),
                    ("mainx", "function", 1),
                ],
            )
        ],
    )
    _counting_freshness(monkeypatch)
    retrieval = Retrieval(db)
    grouped = retrieval.symbols("main", limit=10, grouped=True)
    flat = retrieval.symbols("main", limit=100)
    flat_order = list(dict.fromkeys(row["qualified_name"] for row in flat))
    assert [e["qualified_name"] for e in grouped] == flat_order
    assert all(e["locations_truncated"] is False for e in grouped)
    assert all(e["locations_total"] == len(e["locations"]) for e in grouped)


def test_e12_mcp_descriptions_document_grouping_and_truncation(db):
    from jxpi.mcp_server import tool_definitions
    from jxpi.service import Service

    definitions = tool_definitions(Service(db.settings))
    for tool in ("search_symbols", "get_symbol"):
        description = definitions[tool][3].lower()
        assert "group" in description, (tool, description)
        assert "locations" in description, (tool, description)
        assert "truncat" in description, (tool, description)


# ---------------------------------------------------------------- SEC-B/R1


def test_e12_repo_scope_union_not_copied_per_parse():
    _require_pack()
    text = "void N::g() {}\nvoid N::S::m() {}\n"
    filler_ns = {f"Filler{i}.Sub{i}" for i in range(100_000)}
    filler_cls = {f"Filler{i}.Cls{i}" for i in range(100_000)}
    repo_scopes = (filler_ns | {"N"}, filler_cls | {"N.S"})

    def timed(scopes, repeats=30):
        start = time.perf_counter()
        kinds = None
        for _ in range(repeats):
            result = parse(Path("a.cpp"), text, "cpp", repo_scopes=scopes)
            kinds = {s["qualified_name"]: s["kind"] for s in result.symbols}
        return time.perf_counter() - start, kinds

    baseline, _ = timed(None)
    with_union, kinds = timed(repo_scopes)
    # Classification identical to the merged-set semantics.
    assert kinds.get("N.g") == "function", kinds
    assert kinds.get("N.S.m") == "method", kinds
    # No per-parse O(union) copy: cost stays flat in union size.
    assert with_union < baseline + 0.25, (baseline, with_union)
    assert with_union < 5 * baseline + 0.1, (baseline, with_union)


def test_e12_scope_classification_class_wins_conflicts_guard():
    _require_pack()
    # Path present as both namespace and class (own vs repo, both ways)
    # still classifies as a class, exactly as the merged sets did.
    text = "void X::f() {}\nvoid Y::g() {}\n"
    result = parse(
        Path("a.cpp"),
        text,
        "cpp",
        repo_scopes=({"X", "Y"}, {"X", "Y"}),
    )
    kinds = {s["qualified_name"]: s["kind"] for s in result.symbols}
    assert kinds.get("X.f") == "method", kinds
    assert kinds.get("Y.g") == "method", kinds
    own = "namespace X {\n}\nvoid X::f() {}\n"
    result = parse(Path("a.cpp"), own, "cpp", repo_scopes=(set(), {"X"}))
    kinds = {s["qualified_name"]: s["kind"] for s in result.symbols}
    assert kinds.get("X.f") == "method", kinds


# ------------------------------------------------------------------- SEC-C


def test_e12_collect_scopes_bounds_path_length():
    _require_pack()
    huge = "N" * 10_000
    classes = "".join(f"class C{i};\n" for i in range(1000))
    text = f"namespace {huge} {{\n{classes}}}\n"
    start = time.perf_counter()
    namespaces, class_paths = collect_scopes(text, "cpp")
    elapsed = time.perf_counter() - start
    assert all(len(path) <= 1024 for path in namespaces | class_paths)
    total = sum(len(path) for path in namespaces | class_paths)
    assert total <= 1024 * 1001, total
    assert elapsed < 2.0, elapsed


def test_e12_collect_scopes_normal_paths_unchanged_guard():
    _require_pack()
    namespaces, classes = collect_scopes(
        "namespace N {\nstruct S {\nstruct Inner {};\n};\n}\n", "cpp"
    )
    assert "N" in namespaces
    assert "N.S" in classes
    assert "N.S.Inner" in classes


def _scan_cpp(db, sandbox, files, name="repo"):
    root = sandbox / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    repository = Registry(db).register(root)
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    return root, repository, result


def test_e12_scope_sidecar_oversize_load_rejected_and_labelled(db, sandbox, monkeypatch):
    _require_pack()
    monkeypatch.setattr(indexer_module, "_SCOPE_CACHE_MAX_BYTES", 1024)
    sidecar = db.settings.storage_dir / "scope-cache.json"
    sidecar.write_text("x" * 5000, encoding="utf-8")
    _, _, result = _scan_cpp(db, sandbox, {"a.cpp": "namespace N {\nvoid g();\n}\n"})
    assert any("sidecar" in item.lower() for item in result["limitations"]), result
    # The oversize file was not trusted; a bounded replacement is written.
    assert sidecar.stat().st_size <= 1024 or not sidecar.exists()


def test_e12_scope_sidecar_write_bounded_and_labelled(db, sandbox, monkeypatch):
    _require_pack()
    monkeypatch.setattr(indexer_module, "_SCOPE_CACHE_MAX_BYTES", 64)
    _, _, result = _scan_cpp(db, sandbox, {"a.cpp": "namespace N {\nvoid g();\n}\n"})
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert not sidecar.exists() or sidecar.stat().st_size <= 64
    assert any("sidecar" in item.lower() for item in result["limitations"]), result


def test_e12_scope_cache_entry_validation_bounds():
    entry = {
        "hash": "h",
        "lang": "cpp",
        "ns": ["N"],
        "cls": ["N.S"],
        "truncated": 3,
    }
    valid = Indexer._valid_scope_entry(entry, "h", "cpp")
    assert valid == (["N"], ["N.S"], 3)
    # Missing truncated count (pre-e12 sidecar): miss, self-heals.
    legacy = {k: v for k, v in entry.items() if k != "truncated"}
    assert Indexer._valid_scope_entry(legacy, "h", "cpp") is None
    # Overlong stored path: miss.
    overlong = dict(entry, ns=["N" * 2000])
    assert Indexer._valid_scope_entry(overlong, "h", "cpp") is None
    # Over-cap list: miss rather than silent truncation.
    over_cap = dict(entry, ns=[f"n{i}" for i in range(5001)])
    assert Indexer._valid_scope_entry(over_cap, "h", "cpp") is None


# ---------------------------------------------------------------------- R3


def test_e12_scope_truncation_limitation_reported_on_cache_hit(db, sandbox):
    _require_pack()
    header = "".join(f"namespace n{i} {{}}\n" for i in range(5100))
    root, repository, first = _scan_cpp(db, sandbox, {"a.h": header})
    assert any("truncated" in item for item in first["limitations"]), first
    second = Indexer(db).scan(repository["id"], embeddings=False)
    assert second["scopes"]["cache_hits"] >= 1, second
    assert second["scopes"]["truncated"] > 0, second
    assert any("truncated" in item for item in second["limitations"]), second


# ------------------------------------------------------------------- SEC-D


@pytest.mark.parametrize("user_version", [1, 2])
def test_e12_foreign_db_with_schema_migrations_refused_untouched(sandbox, user_version):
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
    raw = sqlite3.connect(settings.database)
    try:
        tables = {
            row[0] for row in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
    finally:
        raw.close()
    assert tables == {"schema_migrations", "victim"}


# ------------------------------------------------------------------- SEC-E


def _index_info(db, name):
    return [row["name"] for row in db.rows(f"PRAGMA index_info({name})")]


def test_e12_wrong_definition_indexes_repaired_on_open(db):
    with db.connect() as conn:
        conn.execute("DROP INDEX graph_kind")
        conn.execute("CREATE INDEX graph_kind ON files(path)")
        conn.execute("DROP INDEX docs_repo_kind")
        conn.execute("CREATE UNIQUE INDEX docs_repo_kind ON knowledge_documents(kind)")
    reopened = Database(db.settings)
    assert _index_info(reopened, "graph_kind") == ["repository_id", "kind", "file_id"]
    assert _index_info(reopened, "docs_repo_kind") == ["repository_id", "kind"]
    rows = {
        row["name"]: row["tbl_name"]
        for row in reopened.rows(
            "SELECT name, tbl_name FROM sqlite_master WHERE type='index' "
            "AND name IN ('graph_kind', 'docs_repo_kind')"
        )
    }
    assert rows == {
        "graph_kind": "architecture_relationships",
        "docs_repo_kind": "knowledge_documents",
    }
    unique = {
        row["name"]: row["unique"]
        for row in reopened.rows("PRAGMA index_list(knowledge_documents)")
    }
    assert unique["docs_repo_kind"] == 0


def test_e12_table_named_like_index_gives_safety_error(db):
    with db.connect() as conn:
        conn.execute("DROP INDEX graph_kind")
        conn.execute("CREATE TABLE graph_kind(x INTEGER)")
    with pytest.raises(SafetyError):
        Database(db.settings)


def test_e12_wrong_column_table_gives_safety_error(db):
    with db.connect() as conn:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("DROP TABLE architecture_relationships")
        conn.execute("CREATE TABLE architecture_relationships(repository_id INTEGER)")
    with pytest.raises(SafetyError):
        Database(db.settings)


# ------------------------------------------------------------------- SEC-F


@pytest.mark.skipif(os.name == "nt", reason="POSIX modes only")
def test_e12_steady_state_open_retightens_db_mode(db):
    os.chmod(db.path, 0o644)
    Database(db.settings)
    assert stat.S_IMODE(db.path.stat().st_mode) == 0o600


# --------------------------------------------------------------- advisories


def test_e12_scale_harness_imports_without_resource():
    repo = Path(__file__).resolve().parents[1]
    code = (
        "import sys\n"
        "class Blocker:\n"
        "    def find_spec(self, name, path=None, target=None):\n"
        "        if name == 'resource':\n"
        "            raise ImportError('no resource on this platform')\n"
        "        return None\n"
        "sys.meta_path.insert(0, Blocker())\n"
        "sys.path.insert(0, 'tests')\n"
        "import scale_harness\n"
        "assert scale_harness.rss_mib() == 0.0\n"
        "print('ok')\n"
    )
    env = dict(os.environ, PYTHONPATH="src")
    proc = subprocess.run(
        [sys.executable, "-c", code],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ok" in proc.stdout


def test_e12_fuzz_zero_seeds_skips_not_vacuous_pass(sandbox, monkeypatch):
    monkeypatch.setenv("JXPI_FUZZ_SEEDS", "0")
    monkeypatch.setenv("JXPI_FUZZ_STEPS", "30")
    import test_run010_fuzz

    with pytest.raises(pytest.skip.Exception):
        test_run010_fuzz.test_run010_mutation_fuzz(sandbox)


def test_e12_dead_indexer_resolve_cached_wrapper_removed():
    assert not hasattr(Indexer, "_resolve_cached")


def test_e12_fallback_records_exception_type(db, sandbox, monkeypatch):
    root = sandbox / "repo"
    root.mkdir()
    (root / "main.py").write_text("def run():\n    return helper()\n", encoding="utf-8")
    (root / "mod.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
    repo_id = Registry(db).register(root)["id"]
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)

    def broken(*args, **kwargs):
        raise RuntimeError("simulated affected-set failure")

    monkeypatch.setattr(indexer, "_compute_affected", broken)
    (root / "mod.py").write_text("def helper2():\n    return 2\n", encoding="utf-8")
    indexer.scan(repo_id, embeddings=False)
    details = json.loads(
        db.rows("SELECT details FROM index_jobs ORDER BY id DESC LIMIT 1")[0]["details"]
    )
    assert details["resolve_mode"] == "full-fallback", details
    assert "RuntimeError" in details["resolve_reason"], details
