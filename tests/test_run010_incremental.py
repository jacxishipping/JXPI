"""run-010 e04 tests: Stage 1 substrate (shared candidates + row-builder).

Binding design: ``run010-design.md`` sections 2, 5, 8 (e04 portion).
Guard tests pin pre-existing resolution behaviour and pass before and
after the extraction; the helper/builder unit tests fail before e04
(the functions do not exist yet); the crash-guard tests fail before
e04 because a scan after a crashed sweep skips resolution when no
file changed (the hole section 3.1 closes). Stage 2 named cases and
the mutation fuzz land in e06.
"""

import hashlib
import importlib.util
import json
import sqlite3

import pytest

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.indexer import Indexer
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval

try:
    from jxpi.indexer import _build_graph_rows, _candidates
except ImportError:  # pre-e04 tree: helper/builder tests fail, guards run
    _build_graph_rows = None
    _candidates = None


def _require_pack():
    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")


def _make_repo(db, sandbox, files, name="repo"):
    root = sandbox / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root, Registry(db).register(root)["id"]


def _rels(db, repo_id, kind=None):
    sql = (
        "SELECT source,target,kind,line,confidence,details "
        "FROM architecture_relationships WHERE repository_id=?"
    )
    params = [repo_id]
    if kind is not None:
        sql += " AND kind=?"
        params.append(kind)
    return db.rows(sql + " ORDER BY id", tuple(params))


def _edge(db, repo_id, kind, source):
    rows = [r for r in _rels(db, repo_id, kind) if r["source"] == source]
    assert len(rows) == 1, rows
    return rows[0]["target"], rows[0]["confidence"]


def _provisional_imports(db, repo_id):
    return db.rows(
        "SELECT count(*) AS n FROM architecture_relationships "
        "WHERE repository_id=? AND kind='IMPORTS' AND confidence=0.8",
        (repo_id,),
    )[0]["n"]


def _latest_details(db):
    row = db.rows("SELECT details FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    return json.loads(row["details"])


# --- _candidates pins (design section 2): both legacy forms, byte-identical ---

_IMPORTS_EXT_TAIL = (".ts", ".tsx", ".js", "/index.ts", "/index.js")


def _imports_expected(base):
    plain = [base + ".py", base + "/__init__.py"] + [base + ext for ext in _IMPORTS_EXT_TAIL]
    return tuple(plain + ["src/" + value for value in plain])


def _calls_expected(base):
    return (
        base + ".py",
        base + "/__init__.py",
        "src/" + base + ".py",
        "src/" + base + "/__init__.py",
    )


_CANDIDATE_CASES = [
    # (module, importer_path, imports base, calls base)
    ("a.b.c", "pkg/sub/c.py", "a/b/c", "a/b/c"),
    ("a.b.c", "main.py", "a/b/c", "a/b/c"),
    ("mod", "main.py", "mod", "mod"),
    ("os.path", "pkg/a.py", "os/path", "os/path"),
    (".", "pkg/a.py", "pkg", "pkg"),
    (".b", "pkg/a.py", "pkg/b", "pkg/b"),
    (".b.c", "pkg/a.py", "pkg/b/c", "pkg/b/c"),
    ("..b", "pkg/sub/c.py", "pkg/b", "pkg/b"),
    ("..", "pkg/sub/c.py", "pkg", "pkg"),
    ("...b", "pkg/sub/c.py", "b", "b"),
    (".b", "main.py", "b", "b"),
    ("./util", "web/app.js", "web/util", "/util"),
    ("./util", "app.js", "util", "/util"),
    ("../util", "web/sub/app.js", "web/util", "/util"),
    ("./a/b", "web/app.js", "web/a/b", "/a/b"),
]


@pytest.mark.parametrize("module,importer,imports_base,calls_base", _CANDIDATE_CASES)
def test_candidates_imports_form(module, importer, imports_base, calls_base):
    assert _candidates is not None, "run-010 _candidates helper missing"
    assert _candidates(module, importer, kind="imports") == _imports_expected(imports_base)


@pytest.mark.parametrize("module,importer,imports_base,calls_base", _CANDIDATE_CASES)
def test_candidates_calls_form(module, importer, imports_base, calls_base):
    assert _candidates is not None, "run-010 _candidates helper missing"
    assert _candidates(module, importer, kind="calls") == _calls_expected(calls_base)


def test_candidates_calls_slash_quirk_preserved():
    """Calls mode has no ./ special case: candidates keep the leading
    slash and never match path_symbols (preserved behaviour, not a fix)."""
    assert _candidates is not None, "run-010 _candidates helper missing"
    assert _candidates("./util", "web/app.js", kind="calls") == (
        "/util.py",
        "/util/__init__.py",
        "src//util.py",
        "src//util/__init__.py",
    )
    assert _candidates("./util", "web/app.js", kind="imports")[4] == "web/util.js"


def test_candidates_rejects_unknown_kind():
    assert _candidates is not None, "run-010 _candidates helper missing"
    with pytest.raises(ValueError):
        _candidates("mod", "main.py", kind="defines")


# --- _build_graph_rows: exact legacy tuples, fetch order preserved ---


def test_build_graph_rows_tuples():
    assert _build_graph_rows is not None, "run-010 _build_graph_rows missing"
    imports_rows = [
        {
            "file_id": 2,
            "path": "main.py",
            "module": "mod",
            "name": "helper",
            "alias": "",
            "line": 1,
        },
        {"file_id": 2, "path": "main.py", "module": "mod", "name": "Base", "alias": "", "line": 1},
        {"file_id": 2, "path": "main.py", "module": "os", "name": "", "alias": "", "line": 2},
    ]
    calls_rows = [
        {
            "file_id": 2,
            "path": "main.py",
            "caller": "run",
            "callee": "helper",
            "line": 5,
            "confidence": 0.7,
        },
        {
            "file_id": 2,
            "path": "main.py",
            "caller": "run",
            "callee": "missing",
            "line": 6,
            "confidence": 1.0,
        },
        {
            "file_id": 1,
            "path": "mod.py",
            "caller": "helper",
            "callee": "helper",
            "line": 2,
            "confidence": 1.0,
        },
    ]
    inheritance_rows = [
        {
            "file_id": 2,
            "path": "main.py",
            "child": "Child",
            "parent": "Base",
            "line": 3,
            "confidence": 0.6,
        },
    ]
    file_symbols = {1: {"helper", "Base"}, 2: {"run", "Child"}}
    path_symbols = {"mod.py": {"helper", "Base"}, "main.py": {"run", "Child"}}
    file_paths = {"main.py", "mod.py"}
    file_imports = {
        2: [
            {"module": "mod", "name": "helper", "alias": ""},
            {"module": "mod", "name": "Base", "alias": ""},
            {"module": "os", "name": "", "alias": ""},
        ]
    }
    imports_out, calls_out, inherits_out = _build_graph_rows(
        7,
        imports_rows,
        calls_rows,
        inheritance_rows,
        file_symbols,
        path_symbols,
        file_imports,
        file_paths,
    )
    assert imports_out == [
        (7, 2, "main.py", "mod.py", "IMPORTS", 1, 0.9),
        (7, 2, "main.py", "mod.py", "IMPORTS", 1, 0.9),
        (7, 2, "main.py", "module:os", "IMPORTS", 2, 0.5),
    ]
    assert calls_out == [
        (7, 2, "main.py::run", "mod.py::helper", "CALLS", 5, 0.7, '{"resolution": "static"}'),
        (
            7,
            2,
            "main.py::run",
            "unresolved:missing",
            "CALLS",
            6,
            0.35,
            '{"resolution": "unresolved dynamic or external call"}',
        ),
        (7, 1, "mod.py::helper", "mod.py::helper", "CALLS", 2, 0.95, '{"resolution": "static"}'),
    ]
    assert inherits_out == [
        (7, 2, "main.py::Child", "mod.py::Base", "INHERITS", 3, 0.6),
    ]


# --- Behavioural guards: pass before and after e04 ---


def test_ambiguity_flip_both_directions(db, sandbox):
    root, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n",
            "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)

    src_mod = root / "src" / "mod.py"
    src_mod.parent.mkdir(parents=True)
    src_mod.write_text("def helper(x):\n    return x + 2\n", encoding="utf-8")
    indexer.scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)

    src_mod.unlink()
    indexer.scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)
    assert _provisional_imports(db, repo_id) == 0


def test_relative_imports_and_from_dot_import_pin(db, sandbox):
    _, repo_id = _make_repo(
        db,
        sandbox,
        {
            "pkg/__init__.py": "",
            "pkg/b.py": "def f():\n    return 1\n",
            "pkg/a.py": "from .b import f\nfrom . import b\n\n\ndef g():\n    return f() + b.f()\n",
            "pkg/sub/__init__.py": "",
            "pkg/sub/c.py": "from ..b import f\n\n\ndef h():\n    return f()\n",
        },
    )
    Indexer(db).scan(repo_id, embeddings=False)
    imports = {
        (r["source"], r["line"]): (r["target"], r["confidence"])
        for r in _rels(db, repo_id, "IMPORTS")
    }
    assert imports[("pkg/a.py", 1)] == ("pkg/b.py", 0.9)
    assert imports[("pkg/a.py", 2)] == ("pkg/__init__.py", 0.9)
    assert imports[("pkg/sub/c.py", 1)] == ("pkg/b.py", 0.9)
    calls = {(r["source"], r["target"]): r["confidence"] for r in _rels(db, repo_id, "CALLS")}
    assert calls[("pkg/a.py::g", "pkg/b.py::f")] == 0.9
    # Pinned legacy behaviour (audit section 3): `from . import b`
    # builds qualified b.f, absent from pkg/__init__.py symbols.
    assert calls[("pkg/a.py::g", "unresolved:b.f")] == 0.35
    assert calls[("pkg/sub/c.py::h", "pkg/b.py::f")] == 0.9


def test_js_slash_import_resolves(db, sandbox):
    _require_pack()
    _, repo_id = _make_repo(
        db,
        sandbox,
        {
            "web/util.js": "export function u() { return 3; }\n",
            "web/app.js": "import { u } from './util';\nexport function go() { return u(); }\n",
        },
    )
    Indexer(db).scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "web/app.js") == ("web/util.js", 0.9)


def test_crossfile_inherits_and_calls(db, sandbox):
    _, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n\n\nclass Base:\n    pass\n",
            "main.py": "from mod import Base, helper\n\n\nclass Child(Base):\n    pass\n\n\n"
            "def run():\n    return helper(1)\n",
        },
    )
    Indexer(db).scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "INHERITS", "main.py::Child") == ("mod.py::Base", 0.9)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)


def test_provisional_imports_invariant(db, sandbox):
    """Zero IMPORTS @0.8 (the _store provisional form) after any scan."""
    root, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n",
            "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _provisional_imports(db, repo_id) == 0
    indexer.scan(repo_id, embeddings=False)  # no-change rescan
    assert _provisional_imports(db, repo_id) == 0
    (root / "main.py").write_text(
        "from mod import helper\n\n\ndef run():\n    return helper(2)\n", encoding="utf-8"
    )
    indexer.scan(repo_id, embeddings=False)
    assert _provisional_imports(db, repo_id) == 0


def test_fresh_scans_reproduce_id_order(sandbox):
    """Two fresh scans of one tree produce identical id-ordered rows:
    insertion order (and therefore row ids) is deterministic."""
    files = {
        "mod.py": "def helper(x):\n    return x + 1\n\n\nclass Base:\n    pass\n",
        "main.py": "from mod import Base, helper\n\n\nclass Child(Base):\n    pass\n\n\n"
        "def run():\n    return helper(1)\n",
        "pkg/__init__.py": "",
        "pkg/b.py": "def f():\n    return 1\n",
        "pkg/a.py": "from .b import f\n\n\ndef g():\n    return f()\n",
    }
    snapshots = []
    for name in ("one", "two"):
        db = Database(Settings(storage_dir=sandbox / name / "data"))
        _, repo_id = _make_repo(db, sandbox / name, files)
        Indexer(db).scan(repo_id, embeddings=False)
        snapshots.append(
            [
                (r["source"], r["target"], r["kind"], r["line"], r["confidence"], r["details"])
                for r in _rels(db, repo_id)
            ]
        )
    assert snapshots[0] == snapshots[1]
    assert len(snapshots[0]) > 10


# --- Crash guard (design section 3.1; named case (k) in e04 form) ---


def test_crash_guard_failed_sweep_then_no_change_scan(db, sandbox, monkeypatch):
    """A sweep that dies after _store commit units committed leaves
    provisional rows and missing CALLS; the next scan must force a
    full resolve even though no file changed."""
    root, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n",
            "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)

    (root / "main.py").write_text(
        "from mod import helper\n\n\ndef run():\n    return helper(1)\n\n\n"
        "def run2():\n    return helper(2)\n",
        encoding="utf-8",
    )

    def dying_resolve(*args, **kwargs):
        raise RuntimeError("simulated crash inside sweep resolve")

    monkeypatch.setattr(indexer, "_resolve_graph", dying_resolve)
    with pytest.raises(RuntimeError):
        indexer.scan(repo_id, embeddings=False)
    monkeypatch.undo()

    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 0
    assert _edge(db, repo_id, "CALLS", "main.py::run2") == ("mod.py::helper", 0.9)
    assert _provisional_imports(db, repo_id) == 0
    assert _latest_details(db)["resolve_mode"] == "full"


def test_crash_guard_interrupted_prior_job(db, sandbox):
    """Prior job left interrupted with graph rows missing: the next
    no-change scan rebuilds the graph."""
    _, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n",
            "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    with db.connect() as conn:
        conn.execute(
            "DELETE FROM architecture_relationships WHERE repository_id=? AND kind='CALLS'",
            (repo_id,),
        )
        conn.execute(
            "UPDATE index_jobs SET status='interrupted' WHERE id=(SELECT max(id) FROM index_jobs)"
        )
    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 0
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)
    assert _latest_details(db)["resolve_mode"] == "full"


def test_no_change_scan_after_complete_job_skips_resolve(db, sandbox, monkeypatch):
    """Guard stays off after a complete prior job: an unchanged scan
    does not rebuild the graph (preserves existing scan semantics)."""
    _, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n",
            "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
        },
    )
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    rebuilds = 0
    original = indexer._resolve_graph

    def counted(*args, **kwargs):
        nonlocal rebuilds
        rebuilds += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(indexer, "_resolve_graph", counted)
    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 0
    assert rebuilds == 0


def test_resolve_mode_recorded_on_change_scan(db, sandbox):
    _, repo_id = _make_repo(
        db,
        sandbox,
        {
            "mod.py": "def helper(x):\n    return x + 1\n",
            "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
        },
    )
    Indexer(db).scan(repo_id, embeddings=False)
    assert _latest_details(db)["resolve_mode"] == "full"


# --- run-010 e06: Stage 2 affected-neighborhood rebuild (design sections 3-5, 8) ---
#
# Fail-before profile on the e04 tree: every case below asserts the
# Stage 2 resolve_mode / affected_files recorded in the job details.
# e04 always rebuilds fully and records no affected_files, so the
# mode/precision assertions fail there while the canonical-hash and
# edge assertions pass (full rebuild is trivially equivalent to
# itself). Hash equality is always against a from-scratch scan of the
# identical tree (fresh database), never against the incremental
# path's own output alone. The grouped canon sorts locations and
# derives the promoted fields from the sorted first location: the
# live promotion follows symbol-id order, and symbol ids churn under
# _store re-stores in BOTH resolve modes (pre-existing behaviour,
# audit section 2), so an id-sensitive promotion would compare
# _store history, not resolution. The symbols hash pins the symbol
# set the grouping consumes.


def _sha(obj) -> str:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(blob).hexdigest()


_GROUPED_QUERIES = ["helper", "Base", "run", "f", "local", "N.S.m", "N2.h", "u"]


def _hashes(db, repo_id) -> dict:
    rels = db.rows(
        "SELECT f.path AS file_path,g.source,g.target,g.kind,g.line,"
        "g.confidence,g.details FROM architecture_relationships g "
        "LEFT JOIN files f ON f.id=g.file_id WHERE g.repository_id=?",
        (repo_id,),
    )
    rel_canon = sorted(
        (
            r["file_path"] or "",
            r["source"],
            r["target"],
            r["kind"],
            r["line"],
            r["confidence"],
            r["details"],
        )
        for r in rels
    )
    symbols = db.rows(
        "SELECT f.path,s.name,s.qualified_name,s.kind,s.signature,"
        "s.start_line,s.end_line,s.confidence FROM symbols s "
        "JOIN files f ON f.id=s.file_id WHERE f.repository_id=? "
        "ORDER BY f.path,s.start_line,s.qualified_name,s.kind,s.signature",
        (repo_id,),
    )
    files = db.rows(
        "SELECT path,language,content_hash,parse_status FROM files "
        "WHERE repository_id=? ORDER BY path",
        (repo_id,),
    )
    directories = db.rows(
        "SELECT path FROM directories WHERE repository_id=? ORDER BY path", (repo_id,)
    )
    languages = db.rows(
        "SELECT name FROM languages WHERE repository_id=? ORDER BY name", (repo_id,)
    )
    retrieval = Retrieval(db)
    grouped = {}
    for query in _GROUPED_QUERIES:
        entries = retrieval.symbols(query, repo_id, limit=100, grouped=True)
        canon = []
        for entry in entries:
            locations = sorted(
                (
                    {
                        "path": loc["path"],
                        "start_line": loc["start_line"],
                        "end_line": loc["end_line"],
                        "kind": loc["kind"],
                        "name": loc["name"],
                        "signature": loc["signature"],
                        "confidence": loc["confidence"],
                        "parse_status": loc["parse_status"],
                        "freshness": loc["freshness"],
                    }
                    for loc in entry["locations"]
                ),
                key=lambda loc: (
                    loc["path"],
                    loc["start_line"],
                    loc["end_line"],
                    loc["kind"],
                    loc["signature"],
                ),
            )
            promoted = locations[0]
            canon.append(
                {
                    "qualified_name": entry["qualified_name"],
                    "kinds": entry["kinds"],
                    "promoted_kind": promoted["kind"],
                    "promoted_path": promoted["path"],
                    "promoted_signature": promoted["signature"],
                    "locations": locations,
                }
            )
        grouped[query] = _sha(canon)
    return {
        "relationships": _sha(rel_canon),
        "relationships_count": len(rel_canon),
        "symbols": _sha(symbols),
        "files": _sha(files),
        "directories": _sha(directories),
        "languages": _sha(languages),
        "grouped": _sha(grouped),
    }


def _fresh_hashes(sandbox, root, name):
    fresh_root = sandbox / name / "repo"
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        target = fresh_root / path.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(path.read_bytes())
    fresh_db = Database(Settings(storage_dir=sandbox / name / "data"))
    repo_id = Registry(fresh_db).register(fresh_root)["id"]
    result = Indexer(fresh_db).scan(repo_id, embeddings=False)
    assert result["errors"] == 0, result
    return _hashes(fresh_db, repo_id)


def _assert_matches_fresh(db, repo_id, sandbox, root, name):
    assert _hashes(db, repo_id) == _fresh_hashes(sandbox, root, name)


def _resolve_ids(db, repo_id):
    """(file_path, source, target, kind, line) -> row id for resolve kinds."""
    return {
        (r["path"], r["source"], r["target"], r["kind"], r["line"]): r["id"]
        for r in db.rows(
            "SELECT g.id,f.path,g.source,g.target,g.kind,g.line "
            "FROM architecture_relationships g JOIN files f ON f.id=g.file_id "
            "WHERE g.repository_id=? AND g.kind IN ('CALLS','INHERITS','IMPORTS')",
            (repo_id,),
        )
    }


def _write(root, relative, text):
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _stage2_files():
    files = {
        "mod.py": "def helper(x):\n    return x + 1\n\n\nclass Base:\n    pass\n",
        "main.py": "from mod import Base, helper\n\n\nclass Child(Base):\n    pass\n\n\n"
        "def run():\n    return helper(1)\n",
        "other.py": "from mod import helper\n\n\ndef other_run():\n    return helper(2)\n",
        "pkg/__init__.py": "",
        "pkg/b.py": "def f():\n    return 1\n",
        "pkg/a.py": "from .b import f\n\n\ndef g():\n    return f()\n",
    }
    for i in range(6):
        files[f"filler_{i}.py"] = (
            f"def local_{i}():\n    return {i}\n\n\ndef caller_{i}():\n    return local_{i}()\n"
        )
    return files


def test_stage2_symbol_change_reresolves_importers(db, sandbox):
    """Case (a): symbol-set change in F re-resolves F's importers only."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    ids_before = _resolve_ids(db, repo_id)

    _write(root, "mod.py", "def helper2(x):\n    return x + 1\n\n\nclass Base:\n    pass\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 3, details  # mod.py + main.py + other.py
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)
    assert _edge(db, repo_id, "CALLS", "other.py::other_run") == ("unresolved:helper", 0.35)
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    ids_after = _resolve_ids(db, repo_id)
    for key, row_id in ids_before.items():
        if key[0].startswith("filler_") or key[0].startswith("pkg/"):
            assert ids_after[key] == row_id, key  # unaffected rows untouched
    assert _provisional_imports(db, repo_id) == 0
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-a")


def test_stage2_ambiguity_flips_all_directions(db, sandbox):
    """Case (b): found-set flips 0->1, 1->2, 2->1, 1->0 stay incremental."""
    files = _stage2_files()
    del files["mod.py"]
    root, repo_id = _make_repo(db, sandbox, files)
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)

    _write(root, "mod.py", "def helper(x):\n    return x + 1\n\n\nclass Base:\n    pass\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 3, details
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-b1")

    _write(root, "src/mod.py", "def helper(x):\n    return x + 2\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 3, details
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-b2")

    (root / "src" / "mod.py").unlink()
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 2, details  # importers only; seed path deleted
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)

    (root / "mod.py").unlink()
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 2, details
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-b3")


def test_stage2_module_deletion_flips_importers(db, sandbox):
    """Case (c): deleting a module flips importers to module:<name>."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    (root / "mod.py").unlink()
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 2, details
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "CALLS", "other.py::other_run") == ("unresolved:helper", 0.35)
    target, _confidence = _edge(db, repo_id, "INHERITS", "main.py::Child")
    assert target == "unresolved:Base", target
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-c")


def test_stage2_d1b_scope_flip_seed_completeness(db, sandbox):
    """Case (d): a header scope flip re-stores the dependent .cpp via the
    ;scopes-<hash> cache key; the seed must include it (affected == 2)."""
    _require_pack()
    files = {
        "a.h": "namespace N {\nvoid g();\n}\n",
        "a.cpp": "void N::g() {}\nvoid N2::h() {}\n",
        "mod.py": "def helper(x):\n    return x + 1\n",
        "main.py": "from mod import helper\n\n\ndef run():\n    return helper(1)\n",
    }
    for i in range(6):
        files[f"filler_{i}.py"] = (
            f"def local_{i}():\n    return {i}\n\n\ndef caller_{i}():\n    return local_{i}()\n"
        )
    root, repo_id = _make_repo(db, sandbox, files)
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)

    def cpp_kind():
        rows = db.rows(
            "SELECT s.kind FROM symbols s JOIN files f ON f.id=s.file_id "
            "WHERE f.repository_id=? AND f.path='a.cpp' AND s.qualified_name='N2.h'",
            (repo_id,),
        )
        return [r["kind"] for r in rows]

    assert cpp_kind() == ["method"]
    ids_before = _resolve_ids(db, repo_id)
    _write(root, "a.h", "namespace N {\nvoid g();\n}\nnamespace N2 {\nvoid h();\n}\n")
    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 2, result  # a.h by content, a.cpp by scope hash
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 2, details
    assert cpp_kind() == ["function"]
    ids_after = _resolve_ids(db, repo_id)
    for key, row_id in ids_before.items():
        assert ids_after[key] == row_id, key
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-d")


def test_stage2_implements_asymmetry(db, sandbox):
    """Case (e): stray IMPLEMENTS on an unaffected file forces
    full-fallback; on an affected file the per-file delete removes it."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)

    def insert_implements(path):
        file_id = db.rows("SELECT id FROM files WHERE repository_id=? AND path=?", (repo_id, path))[
            0
        ]["id"]
        with db.connect() as conn:
            conn.execute(
                "INSERT INTO architecture_relationships"
                "(repository_id,file_id,source,target,kind,line,confidence) "
                "VALUES(?,?,?,?,?,?,?)",
                (repo_id, file_id, path, "iface:" + path, "IMPLEMENTS", 1, 0.9),
            )

    def implements_count():
        return db.rows(
            "SELECT count(*) AS n FROM architecture_relationships "
            "WHERE repository_id=? AND kind='IMPLEMENTS'",
            (repo_id,),
        )[0]["n"]

    insert_implements("filler_0.py")
    insert_implements("mod.py")
    _write(root, "mod.py", "def helper(x):\n    return x + 2\n\n\nclass Base:\n    pass\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "full-fallback", details
    assert details["resolve_reason"] == "stray_implements", details
    assert implements_count() == 0
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-e1")

    insert_implements("mod.py")
    _write(root, "mod.py", "def helper(x):\n    return x + 3\n\n\nclass Base:\n    pass\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert implements_count() == 0
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-e2")


def test_stage2_revision_only_full_rebuild(db, sandbox):
    """Case (f): a revision-only change takes the full path."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    before = _hashes(db, repo_id)
    with db.connect() as conn:
        conn.execute("UPDATE repositories SET revision='stale-revision' WHERE id=?", (repo_id,))
    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 0, result
    details = _latest_details(db)
    assert details["resolve_mode"] == "full", details
    assert details["resolve_reason"] == "revision_only", details
    assert details["affected_files"] == 0, details
    assert _hashes(db, repo_id) == before
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-f")


def test_stage2_majority_affected_falls_back(db, sandbox):
    """Case (g): affected rows/files above 50% take full-fallback."""
    files = {"hub.py": "def helper(x):\n    return x + 1\n"}
    for i in range(8):
        files[f"imp_{i}.py"] = (
            f"from hub import helper\n\n\ndef run_{i}():\n    return helper({i})\n"
        )
    for i in range(2):
        files[f"filler_{i}.py"] = f"def local_{i}():\n    return {i}\n"
    root, repo_id = _make_repo(db, sandbox, files)
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    _write(root, "hub.py", "def helper2(x):\n    return x + 1\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "full-fallback", details
    assert details["affected_files"] == 9, details  # hub + 8 importers
    assert _edge(db, repo_id, "CALLS", "imp_0.py::run_0") == ("unresolved:helper", 0.35)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-g")


def test_stage2_rename_reresolves_both_paths(db, sandbox):
    """Case (h): rename = delete + add; importers of both paths flip."""
    files = _stage2_files()
    files["newmain.py"] = "from mod2 import helper\n\n\ndef new_run():\n    return helper(3)\n"
    root, repo_id = _make_repo(db, sandbox, files)
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    assert _edge(db, repo_id, "IMPORTS", "newmain.py") == ("module:mod2", 0.5)

    (root / "mod.py").rename(root / "mod2.py")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 4, details  # mod2.py + main/other/newmain
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "IMPORTS", "other.py") == ("module:mod", 0.5)
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)
    assert _edge(db, repo_id, "IMPORTS", "newmain.py") == ("mod2.py", 0.9)
    assert _edge(db, repo_id, "CALLS", "newmain.py::new_run") == ("mod2.py::helper", 0.9)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-h")


def test_stage2_comment_touch_preserves_unaffected_ids(db, sandbox):
    """Case (i): comment-only touch re-resolves the neighbourhood,
    reproduces the canonical graph, and leaves unaffected ids intact."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    before_hashes = _hashes(db, repo_id)
    ids_before = _resolve_ids(db, repo_id)

    with (root / "mod.py").open("a", encoding="utf-8") as handle:
        handle.write("# comment only\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 3, details
    after_hashes = _hashes(db, repo_id)
    # The canonical graph (and its symbol inputs) is unchanged; only
    # the files hash moves, because mod.py's content hash changed.
    assert after_hashes["relationships"] == before_hashes["relationships"]
    assert after_hashes["symbols"] == before_hashes["symbols"]
    assert after_hashes["grouped"] == before_hashes["grouped"]
    assert after_hashes["files"] != before_hashes["files"]
    ids_after = _resolve_ids(db, repo_id)
    assert set(ids_after) == set(ids_before)
    for key, row_id in ids_before.items():
        if key[0] in {"main.py", "other.py"}:
            assert ids_after[key] != row_id, key  # re-resolved rows re-inserted
        else:
            assert ids_after[key] == row_id, key  # per-file delete scope proof
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-i")


def test_stage2_provisional_invariant_after_incremental(db, sandbox):
    """Case (j): zero provisional IMPORTS @0.8 after incremental scans,
    and the stored file's provisional row is replaced by the resolved one."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    _write(
        root,
        "main.py",
        "from mod import Base, helper\n\n\nclass Child(Base):\n    pass\n\n\n"
        "def run():\n    return helper(7)\n",
    )
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 1, details
    assert _edge(db, repo_id, "IMPORTS", "main.py") == ("mod.py", 0.9)
    assert _provisional_imports(db, repo_id) == 0
    (root / "mod.py").unlink()
    indexer.scan(repo_id, embeddings=False)
    assert _provisional_imports(db, repo_id) == 0
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-j")


def test_stage2_crash_guard_then_incremental(db, sandbox, monkeypatch):
    """Case (k), full form: crash recovery forces full; the next small
    change returns to incremental (guard interplay)."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    _write(
        root,
        "main.py",
        "from mod import Base, helper\n\n\nclass Child(Base):\n    pass\n\n\n"
        "def run():\n    return helper(1)\n\n\ndef run2():\n    return helper(2)\n",
    )

    def dying_resolve(*args, **kwargs):
        raise RuntimeError("simulated crash inside sweep resolve")

    monkeypatch.setattr(indexer, "_resolve_graph", dying_resolve)
    with pytest.raises(RuntimeError):
        indexer.scan(repo_id, embeddings=False)
    monkeypatch.undo()

    result = indexer.scan(repo_id, embeddings=False)
    assert result["changed"] == 0, result
    details = _latest_details(db)
    assert details["resolve_mode"] == "full", details
    assert details["resolve_reason"] == "crash_guard", details
    assert _edge(db, repo_id, "CALLS", "main.py::run2") == ("mod.py::helper", 0.9)
    assert _provisional_imports(db, repo_id) == 0

    _write(root, "other.py", "from mod import helper\n\n\ndef other_run():\n    return helper(9)\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 1, details
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-k")


def test_stage2_keep_last_good_not_in_seed(db, sandbox, monkeypatch):
    """Case (l): a savepoint-rolled-back file keeps last-good rows and
    stays out of the seed; the incremental result equals full rebuild."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    original_store = indexer._store

    def flaky(conn, repo_, job, path, *args, **kwargs):
        original_store(conn, repo_, job, path, *args, **kwargs)
        if path == "mod.py":
            raise sqlite3.IntegrityError(
                "UNIQUE constraint failed: symbols.file_id, "
                "symbols.qualified_name, symbols.start_line"
            )

    _write(root, "mod.py", "def helper2(x):\n    return x + 1\n\n\nclass Base:\n    pass\n")
    _write(
        root,
        "main.py",
        "from mod import Base, helper\n\n\nclass Child(Base):\n    pass\n\n\n"
        "def run():\n    return helper(5)\n",
    )
    monkeypatch.setattr(indexer, "_store", flaky)
    result = indexer.scan(repo_id, embeddings=False)
    assert result["errors"] == 1, result
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 1, details  # main.py only; mod.py rolled back
    mod_symbols = {
        r["name"]
        for r in db.rows(
            "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
            "WHERE f.repository_id=? AND f.path='mod.py'",
            (repo_id,),
        )
    }
    assert mod_symbols == {"helper", "Base"}, mod_symbols
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("mod.py::helper", 0.9)
    incremental_hashes = _hashes(db, repo_id)

    # Full rebuild over the same kept-last-good state (force re-stores
    # everything except the still-failing mod.py) must reproduce it.
    forced = indexer.scan(repo_id, force=True, embeddings=False)
    assert forced["errors"] == 1, forced
    details = _latest_details(db)
    assert details["resolve_mode"] == "full-fallback", details
    assert details["affected_files"] == 11, details
    assert _hashes(db, repo_id) == incremental_hashes

    monkeypatch.undo()
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 3, details
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-l")


def test_stage2_computation_failure_falls_back(db, sandbox, monkeypatch):
    """Design section 4 fail-safe: an affected-set computation failure
    takes the full path, never a partial incremental result."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)

    def broken(*args, **kwargs):
        raise RuntimeError("simulated affected-set failure")

    monkeypatch.setattr(indexer, "_compute_affected", broken)
    _write(root, "mod.py", "def helper2(x):\n    return x + 1\n\n\nclass Base:\n    pass\n")
    indexer.scan(repo_id, embeddings=False)
    monkeypatch.undo()
    details = _latest_details(db)
    assert details["resolve_mode"] == "full-fallback", details
    assert details["resolve_reason"] == "computation_failure:RuntimeError", details
    assert _edge(db, repo_id, "CALLS", "main.py::run") == ("unresolved:helper", 0.35)
    assert _provisional_imports(db, repo_id) == 0
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-m")


def test_stage2_relative_import_reresolve(db, sandbox):
    """Relative dotted imports: editing pkg/b.py re-resolves pkg/a.py."""
    root, repo_id = _make_repo(db, sandbox, _stage2_files())
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    _write(root, "pkg/b.py", "def f2():\n    return 1\n")
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 2, details
    assert _edge(db, repo_id, "CALLS", "pkg/a.py::g") == ("unresolved:f", 0.35)
    assert _edge(db, repo_id, "IMPORTS", "pkg/a.py") == ("pkg/b.py", 0.9)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-rel")


def test_stage2_js_slash_delete_reresolves_importer(db, sandbox):
    """JS './util': the imports-kind candidates carry the affected-set
    intersection (calls-kind candidates never match, by design)."""
    _require_pack()
    files = {
        "web/util.js": "export function u() { return 3; }\n",
        "web/app.js": "import { u } from './util';\nexport function go() { return u(); }\n",
    }
    for i in range(6):
        files[f"filler_{i}.py"] = (
            f"def local_{i}():\n    return {i}\n\n\ndef caller_{i}():\n    return local_{i}()\n"
        )
    root, repo_id = _make_repo(db, sandbox, files)
    indexer = Indexer(db)
    indexer.scan(repo_id, embeddings=False)
    assert _edge(db, repo_id, "IMPORTS", "web/app.js") == ("web/util.js", 0.9)
    (root / "web" / "util.js").unlink()
    indexer.scan(repo_id, embeddings=False)
    details = _latest_details(db)
    assert details["resolve_mode"] == "incremental", details
    assert details["affected_files"] == 1, details
    assert _edge(db, repo_id, "IMPORTS", "web/app.js") == ("module:./util", 0.5)
    _assert_matches_fresh(db, repo_id, sandbox, root, "fresh-js")
