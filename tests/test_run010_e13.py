"""run-008 return loop e13: SEC-C2/C3 + N1/N4 narrow fixes.

Tests-first: each test pins a bound/behaviour the t14 re-audit
(SEC-C2 total scope-entry bytes unbounded, serialize-then-check
sidecar write, SEC-C3 nested sidecar crash) or t15 re-audit
(N1 same crash, N4 stale docstring) showed missing on the e12 tree.
Guards are named as such.
"""

import hashlib
import importlib.util
import json
import tracemalloc
from concurrent.futures import ThreadPoolExecutor

import pytest

import jxpi.indexer as indexer_module
from jxpi.indexer import Indexer
from jxpi.registry import Registry


def _require_pack():
    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")


def _write_files(root, files):
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return root


def _scan_cpp(db, sandbox, files, name="repo"):
    root = _write_files(sandbox / name, files)
    repository = Registry(db).register(root)
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    return root, repository, result


def _kinds(db, repo_id, path, qualified):
    return [
        row["kind"]
        for row in db.rows(
            "SELECT s.kind FROM symbols s JOIN files f ON f.id = s.file_id "
            "WHERE f.repository_id = ? AND f.path = ? AND s.qualified_name = ?",
            (repo_id, path, qualified),
        )
    ]


# ------------------------------------------------------------------ SEC-C2


def test_e13_probe_shape_scope_pass_bounded_and_labelled(db, sandbox):
    # t14 probe shape: 14 files x (1000-char prefix, 5000 classes)
    # = ~908 KB source, ~70M entry chars. The scope pass must stay
    # bounded and label the degradation instead of retaining every
    # entry and serializing the full sidecar payload before checking.
    _require_pack()
    files = {}
    for index in range(14):
        prefix = "P" * 996 + f"{index:04d}"
        classes = "".join(f"class C{i};\n" for i in range(5000))
        files[f"f{index}.cpp"] = f"namespace {prefix} {{\n{classes}}}\n"
    root = _write_files(sandbox / "repo", files)
    indexer = Indexer(db)
    tracemalloc.start()
    try:
        with ThreadPoolExecutor(max_workers=2) as pool:
            contexts, info, limitations = indexer._scope_pass(root, sorted(files), pool)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 96 * 1024 * 1024, peak
    assert len(contexts) == 14
    # Labelled degradation: retention dropped and/or union fallback.
    joined = " ".join(limitations).lower()
    assert "sidecar" in joined or "retention" in joined, limitations
    assert info["fallback"] is True, info
    assert info["scope_hash"] is None, info
    assert "per-file" in joined, limitations
    assert all(context[2] is None for context in contexts.values())
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert not sidecar.exists() or sidecar.stat().st_size <= 64 * 1024 * 1024


def test_e13_entry_byte_bound_drops_retention_union_still_exact(db, sandbox, monkeypatch):
    # Past the cumulative retained-entry byte bound the sidecar
    # retention is dropped (labelled, no sidecar written) but the
    # in-memory union still classifies cross-file definitions exactly.
    _require_pack()
    monkeypatch.setattr(indexer_module, "_SCOPE_ENTRY_BYTES_MAX", 4096, raising=False)
    files = {
        f"h{i}.h": f"namespace N{i} {{\nstruct S{i} {{\nvoid m();\n}};\n}}\n" for i in range(20)
    }
    files["impl.cpp"] = "void N0::S0::m() {}\nvoid N19::S19::m() {}\n"
    _, repository, result = _scan_cpp(db, sandbox, files)
    joined = " ".join(result["limitations"]).lower()
    assert "retention" in joined, result["limitations"]
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert not sidecar.exists()
    assert result["scopes"]["fallback"] is False, result["scopes"]
    assert result["scopes"]["scope_hash"], result["scopes"]
    assert _kinds(db, repository["id"], "impl.cpp", "N0.S0.m") == ["method"]
    assert _kinds(db, repository["id"], "impl.cpp", "N19.S19.m") == ["method"]
    # Next scan recollects (nothing retained) and stays exact.
    second = Indexer(db).scan(repository["id"], embeddings=False)
    assert second["scopes"]["cache_misses"] >= 20, second["scopes"]
    assert _kinds(db, repository["id"], "impl.cpp", "N19.S19.m") == ["method"]


def test_e13_entry_accounting_includes_per_entry_overhead(db, sandbox, monkeypatch):
    # Many tiny scope paths: raw char bytes stay under the bound, but
    # per-entry object/list/set overhead must count toward it, or the
    # retained-entry count (and memory) is unbounded by bytes alone.
    _require_pack()
    monkeypatch.setattr(indexer_module, "_SCOPE_ENTRY_BYTES_MAX", 8192, raising=False)
    files = {}
    for index in range(10):
        files[f"h{index}.h"] = "".join(f"namespace n{index}_{i} {{}}\n" for i in range(100))
    _, _, result = _scan_cpp(db, sandbox, files)
    joined = " ".join(result["limitations"]).lower()
    assert "retention" in joined, result["limitations"]
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert not sidecar.exists()


def test_e13_union_byte_bound_falls_back_labelled(db, sandbox, monkeypatch):
    # The union is capped by bytes, not only by the 200k entry count:
    # a few files with long scope paths exceed the byte bound, the
    # scan falls back to per-file scopes with a labelled limitation,
    # and own-file classification still works.
    _require_pack()
    monkeypatch.setattr(indexer_module, "_UNION_SCOPE_BYTES_MAX", 2048, raising=False)
    files = {}
    for index in range(4):
        prefix = "L" * 196 + f"{index:04d}"
        files[f"f{index}.cpp"] = (
            f"namespace {prefix} {{\nstruct S {{\nvoid m();\n}};\n}}\nvoid {prefix}::S::m() {{}}\n"
        )
    _, repository, result = _scan_cpp(db, sandbox, files)
    assert result["scopes"]["fallback"] is True, result["scopes"]
    assert result["scopes"]["scope_hash"] is None, result["scopes"]
    joined = " ".join(result["limitations"]).lower()
    assert "union" in joined and "byte" in joined, result["limitations"]
    assert "per-file" in joined, result["limitations"]
    prefix = "L" * 196 + "0000"
    assert _kinds(db, repository["id"], "f0.cpp", f"{prefix}.S.m") == ["method"]


def test_e13_union_count_cap_still_falls_back_guard(db, sandbox, monkeypatch):
    _require_pack()
    monkeypatch.setattr(indexer_module, "_UNION_SCOPE_CAP", 2)
    _, _, result = _scan_cpp(
        db,
        sandbox,
        {"a.h": "namespace N {\nstruct S {};\nstruct T {};\n}\n"},
    )
    assert result["scopes"]["fallback"] is True, result["scopes"]
    assert any("union" in item.lower() for item in result["limitations"]), result


def test_e13_write_scope_cache_estimates_before_dumps(db, monkeypatch):
    # Oversize payloads are refused from a size estimate computed
    # before json.dumps: the full payload is never serialized just
    # to discover it exceeds the bound.
    indexer = Indexer(db)
    repos = {
        "repo": {
            f"f{i}.cpp": {
                "hash": "h" * 64,
                "lang": "cpp",
                "ns": ["N" * 1000],
                "cls": ["C" * 1000],
                "truncated": 0,
            }
            for i in range(50)
        }
    }
    monkeypatch.setattr(indexer_module, "_SCOPE_CACHE_MAX_BYTES", 1024)
    calls = []
    real_dumps = json.dumps

    def recording_dumps(*args, **kwargs):
        calls.append(args)
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(indexer_module.json, "dumps", recording_dumps)
    assert indexer._write_scope_cache(repos, "token") is False
    assert calls == []
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert not sidecar.exists()


def test_e13_write_scope_cache_estimate_tight_for_normal_and_escaped(db, monkeypatch):
    # The estimate is an upper bound tight enough that a payload
    # exactly at the bound still writes, including escaped/unicode
    # strings; one byte under the true size refuses before dumps.
    indexer = Indexer(db)
    repos = {
        "repo": {
            'f"\\\u00e9.cpp': {
                "hash": "h" * 64,
                "lang": "cpp",
                "ns": ["N\u00e9", "ctrl\x01\x1f", 'quote"back\\slash'],
                "cls": ["N.S"],
                "truncated": 3,
            }
        }
    }
    payload = json.dumps(
        {"revision": "token", "repos": repos}, ensure_ascii=False, sort_keys=True
    ).encode("utf-8")
    monkeypatch.setattr(indexer_module, "_SCOPE_CACHE_MAX_BYTES", len(payload))
    assert indexer._write_scope_cache(repos, "token") is True
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert sidecar.read_bytes() == payload

    calls = []
    real_dumps = json.dumps

    def recording_dumps(*args, **kwargs):
        calls.append(args)
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(indexer_module.json, "dumps", recording_dumps)
    monkeypatch.setattr(indexer_module, "_SCOPE_CACHE_MAX_BYTES", len(payload) - 1)
    assert indexer._write_scope_cache(repos, "token") is False
    assert calls == []
    # The previous bounded sidecar is left untouched.
    assert sidecar.read_bytes() == payload


def test_e13_normal_scope_hash_and_sidecar_unchanged_guard(db, sandbox):
    # Exactness for normal repos: the scope hash keeps the legacy
    # join formula and the sidecar round-trips through cache hits.
    _require_pack()
    files = {
        "a.h": "namespace N {\nvoid g();\nstruct S {\nvoid m();\n};\n}\n",
        "a.cpp": "void N::g() {}\nvoid N::S::m() {}\n",
    }
    _, repository, result = _scan_cpp(db, sandbox, files)
    legacy_payload = "\n".join(["n:N", "c:N.S"])
    expected = hashlib.sha256(legacy_payload.encode("utf-8")).hexdigest()[:12]
    assert result["scopes"]["scope_hash"] == expected, result["scopes"]
    sidecar = db.settings.storage_dir / "scope-cache.json"
    stored = json.loads(sidecar.read_text(encoding="utf-8"))
    entries = next(iter(stored["repos"].values()))
    assert entries["a.h"]["ns"] == ["N"]
    assert entries["a.h"]["cls"] == ["N.S"]
    second = Indexer(db).scan(repository["id"], embeddings=False)
    assert second["scopes"]["cache_hits"] >= 2, second["scopes"]
    assert second["scopes"]["scope_hash"] == expected


# --------------------------------------------------------------- SEC-C3/N1


def test_e13_nested_sidecar_json_is_cache_miss(db, sandbox):
    _require_pack()
    sidecar = db.settings.storage_dir / "scope-cache.json"
    sidecar.parent.mkdir(parents=True, exist_ok=True)
    sidecar.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    indexer = Indexer(db)
    assert indexer._load_scope_cache("token") == ({}, None)
    _, _, result = _scan_cpp(db, sandbox, {"a.cpp": "namespace N {\nvoid g();\n}\n"})
    assert result["errors"] == 0, result
    # The corrupt sidecar self-heals into a bounded valid one.
    stored = json.loads(sidecar.read_text(encoding="utf-8"))
    assert isinstance(stored.get("repos"), dict)


def test_e13_write_scope_cache_nested_payload_refused_not_raised(db):
    indexer = Indexer(db)
    nested = current = []
    for _ in range(10_000):
        child = []
        current.append(child)
        current = child
    repos = {"repo": {"f.cpp": {"hash": "h", "lang": "cpp", "ns": nested, "cls": []}}}
    assert indexer._write_scope_cache(repos, "token") is False
    sidecar = db.settings.storage_dir / "scope-cache.json"
    assert not sidecar.exists()


# ---------------------------------------------------------------------- N4


def test_e13_resolve_cached_docstring_not_stale():
    doc = indexer_module._resolve_cached.__doc__ or ""
    assert "Indexer._resolve_cached" not in doc
