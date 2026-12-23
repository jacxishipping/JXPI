"""run-010 e06 mutation fuzz: incremental vs from-scratch equivalence.

Binding design: ``run010-design.md`` section 8 (e06 proof obligation).
Seeded random corpora (Python absolute + relative imports, ``src/``
layout with the ``mod.py``/``src/mod.py`` ambiguity pair, JS ``./``
imports, a C++ D1-B header/``.cpp`` pair, inheritance) undergo
random mutations -- symbol add/remove/rename, import edits, file
add/delete/rename, ambiguity toggles, header scope edits, comment
touches, new importers, call-site edits. After EVERY mutation the
incremental scan (DB-A, long-lived) must reproduce the from-scratch
full rebuild of the identical tree (DB-B, fresh database) on:
architecture_relationships canonical (id-free) hash, grouped-symbols
hash, symbols hash, files hash, directories hash, languages hash.
Zero mismatches allowed.

The grouped canon sorts locations and derives promoted fields from
the sorted first location: live promotion follows symbol-id order,
and symbol ids churn under ``_store`` re-stores in both resolve
modes, so id-sensitive promotion would compare store history rather
than resolution (see test_run010_incremental.py). The symbols hash
pins the symbol set grouping consumes.

Scale: 25 seeds x 80 steps = 2,000 mutation steps by default
(``JXPI_FUZZ_SEEDS`` / ``JXPI_FUZZ_STEPS`` override for quick runs).
On the e04 tree this fuzz is vacuous (full rebuild compared with
itself) and is recorded as such; the named cases in
test_run010_incremental.py carry the fail-before weight.
"""

import hashlib
import importlib.util
import json
import os
import random
import shutil

import pytest

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.indexer import Indexer
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval

_HAS_PACK = importlib.util.find_spec("tree_sitter_language_pack") is not None

_GROUPED_QUERIES = ["helper", "fn", "Base", "f", "u", "N2.h"]


def _sha(obj) -> str:
    blob = json.dumps(obj, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(blob).hexdigest()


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
    provisional = db.rows(
        "SELECT count(*) AS n FROM architecture_relationships "
        "WHERE repository_id=? AND kind='IMPORTS' AND confidence=0.8",
        (repo_id,),
    )[0]["n"]
    return {
        "relationships": _sha(rel_canon),
        "relationships_count": len(rel_canon),
        "symbols": _sha(symbols),
        "files": _sha(files),
        "directories": _sha(directories),
        "languages": _sha(languages),
        "grouped": _sha(grouped),
        "provisional_imports": provisional,
    }


def _latest_mode(db):
    row = db.rows("SELECT details FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    return json.loads(row["details"]).get("resolve_mode")


# --- corpus model -----------------------------------------------------------
#
# Python files are modelled structurally (imports / functions /
# classes) and rendered deterministically, so every mutation keeps
# the source syntactically valid while freely breaking static
# resolution (renamed symbols, missing modules, ambiguity flips) --
# exactly the surface Stage 2 must reproduce.


class _PyFile:
    def __init__(self, imports=None, functions=None, classes=None, comments=0):
        self.imports = list(imports or [])  # [(module, name)] name "" => plain import
        self.functions = dict(functions or {})  # name -> [callee, ...]
        self.classes = list(classes or [])  # [(name, parent or None)]
        self.comments = comments

    def render(self) -> str:
        lines = []
        for module, name in self.imports:
            lines.append(f"from {module} import {name}" if name else f"import {module}")
        if lines:
            lines.append("")
        for name, parent in self.classes:
            lines.append(f"class {name}({parent}):" if parent else f"class {name}:")
            lines.append("    pass")
            lines.append("")
        for name, callees in self.functions.items():
            lines.append(f"def {name}():")
            if callees:
                joined = " + ".join(f"{callee}()" for callee in callees)
                lines.append(f"    return {joined}")
            else:
                lines.append("    return 1")
            lines.append("")
        for i in range(self.comments):
            lines.append(f"# touch {i}")
        return "\n".join(lines) + ("\n" if lines else "")


_HEADER_VARIANTS = [
    "namespace N {\nvoid g();\n}\n",
    "namespace N {\nvoid g();\n}\nnamespace N2 {\nvoid h();\n}\n",
]
_CPP_IMPL = "void N::g() {}\nvoid N2::h() {}\n"
_JS_UTIL_VARIANTS = [
    "export function u() { return 3; }\n",
    "export function u2() { return 3; }\n",
]
_JS_APP = "import { u } from './util';\nexport function go() { return u(); }\n"


class _Corpus:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.py: dict[str, _PyFile] = {}
        self.other: dict[str, str] = {}  # JS/C++ path -> text
        self.counter = 0
        self.header_variant = 0
        self.js_variant = 0
        self._build()

    def _fresh(self, prefix: str) -> str:
        self.counter += 1
        return f"{prefix}_{self.counter}"

    def _build(self):
        rng = self.rng
        self.py["mod.py"] = _PyFile(functions={"helper": []}, classes=[("Base", None)])
        if rng.random() < 0.5:
            self.py["src/mod.py"] = _PyFile(functions={"helper": []})
        self.py["lib_a.py"] = _PyFile(
            functions={"fn_a": [], "fn_a2": ["fn_a"]}, classes=[("ABase", None)]
        )
        self.py["lib_b.py"] = _PyFile(imports=[("lib_a", "fn_a")], functions={"fn_b": ["fn_a"]})
        self.py["main.py"] = _PyFile(
            imports=[("mod", "Base"), ("mod", "helper")],
            functions={"run": ["helper"]},
            classes=[("Child", "Base")],
        )
        self.py["other.py"] = _PyFile(
            imports=[("mod", "helper")], functions={"other_run": ["helper"]}
        )
        self.py["pkg/__init__.py"] = _PyFile()
        self.py["pkg/b.py"] = _PyFile(functions={"f": []})
        self.py["pkg/a.py"] = _PyFile(imports=[(".b", "f"), (".", "b")], functions={"g": ["f"]})
        self.py["pkg/sub/__init__.py"] = _PyFile()
        self.py["pkg/sub/c.py"] = _PyFile(imports=[("..b", "f")], functions={"h": ["f"]})
        modules = ["mod", "lib_a", "lib_b"]
        exported = {"mod": "helper", "lib_a": "fn_a", "lib_b": "fn_b"}
        for i in range(rng.randint(8, 12)):
            module = modules[i % len(modules)]
            self.py[f"imp_{i}.py"] = _PyFile(
                imports=[(module, exported[module])],
                functions={f"run_imp_{i}": [exported[module]]},
            )
        for i in range(rng.randint(18, 26)):
            self.py[f"filler_{i}.py"] = _PyFile(
                functions={f"local_{i}": [], f"caller_{i}": [f"local_{i}"]}
            )
        if _HAS_PACK:
            self.other["web/util.js"] = _JS_UTIL_VARIANTS[0]
            self.other["web/app.js"] = _JS_APP
            self.other["a.h"] = _HEADER_VARIANTS[0]
            self.other["a.cpp"] = _CPP_IMPL

    def state(self) -> dict[str, str]:
        state = {path: model.render() for path, model in self.py.items()}
        state.update(self.other)
        return state

    def module_pool(self) -> list[tuple[str, str]]:
        pool = [
            ("mod", "helper"),
            ("mod", "Base"),
            ("lib_a", "fn_a"),
            ("lib_a", "ABase"),
            ("lib_b", "fn_b"),
            ("ghost", "phantom"),
            ("os", ""),
            (".b", "f"),
            ("..b", "f"),
        ]
        for path in self.py:
            if path.endswith(".py") and "/" not in path:
                stem = path[:-3]
                pool.append((stem, "helper"))
        return pool

    # Each mutation mutates the model and returns a description.
    def mutate(self) -> str:
        rng = self.rng
        ops = [
            self._add_symbol,
            self._remove_symbol,
            self._rename_symbol,
            self._edit_imports,
            self._add_file,
            self._delete_file,
            self._rename_file,
            self._comment_touch,
            self._add_importer,
            self._edit_calls,
            self._ambiguity_toggle,
        ]
        if _HAS_PACK:
            ops.extend([self._header_scope_edit, self._js_toggle])
        for _attempt in range(20):
            description = rng.choice(ops)()
            if description is not None:
                return description
        return self._comment_touch() or "comment_touch(fallback)"

    def _py_paths(self):
        return sorted(self.py)

    def _add_symbol(self):
        path = self.rng.choice(self._py_paths())
        name = self._fresh("fn_new")
        callees = []
        if self.py[path].functions and self.rng.random() < 0.5:
            callees = [self.rng.choice(sorted(self.py[path].functions))]
        self.py[path].functions[name] = callees
        return f"add_symbol {path}:{name}"

    def _remove_symbol(self):
        candidates = [p for p in self._py_paths() if self.py[p].functions]
        if not candidates:
            return None
        path = self.rng.choice(candidates)
        name = self.rng.choice(sorted(self.py[path].functions))
        del self.py[path].functions[name]
        return f"remove_symbol {path}:{name}"

    def _rename_symbol(self):
        candidates = [p for p in self._py_paths() if self.py[p].functions]
        if not candidates:
            return None
        path = self.rng.choice(candidates)
        name = self.rng.choice(sorted(self.py[path].functions))
        new_name = self._fresh("fn_renamed")
        self.py[path].functions[new_name] = self.py[path].functions.pop(name)
        return f"rename_symbol {path}:{name}->{new_name}"

    def _edit_imports(self):
        path = self.rng.choice(self._py_paths())
        model = self.py[path]
        if model.imports and self.rng.random() < 0.4:
            removed = model.imports.pop(self.rng.randrange(len(model.imports)))
            return f"remove_import {path}:{removed}"
        entry = self.rng.choice(self.module_pool())
        if entry in model.imports:
            return None
        model.imports.append(entry)
        return f"add_import {path}:{entry}"

    def _add_file(self):
        name = self._fresh("newmod")
        path = f"{name}.py"
        imports = []
        functions = {self._fresh("fn_added"): []}
        if self.rng.random() < 0.5:
            module, exported = self.rng.choice(self.module_pool())
            if exported:
                imports = [(module, exported)]
                functions[self._fresh("fn_user")] = [exported]
        self.py[path] = _PyFile(imports=imports, functions=functions)
        return f"add_file {path}"

    def _delete_file(self):
        if len(self.py) <= 20:
            return None
        path = self.rng.choice(self._py_paths())
        del self.py[path]
        return f"delete_file {path}"

    def _rename_file(self):
        candidates = [p for p in self._py_paths() if "/" not in p]
        if not candidates:
            return None
        path = self.rng.choice(candidates)
        new_path = f"{self._fresh('renamed')}.py"
        self.py[new_path] = self.py.pop(path)
        return f"rename_file {path}->{new_path}"

    def _comment_touch(self):
        path = self.rng.choice(self._py_paths())
        self.py[path].comments += 1
        return f"comment_touch {path}"

    def _add_importer(self):
        module, exported = self.rng.choice(self.module_pool())
        if not exported:
            return None
        path = f"{self._fresh('imp_new')}.py"
        self.py[path] = _PyFile(
            imports=[(module, exported)], functions={self._fresh("fn_imp"): [exported]}
        )
        return f"add_importer {path} imports {module}.{exported}"

    def _edit_calls(self):
        candidates = [p for p in self._py_paths() if self.py[p].functions]
        if not candidates:
            return None
        path = self.rng.choice(candidates)
        name = self.rng.choice(sorted(self.py[path].functions))
        callees = self.py[path].functions[name]
        if callees and self.rng.random() < 0.4:
            removed = callees.pop(self.rng.randrange(len(callees)))
            return f"remove_call {path}:{name}->{removed}"
        pool = ["helper", "fn_a", "fn_b", "f", "missing_fn", name]
        pool.extend(sorted(self.py[path].functions))
        callees.append(self.rng.choice(pool))
        return f"add_call {path}:{name}"

    def _ambiguity_toggle(self):
        if "src/mod.py" in self.py:
            del self.py["src/mod.py"]
            return "ambiguity_remove src/mod.py"
        self.py["src/mod.py"] = _PyFile(functions={"helper": []})
        return "ambiguity_add src/mod.py"

    def _header_scope_edit(self):
        self.header_variant = 1 - self.header_variant
        self.other["a.h"] = _HEADER_VARIANTS[self.header_variant]
        return f"header_scope_edit variant={self.header_variant}"

    def _js_toggle(self):
        choice = self.rng.random()
        if choice < 0.4:
            self.js_variant = 1 - self.js_variant
            self.other["web/util.js"] = _JS_UTIL_VARIANTS[self.js_variant]
            return f"js_rename variant={self.js_variant}"
        if "web/util.js" in self.other:
            del self.other["web/util.js"]
            return "js_delete web/util.js"
        self.other["web/util.js"] = _JS_UTIL_VARIANTS[self.js_variant]
        return "js_add web/util.js"


def _write_state(root, state: dict[str, str]):
    for relative, text in state.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")


def _apply_diff(root, before: dict[str, str], after: dict[str, str]):
    for relative in before:
        if relative not in after:
            (root / relative).unlink()
    for relative, text in after.items():
        if before.get(relative) != text:
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")


def test_run010_mutation_fuzz(sandbox):
    seeds = int(os.environ.get("JXPI_FUZZ_SEEDS", "25"))
    steps_per_seed = int(os.environ.get("JXPI_FUZZ_STEPS", "80"))
    if seeds < 1 or steps_per_seed < 1:
        pytest.skip(
            f"fuzz disabled by env (JXPI_FUZZ_SEEDS={seeds}, "
            f"JXPI_FUZZ_STEPS={steps_per_seed}); not a vacuous pass"
        )
    base = sandbox / "fuzz"
    base.mkdir()
    total_steps = 0
    mode_counts: dict[str, int] = {}
    op_counts: dict[str, int] = {}
    for seed in range(seeds):
        rng = random.Random(20261222 + seed)
        corpus = _Corpus(rng)
        seed_dir = base / f"seed_{seed}"
        root_a = seed_dir / "repo_a"
        state = corpus.state()
        _write_state(root_a, state)
        db_a = Database(Settings(storage_dir=seed_dir / "data_a"))
        repo_a = Registry(db_a).register(root_a)["id"]
        indexer_a = Indexer(db_a)
        result = indexer_a.scan(repo_a, embeddings=False)
        assert result["errors"] == 0, (seed, result)
        for step in range(steps_per_seed):
            before = state
            description = corpus.mutate()
            state = corpus.state()
            assert state != before, (seed, step, description)
            _apply_diff(root_a, before, state)
            result = indexer_a.scan(repo_a, embeddings=False)
            assert result["errors"] == 0, (seed, step, description, result)
            mode = _latest_mode(db_a)
            mode_counts[mode] = mode_counts.get(mode, 0) + 1
            op_counts[description.split(" ")[0]] = op_counts.get(description.split(" ")[0], 0) + 1
            hashes_a = _hashes(db_a, repo_a)
            assert hashes_a["provisional_imports"] == 0, (seed, step, description)
            # From-scratch full rebuild of the identical tree.
            step_dir = seed_dir / f"step_{step}"
            root_b = step_dir / "repo_b"
            _write_state(root_b, state)
            db_b = Database(Settings(storage_dir=step_dir / "data_b"))
            repo_b = Registry(db_b).register(root_b)["id"]
            result_b = Indexer(db_b).scan(repo_b, embeddings=False)
            assert result_b["errors"] == 0, (seed, step, description, result_b)
            hashes_b = _hashes(db_b, repo_b)
            assert hashes_a == hashes_b, (
                f"fuzz mismatch seed={seed} step={step} op={description}\n"
                f"incremental: {hashes_a}\nfull rebuild: {hashes_b}\n"
                f"files: {sorted(state)}"
            )
            shutil.rmtree(step_dir)
            total_steps += 1
        # Bound peak disk use: the per-seed DB-A is not needed again.
        shutil.rmtree(seed_dir)
    print(f"run010 fuzz: seeds={seeds} steps={total_steps} modes={mode_counts} ops={op_counts}")
    assert total_steps == seeds * steps_per_seed
    if "JXPI_FUZZ_SEEDS" not in os.environ and "JXPI_FUZZ_STEPS" not in os.environ:
        assert total_steps >= 1000, total_steps
    # The incremental path must be genuinely exercised, not bypassed
    # by the fallback on every step.
    assert mode_counts.get("incremental", 0) >= total_steps // 2, mode_counts
