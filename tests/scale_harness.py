"""Deterministic scale corpus generator and measurement helpers (run-008 B14/V1).

Used by the 500-file calibration tests in ``test_run008_regressions.py`` and by
the t12 scale runs (2k/10k/50k) as a script::

    PYTHONPATH=src python tests/scale_harness.py --sizes 2000,10000,50000

The generator is seeded and deterministic: the same ``(n_files, seed)`` pair
always produces the same tree. Language mix: Python 40 / JS 20 / TS 15 /
C++ 15 / Rust 10. Directory depth is at least 12. A few files exceed 100 KB.
One keyword-dense file carries a 64 KB no-separator keyword run (the H1
regression shape). Embedded fixtures at known paths carry the cross-file
decl/def pair (D1) and same-line / separate-line overload controls (G-1).
"""

from __future__ import annotations

import argparse
import json
import math
import random
import sys
import time
from pathlib import Path

try:
    import resource
except ImportError:  # Windows: no resource module (e12 advisory)
    resource = None  # type: ignore[assignment]

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.embeddings import Embeddings
from jxpi.indexer import Indexer
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval

_LANGUAGE_WEIGHTS = (
    ("python", 40),
    ("javascript", 20),
    ("typescript", 15),
    ("cpp", 15),
    ("rust", 10),
)
_EXTENSIONS = {
    "python": ".py",
    "javascript": ".js",
    "typescript": ".ts",
    "cpp": ".cpp",
    "rust": ".rs",
}
_WORDS = (
    "alpha",
    "bravo",
    "cache",
    "delta",
    "engine",
    "filter",
    "gateway",
    "handler",
    "index",
    "journal",
    "kernel",
    "ledger",
    "metric",
    "node",
    "offset",
    "parser",
    "query",
    "router",
    "store",
    "token",
    "update",
    "vector",
    "worker",
    "yield",
)

_DECL_DEF_HEADER = "namespace N {\nvoid g();\nstruct S {\nvoid m();\n};\n}\n"
_DECL_DEF_IMPL = "void N::g() {}\nvoid N::S::m() {}\n"
_SAME_LINE_OVERLOAD = "struct S { void f(); void f(int); };\n"
_SEPARATE_LINE_OVERLOAD = "struct T {\nvoid f();\nvoid f(int);\n};\n"


def _spot_name(language: str, index: int) -> str:
    if language in {"javascript", "typescript"}:
        return f"spotFn{index}"
    return f"spot_fn_{index}"


def _file_body(language: str, index: int, rng: random.Random, large: bool) -> str:
    spot = _spot_name(language, index)
    helpers = []
    for j in range(rng.randint(3, 8)):
        word = rng.choice(_WORDS)
        helpers.append(f"{word}_{index}_{j}")
    if language == "python":
        lines = [f'"""Generated module {index}."""', ""]
        for name in helpers:
            lines += [f"def {name}(value):", f"    return value + {index}", ""]
        lines += [f"def {spot}():", f"    return {index}", ""]
        lines += [f"class Widget{index}:", "    def render(self):", f"        return {spot}()", ""]
        if large:
            lines += [f"# filler {index} " + "x" * 90] * 1400
        return "\n".join(lines) + "\n"
    if language in {"javascript", "typescript"}:
        typed = ": number" if language == "typescript" else ""
        lines = []
        for name in helpers:
            lines += [f"export function {name}(value{typed}){typed} {{ return value + {index}; }}"]
        lines += [f"export function {spot}(){typed} {{ return {index}; }}"]
        lines += [f"export class Widget{index} {{ render() {{ return {spot}(); }} }}"]
        if large:
            lines += [f"// filler {index} " + "x" * 90] * 1400
        return "\n".join(lines) + "\n"
    if language == "cpp":
        lines = []
        for name in helpers:
            lines += [f"int {name}(int value) {{ return value + {index}; }}"]
        lines += [f"int {spot}() {{ return {index}; }}"]
        lines += [f"struct Widget{index} {{ int render() {{ return {spot}(); }} }};"]
        if large:
            lines += [f"// filler {index} " + "x" * 90] * 1400
        return "\n".join(lines) + "\n"
    lines = []
    for name in helpers:
        lines += [f"pub fn {name}(value: i32) -> i32 {{ value + {index} }}"]
    lines += [f"pub fn {spot}() -> i32 {{ {index} }}"]
    lines += [
        f"pub struct Widget{index};",
        f"impl Widget{index} {{ pub fn render(&self) -> i32 {{ {spot}() }} }}",
    ]
    if large:
        lines += [f"// filler {index} " + "x" * 90] * 1400
    return "\n".join(lines) + "\n"


def _deep_dir(root: Path, index: int) -> Path:
    segments = [f"level{k}_{(index // (k + 1)) % 5}" for k in range(12)]
    return root.joinpath(*segments)


def generate(
    root: Path, n_files: int, seed: int = 20261221, include_keyword_dense: bool = True
) -> dict:
    """Generate a deterministic corpus of ``n_files`` mixed-language files.

    Returns a manifest with the spot symbol expected in every generated file,
    the large-file paths, the keyword-dense path (when enabled) and the
    embedded fixture paths. Fixture files are written in addition to the
    ``n_files`` generated files.
    """
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    languages: list[str] = []
    for language, weight in _LANGUAGE_WEIGHTS:
        languages += [language] * round(n_files * weight / 100)
    while len(languages) < n_files:
        languages.append("python")
    languages = languages[:n_files]
    rng.shuffle(languages)

    spot: list[tuple[str, str, str]] = []
    large_files: list[str] = []
    for index, language in enumerate(languages):
        directory = _deep_dir(root, index)
        directory.mkdir(parents=True, exist_ok=True)
        large = index % 97 == 0
        path = directory / f"mod_{index}{_EXTENSIONS[language]}"
        path.write_text(_file_body(language, index, rng, large), encoding="utf-8")
        relative = path.relative_to(root).as_posix()
        spot.append((relative, _spot_name(language, index), "function"))
        if large:
            large_files.append(relative)

    fixtures = root / "fixtures"
    fixtures.mkdir(parents=True, exist_ok=True)
    (fixtures / "a.h").write_text(_DECL_DEF_HEADER, encoding="utf-8")
    (fixtures / "a.cpp").write_text(_DECL_DEF_IMPL, encoding="utf-8")
    (fixtures / "overload.cpp").write_text(_SAME_LINE_OVERLOAD, encoding="utf-8")
    (fixtures / "overload2.cpp").write_text(_SEPARATE_LINE_OVERLOAD, encoding="utf-8")

    keyword_dense = None
    if include_keyword_dense:
        dense_path = root / "keyword_dense.py"
        dense_path.write_text(
            "token_" * 10666 + "\n\ndef dense_spot():\n    return 1\n", encoding="utf-8"
        )
        keyword_dense = "keyword_dense.py"

    return {
        "root": str(root),
        "n_files": n_files,
        "seed": seed,
        "spot": spot,
        "large_files": large_files,
        "keyword_dense": keyword_dense,
        "fixtures": {
            "header": "fixtures/a.h",
            "impl": "fixtures/a.cpp",
            "same_line_overload": "fixtures/overload.cpp",
            "separate_line_overload": "fixtures/overload2.cpp",
        },
    }


def rss_mib() -> float:
    """Peak RSS of this process in MiB; 0.0 where unavailable (Windows).

    ``ru_maxrss`` is KiB on Linux and bytes on macOS.
    """
    if resource is None:
        return 0.0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(fraction * len(ordered)))
    return ordered[rank - 1]


def search_p95(
    retrieval: Retrieval, repository_id: int, queries: list[str], mode: str = "keyword"
) -> dict:
    """Time fixed search queries and report p50/p95/max in milliseconds."""
    timings = []
    for query in queries:
        start = time.perf_counter()
        retrieval.search(query, repository_id, mode=mode, limit=10)
        timings.append((time.perf_counter() - start) * 1000)
    return {
        "mode": mode,
        "n": len(timings),
        "p50_ms": _percentile(timings, 0.50),
        "p95_ms": _percentile(timings, 0.95),
        "max_ms": max(timings) if timings else 0.0,
    }


def fit_exponent(points: list[tuple[float, float]]) -> float:
    """Least-squares exponent of ``time ~ n**exponent`` over log-log points."""
    xs = [math.log(n) for n, _ in points]
    ys = [math.log(t) for _, t in points]
    mean_x = sum(xs) / len(xs)
    mean_y = sum(ys) / len(ys)
    numerator = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys, strict=True))
    denominator = sum((x - mean_x) ** 2 for x in xs)
    return numerator / denominator if denominator else 0.0


def measure_scans(db: Database, repository_id: int, touch_relative: str) -> dict:
    """Time the initial scan, an unchanged rescan and a one-file rescan."""
    indexer = Indexer(db)
    start = time.perf_counter()
    initial = indexer.scan(repository_id, embeddings=False)
    initial_seconds = time.perf_counter() - start

    start = time.perf_counter()
    rescan = indexer.scan(repository_id, embeddings=False)
    rescan_seconds = time.perf_counter() - start

    repo_root = Path(Registry(db).get(repository_id)["root"])
    touch_path = repo_root / touch_relative
    touch_path.write_text(touch_path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    start = time.perf_counter()
    one_file = indexer.scan(repository_id, embeddings=False)
    one_file_seconds = time.perf_counter() - start

    return {
        "initial_seconds": initial_seconds,
        "initial": initial,
        "rescan_seconds": rescan_seconds,
        "rescan": rescan,
        "one_file_seconds": one_file_seconds,
        "one_file": one_file,
        "rss_mib": rss_mib(),
    }


def run_scale(root: Path, storage_dir: Path, n_files: int, seed: int = 20261221) -> dict:
    """Generate, scan and measure one corpus size; return a metrics dict."""
    manifest = generate(root, n_files, seed)
    db = Database(Settings(storage_dir=storage_dir))
    repository = Registry(db).register(root)
    scans = measure_scans(db, repository["id"], manifest["spot"][0][0])

    start = time.perf_counter()
    embeddings = Embeddings(db).build()
    embeddings_seconds = time.perf_counter() - start

    retrieval = Retrieval(db)
    queries = [f"spot_fn_{i}" for i in range(0, n_files, max(1, n_files // 25))][:25]
    queries += ["render widget", "generated module", "value return"]
    keyword = search_p95(retrieval, repository["id"], queries, mode="keyword")
    semantic = search_p95(retrieval, repository["id"], queries, mode="semantic")

    stored = {
        (row["path"], row["qualified_name"])
        for row in db.rows(
            "SELECT f.path, s.qualified_name FROM symbols s JOIN files f ON f.id = s.file_id"
        )
    }
    spot_checked = manifest["spot"][:: max(1, n_files // 50)][:50]
    spot_missing = [entry for entry in spot_checked if (entry[0], entry[1]) not in stored]
    decl_def = db.rows(
        "SELECT f.path, s.qualified_name, s.kind FROM symbols s JOIN files f ON f.id = s.file_id "
        "WHERE f.path IN ('fixtures/a.h', 'fixtures/a.cpp') ORDER BY f.path, s.qualified_name"
    )
    return {
        "n_files": n_files,
        "seed": seed,
        "errors": scans["initial"]["errors"],
        "initial_seconds": scans["initial_seconds"],
        "per_file_ms": scans["initial_seconds"] * 1000 / n_files,
        "rescan_seconds": scans["rescan_seconds"],
        "rescan_ratio": scans["rescan_seconds"] / scans["initial_seconds"],
        "one_file_seconds": scans["one_file_seconds"],
        "rss_mib": scans["rss_mib"],
        "embeddings_seconds": embeddings_seconds,
        "embeddings_status": embeddings.get("status"),
        "keyword_search": keyword,
        "semantic_search": semantic,
        "spot_checked": len(spot_checked),
        "spot_missing": spot_missing,
        "decl_def": decl_def,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the JXPI scale harness (B14/V1).")
    parser.add_argument("--sizes", default="2000,10000,50000")
    parser.add_argument("--seed", type=int, default=20261221)
    parser.add_argument("--workdir", default="scale-work")
    args = parser.parse_args()
    workdir = Path(args.workdir)
    points = []
    for size in [int(part) for part in args.sizes.split(",") if part.strip()]:
        metrics = run_scale(
            workdir / f"corpus-{size}", workdir / f"storage-{size}", size, args.seed
        )
        points.append((size, metrics["initial_seconds"]))
        print(json.dumps(metrics, default=str))
    if len(points) >= 2:
        print(json.dumps({"exponent": fit_exponent(points), "points": points}))


if __name__ == "__main__":
    main()
