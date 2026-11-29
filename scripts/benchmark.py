"""Measure real indexing/retrieval on an isolated generated project.

No results or benchmark sources are written into indexed repositories. This is a
bounded synthetic workload, not a claim about arbitrary production monorepos.
"""

from __future__ import annotations

import argparse
import json
import shutil
import tempfile
import threading
import time
import uuid
from pathlib import Path

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.indexer import Indexer
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval


def benchmark(files: int) -> dict:
    root = Path(tempfile.gettempdir()).resolve() / ("jxpi-benchmark-" + uuid.uuid4().hex)
    root.mkdir()
    project = root / "project"
    project.mkdir()
    peak = 0
    stop = threading.Event()

    def sample_memory():
        nonlocal peak
        try:
            import psutil

            process = psutil.Process()
            while not stop.wait(0.02):
                peak = max(peak, process.memory_info().rss)
        except ImportError:
            pass

    thread = threading.Thread(target=sample_memory, daemon=True)
    thread.start()
    try:
        for index in range(files):
            (project / f"service_{index}.py").write_text(
                f'''"""Account authorization service {index}."""
def validate_account_{index}(account):
    """Validate account permissions before database access."""
    return bool(account)

def handle_request_{index}(account):
    return validate_account_{index}(account)
''',
                encoding="utf-8",
            )
        db = Database(Settings(storage_dir=root / "data"))
        repo = Registry(db).register(project)
        initial = Indexer(db).scan(repo["id"])
        incremental = Indexer(db).scan(repo["id"])
        (project / "service_0.py").write_text(
            "def revised_account_check(account):\n    return bool(account)\n"
        )
        changed = Indexer(db).scan(repo["id"])
        times = {}
        for mode in ("keyword", "semantic", "hybrid"):
            samples = []
            for _ in range(5):
                started = time.perf_counter()
                hits = Retrieval(db).search("account permissions", mode=mode, limit=5)
                assert hits
                samples.append(round((time.perf_counter() - started) * 1000, 3))
            times[mode] = {"milliseconds": samples, "median_ms": sorted(samples)[len(samples) // 2]}
        return {
            "files": files,
            "initial_scan": initial,
            "unchanged_scan": incremental,
            "one_file_change": changed,
            "search": times,
            "peak_process_rss_bytes": peak,
            "database_bytes": db.path.stat().st_size,
            "integrity": db.integrity(),
            "scope": "Synthetic short Python modules, local disk, two parser workers; not a large monorepo guarantee",
        }
    finally:
        stop.set()
        thread.join(timeout=2)
        assert root.is_relative_to(Path(tempfile.gettempdir()).resolve())
        shutil.rmtree(root)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--home", type=Path, required=True, help="External JXPI home for reports")
    parser.add_argument("--files", type=int, default=250)
    args = parser.parse_args()
    if not 10 <= args.files <= 10000:
        parser.error("files must be 10–10000")
    settings = Settings.load(args.home)
    settings.initialize()
    result = benchmark(args.files)
    output = settings.storage_dir / "exports/performance.json"
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"report": str(output), **result}, indent=2))


if __name__ == "__main__":
    main()
