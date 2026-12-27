"""Bounded parallel parsing, atomic file replacement and full reconciliation."""

from __future__ import annotations

import hashlib
import json
import math
import os
import posixpath
import re
import sqlite3
import sys
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .db import Database, now
from .locking import writer_lock
from .parsers import Parsed, collect_scopes, header_error_flags, parse, parser_revision
from .registry import Registry, git_state, language, project_metadata, sniff_header
from .security import SafetyError, decode_source, digest, excluded, is_link, read_source, redact

# Run-008 D1-B: two-pass C/C++ scope classification. Pass 1 collects
# the namespace/class scope paths declared by every C/C++ file in the
# repository (sidecar-cached by content hash), unions them, and folds
# a hash of the union into each C/C++ file's parser revision so a
# scope-set change reparses exactly the C/C++ subset. Per-file,
# per-path-length, union count/byte, cumulative retained-entry byte,
# and sidecar-byte caps bound the sidecar, the union, and pass-1
# memory; beyond a union cap the scan falls back to per-file scopes
# only and records a limitation, and beyond the retained-entry byte
# bound sidecar retention is dropped (labelled) for that scan.
_CPP_SUFFIXES = {".c", ".cpp", ".cc", ".h", ".hpp"}
# t12 return loop (Fix 1): files per scan commit unit. Scan holds one
# connection/transaction across read batches and commits every this
# many processed files, amortizing fsync over the unit instead of
# paying it per 8-file read batch (6,251 commits at 50k files).
_COMMIT_BATCH_FILES = 512
_PER_FILE_SCOPE_CAP = 5000
_UNION_SCOPE_CAP = 200_000
_SCOPE_CACHE_NAME = "scope-cache.json"
# e12 SEC-C: sidecar byte bound on write and load (oversize load is
# rejected as a cache miss and labelled; oversize write is skipped
# and labelled) and the stored scope-path length cap matching
# parsers._MAX_QUALIFIED_LENGTH.
_SCOPE_CACHE_MAX_BYTES = 64 * 1024 * 1024
_SCOPE_PATH_MAX_LENGTH = 1024
# e13 SEC-C2: cumulative byte bounds across files (the per-file and
# count caps alone let a sub-MB crafted repo retain >70M entry chars
# across 14 files). Both bounds are 48 MiB = 3/4 of the 64 MiB
# sidecar bound: retained entries that fit leave headroom for JSON
# punctuation/keys and other repositories sharing the sidecar, and
# the union bound matches the retention bound so classification
# stays exact whenever retention fits. Accounted bytes include a
# per-entry overhead allowance (string header + list/set slots), so
# many tiny paths are bounded by count as well as by raw chars; the
# union shares string objects with retained entries, so counting
# both is conservative. Past the retention bound the entries are
# dropped (labelled, sidecar not rewritten, collection repeats next
# scan); past a union bound the sets are freed and classification
# falls back to per-file scopes (labelled).
_SCOPE_ENTRY_BYTES_MAX = 48 * 1024 * 1024
_UNION_SCOPE_BYTES_MAX = 48 * 1024 * 1024
_SCOPE_ENTRY_OVERHEAD_BYTES = 64
_SCOPE_FILE_OVERHEAD_BYTES = 256
_JSON_SPECIAL_RE = re.compile(r'["\\\x00-\x1f]')


def _utf8_len(value: str) -> int:
    """UTF-8 byte length without materializing more than one string."""
    if value.isascii():
        return len(value)
    try:
        return len(value.encode("utf-8"))
    except UnicodeEncodeError:
        # Lone surrogates can only arrive via a crafted sidecar;
        # account an upper bound instead of crashing the scan.
        return 3 * len(value)


def _json_string_bytes(value: str) -> int:
    """Exact ``json.dumps(..., ensure_ascii=False)`` size of a string."""
    # Raises UnicodeEncodeError on lone surrogates (crafted sidecar);
    # the estimator turns that into a refused write.
    size = 2 + (len(value) if value.isascii() else len(value.encode("utf-8")))
    if _JSON_SPECIAL_RE.search(value):
        for char in _JSON_SPECIAL_RE.findall(value):
            size += 1 if char in '"\\\b\f\n\r\t' else 5
    return size


def _estimate_json_bytes(value, limit: int | None = None) -> int | None:
    """Upper-bound JSON size estimate, computed without serializing.

    Depth-capped recursion (breadth is looped, and the walk aborts
    as soon as the running total passes ``limit``) so a deeply
    nested or very wide crafted sidecar value is refused rather
    than recursing or materializing a work stack; returns None for
    shapes ``json.dumps`` could not faithfully bound here
    (non-string dict keys, unknown types, lone surrogates,
    excessive depth). Exact for the sidecar's own structure
    (dict/list/str/int), including default separators and string
    escapes, so a payload exactly at the byte bound still writes.
    """
    if limit is None:
        limit = _SCOPE_CACHE_MAX_BYTES
    total = 0

    def visit(item, depth: int) -> None:
        nonlocal total
        if depth > 12:
            raise ValueError("sidecar nesting too deep to estimate")
        if isinstance(item, dict):
            total += 2 + 2 * max(0, len(item) - 1)
            for key, child in item.items():
                if not isinstance(key, str):
                    raise ValueError("non-string sidecar key")
                total += _json_string_bytes(key) + 2
                if total > limit:
                    raise OverflowError
                visit(child, depth + 1)
        elif isinstance(item, (list, tuple)):
            total += 2 + 2 * max(0, len(item) - 1)
            for child in item:
                if total > limit:
                    raise OverflowError
                visit(child, depth + 1)
        elif isinstance(item, str):
            total += _json_string_bytes(item)
        elif isinstance(item, bool) or item is None:
            total += 5
        elif isinstance(item, int):
            total += len(str(item))
        elif isinstance(item, float):
            total += max(len(repr(item)), 8)
        else:
            raise ValueError("unestimable sidecar value")
        if total > limit:
            raise OverflowError

    try:
        visit(value, 0)
    except OverflowError:
        return total
    except (UnicodeEncodeError, ValueError):
        return None
    return total


def _retained_estimate(value, limit: int | None = None) -> int | None:
    """Accounted in-memory bytes for a loaded sidecar fragment.

    Counts string bytes plus the per-node overhead allowance, so a
    parsed sidecar of many tiny strings cannot expand past the
    retained-entry bound unnoticed. Depth-capped with early exit
    past ``limit``; None for excessive depth.
    """
    if limit is None:
        limit = _SCOPE_ENTRY_BYTES_MAX
    total = 0

    def visit(item, depth: int) -> None:
        nonlocal total
        if depth > 12:
            raise ValueError("sidecar nesting too deep to estimate")
        total += _SCOPE_ENTRY_OVERHEAD_BYTES
        if isinstance(item, dict):
            for key, child in item.items():
                if isinstance(key, str):
                    total += _utf8_len(key)
                if total > limit:
                    raise OverflowError
                visit(child, depth + 1)
        elif isinstance(item, (list, tuple)):
            for child in item:
                if total > limit:
                    raise OverflowError
                visit(child, depth + 1)
        elif isinstance(item, str):
            total += _utf8_len(item)
        if total > limit:
            raise OverflowError

    try:
        visit(value, 0)
    except OverflowError:
        return total
    except ValueError:
        return None
    return total


def _parse_cpu_max(text: str) -> float | None:
    """Parse a cgroup v2 ``cpu.max`` body ("MAX PERIOD", microseconds).

    Returns the finite quota in CPUs, ``math.inf`` for ``max``, or
    ``None`` when the body is unparseable.
    """
    parts = text.split()
    if len(parts) != 2:
        return None
    quota, period = parts
    if quota == "max":
        return math.inf
    try:
        quota_us, period_us = int(quota), int(period)
    except ValueError:
        return None
    if quota_us <= 0 or period_us <= 0:
        return None
    return quota_us / period_us


def _parse_cfs_quota(quota_us: int, period_us: int) -> float | None:
    """Parse cgroup v1 ``cpu.cfs_quota_us``/``cpu.cfs_period_us`` values."""
    if period_us <= 0:
        return None
    if quota_us < 0:
        return math.inf
    if quota_us == 0:
        return None
    return quota_us / period_us


def _cgroup_ancestors(root: Path, relative: str) -> list[Path]:
    """Cgroup directories from leaf to ``root`` for a /proc cgroup path."""
    parts = [part for part in relative.split("/") if part not in ("", ".", "..")]
    chain = [root]
    current = root
    for part in parts:
        current = current / part
        chain.append(current)
    return list(reversed(chain))


def _cgroup_cpu_quota(
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    proc_cgroup: Path = Path("/proc/self/cgroup"),
) -> float | None:
    """Effective cgroup CPU quota in CPUs, or ``None`` when undetectable.

    Walks the process's cgroup path from leaf to root taking the
    minimum finite quota (an ancestor quota binds descendants).
    Returns ``math.inf`` when a quota file is present but unlimited,
    and ``None`` when no quota file exists at any level -- e.g. a
    container without the cpu controller delegated, where the host
    quota is invisible from inside and affinity overstates the budget.
    """
    try:
        entries = proc_cgroup.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    v2_path: str | None = None
    v1_path: str | None = None
    for entry in entries:
        fields = entry.split(":", 2)
        if len(fields) != 3:
            continue
        hierarchy, controllers, path = fields
        if hierarchy == "0" and controllers == "":
            v2_path = path
        elif "cpu" in controllers.split(","):
            v1_path = path
    finite: list[float] = []
    seen_file = False
    if v2_path is not None:
        for directory in _cgroup_ancestors(cgroup_root, v2_path):
            try:
                body = (directory / "cpu.max").read_text(encoding="utf-8")
            except OSError:
                continue
            seen_file = True
            parsed = _parse_cpu_max(body)
            if parsed is not None and math.isfinite(parsed):
                finite.append(parsed)
    if v1_path is not None:
        for directory in _cgroup_ancestors(cgroup_root / "cpu", v1_path):
            try:
                quota_us = int((directory / "cpu.cfs_quota_us").read_text(encoding="utf-8"))
                period_us = int((directory / "cpu.cfs_period_us").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            seen_file = True
            parsed = _parse_cfs_quota(quota_us, period_us)
            if parsed is not None and math.isfinite(parsed):
                finite.append(parsed)
    if finite:
        return min(finite)
    return math.inf if seen_file else None


def _affinity_count() -> int:
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count() or 1


def _effective_workers(
    configured: int,
    quota: float | None,
    affinity: int,
    platform: str,
) -> int:
    """Parse-thread count for scan, capped by the CPU budget.

    ``configured`` (``Settings.workers``) is an upper bound. A finite
    cgroup quota caps workers at ``floor(quota)`` so parse threads
    never oversubscribe the CPU budget the store thread also needs.
    An unlimited quota caps at CPU affinity. An undetectable quota
    on Linux means a container without the cpu controller delegated
    -- the host quota is invisible and affinity overstates the
    budget -- so sizing falls back to one parse worker; off Linux
    (no cgroup), affinity is the budget. Never below 1. Measured
    basis (t12 loop 2, 10k corpus): a second parse thread stretched
    the per-file ``_read`` median from 3.1 ms to 6.6 ms under a
    1.5-CPU budget, while stores ran fastest (0.84 ms median) with
    no reader concurrent.
    """
    if quota is None:
        cap = 1 if platform.startswith("linux") else max(1, affinity)
    elif math.isinf(quota):
        cap = max(1, affinity)
    else:
        cap = max(1, math.floor(quota))
    return max(1, min(configured, cap))


def _header_language(path: Path, text: str) -> str:
    """Single seam for ``.h`` language determination (run-008 D1-B).

    For ``.h`` files this composes the content sniff:
    ``registry.sniff_header`` over ``parsers.header_error_flags``
    (both grammars' error flags plus the strong-marker rule, t02
    section 8). Every other suffix keeps the suffix-based registry
    language. Pass 1 and ``_read`` both route ``.h`` files through
    here so the sniff applies everywhere and exactly once per read.
    """
    if path.suffix.lower() == ".h":
        return sniff_header(text, *header_error_flags(text))
    return language(path)


def walk_files(root: Path, extra: list[str]):
    def error(exc: OSError):
        # A failed directory read must abort reconciliation, never delete unseen rows.
        raise exc

    for current, dirs, files in os.walk(root, followlinks=False, onerror=error):
        current = Path(current)
        dirs[:] = sorted(
            d
            for d in dirs
            if not excluded((current / d).relative_to(root), extra)
            and not is_link(current / d)
            and not ((current / d) / ".git").exists()
        )
        for filename in sorted(files):
            path = current / filename
            rel = path.relative_to(root)
            if not excluded(rel, extra) and not is_link(path) and language(path) != "unknown":
                yield rel.as_posix()


def _insert(conn, table: str, data: dict) -> int:
    # Table and column identifiers are internal constants, never caller-supplied.
    keys = ",".join(data)
    return conn.execute(
        f"INSERT INTO {table}({keys}) VALUES({','.join('?' for _ in data)})", tuple(data.values())
    ).lastrowid


def _json(value) -> str:
    return redact(json.dumps(value, ensure_ascii=False))


def _redact_value(value):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [_redact_value(v) for v in value]
    if isinstance(value, dict):
        return {k: _redact_value(v) for k, v in value.items()}
    return value


def _redact_parsed(parsed: Parsed) -> Parsed:
    """Redact extracted metadata after AST/syntax parsing so redaction never breaks syntax."""
    parsed.errors = [_redact_value(e) for e in parsed.errors]
    for attr in (
        "symbols",
        "imports",
        "exports",
        "calls",
        "inheritance",
        "endpoints",
        "models",
        "tables",
        "configurations",
        "dependencies",
    ):
        setattr(parsed, attr, [_redact_value(item) for item in getattr(parsed, attr)])
    return parsed


# run-010 Stage 1 substrate (design sections 2 and 5): one candidate
# helper preserving both legacy candidate forms byte-identically, and
# one row-builder shared by the full rebuild (e04) and the incremental
# path (e06). The two legacy forms diverge observably -- IMPORTS
# resolves "./" and "../" specifiers and tries TS/JS extensions,
# CALLS/INHERITS applies dotted-level logic to every dot-prefixed
# module (so "./util" yields "/util.py" candidates that never match)
# -- and unifying them would change resolution behaviour, so the
# divergence is kept behind the ``kind`` mode parameter.
_IMPORTS_EXTENSIONS = (".py", "/__init__.py", ".ts", ".tsx", ".js", "/index.ts", "/index.js")
_CALLS_EXTENSIONS = (".py", "/__init__.py")


def _module_base(module: str, importer_path: str, *, slash_forms: bool) -> str:
    """Legacy module-to-path base for one import specifier.

    ``slash_forms`` (IMPORTS) resolves ``./``/``../`` specifiers
    against the importer's directory; without it (CALLS/INHERITS)
    every dot-prefixed module takes the dotted-level walk, including
    the leading-slash result for ``./util``.
    """
    if module.startswith("."):
        if slash_forms and (module.startswith("./") or module.startswith("../")):
            return posixpath.normpath((Path(importer_path).parent / module).as_posix())
        levels = len(module) - len(module.lstrip("."))
        parent = Path(importer_path).parent
        for _ in range(levels - 1):
            parent = parent.parent
        return (parent / module.lstrip(".").replace(".", "/")).as_posix()
    return module.replace(".", "/")


def _candidates(module: str, importer_path: str, *, kind: str) -> tuple[str, ...]:
    """Candidate file paths for ``module`` imported by ``importer_path``.

    ``kind="imports"``: the legacy ``_resolve_graph`` list (<=14).
    ``kind="calls"``: the legacy ``_resolve_cached`` list (<=4).
    Deduped, order-preserved, byte-identical to the pre-run-010
    output for every (module, importer_path), including the
    calls-mode ``./`` leading-slash quirk.
    """
    if kind == "imports":
        base = _module_base(module, importer_path, slash_forms=True)
        extensions = _IMPORTS_EXTENSIONS
    elif kind == "calls":
        base = _module_base(module, importer_path, slash_forms=False)
        extensions = _CALLS_EXTENSIONS
    else:
        raise ValueError(f"unknown candidate kind: {kind!r}")
    plain = [base + extension for extension in extensions]
    return tuple(dict.fromkeys(plain + ["src/" + value for value in plain]))


def _resolve_cached(
    file_id: int,
    path: str,
    name: str,
    file_symbols: dict[int, set[str]],
    path_symbols: dict[str, set[str]],
    file_imports: dict[int, list[dict]],
) -> tuple[str, float]:
    """Resolve a call/inheritance name to (target, confidence).

    Exact local and imported names only; dynamic receiver types are
    never inferred. Module-level so all graph row-building callers
    share one implementation.
    """
    if name in file_symbols.get(file_id, ()):
        return path + "::" + name, 0.95
    first, *rest = name.split(".")
    for item in file_imports.get(file_id, ()):
        bound = item["alias"] or item["name"] or item["module"].split(".")[0]
        if first != bound:
            continue
        module = item["module"]
        qualified = ".".join(([item["name"]] if item["name"] else []) + rest)
        matches = [
            candidate
            for candidate in _candidates(module, path, kind="calls")
            if qualified in path_symbols.get(candidate, ())
        ]
        if len(matches) == 1:
            return matches[0] + "::" + qualified, 0.9
    return "unresolved:" + name, 0.35


def _build_graph_rows(
    repo_id: int,
    imports_rows,
    calls_rows,
    inheritance_rows,
    file_symbols: dict[int, set[str]],
    path_symbols: dict[str, set[str]],
    file_imports: dict[int, list[dict]],
    file_paths,
):
    """Build (imports_out, calls_out, inherits_out) relationship rows.

    Produces exactly the tuples the pre-run-010 per-row inserts
    produced, in input (fetch) order, kinds in IMPORTS -> CALLS ->
    INHERITS order. IMPORTS rows carry no details column (schema
    default ``'{}'``); CALLS rows carry the resolution details JSON.
    Callers insert with ``executemany`` under the same
    ``INSERT OR IGNORE`` shapes, so insertion order -- and therefore
    row ids on the full path -- is preserved.
    """
    imports_out = []
    for row in imports_rows:
        module = row["module"]
        found = [
            candidate
            for candidate in _candidates(module, row["path"], kind="imports")
            if candidate in file_paths
        ]
        target = found[0] if len(found) == 1 else "module:" + module
        imports_out.append(
            (
                repo_id,
                row["file_id"],
                row["path"],
                target,
                "IMPORTS",
                row["line"],
                0.9 if len(found) == 1 else 0.5,
            )
        )
    calls_out = []
    for row in calls_rows:
        target, confidence = _resolve_cached(
            row["file_id"], row["path"], row["callee"], file_symbols, path_symbols, file_imports
        )
        calls_out.append(
            (
                repo_id,
                row["file_id"],
                row["path"] + "::" + row["caller"],
                target,
                "CALLS",
                row["line"],
                min(confidence, row["confidence"]),
                _json(
                    {
                        "resolution": "static"
                        if confidence >= 0.8
                        else "unresolved dynamic or external call"
                    }
                ),
            )
        )
    inherits_out = []
    for row in inheritance_rows:
        target, confidence = _resolve_cached(
            row["file_id"], row["path"], row["parent"], file_symbols, path_symbols, file_imports
        )
        inherits_out.append(
            (
                repo_id,
                row["file_id"],
                row["path"] + "::" + row["child"],
                target,
                "INHERITS",
                row["line"],
                min(confidence, row["confidence"]),
            )
        )
    return imports_out, calls_out, inherits_out


class Indexer:
    def __init__(self, db: Database):
        self.db = db
        self.settings = db.settings
        self.registry = Registry(db)

    def _read(
        self,
        root: Path,
        path: str,
        force: bool,
        existing: dict[str, tuple[str, str]] | None = None,
        context: tuple[str, str, tuple[set[str], set[str]] | None] | None = None,
    ):
        # ``context`` is the D1-B pass-1 result for C/C++ files:
        # (language, effective revision, repository scope sets). When
        # present it replaces language/revision re-derivation so the
        # scope hash folded into the revision is the one pass 1
        # computed for this scan. Non-C/C++ files never carry a
        # context and follow the original path unchanged.
        try:
            data, stat = read_source(
                root, path, self.settings.max_file_size, self.settings.exclusions
            )
            content_hash = digest(data)
            raw_text: str | None = None
            if context is not None:
                lang, revision, repo_scopes = context
            else:
                lang = language(Path(path))
                repo_scopes = None
                if Path(path).suffix.lower() == ".h":
                    # Route .h through the sniff seam before the cache
                    # check so the revision below keys on the sniffed
                    # language. Decoding here cannot newly fail a
                    # cache hit: identical bytes decoded successfully
                    # when they were stored.
                    raw_text = decode_source(data)
                    lang = _header_language(Path(path), raw_text)
                # Parser revisions are part of the incremental cache key.
                revision = parser_revision(lang)
            if existing is not None:
                cached = existing.get(path)
                if cached and cached == (content_hash, revision) and not force:
                    return path, "unchanged", (stat.st_size, stat.st_mtime_ns), None
            else:
                old = self.db.rows(
                    "SELECT f.content_hash,f.parser_version FROM files f JOIN repositories r ON r.id=f.repository_id WHERE r.root=? AND f.path=?",
                    (str(root), path),
                )
                if (
                    old
                    and old[0]["content_hash"] == content_hash
                    and old[0]["parser_version"] == revision
                    and not force
                ):
                    return path, "unchanged", (stat.st_size, stat.st_mtime_ns), None
            if raw_text is None:
                raw_text = decode_source(data)
            parsed = _redact_parsed(parse(Path(path), raw_text, lang, repo_scopes=repo_scopes))
            parsed.version = revision
            text = redact(raw_text)
            # The threaded language rides in the values tuple so _store
            # records the language the file was actually parsed as
            # (a sniffed .h must not be stored as "c").
            return (
                path,
                "changed",
                (content_hash, stat.st_size, stat.st_mtime_ns, text, lang),
                parsed,
            )
        except (OSError, ValueError, UnicodeError) as exc:
            return (
                path,
                "error",
                type(exc).__name__
                + ": "
                + (str(exc) if isinstance(exc, SafetyError) else "Source unreadable or not UTF-8"),
                None,
            )

    def _store(
        self,
        conn,
        repo: dict,
        job: int,
        path: str,
        values: tuple,
        parsed: Parsed,
        revision: str | None,
    ) -> None:
        content_hash, size, mtime_ns, text, lang = values
        old = conn.execute(
            "SELECT id FROM files WHERE repository_id=? AND path=?", (repo["id"], path)
        ).fetchone()
        timestamp = now()
        _insert(
            conn,
            "git_file_changes",
            dict(
                repository_id=repo["id"],
                revision=revision,
                path=path,
                kind="modified" if old else "created",
                observed_at=timestamp,
            ),
        )
        if old:
            file_id = old[0]
            for table in (
                "symbols",
                "imports",
                "exports",
                "calls",
                "inheritance",
                "api_endpoints",
                "database_models",
                "database_tables",
                "dependencies",
                "documentation",
                "configuration_items",
                "tests",
                "knowledge_documents",
                "architecture_relationships",
            ):
                conn.execute(f"DELETE FROM {table} WHERE file_id=?", (file_id,))
            conn.execute(
                "UPDATE files SET language=?,size=?,mtime_ns=?,content_hash=?,parser=?,parser_version=?,parse_status=?,confidence=?,errors=?,indexed_at=?,revision=?,seen_job=? WHERE id=?",
                (
                    lang,
                    size,
                    mtime_ns,
                    content_hash,
                    parsed.parser,
                    parsed.version,
                    parsed.status,
                    parsed.confidence,
                    _json(parsed.errors),
                    timestamp,
                    revision,
                    job,
                    file_id,
                ),
            )
        else:
            file_id = _insert(
                conn,
                "files",
                dict(
                    repository_id=repo["id"],
                    path=path,
                    language=lang,
                    size=size,
                    mtime_ns=mtime_ns,
                    content_hash=content_hash,
                    parser=parsed.parser,
                    parser_version=parsed.version,
                    parse_status=parsed.status,
                    confidence=parsed.confidence,
                    errors=_json(parsed.errors),
                    indexed_at=timestamp,
                    revision=revision,
                    seen_job=job,
                ),
            )
        conn.execute(
            "INSERT OR IGNORE INTO file_versions(file_id,content_hash,revision,indexed_at) VALUES(?,?,?,?)",
            (file_id, content_hash, revision, timestamp),
        )
        # Directory rows are collected by scan() into a distinct-path
        # set and flushed once per commit unit (t12 Fix 1); inserting
        # per file here cost ~12 statements per file at depth 12.

        def edge(source, target, kind, line=1, confidence=1.0, details=None):
            conn.execute(
                "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence,details) VALUES(?,?,?,?,?,?,?,?)",
                (repo["id"], file_id, source, target, kind, line, confidence, _json(details or {})),
            )

        edge("repository:" + str(repo["id"]), path, "CONTAINS")
        for item in parsed.symbols:
            sid = _insert(conn, "symbols", dict(file_id=file_id, **item))
            _insert(
                conn,
                "symbol_locations",
                dict(
                    symbol_id=sid,
                    line=item["start_line"],
                    end_line=item["end_line"],
                    # Schema v3 (run-009): real column, was always 0.
                    column_number=item.get("start_column", 0),
                ),
            )
            edge(
                path,
                path + "::" + item["qualified_name"],
                "DEFINES",
                item["start_line"],
                item["confidence"],
            )
            if item["kind"] == "interface":
                _insert(conn, "interfaces", dict(symbol_id=sid, name=item["name"]))
            if (
                item["name"].startswith("test_")
                or any(part.lower() in {"test", "tests", "__tests__"} for part in Path(path).parts)
                or Path(path).name.startswith("test_")
            ):
                _insert(
                    conn,
                    "tests",
                    dict(
                        file_id=file_id,
                        symbol_id=sid,
                        name=item["qualified_name"],
                        framework="pytest/unittest" if Path(path).suffix == ".py" else "unknown",
                        line=item["start_line"],
                    ),
                )
                edge(path + "::" + item["qualified_name"], path, "TESTS", item["start_line"], 0.6)
        for table, items in (
            ("imports", parsed.imports),
            ("exports", parsed.exports),
            ("calls", parsed.calls),
            ("inheritance", parsed.inheritance),
            ("configuration_items", parsed.configurations),
        ):
            for item in items:
                if table == "configuration_items":
                    conn.execute(
                        "INSERT OR IGNORE INTO configuration_items(file_id,name,kind,line) VALUES(?,?,?,?)",
                        (file_id, item["name"], item["kind"], item["line"]),
                    )
                else:
                    _insert(conn, table, dict(file_id=file_id, **item))
        for item in parsed.imports:
            edge(path, "module:" + item["module"], "IMPORTS", item["line"], 0.8)
        for item in parsed.exports:
            edge(path, path + "::" + item["name"], "EXPORTS", item["line"], 0.9)
        for item in parsed.endpoints:
            data = dict(item)
            data["details"] = _json(data["details"])
            endpoint_id = _insert(conn, "api_endpoints", dict(file_id=file_id, **data))
            edge(
                "api:" + str(endpoint_id),
                path + "::" + item["handler"],
                "EXPOSES",
                item["line"],
                item["confidence"],
            )
        for item in parsed.models:
            data = dict(item)
            data["details"] = _json(data["details"])
            _insert(conn, "database_models", dict(file_id=file_id, **data))
            edge(
                path + "::" + item["name"],
                "table:" + item["table_name"],
                "REFERENCES",
                item["line"],
                0.8,
            )
        for item in parsed.tables:
            data = dict(item)
            columns = data.pop("columns")
            data["details"] = _json(data["details"])
            table_id = _insert(conn, "database_tables", dict(file_id=file_id, **data))
            for column in columns:
                _insert(conn, "database_columns", dict(table_id=table_id, **column))
        for item in parsed.dependencies:
            conn.execute(
                "INSERT OR IGNORE INTO dependencies(file_id,name,version,kind,line) VALUES(?,?,?,?,?)",
                (file_id, item["name"], item["version"], item["kind"], item["line"]),
            )
            edge(path, "dependency:" + item["name"], "DEPENDS_ON", item["line"], 0.95)
        # SQL statement references are lexical evidence, not verified execution.
        import re

        for match in re.finditer(
            r"(?i)\b(SELECT\b[^;\n]*?\bFROM|INSERT\s+INTO|UPDATE|DELETE\s+FROM|JOIN)\s+[\"`\[]?([\w.]+)",
            text,
        ):
            line = text.count("\n", 0, match.start()) + 1
            enclosing = [
                s
                for s in parsed.symbols
                if s["kind"] in {"function", "method"} and s["start_line"] <= line <= s["end_line"]
            ]
            owner = (
                min(enclosing, key=lambda s: s["end_line"] - s["start_line"])["qualified_name"]
                if enclosing
                else "<module>"
            )
            kind = "READS_FROM" if match[1].upper().startswith(("SELECT", "JOIN")) else "WRITES_TO"
            edge(
                path + "::" + owner,
                "table:" + match[2],
                kind,
                line,
                0.65,
                {"origin": "SQL statement expression; runtime execution unverified"},
            )
        kind = "documentation" if lang in {"markdown", "text"} else "source"
        if kind == "documentation":
            _insert(
                conn,
                "documentation",
                dict(
                    file_id=file_id,
                    title=text.splitlines()[0][:200] if text else path,
                    kind="documentation",
                ),
            )
        document = _insert(
            conn,
            "knowledge_documents",
            dict(
                repository_id=repo["id"],
                file_id=file_id,
                kind=kind,
                title=path,
                body=text,
                source_hash=content_hash,
                created_at=timestamp,
            ),
        )
        lines = text.splitlines()
        ordinal, start, buffer, chars = 0, 1, [], 0
        for number, line in enumerate(lines, 1):
            # Split individual long lines too; the line reference stays exact.
            for segment in (line[i : i + 4000] for i in range(0, max(len(line), 1), 4000)):
                if buffer and (len(buffer) >= 60 or chars + len(segment) > 8000):
                    body = "\n".join(buffer)
                    _insert(
                        conn,
                        "knowledge_chunks",
                        dict(
                            document_id=document,
                            ordinal=ordinal,
                            start_line=start,
                            end_line=number - 1 if number > start else number,
                            body=body,
                            content_hash=digest(body.encode()),
                        ),
                    )
                    ordinal += 1
                    buffer = []
                    chars = 0
                    start = number
                buffer.append(segment)
                chars += len(segment)
        if buffer:
            body = "\n".join(buffer)
            _insert(
                conn,
                "knowledge_chunks",
                dict(
                    document_id=document,
                    ordinal=ordinal,
                    start_line=start,
                    end_line=max(start, len(lines)),
                    body=body,
                    content_hash=digest(body.encode()),
                ),
            )

    @staticmethod
    def _insert_graph_rows(conn, imports_out, calls_out, inherits_out) -> None:
        """Insert built graph rows in IMPORTS -> CALLS -> INHERITS order."""
        conn.executemany(
            "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence) VALUES(?,?,?,?,?,?,?)",
            imports_out,
        )
        conn.executemany(
            "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence,details) VALUES(?,?,?,?,?,?,?,?)",
            calls_out,
        )
        conn.executemany(
            "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence) VALUES(?,?,?,?,?,?,?)",
            inherits_out,
        )

    def _full_resolve(self, conn, repo_id: int) -> None:
        """Repo-wide rebuild of CALLS/INHERITS/IMPLEMENTS/IMPORTS rows.

        run-010 e04 (Stage 1 substrate): the full rebuild keeps its
        SELECT texts byte-identical (no added ORDER BY) and builds
        rows through the shared ``_build_graph_rows`` in fetch order,
        inserting with ``executemany`` under the same
        ``INSERT OR IGNORE`` shapes in the same transaction, so row
        ids reproduce exactly.
        """
        conn.execute(
            "DELETE FROM architecture_relationships WHERE repository_id=? AND kind IN ('CALLS','INHERITS','IMPLEMENTS','IMPORTS')",
            (repo_id,),
        )
        file_paths = {
            row["path"]
            for row in conn.execute("SELECT path FROM files WHERE repository_id=?", (repo_id,))
        }
        file_symbols: dict[int, set[str]] = {}
        path_symbols: dict[str, set[str]] = {}
        for row in conn.execute(
            "SELECT s.file_id,f.path,s.qualified_name FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.repository_id=?",
            (repo_id,),
        ):
            file_symbols.setdefault(row["file_id"], set()).add(row["qualified_name"])
            path_symbols.setdefault(row["path"], set()).add(row["qualified_name"])
        file_imports: dict[int, list[dict]] = {}
        all_imports = conn.execute(
            "SELECT i.*,f.path FROM imports i JOIN files f ON f.id=i.file_id WHERE f.repository_id=?",
            (repo_id,),
        ).fetchall()
        for row in all_imports:
            file_imports.setdefault(row["file_id"], []).append(dict(row))
        calls_rows = conn.execute(
            "SELECT c.*,f.path FROM calls c JOIN files f ON f.id=c.file_id WHERE f.repository_id=?",
            (repo_id,),
        ).fetchall()
        inheritance_rows = conn.execute(
            "SELECT i.*,f.path FROM inheritance i JOIN files f ON f.id=i.file_id WHERE f.repository_id=?",
            (repo_id,),
        ).fetchall()
        imports_out, calls_out, inherits_out = _build_graph_rows(
            repo_id,
            all_imports,
            calls_rows,
            inheritance_rows,
            file_symbols,
            path_symbols,
            file_imports,
            file_paths,
        )
        self._insert_graph_rows(conn, imports_out, calls_out, inherits_out)

    @staticmethod
    def _chunks(values, size: int = 500):
        values = list(values)
        for start in range(0, len(values), size):
            yield values[start : start + size]

    def _compute_affected(self, conn, repo_id: int, seed: set[str], file_count: int) -> dict:
        """Affected-neighbourhood computation (run-010 design section 3.2).

        A file's CALLS/INHERITS/IMPORTS rows depend only on its own
        symbols/imports/calls/inheritance rows, on the existence of
        its candidate paths, and on the symbol sets of its candidate
        paths. All three channels change only when the file itself
        or one of its candidate-union paths is in the seed, so the
        affected set is the seed's surviving files plus every
        importer whose candidate union (imports-kind and calls-kind)
        intersects the seed. Candidate results depend only on
        (module, importer directory) and are cached per
        (module, directory, kind) for this call. No symbol-set
        refinement: re-resolving an importer whose inputs did not
        change reproduces identical rows.

        e11 trim (identical affected set): the seed's surviving
        files are looked up by path instead of loading every
        (id, path) in the repository, importer ids come from the
        imports rows themselves, file_count is the caller's count
        (no second count), and the repo-wide resolve-row total is
        capped per table at 2*rows_affected+1 -- the only consumer
        is the majority test 2*rows_affected > rows_all, and the
        capped sum decides it identically: if any table reaches
        the cap its true count alone exceeds 2*rows_affected, and
        if none does every per-table count is exact.
        """
        affected_paths: set[str] = set()
        affected_ids: set[int] = set()
        for chunk in self._chunks(sorted(seed)):
            placeholders = ",".join("?" for _ in chunk)
            for row in conn.execute(
                f"SELECT id,path FROM files WHERE repository_id=? AND path IN ({placeholders})",
                (repo_id, *chunk),
            ):
                affected_paths.add(row["path"])
                affected_ids.add(row["id"])
        all_imports = conn.execute(
            "SELECT i.*,f.path FROM imports i JOIN files f ON f.id=i.file_id WHERE f.repository_id=?",
            (repo_id,),
        ).fetchall()
        cache: dict[tuple[str, str, str], tuple[str, ...]] = {}

        def candidate_union(module: str, importer_path: str) -> set[str]:
            importer_dir = Path(importer_path).parent.as_posix()
            union: set[str] = set()
            for kind in ("imports", "calls"):
                key = (module, importer_dir, kind)
                cached = cache.get(key)
                if cached is None:
                    cached = _candidates(module, importer_path, kind=kind)
                    cache[key] = cached
                union.update(cached)
            return union

        for row in all_imports:
            if row["path"] in affected_paths:
                continue
            if candidate_union(row["module"], row["path"]) & seed:
                affected_paths.add(row["path"])
                affected_ids.add(row["file_id"])
        # Resolve-row counts for the cost-based fallback (section 4):
        # page touches scale with rows touched.
        rows_affected = sum(1 for row in all_imports if row["file_id"] in affected_ids)
        for table in ("calls", "inheritance"):
            for chunk in self._chunks(sorted(affected_ids)):
                placeholders = ",".join("?" for _ in chunk)
                rows_affected += conn.execute(
                    f"SELECT count(*) AS n FROM {table} WHERE file_id IN ({placeholders})",
                    tuple(chunk),
                ).fetchone()["n"]
        cap = 2 * rows_affected + 1
        rows_all_capped = sum(
            conn.execute(
                f"SELECT count(*) AS n FROM (SELECT 1 FROM {table} x "
                "JOIN files f ON f.id=x.file_id WHERE f.repository_id=? LIMIT ?)",
                (repo_id, cap),
            ).fetchone()["n"]
            for table in ("imports", "calls", "inheritance")
        )
        return {
            "affected_paths": affected_paths,
            "affected_ids": affected_ids,
            "all_imports": all_imports,
            "file_count": file_count,
            "rows_all_capped": rows_all_capped,
            "rows_affected": rows_affected,
        }

    @staticmethod
    def _has_stray_implements(conn, repo_id: int, affected_ids: set[int]) -> bool:
        """True when an IMPLEMENTS row sits on an unaffected file.

        IMPLEMENTS is deleted by resolution but has no producer, so
        the full rebuild removes it repo-wide; the incremental path
        deletes it per affected file only. Any stray row outside the
        affected set forces the full path so the asymmetry match
        stays exact (design section 5).
        """
        return any(
            row["file_id"] not in affected_ids
            for row in conn.execute(
                "SELECT file_id FROM architecture_relationships "
                "WHERE repository_id=? AND kind='IMPLEMENTS'",
                (repo_id,),
            )
        )

    def _incremental_resolve(self, conn, repo_id: int, computed: dict) -> None:
        """Re-resolve exactly the affected files (design section 5).

        Selective loads replace the full path's repo-wide loads: the
        all-imports SELECT from the affected computation filtered to
        affected files (fetch order preserved), candidate-existence
        IN-queries for the builder's file_paths, symbol loads scoped
        to affected paths plus calls-candidate paths, and
        calls/inheritance loads scoped by file_id with ORDER BY id
        so re-inserted rows keep the relative order a full rebuild
        produces. The per-file delete covers exactly
        CALLS/INHERITS/IMPLEMENTS/IMPORTS, which also removes the
        provisional module: IMPORTS _store wrote for re-stored
        files (every stored file is in the seed, hence affected).
        """
        affected_ids: set[int] = computed["affected_ids"]
        affected_paths: set[str] = computed["affected_paths"]
        imports_rows = [row for row in computed["all_imports"] if row["file_id"] in affected_ids]
        file_imports: dict[int, list[dict]] = {}
        for row in imports_rows:
            file_imports.setdefault(row["file_id"], []).append(dict(row))
        cache: dict[tuple[str, str, str], tuple[str, ...]] = {}

        def candidates(module: str, importer_path: str, kind: str) -> tuple[str, ...]:
            key = (module, Path(importer_path).parent.as_posix(), kind)
            cached = cache.get(key)
            if cached is None:
                cached = _candidates(module, importer_path, kind=kind)
                cache[key] = cached
            return cached

        imports_candidates: set[str] = set()
        calls_candidates: set[str] = set()
        for row in imports_rows:
            imports_candidates.update(candidates(row["module"], row["path"], "imports"))
            calls_candidates.update(candidates(row["module"], row["path"], "calls"))
        file_paths: set[str] = set()
        for chunk in self._chunks(sorted(imports_candidates | calls_candidates)):
            placeholders = ",".join("?" for _ in chunk)
            file_paths.update(
                row["path"]
                for row in conn.execute(
                    f"SELECT path FROM files WHERE repository_id=? AND path IN ({placeholders})",
                    (repo_id, *chunk),
                )
            )
        file_symbols: dict[int, set[str]] = {}
        path_symbols: dict[str, set[str]] = {}
        for chunk in self._chunks(sorted(affected_paths | calls_candidates)):
            placeholders = ",".join("?" for _ in chunk)
            for row in conn.execute(
                "SELECT s.file_id,f.path,s.qualified_name FROM symbols s "
                "JOIN files f ON f.id=s.file_id WHERE f.repository_id=? "
                f"AND f.path IN ({placeholders})",
                (repo_id, *chunk),
            ):
                file_symbols.setdefault(row["file_id"], set()).add(row["qualified_name"])
                path_symbols.setdefault(row["path"], set()).add(row["qualified_name"])

        def scoped_rows(sql_head: str, order_column: str):
            rows = []
            for chunk in self._chunks(sorted(affected_ids)):
                placeholders = ",".join("?" for _ in chunk)
                rows.extend(
                    conn.execute(
                        f"{sql_head} IN ({placeholders}) ORDER BY {order_column}",
                        tuple(chunk),
                    ).fetchall()
                )
            rows.sort(key=lambda row: row["id"])
            return rows

        calls_rows = scoped_rows(
            "SELECT c.*,f.path FROM calls c JOIN files f ON f.id=c.file_id WHERE c.file_id",
            "c.id",
        )
        inheritance_rows = scoped_rows(
            "SELECT i.*,f.path FROM inheritance i JOIN files f ON f.id=i.file_id WHERE i.file_id",
            "i.id",
        )
        conn.executemany(
            "DELETE FROM architecture_relationships WHERE repository_id=? AND file_id=? "
            "AND kind IN ('CALLS','INHERITS','IMPLEMENTS','IMPORTS')",
            [(repo_id, file_id) for file_id in sorted(affected_ids)],
        )
        imports_out, calls_out, inherits_out = _build_graph_rows(
            repo_id,
            imports_rows,
            calls_rows,
            inheritance_rows,
            file_symbols,
            path_symbols,
            file_imports,
            file_paths,
        )
        self._insert_graph_rows(conn, imports_out, calls_out, inherits_out)

    def _resolve_graph(
        self,
        conn,
        repo_id: int,
        *,
        seed: set[str] | None = None,
        force_full: bool = False,
        revision_only: bool = False,
    ) -> tuple[str, int, str]:
        """Resolve CALLS/INHERITS/IMPLEMENTS/IMPORTS rows for a repository.

        run-010 e06 (Stage 2): mode selection per design sections
        3-4. Returns (resolve_mode, affected_files, reason) with
        resolve_mode in {"full", "incremental", "full-fallback"}.
        The full path runs when the crash guard forces it (including
        the first scan), when only the git revision moved, or when
        no seed is supplied. Otherwise the affected neighbourhood is
        computed from the seed; the cost-based fallback takes the
        full path when affected resolve rows or affected files
        exceed half the repository, when a stray IMPLEMENTS row
        sits on an unaffected file, or when the computation (or the
        incremental execution) fails -- never a partial result: the
        fallback rebuilds repo-wide inside the same sweep
        transaction, and an execution failure before the fallback
        still leaves the transaction to roll back whole.
        """
        file_count = conn.execute(
            "SELECT count(*) AS n FROM files WHERE repository_id=?", (repo_id,)
        ).fetchone()["n"]
        if seed is None or force_full:
            self._full_resolve(conn, repo_id)
            return "full", file_count, "crash_guard" if force_full else "force_full"
        if revision_only:
            self._full_resolve(conn, repo_id)
            return "full", 0, "revision_only"
        try:
            computed = self._compute_affected(conn, repo_id, seed, file_count)
        except Exception as exc:
            self._full_resolve(conn, repo_id)
            return "full-fallback", file_count, f"computation_failure:{type(exc).__name__}"
        affected_count = len(computed["affected_ids"])
        if 2 * computed["rows_affected"] > computed["rows_all_capped"]:
            self._full_resolve(conn, repo_id)
            return "full-fallback", affected_count, "affected_rows_majority"
        if 2 * affected_count > computed["file_count"]:
            self._full_resolve(conn, repo_id)
            return "full-fallback", affected_count, "affected_files_majority"
        try:
            if self._has_stray_implements(conn, repo_id, computed["affected_ids"]):
                self._full_resolve(conn, repo_id)
                return "full-fallback", affected_count, "stray_implements"
            self._incremental_resolve(conn, repo_id, computed)
        except Exception as exc:
            self._full_resolve(conn, repo_id)
            return "full-fallback", affected_count, f"incremental_failure:{type(exc).__name__}"
        return "incremental", affected_count, "incremental"

    def _scope_cache_path(self) -> Path:
        return self.settings.storage_dir / _SCOPE_CACHE_NAME

    def _load_scope_cache(self, revision_token: str) -> tuple[dict, str | None]:
        """Load the D1-B sidecar; any doubt means an empty cache.

        The sidecar is rebuildable state keyed by content hash, so a
        missing, corrupt, or revision-mismatched file can only cause
        cache misses, never wrong scopes. Returns (repos, limitation):
        an oversize sidecar (e12 SEC-C byte bound) is rejected unread
        as a cache miss with a labelled limitation.
        """
        path = self._scope_cache_path()
        try:
            size = path.stat().st_size
        except OSError:
            return {}, None
        if size > _SCOPE_CACHE_MAX_BYTES:
            return {}, (
                f"C/C++ scope sidecar cache exceeds the {_SCOPE_CACHE_MAX_BYTES}-byte "
                "bound and was ignored; scope collection will repeat this scan"
            )
        try:
            with path.open("rb") as handle:
                raw_bytes = handle.read(_SCOPE_CACHE_MAX_BYTES + 1)
            if len(raw_bytes) > _SCOPE_CACHE_MAX_BYTES:
                return {}, (
                    f"C/C++ scope sidecar cache exceeds the {_SCOPE_CACHE_MAX_BYTES}-byte "
                    "bound and was ignored; scope collection will repeat this scan"
                )
            raw = json.loads(raw_bytes.decode("utf-8"))
        except (OSError, ValueError, RecursionError):
            # e13 SEC-C3/N1: deeply nested crafted JSON is a cache
            # miss, not a scan crash (fail-soft contract above).
            return {}, None
        if not isinstance(raw, dict) or raw.get("revision") != revision_token:
            return {}, None
        repos = raw.get("repos")
        return (repos if isinstance(repos, dict) else {}), None

    def _write_scope_cache(self, repos: dict, revision_token: str) -> bool:
        """Atomically replace the sidecar (tmp + rename).

        Called from scan(), which already holds the writer lock for
        the storage directory, so no concurrent writer can interleave.
        A failed or oversize (e12 SEC-C byte bound) write is
        non-fatal and labelled by the caller: the next scan simply
        recollects. An oversize payload is never written, and e13
        SEC-C2 estimates the serialized size before ``json.dumps``
        so refusing an oversize payload does not first materialize
        it; the post-serialization length check remains as the
        final guard.
        """
        estimate = _estimate_json_bytes({"revision": revision_token, "repos": repos})
        if estimate is None or estimate > _SCOPE_CACHE_MAX_BYTES:
            return False
        try:
            payload = json.dumps(
                {"revision": revision_token, "repos": repos},
                ensure_ascii=False,
                sort_keys=True,
            ).encode("utf-8")
        except (RecursionError, ValueError, TypeError):
            return False
        if len(payload) > _SCOPE_CACHE_MAX_BYTES:
            return False
        path = self._scope_cache_path()
        tmp = path.with_name(path.name + ".tmp")
        try:
            tmp.write_bytes(payload)
            os.replace(tmp, path)
            return True
        except OSError:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            return False

    @staticmethod
    def _valid_scope_entry(entry, content_hash: str, lang: str):
        """Return (ns_list, cls_list, truncated) for a usable entry, else None.

        e12 R3/SEC-C: the per-file truncated count is persisted in the
        entry so the truncation limitation is reported on cache-hit
        scans too; entries lacking it (pre-e12 sidecars) are misses
        and self-heal. Over-cap lists or overlong paths are misses,
        never silently truncated on load.
        """
        if not isinstance(entry, dict) or entry.get("hash") != content_hash:
            return None
        if entry.get("lang") not in (None, lang):
            return None
        truncated = entry.get("truncated")
        if not isinstance(truncated, int) or isinstance(truncated, bool) or truncated < 0:
            return None
        namespaces, classes = entry.get("ns"), entry.get("cls")
        if not isinstance(namespaces, list) or not isinstance(classes, list):
            return None
        if len(namespaces) > _PER_FILE_SCOPE_CAP or len(classes) > _PER_FILE_SCOPE_CAP:
            return None
        for values in (namespaces, classes):
            if not all(
                isinstance(value, str) and len(value) <= _SCOPE_PATH_MAX_LENGTH for value in values
            ):
                return None
        return (sorted(set(namespaces)), sorted(set(classes)), truncated)

    def _scope_candidate(self, root: Path, path: str, cached_entry):
        """Pass-1 work for one C/C++ candidate.

        Returns (path, outcome) where outcome is None when the file
        cannot be read or decoded (``_read`` will report the error
        exactly as before), else (language, content_hash, ns_list,
        cls_list, cache_hit, truncated_count) with both lists sorted
        and capped deterministically.
        """
        try:
            data, _stat = read_source(
                root, path, self.settings.max_file_size, self.settings.exclusions
            )
        except (OSError, ValueError, UnicodeError):
            return path, None
        content_hash = digest(data)
        text: str | None = None
        if Path(path).suffix.lower() == ".h":
            try:
                text = decode_source(data)
            except (ValueError, UnicodeError):
                return path, None
            lang = _header_language(Path(path), text)
        else:
            lang = language(Path(path))
        hit = self._valid_scope_entry(cached_entry, content_hash, lang)
        if hit is not None:
            return path, (lang, content_hash, hit[0], hit[1], True, hit[2])
        if text is None:
            try:
                text = decode_source(data)
            except (ValueError, UnicodeError):
                return path, None
        namespaces, classes = collect_scopes(text, lang)
        ns_sorted = sorted(namespaces)
        cls_sorted = sorted(classes)
        truncated = max(0, len(ns_sorted) - _PER_FILE_SCOPE_CAP) + max(
            0, len(cls_sorted) - _PER_FILE_SCOPE_CAP
        )
        return path, (
            lang,
            content_hash,
            ns_sorted[:_PER_FILE_SCOPE_CAP],
            cls_sorted[:_PER_FILE_SCOPE_CAP],
            False,
            truncated,
        )

    def _scope_pass(self, root: Path, paths: list[str], pool: ThreadPoolExecutor):
        """D1-B pass 1: union C/C++ scopes repo-wide before any parsing.

        Returns (contexts, info, limitations): contexts maps each
        readable C/C++ path to (language, effective revision, scope
        sets) for ``_read``; the effective revision folds the union's
        scope hash in so any scope-set change reparses the C/C++
        subset. Beyond a union count/byte cap the scan falls back to
        per-file scopes (plain revisions, repo_scopes=None) and
        records a limitation; beyond the cumulative retained-entry
        byte bound sidecar retention is dropped (labelled, sidecar
        left untouched) while the in-memory union still classifies
        exactly unless it too exceeds its bound. Candidates are
        consumed through a bounded in-flight window in walk order,
        so transient candidate lists cannot accumulate across files.
        Runs under scan()'s writer lock.
        """
        started = time.monotonic()
        info = {
            "scope_hash": None,
            "cpp_files": 0,
            "cache_hits": 0,
            "cache_misses": 0,
            "union_namespaces": 0,
            "union_classes": 0,
            "union_bytes": 0,
            "entry_bytes": 0,
            "retention_dropped": False,
            "truncated": 0,
            "fallback": False,
            "seconds": 0.0,
        }
        limitations: list[str] = []
        candidates = [p for p in paths if Path(p).suffix.lower() in _CPP_SUFFIXES]
        info["cpp_files"] = len(candidates)
        if not candidates:
            info["seconds"] = round(time.monotonic() - started, 3)
            return {}, info, limitations
        # The revision token embeds the parser revision (jxpi-6 plus
        # pack version); a mismatch discards the whole sidecar.
        revision_token = parser_revision("cpp")
        repos, load_limitation = self._load_scope_cache(revision_token)
        if load_limitation:
            limitations.append(load_limitation)
        repo_key = str(root)
        cached = repos.get(repo_key)
        if not isinstance(cached, dict):
            cached = {}
        dirty = set(cached) != set(candidates)
        # Other repositories sharing the sidecar count toward the
        # retained-entry bound: they are held for write-back. If
        # they alone exceed it, retention is dropped and the sidecar
        # is left untouched on disk (their cache survives; this
        # scan simply recollects), freeing the loaded fragment.
        other_repos = {key: value for key, value in repos.items() if key != repo_key}
        other_bytes = _retained_estimate(other_repos) if other_repos else 0
        retention_dropped = other_bytes is None or other_bytes > _SCOPE_ENTRY_BYTES_MAX
        if retention_dropped:
            other_bytes = 0
            repos = {}
            other_repos = {}
            limitations.append(
                f"C/C++ scope entry retention exceeded the {_SCOPE_ENTRY_BYTES_MAX}-byte "
                "bound; sidecar retention dropped for this scan and scope "
                "collection will repeat next scan"
            )
        retained_bytes = other_bytes
        entries: dict[str, dict] | None = None if retention_dropped else {}
        contexts_info: list[tuple[str, str]] = []
        union_ns: set[str] = set()
        union_cls: set[str] = set()
        union_bytes = 0
        union_exceeded: str | None = None
        union_counts = (0, 0)

        def process(path, outcome):
            nonlocal dirty, entries, retained_bytes, retention_dropped
            nonlocal union_bytes, union_exceeded, union_counts
            if outcome is None:
                dirty = True  # stale entry (if any) is dropped
                return
            lang, content_hash, ns_list, cls_list, hit, truncated = outcome
            contexts_info.append((path, lang))
            info["truncated"] += truncated
            if hit:
                info["cache_hits"] += 1
            else:
                info["cache_misses"] += 1
                dirty = True
            if entries is not None:
                accounted = (
                    _SCOPE_FILE_OVERHEAD_BYTES
                    + _utf8_len(path)
                    + _utf8_len(content_hash)
                    + sum(
                        _utf8_len(entry) + _SCOPE_ENTRY_OVERHEAD_BYTES
                        for entry in ns_list + cls_list
                    )
                )
                if retained_bytes + accounted > _SCOPE_ENTRY_BYTES_MAX:
                    # Drop all retention and free it immediately;
                    # the union below still classifies this scan.
                    entries = None
                    retention_dropped = True
                    retained_bytes = other_bytes
                    limitations.append(
                        "C/C++ scope entry retention exceeded the "
                        f"{_SCOPE_ENTRY_BYTES_MAX}-byte bound; sidecar retention "
                        "dropped for this scan and scope collection will "
                        "repeat next scan"
                    )
                else:
                    entries[path] = {
                        "hash": content_hash,
                        "lang": lang,
                        "ns": ns_list,
                        "cls": cls_list,
                        "truncated": truncated,
                    }
                    retained_bytes += accounted
            if union_exceeded is None:
                for target, values in ((union_ns, ns_list), (union_cls, cls_list)):
                    for entry in values:
                        if entry in target:
                            continue
                        if len(union_ns) + len(union_cls) + 1 > _UNION_SCOPE_CAP:
                            union_exceeded = "count"
                            break
                        cost = _utf8_len(entry) + _SCOPE_ENTRY_OVERHEAD_BYTES
                        if union_bytes + cost > _UNION_SCOPE_BYTES_MAX:
                            union_exceeded = "byte"
                            break
                        target.add(entry)
                        union_bytes += cost
                    if union_exceeded is not None:
                        break
                if union_exceeded is not None:
                    union_counts = (len(union_ns), len(union_cls))
                    union_ns.clear()
                    union_cls.clear()

        # Bounded in-flight window, consumed in walk order: at most
        # ``window`` candidate results exist at once, and cached
        # entries are popped as submitted so the loaded sidecar
        # fragment frees progressively instead of riding the pass.
        workers = getattr(pool, "_max_workers", 1) or 1
        window = max(1, min(4, workers))
        candidate_iter = iter(candidates)
        pending: deque = deque()

        def submit_next() -> bool:
            try:
                path = next(candidate_iter)
            except StopIteration:
                return False
            pending.append(pool.submit(self._scope_candidate, root, path, cached.pop(path, None)))
            return True

        for _ in range(window):
            if not submit_next():
                break
        while pending:
            path, outcome = pending.popleft().result()
            process(path, outcome)
            submit_next()
        # Release loaded fragments no longer needed for write-back.
        cached = {}
        if retention_dropped:
            repos = {}
            other_repos = {}
            retained_bytes = 0
        info["retention_dropped"] = retention_dropped
        info["entry_bytes"] = retained_bytes
        info["union_bytes"] = union_bytes
        if union_exceeded is not None:
            info["union_namespaces"], info["union_classes"] = union_counts
        else:
            info["union_namespaces"] = len(union_ns)
            info["union_classes"] = len(union_cls)
        if info["truncated"]:
            limitations.append(
                f"C/C++ scope collection truncated {info['truncated']} scope path(s) "
                f"at the per-file cap of {_PER_FILE_SCOPE_CAP}; classification beyond "
                "the cap uses per-file scopes"
            )
        if union_exceeded is not None:
            info["fallback"] = True
            if union_exceeded == "count":
                limitations.append(
                    f"C/C++ scope union exceeded the {_UNION_SCOPE_CAP}-entry cap; "
                    "fell back to per-file scope classification for this scan"
                )
            else:
                limitations.append(
                    f"C/C++ scope union exceeded the {_UNION_SCOPE_BYTES_MAX}-byte "
                    "bound; fell back to per-file scope classification for this scan"
                )
            repo_scopes = None
            scope_hash = None
        else:
            # Incremental hash of exactly the legacy join payload
            # ("n:<entry>" lines then "c:<entry>" lines, "\n"-joined)
            # without materializing the joined string or its encoding.
            digest = hashlib.sha256()
            first = True
            for prefix, values in (("n:", union_ns), ("c:", union_cls)):
                for entry in sorted(values):
                    if not first:
                        digest.update(b"\n")
                    first = False
                    digest.update(prefix.encode("utf-8"))
                    digest.update(entry.encode("utf-8", "surrogatepass"))
            scope_hash = digest.hexdigest()[:12]
            info["scope_hash"] = scope_hash
            repo_scopes = (union_ns, union_cls)
        contexts = {}
        for path, lang in contexts_info:
            revision = parser_revision(lang)
            if scope_hash is not None:
                revision = f"{revision};scopes-{scope_hash}"
            contexts[path] = (lang, revision, repo_scopes)
        if dirty and entries is not None:
            repos[repo_key] = entries
            if not self._write_scope_cache(repos, revision_token):
                limitations.append(
                    "C/C++ scope sidecar cache could not be written; "
                    "scope collection will repeat next scan"
                )
        info["seconds"] = round(time.monotonic() - started, 3)
        return contexts, info, limitations

    def scan(self, repository: str | int, force: bool = False, embeddings: bool = True) -> dict:
        started = time.monotonic()
        repo = self.registry.get(repository)
        root = Path(repo["root"])
        if not root.is_dir():
            raise ValueError("Repository root is unavailable; no records deleted")
        with writer_lock(self.settings.storage_dir):
            state = git_state(root)
            with self.db.connect() as conn:
                conn.execute(
                    "UPDATE index_jobs SET status='interrupted',finished_at=? WHERE status='running'",
                    (now(),),
                )
                # run-010 crash guard (design section 3.1): commit
                # units commit _store results before the sweep
                # transaction runs resolve, so a scan that died
                # mid-sweep leaves committed stores beside a stale
                # graph (provisional IMPORTS, missing CALLS); the
                # next scan sees those files unchanged and would
                # skip resolve entirely. Force a full resolve unless
                # the latest prior job for this repository completed
                # (a completed job implies its sweep committed).
                prior = conn.execute(
                    "SELECT status FROM index_jobs WHERE repository_id=? ORDER BY id DESC LIMIT 1",
                    (repo["id"],),
                ).fetchone()
                force_full_resolve = prior is None or prior["status"] != "complete"
                job = _insert(
                    conn,
                    "index_jobs",
                    dict(repository_id=repo["id"], status="running", started_at=now()),
                )
                existing = {
                    row["path"]: (row["content_hash"], row["parser_version"])
                    for row in conn.execute(
                        "SELECT path,content_hash,parser_version FROM files WHERE repository_id=?",
                        (repo["id"],),
                    )
                }
            changed = unchanged = errors = deleted = invalidated = 0
            # run-010 e06 seed collection (design section 3.1): paths
            # whose stored rows changed during this scan. Stored
            # includes D1-B scope-invalidated re-stores (the scope
            # hash rides in the parser revision, so they arrive
            # through the same changed branch); savepoint-rolled-back
            # keep-last-good files are not added. Renames appear as
            # one deleted plus one stored path.
            stored_paths: set[str] = set()
            invalidated_paths: set[str] = set()
            deleted_paths: set[str] = set()
            # e11: paths whose file row survives this scan (unchanged,
            # stored, or keep-last-good). The sweep derives deletions
            # from existing - seen - invalidated in memory instead of
            # scanning files by seen_job; seen_job is still maintained
            # per file exactly as before.
            seen_paths: set[str] = set()
            created_hashes: dict[str, list[str]] = {}
            limitations: list[str] = []
            scope_info: dict = {}
            try:
                # Materialized (not streamed) so D1-B pass 1 can union
                # C/C++ scopes before the first per-file parse; batch
                # processing below is unchanged.
                paths = list(walk_files(root, self.settings.exclusions))
                # t12 loop 2 (worker sizing + batch scheduling):
                # parse threads are capped by the CPU budget (see
                # _effective_workers), and each read batch is fully
                # materialized before its stores run. Measured at
                # 10k files on a 1.5-shared-CPU VM: stores concurrent
                # with readers stretched the _store median from
                # 0.84 ms to ~4.0 ms (GIL handoffs across ~38 SQL
                # statements per file), and a second reader stretched
                # the _read median from 3.1 ms to 6.6 ms; streaming
                # overlap therefore raised the per-file _read+_store
                # median (7.7-8.5 ms) instead of lowering it, while
                # materialized batches with one parse worker reached
                # 3.85 ms with the best wall time. Overlap is kept
                # where it pays: readers in a batch overlap each
                # other's disk latency when the budget allows more
                # than one, and OS writeback of a store burst flushes
                # during the next read batch. Store order is walk
                # order (pool.map preserves it), so commit units
                # contain exactly the files they did before; the
                # batch bounds in-flight parse results to
                # batch_size files.
                workers = _effective_workers(
                    self.settings.workers,
                    _cgroup_cpu_quota(),
                    _affinity_count(),
                    sys.platform,
                )
                with ThreadPoolExecutor(max_workers=workers) as pool:
                    contexts, scope_info, limitations = self._scope_pass(root, paths, pool)
                    batch_size = workers * 8
                    # t12 Fix 1 (commit amortization). Durability
                    # contract, for the t14 audit:
                    # - Atomic unit: one commit unit (up to
                    #   _COMMIT_BATCH_FILES files) is atomic. Inside
                    #   it, each changed file is stored under its own
                    #   SAVEPOINT (SEC-1), so an IntegrityError rolls
                    #   back only that file (keep-last-good) while
                    #   the unit still commits.
                    # - What a crash loses: at most the current
                    #   uncommitted unit. The connect context rolls
                    #   it back wholesale -- file rows, seen_job
                    #   touches, error rows and directory flushes of
                    #   that unit vanish together, so no file is
                    #   ever marked seen by a job whose unit did
                    #   not commit. Earlier units are durable.
                    # - Why seen/sweep state stays consistent: the
                    #   deletion sweep runs only after this loop
                    #   completes, in the final transaction below,
                    #   over the complete seen set. An interrupted
                    #   scan never reaches it; its job row is
                    #   marked interrupted/failed by the except
                    #   path (and any stale 'running' job is marked
                    #   interrupted at the next scan's start), and
                    #   the next scan re-reads every file against
                    #   the committed cache keys, so the index
                    #   converges to the uninterrupted state. The
                    #   index is rebuildable and scan resumable by
                    #   job; tests prove both.
                    pending_directories: set[str] = set()
                    since_commit = 0

                    def flush_directories(conn) -> None:
                        if pending_directories:
                            conn.executemany(
                                "INSERT OR IGNORE INTO directories(repository_id,path) VALUES(?,?)",
                                [(repo["id"], p) for p in sorted(pending_directories)],
                            )
                            pending_directories.clear()

                    with self.db.connect() as conn:
                        # Open the transaction explicitly so the
                        # per-file SAVEPOINT is always nested (SEC-1):
                        # with legacy isolation an outermost savepoint's
                        # RELEASE would commit that file mid-unit and
                        # break whole-unit atomicity on a later
                        # unguarded failure.
                        if not conn.in_transaction:
                            conn.execute("BEGIN")
                        for start in range(0, len(paths), batch_size):
                            batch = paths[start : start + batch_size]
                            # Materialized (t12 loop 2): the batch's
                            # reads complete before any of its stores
                            # run, so stores never contend with readers
                            # for the GIL. An unguarded _read failure
                            # propagates here, before this batch stores
                            # anything; the connect context still rolls
                            # back only the uncommitted commit unit.
                            results = list(
                                pool.map(
                                    lambda p: self._read(root, p, force, existing, contexts.get(p)),
                                    batch,
                                )
                            )
                            for path, status, values, parsed in results:
                                if status == "unchanged":
                                    conn.execute(
                                        "UPDATE files SET seen_job=?,size=?,mtime_ns=? WHERE repository_id=? AND path=?",
                                        (job, *values, repo["id"], path),
                                    )
                                    seen_paths.add(path)
                                    unchanged += 1
                                elif status == "changed":
                                    was_new = path not in existing
                                    conn.execute("SAVEPOINT jxpi_file")
                                    try:
                                        self._store(
                                            conn, repo, job, path, values, parsed, state["revision"]
                                        )
                                    except sqlite3.IntegrityError as exc:
                                        conn.execute("ROLLBACK TO jxpi_file")
                                        conn.execute("RELEASE jxpi_file")
                                        # Keep last-good: touch the restored row so the
                                        # reconciliation sweep does not delete it. The
                                        # rollback also restores the old cache key, so
                                        # the next scan retries this file.
                                        conn.execute(
                                            "UPDATE files SET seen_job=? WHERE repository_id=? AND path=?",
                                            (job, repo["id"], path),
                                        )
                                        seen_paths.add(path)
                                        errors += 1
                                        _insert(
                                            conn,
                                            "index_errors",
                                            dict(
                                                job_id=job,
                                                path=path,
                                                error=f"{type(exc).__name__}: {exc}",
                                                created_at=now(),
                                            ),
                                        )
                                    else:
                                        conn.execute("RELEASE jxpi_file")
                                        stored_paths.add(path)
                                        seen_paths.add(path)
                                        if was_new:
                                            created_hashes.setdefault(values[0], []).append(path)
                                        parent = Path(path).parent
                                        pending_directories.add(parent.as_posix())
                                        pending_directories.update(
                                            p.as_posix() for p in parent.parents
                                        )
                                        changed += 1
                                        if parsed.status in {"failed", "partial", "unsupported"}:
                                            if parsed.status == "failed":
                                                errors += 1
                                            for error in parsed.errors:
                                                _insert(
                                                    conn,
                                                    "index_errors",
                                                    dict(
                                                        job_id=job,
                                                        path=path,
                                                        error=error,
                                                        created_at=now(),
                                                    ),
                                                )
                                else:
                                    errors += 1
                                    # Inaccessible/now-binary/oversized files invalidate old source data.
                                    removed = conn.execute(
                                        "DELETE FROM files WHERE repository_id=? AND path=?",
                                        (repo["id"], path),
                                    )
                                    if removed.rowcount > 0:
                                        invalidated += 1
                                        invalidated_paths.add(path)
                                    _insert(
                                        conn,
                                        "index_errors",
                                        dict(job_id=job, path=path, error=values, created_at=now()),
                                    )
                                since_commit += 1
                                if since_commit >= _COMMIT_BATCH_FILES:
                                    flush_directories(conn)
                                    conn.execute(
                                        "UPDATE index_jobs SET processed=?,errors=? WHERE id=?",
                                        (changed + unchanged, errors, job),
                                    )
                                    conn.execute("COMMIT")
                                    conn.execute("BEGIN")
                                    since_commit = 0
                        flush_directories(conn)
                        conn.execute(
                            "UPDATE index_jobs SET processed=?,errors=? WHERE id=?",
                            (changed + unchanged, errors, job),
                        )
                    # Exiting the connect context commits the final
                    # unit; the sweep below then runs in its own
                    # transaction over the complete seen set.
                with self.db.connect() as conn:
                    # e11: deletions are the pre-existing rows this
                    # scan neither saw nor invalidated -- the same set
                    # the seen_job scan returned (every surviving row
                    # is touched above; invalidated rows are already
                    # deleted), derived in memory. Rename detection
                    # reads the content hash captured at scan start.
                    for path, (content_hash, _parser_version) in existing.items():
                        if path in seen_paths or path in invalidated_paths:
                            continue
                        deleted_paths.add(path)
                        renamed = created_hashes.get(content_hash, [])
                        if len(renamed) == 1:
                            _insert(
                                conn,
                                "git_file_changes",
                                dict(
                                    repository_id=repo["id"],
                                    revision=state["revision"],
                                    path=renamed[0],
                                    kind="renamed_by_identical_hash",
                                    previous_path=path,
                                    observed_at=now(),
                                ),
                            )
                        else:
                            _insert(
                                conn,
                                "git_file_changes",
                                dict(
                                    repository_id=repo["id"],
                                    revision=state["revision"],
                                    path=path,
                                    kind="deleted",
                                    observed_at=now(),
                                ),
                            )
                        deleted += 1
                    for chunk in self._chunks(sorted(deleted_paths)):
                        placeholders = ",".join("?" for _ in chunk)
                        conn.execute(
                            f"DELETE FROM files WHERE repository_id=? AND path IN ({placeholders})",
                            (repo["id"], *chunk),
                        )
                    # e11: the directories table is rebuilt only when
                    # the file path set can have shrunk (deletions,
                    # invalidations) or the crash guard fired. When
                    # paths only stayed or were added, the final
                    # directory set is the previous set plus the
                    # parents of stored files -- exactly what the
                    # pending-directories flush already inserted --
                    # by induction from the last rebuild (initial
                    # scans and post-crash scans take the rebuild
                    # path via force_full_resolve). At 50k files the
                    # unconditional rebuild deleted and re-inserted
                    # ~81k rows and re-scanned every file path on
                    # every scan, rescan included.
                    if force_full_resolve or deleted_paths or invalidated_paths:
                        conn.execute("DELETE FROM directories WHERE repository_id=?", (repo["id"],))
                        # t12 Fix 1: distinct parents first, one
                        # executemany (was one INSERT per file per parent,
                        # ~600k statements at 50k files).
                        directory_paths: set[str] = set()
                        for f in conn.execute(
                            "SELECT path FROM files WHERE repository_id=?", (repo["id"],)
                        ):
                            parent = Path(f["path"]).parent
                            directory_paths.add(parent.as_posix())
                            directory_paths.update(p.as_posix() for p in parent.parents)
                        conn.executemany(
                            "INSERT OR IGNORE INTO directories(repository_id,path) VALUES(?,?)",
                            [(repo["id"], p) for p in sorted(directory_paths)],
                        )
                    conn.execute("DELETE FROM languages WHERE repository_id=?", (repo["id"],))
                    conn.execute(
                        "INSERT INTO languages(repository_id,name) SELECT DISTINCT repository_id,language FROM files WHERE repository_id=?",
                        (repo["id"],),
                    )
                    metadata = project_metadata(root)
                    conn.execute("DELETE FROM frameworks WHERE repository_id=?", (repo["id"],))
                    for name, evidence in metadata["frameworks"].items():
                        conn.execute(
                            "INSERT INTO frameworks(repository_id,name,evidence) VALUES(?,?,?)",
                            (repo["id"], name, evidence),
                        )
                    resolve_mode = None
                    resolve_affected = 0
                    resolve_reason = None
                    if (
                        changed
                        or deleted
                        or invalidated
                        or force_full_resolve
                        or state["revision"] != repo["revision"]
                    ):
                        seed = stored_paths | invalidated_paths | deleted_paths
                        revision_only = not seed and state["revision"] != repo["revision"]
                        resolve_mode, resolve_affected, resolve_reason = self._resolve_graph(
                            conn,
                            repo["id"],
                            seed=seed,
                            force_full=force_full_resolve,
                            revision_only=revision_only,
                        )
                        conn.execute(
                            "DELETE FROM architecture_components WHERE repository_id=?",
                            (repo["id"],),
                        )
                        conn.execute(
                            "DELETE FROM knowledge_documents WHERE repository_id=? AND kind='architecture'",
                            (repo["id"],),
                        )
                    if state["revision"]:
                        conn.execute(
                            "INSERT OR IGNORE INTO git_commits(repository_id,revision,branch,observed_at) VALUES(?,?,?,?)",
                            (repo["id"], state["revision"], state["branch"], now()),
                        )
                    conn.execute(
                        "UPDATE repositories SET branch=?,revision=?,metadata=?,last_scan=? WHERE id=?",
                        (state["branch"], state["revision"], _json(metadata), now(), repo["id"]),
                    )
                    job_details = {
                        "changed": changed,
                        "workers": workers,
                        "unchanged": unchanged,
                        "deleted": deleted,
                        "errors": errors,
                        "limitations": limitations,
                        "scope_hash": scope_info.get("scope_hash"),
                    }
                    if resolve_mode is not None:
                        job_details["resolve_mode"] = resolve_mode
                        job_details["affected_files"] = resolve_affected
                        job_details["resolve_reason"] = resolve_reason
                    conn.execute(
                        "UPDATE index_jobs SET status='complete',finished_at=?,details=? WHERE id=?",
                        (
                            now(),
                            _json(job_details),
                            job,
                        ),
                    )
                semantic = {"status": "not requested"}
                if embeddings:
                    from .embeddings import Embeddings

                    semantic = Embeddings(self.db).build()
                return dict(
                    job_id=job,
                    repository=repo["name"],
                    workers=workers,
                    changed=changed,
                    unchanged=unchanged,
                    deleted=deleted,
                    errors=errors,
                    seconds=round(time.monotonic() - started, 3),
                    embeddings=semantic,
                    limitations=limitations,
                    scopes=scope_info,
                )
            except BaseException as exc:
                with self.db.connect() as conn:
                    conn.execute(
                        "UPDATE index_jobs SET status=?,finished_at=?,details=? WHERE id=?",
                        (
                            "interrupted"
                            if isinstance(exc, (KeyboardInterrupt, SystemExit))
                            else "failed",
                            now(),
                            _json({"error": type(exc).__name__}),
                            job,
                        ),
                    )
                raise
