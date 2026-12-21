"""Bounded parallel parsing, atomic file replacement and full reconciliation."""

from __future__ import annotations

import itertools
import json
import os
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .db import Database, now
from .locking import writer_lock
from .parsers import Parsed, parse, parser_revision
from .registry import Registry, git_state, language, project_metadata
from .security import SafetyError, decode_source, digest, excluded, is_link, read_source, redact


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
    ):
        try:
            data, stat = read_source(
                root, path, self.settings.max_file_size, self.settings.exclusions
            )
            content_hash = digest(data)
            lang = language(Path(path))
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
            raw_text = decode_source(data)
            parsed = _redact_parsed(parse(Path(path), raw_text, lang))
            parsed.version = revision
            text = redact(raw_text)
            return path, "changed", (content_hash, stat.st_size, stat.st_mtime_ns, text), parsed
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
        content_hash, size, mtime_ns, text = values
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
                    language(Path(path)),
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
                    language=language(Path(path)),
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
        for parent in [Path(path).parent, *Path(path).parent.parents]:
            conn.execute(
                "INSERT OR IGNORE INTO directories(repository_id,path) VALUES(?,?)",
                (repo["id"], parent.as_posix()),
            )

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
                dict(symbol_id=sid, line=item["start_line"], end_line=item["end_line"]),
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
        kind = "documentation" if language(Path(path)) in {"markdown", "text"} else "source"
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

    def _resolve_graph(self, conn, repo_id: int) -> None:
        import posixpath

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
            module = row["module"]
            if module.startswith("."):
                if module.startswith("./") or module.startswith("../"):
                    base = posixpath.normpath((Path(row["path"]).parent / module).as_posix())
                else:
                    levels = len(module) - len(module.lstrip("."))
                    parent = Path(row["path"]).parent
                    for _ in range(levels - 1):
                        parent = parent.parent
                    base = (parent / module.lstrip(".").replace(".", "/")).as_posix()
            else:
                base = module.replace(".", "/")
            candidates = [
                base + ext
                for ext in (".py", "/__init__.py", ".ts", ".tsx", ".js", "/index.ts", "/index.js")
            ]
            candidates.extend("src/" + value for value in list(candidates))
            found = [
                candidate for candidate in dict.fromkeys(candidates) if candidate in file_paths
            ]
            target = found[0] if len(found) == 1 else "module:" + module
            conn.execute(
                "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence) VALUES(?,?,?,?,?,?,?)",
                (
                    repo_id,
                    row["file_id"],
                    row["path"],
                    target,
                    "IMPORTS",
                    row["line"],
                    0.9 if len(found) == 1 else 0.5,
                ),
            )
        rows = conn.execute(
            "SELECT c.*,f.path FROM calls c JOIN files f ON f.id=c.file_id WHERE f.repository_id=?",
            (repo_id,),
        )
        for row in rows:
            # Exact local and imported names only. Never infer dynamic receiver types.
            target, confidence = self._resolve_cached(
                row["file_id"],
                row["path"],
                row["callee"],
                file_symbols,
                path_symbols,
                file_imports,
            )
            source = row["path"] + "::" + row["caller"]
            conn.execute(
                "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence,details) VALUES(?,?,?,?,?,?,?,?)",
                (
                    repo_id,
                    row["file_id"],
                    source,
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
                ),
            )
        for row in conn.execute(
            "SELECT i.*,f.path FROM inheritance i JOIN files f ON f.id=i.file_id WHERE f.repository_id=?",
            (repo_id,),
        ):
            target, confidence = self._resolve_cached(
                row["file_id"],
                row["path"],
                row["parent"],
                file_symbols,
                path_symbols,
                file_imports,
            )
            conn.execute(
                "INSERT OR IGNORE INTO architecture_relationships(repository_id,file_id,source,target,kind,line,confidence) VALUES(?,?,?,?,?,?,?)",
                (
                    repo_id,
                    row["file_id"],
                    row["path"] + "::" + row["child"],
                    target,
                    "INHERITS",
                    row["line"],
                    min(confidence, row["confidence"]),
                ),
            )

    def _resolve_cached(
        self,
        file_id: int,
        path: str,
        name: str,
        file_symbols: dict[int, set[str]],
        path_symbols: dict[str, set[str]],
        file_imports: dict[int, list[dict]],
    ) -> tuple[str, float]:
        if name in file_symbols.get(file_id, ()):
            return path + "::" + name, 0.95
        first, *rest = name.split(".")
        for item in file_imports.get(file_id, ()):
            bound = item["alias"] or item["name"] or item["module"].split(".")[0]
            if first != bound:
                continue
            module = item["module"]
            if module.startswith("."):
                levels = len(module) - len(module.lstrip("."))
                base = Path(path).parent
                for _ in range(levels - 1):
                    base = base.parent
                module_path = (base / module.lstrip(".").replace(".", "/")).as_posix()
            else:
                module_path = module.replace(".", "/")
            qualified = ".".join(([item["name"]] if item["name"] else []) + rest)
            candidates = (
                module_path + ".py",
                module_path + "/__init__.py",
                "src/" + module_path + ".py",
                "src/" + module_path + "/__init__.py",
            )
            matches = [
                candidate
                for candidate in dict.fromkeys(candidates)
                if qualified in path_symbols.get(candidate, ())
            ]
            if len(matches) == 1:
                return matches[0] + "::" + qualified, 0.9
        return "unresolved:" + name, 0.35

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
            created_hashes: dict[str, list[str]] = {}
            try:
                paths = iter(walk_files(root, self.settings.exclusions))
                with ThreadPoolExecutor(max_workers=self.settings.workers) as pool:
                    while batch := list(itertools.islice(paths, self.settings.workers * 4)):
                        results = pool.map(lambda p: self._read(root, p, force, existing), batch)
                        with self.db.connect() as conn:
                            # Open the batch transaction explicitly so the
                            # per-file SAVEPOINT is always nested (SEC-1):
                            # with legacy isolation an outermost savepoint's
                            # RELEASE would commit that file mid-batch and
                            # break whole-batch atomicity on a later
                            # unguarded failure.
                            if not conn.in_transaction:
                                conn.execute("BEGIN")
                            for path, status, values, parsed in results:
                                if status == "unchanged":
                                    conn.execute(
                                        "UPDATE files SET seen_job=?,size=?,mtime_ns=? WHERE repository_id=? AND path=?",
                                        (job, *values, repo["id"], path),
                                    )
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
                                        if was_new:
                                            created_hashes.setdefault(values[0], []).append(path)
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
                                    _insert(
                                        conn,
                                        "index_errors",
                                        dict(job_id=job, path=path, error=values, created_at=now()),
                                    )
                            conn.execute(
                                "UPDATE index_jobs SET processed=?,errors=? WHERE id=?",
                                (changed + unchanged, errors, job),
                            )
                with self.db.connect() as conn:
                    for row in conn.execute(
                        "SELECT path,content_hash FROM files WHERE repository_id=? AND (seen_job IS NULL OR seen_job<>?)",
                        (repo["id"], job),
                    ).fetchall():
                        renamed = created_hashes.get(row["content_hash"], [])
                        if len(renamed) == 1:
                            _insert(
                                conn,
                                "git_file_changes",
                                dict(
                                    repository_id=repo["id"],
                                    revision=state["revision"],
                                    path=renamed[0],
                                    kind="renamed_by_identical_hash",
                                    previous_path=row["path"],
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
                                    path=row["path"],
                                    kind="deleted",
                                    observed_at=now(),
                                ),
                            )
                        deleted += 1
                    conn.execute(
                        "DELETE FROM files WHERE repository_id=? AND (seen_job IS NULL OR seen_job<>?)",
                        (repo["id"], job),
                    )
                    conn.execute("DELETE FROM directories WHERE repository_id=?", (repo["id"],))
                    for f in conn.execute(
                        "SELECT path FROM files WHERE repository_id=?", (repo["id"],)
                    ):
                        for parent in [Path(f["path"]).parent, *Path(f["path"]).parent.parents]:
                            conn.execute(
                                "INSERT OR IGNORE INTO directories(repository_id,path) VALUES(?,?)",
                                (repo["id"], parent.as_posix()),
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
                    if changed or deleted or invalidated or state["revision"] != repo["revision"]:
                        self._resolve_graph(conn, repo["id"])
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
                    conn.execute(
                        "UPDATE index_jobs SET status='complete',finished_at=?,details=? WHERE id=?",
                        (
                            now(),
                            _json(
                                {
                                    "changed": changed,
                                    "unchanged": unchanged,
                                    "deleted": deleted,
                                    "errors": errors,
                                }
                            ),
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
                    changed=changed,
                    unchanged=unchanged,
                    deleted=deleted,
                    errors=errors,
                    seconds=round(time.monotonic() - started, 3),
                    embeddings=semantic,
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
