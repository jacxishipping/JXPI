"""Bounded hybrid retrieval with per-result source-hash freshness verification."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from .db import Database
from .embeddings import Embeddings, tokens
from .registry import Registry, git_state
from .security import decode_source, digest, read_source, redact


class SearchHit(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository_id: int
    repository: str
    file_path: str
    symbol: str | None = None
    start_line: int
    end_line: int
    source_lines: str
    score: float
    freshness: str
    confidence: float
    source_reference: str
    content_hash: str
    parse_status: str


class Retrieval:
    def __init__(self, db: Database):
        self.db = db
        self.registry = Registry(db)
        self.embeddings = Embeddings(db)

    def revision_matches(self, repo: dict) -> bool:
        state = git_state(Path(repo["root"]))
        return (
            state["revision"] == repo["revision"]
            and state["branch"] == repo["branch"]
            and bool(repo["last_scan"])
        )

    def file_fresh(
        self,
        repo: dict,
        path: str,
        expected_hash: str | None = None,
        *,
        revision_ok: bool | None = None,
    ) -> bool:
        if revision_ok is None:
            revision_ok = self.revision_matches(repo)
        if not revision_ok:
            return False
        if expected_hash is None:
            rows = self.db.rows(
                "SELECT content_hash FROM files WHERE repository_id=? AND path=?",
                (repo["id"], path),
            )
            if not rows:
                return False
            expected_hash = rows[0]["content_hash"]
        try:
            data, _ = read_source(
                Path(repo["root"]),
                path,
                self.db.settings.max_file_size,
                self.db.settings.exclusions,
            )
            return digest(data) == expected_hash
        except (OSError, ValueError):
            return False

    def freshness(self, repository: str | int, path: str | None = None) -> dict:
        repo = self.registry.get(repository)
        rows = self.db.rows(
            "SELECT path,content_hash FROM files WHERE repository_id=?"
            + (" AND path=?" if path else ""),
            (repo["id"], path) if path else (repo["id"],),
        )
        stale = []
        missing = []
        for row in rows:
            try:
                data, _ = read_source(
                    Path(repo["root"]),
                    row["path"],
                    self.db.settings.max_file_size,
                    self.db.settings.exclusions,
                )
                if digest(data) != row["content_hash"]:
                    stale.append(row["path"])
            except (OSError, ValueError):
                missing.append(row["path"])
        state = git_state(Path(repo["root"]))
        revision_matches = (
            state["revision"] == repo["revision"] and state["branch"] == repo["branch"]
        )
        # Reconciliation checks additions too; a timestamp alone cannot prove freshness.
        added = []
        if path is None:
            from .indexer import walk_files

            indexed = {r["path"] for r in rows}
            added = [
                p
                for p in walk_files(Path(repo["root"]), self.db.settings.exclusions)
                if p not in indexed
            ]
        return {
            "repository_id": repo["id"],
            "fresh": not stale
            and not missing
            and not added
            and revision_matches
            and bool(repo["last_scan"]),
            "checked_files": len(rows),
            "stale": stale,
            "missing": missing,
            "unindexed": added,
            "revision_matches": revision_matches,
            "indexed_revision": repo["revision"],
            "current_revision": state["revision"],
        }

    def _hit(
        self,
        row: dict,
        score: float,
        allow_stale: bool,
        cache: dict,
        conn=None,
    ) -> SearchHit | None:
        key = (row["repository_id"], row["path"])
        if key not in cache:
            try:
                data, _ = read_source(
                    Path(row["root"]),
                    row["path"],
                    self.db.settings.max_file_size,
                    self.db.settings.exclusions,
                )
                cache[key] = (digest(data) == row["content_hash"], redact(decode_source(data)))
            except (OSError, ValueError, UnicodeError):
                cache[key] = (False, None)
            while len(cache) > 8:
                cache.pop(next(iter(cache)))
        fresh, current = cache[key]
        if not fresh and not allow_stale:
            return None
        if current is None:
            return None
        # Never surface stale indexed text. Stale opt-in returns current lines with a warning.
        lines = current.splitlines()
        start, end = row["start_line"], min(row["end_line"], len(lines))
        symbol_sql = "SELECT qualified_name FROM symbols WHERE file_id=? AND start_line<=? AND end_line>=? ORDER BY end_line-start_line LIMIT 1"
        if conn is not None:
            sym_row = conn.execute(symbol_sql, (row["file_id"], start, start)).fetchone()
            symbol_name = sym_row["qualified_name"] if sym_row else None
        else:
            symbols = self.db.rows(symbol_sql, (row["file_id"], start, start))
            symbol_name = symbols[0]["qualified_name"] if symbols else None
        return SearchHit(
            repository_id=row["repository_id"],
            repository=row["repository"],
            file_path=row["path"],
            symbol=symbol_name,
            start_line=start,
            end_line=max(start, end),
            source_lines="\n".join(lines[start - 1 : end])[:4000],
            score=round(score * (1 if fresh else 0.25), 6),
            freshness="fresh"
            if fresh
            else "stale: current source returned; indexed symbols require reindex",
            confidence=row["confidence"] if fresh else min(row["confidence"], 0.3),
            source_reference=str(Path(row["root"]) / row["path"]) + ":" + str(start),
            content_hash=row["content_hash"],
            parse_status=row["parse_status"],
        )

    def search(
        self,
        query: str,
        repository: str | int | None = None,
        mode: str = "hybrid",
        limit: int = 10,
        offset: int = 0,
        language: str | None = None,
        framework: str | None = None,
        path: str | None = None,
        documentation: bool = False,
        allow_stale: bool = False,
    ) -> list[dict]:
        if not query.strip() or len(query) > 2000:
            raise ValueError("Search query must contain 1–2000 characters")
        if not 1 <= limit <= 100 or not 0 <= offset <= 10000:
            raise ValueError("Limit must be 1–100 and offset 0–10000")
        if mode not in {"hybrid", "keyword", "semantic"}:
            raise ValueError("Search mode must be hybrid, keyword or semantic")
        repo_id = self.registry.get(repository)["id"] if repository is not None else None
        candidates = {}
        candidate_limit = min(1000, (limit + offset) * 8)
        if mode in {"hybrid", "keyword"}:
            terms = list(dict.fromkeys(tokens(query)))[:24]
            if terms:
                expression = " OR ".join('"' + term.replace('"', '""') + '"' for term in terms)
                sql = "SELECT c.id,bm25(chunks_fts) relevance FROM chunks_fts JOIN knowledge_chunks c ON c.id=chunks_fts.rowid JOIN knowledge_documents d ON d.id=c.document_id JOIN files f ON f.id=d.file_id WHERE chunks_fts MATCH ?"
                args = [expression]
                if repo_id is not None:
                    sql += " AND d.repository_id=?"
                    args.append(repo_id)
                if language:
                    sql += " AND f.language=?"
                    args.append(language)
                if framework:
                    sql += " AND EXISTS(SELECT 1 FROM frameworks fw WHERE fw.repository_id=d.repository_id AND fw.name=?)"
                    args.append(framework)
                if path:
                    sql += " AND instr(f.path,?)>0"
                    args.append(path)
                if documentation:
                    sql += " AND d.kind='documentation'"
                sql += " ORDER BY relevance LIMIT ?"
                args.append(candidate_limit)
                for rank, row in enumerate(self.db.rows(sql, tuple(args)), 1):
                    candidates[row["id"]] = 1 / (40 + rank)
        if mode in {"hybrid", "semantic"}:
            for rank, (chunk, similarity) in enumerate(
                self.embeddings.query(query, candidate_limit, repo_id), 1
            ):
                candidates[chunk] = candidates.get(chunk, 0) + max(similarity, 0) / (40 + rank)
        results = []
        cache = {}
        ordered = sorted(candidates.items(), key=lambda p: p[1], reverse=True)
        if ordered:
            with self.db.connect() as conn:
                framework_repos = (
                    {
                        r["repository_id"]
                        for r in conn.execute(
                            "SELECT repository_id FROM frameworks WHERE name=?", (framework,)
                        )
                    }
                    if framework
                    else None
                )
                chunk_rows: dict[int, dict] = {}
                chunk_ids = [chunk for chunk, _ in ordered]
                for i in range(0, len(chunk_ids), 500):
                    batch = chunk_ids[i : i + 500]
                    placeholders = ",".join("?" for _ in batch)
                    for row in conn.execute(
                        f"SELECT c.id,c.body,c.start_line,c.end_line,d.repository_id,d.file_id,d.kind,f.path,f.language,f.content_hash,f.confidence,f.parse_status,r.name repository,r.root FROM knowledge_chunks c JOIN knowledge_documents d ON d.id=c.document_id JOIN files f ON f.id=d.file_id JOIN repositories r ON r.id=d.repository_id WHERE c.id IN ({placeholders})",
                        tuple(batch),
                    ):
                        chunk_rows[row["id"]] = dict(row)
                scored_rows: list[tuple[float, dict]] = []
                query_cf = query.casefold()
                for chunk, score in ordered:
                    row = chunk_rows.get(chunk)
                    if not row:
                        continue
                    if (
                        language
                        and row["language"] != language
                        or path
                        and path not in row["path"]
                        or documentation
                        and row["kind"] != "documentation"
                    ):
                        continue
                    if framework_repos is not None and row["repository_id"] not in framework_repos:
                        continue
                    if query_cf in row["body"].casefold():
                        score *= 1.4
                    scored_rows.append((score, row))
                scored_rows.sort(key=lambda pair: pair[0], reverse=True)
                needed = offset + limit
                for score, row in scored_rows:
                    hit = self._hit(row, score, allow_stale, cache, conn=conn)
                    if hit:
                        results.append(hit.model_dump())
                        if not allow_stale and len(results) >= needed:
                            break
        results.sort(key=lambda r: r["score"], reverse=True)
        return results[offset : offset + limit]

    def symbols(
        self,
        query: str,
        repository: str | int | None = None,
        limit: int = 20,
        offset: int = 0,
        kind: str | None = None,
    ) -> list[dict]:
        if not query or len(query) > 500 or not 1 <= limit <= 100 or not 0 <= offset <= 10000:
            raise ValueError("Invalid symbol query, limit or offset")
        sql = "SELECT s.*,f.path,f.content_hash,f.parse_status,r.name repository,r.root,r.id repository_id FROM symbols s JOIN files f ON f.id=s.file_id JOIN repositories r ON r.id=f.repository_id WHERE instr(lower(s.qualified_name),lower(?))>0"
        args: list = [query]
        if repository is not None:
            sql += " AND r.id=?"
            args.append(self.registry.get(repository)["id"])
        if kind is not None:
            sql += " AND s.kind=?"
            args.append(kind)
        sql += " ORDER BY (s.name=?) DESC,s.qualified_name LIMIT ? OFFSET ?"
        args.extend([query, limit, offset])
        rows = self.db.rows(sql, tuple(args))
        file_freshness: dict[tuple[str, str, str], str] = {}
        for row in rows:
            key = (row["root"], row["path"], row["content_hash"])
            if key not in file_freshness:
                try:
                    data, _ = read_source(
                        Path(row["root"]),
                        row["path"],
                        self.db.settings.max_file_size,
                        self.db.settings.exclusions,
                    )
                    file_freshness[key] = (
                        "fresh" if digest(data) == row["content_hash"] else "stale"
                    )
                except (ValueError, OSError):
                    file_freshness[key] = "unavailable"
            row["freshness"] = file_freshness[key]
            row["source_reference"] = (
                str(Path(row.pop("root")) / row["path"]) + ":" + str(row["start_line"])
            )
        return rows

    def file_context(
        self, repository: str | int, path: str, start_line: int = 1, end_line: int = 120
    ) -> dict:
        if start_line < 1 or end_line < start_line or end_line - start_line >= 500:
            raise ValueError("Request 1–500 lines using positive line numbers")
        repo = self.registry.get(repository)
        rows = self.db.rows(
            "SELECT * FROM files WHERE repository_id=? AND path=?", (repo["id"], path)
        )
        if not rows:
            raise ValueError("File is not indexed; reconcile the repository first")
        data, _ = read_source(
            Path(repo["root"]), path, self.db.settings.max_file_size, self.db.settings.exclusions
        )
        text = redact(decode_source(data))
        row = rows[0]
        return {
            "repository": repo["name"],
            "path": path,
            "start_line": start_line,
            "end_line": min(end_line, len(text.splitlines())),
            "source_lines": "\n".join(text.splitlines()[start_line - 1 : end_line])[:16000],
            "freshness": "fresh" if digest(data) == row["content_hash"] else "stale",
            "indexed_hash": row["content_hash"],
            "current_hash": digest(data),
            "symbols": self.db.rows(
                "SELECT * FROM symbols WHERE file_id=? AND start_line<=? AND end_line>=? LIMIT 100",
                (row["id"], end_line, start_line),
            ),
        }
