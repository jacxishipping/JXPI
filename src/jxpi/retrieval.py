"""Bounded hybrid retrieval with per-result source-hash freshness verification."""

from __future__ import annotations

from pathlib import Path

from pydantic import BaseModel, ConfigDict

from .db import Database
from .embeddings import Embeddings, tokens
from .registry import Registry, git_state
from .security import decode_source, digest, read_source, redact

# t12 return loop (Fix 2): FTS score-first over-fetch. The keyword
# branch scores inside chunks_fts first (no per-match joins), joins
# only the survivors to apply document/file filters, and falls back
# to the full-join query whenever the survivors could be incomplete.
# run-010 e11: the survivor filter join uses CROSS JOIN to pin the
# join order chunk-PK -> document-PK -> file-PK. With plain JOIN the
# planner instead drives from docs_repo_kind (repository_id=?) and
# scans every document in the repository per query (e10: FTS warm
# p95 191.6 ms vs the 100 ms bar); CROSS JOIN is the same inner join
# with a guaranteed order, so results are identical up to bm25 tie
# order at a LIMIT boundary (planner-defined in both forms) and the
# index stays for the arch-docs delete. The exhausted-over-fetch
# fallback below also pins CROSS JOIN order (chunks_fts-driven) for
# the same reason; it is not the pre-restructure plain-JOIN SQL.
_FTS_OVER_FETCH_FACTOR = 8
_FTS_OVER_FETCH_MIN = 1000
# e12 SEC-A: grouped symbol locations are capped per group and in
# total across the page, so ``limit`` (<=100 groups) bounds response
# size and freshness file reads, not just group count. Truncation is
# labelled per entry (locations_total / locations_returned /
# locations_truncated); kinds still describe the whole group. The
# total cap exceeds the maximum group limit, so every group on the
# page keeps at least one location and group ranking is unchanged.
_GROUPED_LOCATIONS_PER_GROUP = 50
_GROUPED_LOCATIONS_TOTAL = 500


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
        # start_column tie-break (run-009): same-line overloads
        # resolve deterministically to the first declaration.
        symbol_sql = "SELECT qualified_name FROM symbols WHERE file_id=? AND start_line<=? AND end_line>=? ORDER BY end_line-start_line,start_column LIMIT 1"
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

    def _fts_candidate_ids(
        self,
        expression: str,
        candidate_limit: int,
        repo_id: int | None,
        language: str | None,
        framework: str | None,
        path: str | None,
        documentation: bool,
    ) -> list[int]:
        """Chunk ids for the keyword branch, in bm25 relevance order.

        Score-first (t12 Fix 2): rank inside ``chunks_fts`` alone,
        then join only the over-fetched survivors to apply the
        document/file filters. Exactness: with no filters the FTS
        query is the whole answer. With filters, survivors are the
        best ``over_fetch`` matches by relevance; any match beyond
        the over-fetch has relevance no better than every survivor
        (equal under bm25 ties), so when at least
        ``candidate_limit`` survivors pass the filters their top
        ``candidate_limit`` equals the full-join result up to bm25
        tie order at the boundary, which is planner-defined in
        both forms. When fewer pass and the over-fetch was
        exhausted (more matches may exist beyond it), fall back to
        the full-join query with CROSS JOIN order pinned
        (chunks_fts-driven), so results match the pre-restructure
        query up to the same tie-order caveat.
        """
        clauses: list[str] = []
        filter_args: list = []
        if repo_id is not None:
            clauses.append("d.repository_id=?")
            filter_args.append(repo_id)
        if language:
            clauses.append("f.language=?")
            filter_args.append(language)
        if framework:
            clauses.append(
                "EXISTS(SELECT 1 FROM frameworks fw WHERE fw.repository_id=d.repository_id AND fw.name=?)"
            )
            filter_args.append(framework)
        if path:
            clauses.append("instr(f.path,?)>0")
            filter_args.append(path)
        if documentation:
            clauses.append("d.kind='documentation'")
        score_sql = (
            "SELECT rowid AS id FROM chunks_fts WHERE chunks_fts MATCH ? "
            "ORDER BY bm25(chunks_fts), rowid LIMIT ?"
        )
        if not clauses:
            rows = self.db.rows(score_sql, (expression, candidate_limit))
            return [row["id"] for row in rows]
        over_fetch = max(candidate_limit * _FTS_OVER_FETCH_FACTOR, _FTS_OVER_FETCH_MIN)
        scored_ids = [row["id"] for row in self.db.rows(score_sql, (expression, over_fetch))]
        passing: set[int] = set()
        for start in range(0, len(scored_ids), 500):
            batch = scored_ids[start : start + 500]
            placeholders = ",".join("?" for _ in batch)
            sql = (
                "SELECT c.id FROM knowledge_chunks c "
                "CROSS JOIN knowledge_documents d ON d.id=c.document_id "
                "CROSS JOIN files f ON f.id=d.file_id "
                f"WHERE c.id IN ({placeholders})"
            )
            for clause in clauses:
                sql += " AND " + clause
            passing.update(row["id"] for row in self.db.rows(sql, tuple([*batch, *filter_args])))
        survivors = [chunk_id for chunk_id in scored_ids if chunk_id in passing]
        if len(survivors) >= candidate_limit:
            return survivors[:candidate_limit]
        if len(scored_ids) < over_fetch:
            # Every match was scored; the filtered survivors are exact.
            return survivors
        # More matches may exist beyond the over-fetch: full-join
        # query with CROSS JOIN pinning chunks_fts as the driver
        # (same inner join; see the module header note).
        sql = "SELECT c.id,bm25(chunks_fts) relevance FROM chunks_fts CROSS JOIN knowledge_chunks c ON c.id=chunks_fts.rowid CROSS JOIN knowledge_documents d ON d.id=c.document_id CROSS JOIN files f ON f.id=d.file_id WHERE chunks_fts MATCH ?"
        args: list = [expression]
        for clause in clauses:
            sql += " AND " + clause
        args.extend(filter_args)
        sql += " ORDER BY relevance, c.id LIMIT ?"
        args.append(candidate_limit)
        return [row["id"] for row in self.db.rows(sql, tuple(args))]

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
                ordered_ids = self._fts_candidate_ids(
                    expression,
                    candidate_limit,
                    repo_id,
                    language,
                    framework,
                    path,
                    documentation,
                )
                for rank, chunk_id in enumerate(ordered_ids, 1):
                    candidates[chunk_id] = 1 / (40 + rank)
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

    def _symbol_freshness(self, rows: list[dict]) -> list[dict]:
        """Attach per-file freshness and source references to symbol rows."""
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

    def symbols(
        self,
        query: str,
        repository: str | int | None = None,
        limit: int = 20,
        offset: int = 0,
        kind: str | None = None,
        grouped: bool = False,
    ) -> list[dict]:
        if not query or len(query) > 500 or not 1 <= limit <= 100 or not 0 <= offset <= 10000:
            raise ValueError("Invalid symbol query, limit or offset")
        if grouped:
            return self._symbols_grouped(query, repository, limit, offset, kind)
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
        return self._symbol_freshness(self.db.rows(sql, tuple(args)))

    def _symbols_grouped(
        self,
        query: str,
        repository: str | int | None,
        limit: int,
        offset: int,
        kind: str | None,
    ) -> list[dict]:
        """D1-A grouping: one entry per (repository_id, qualified_name).

        Two-step query: page over distinct groups preserving the flat
        ordering (exact-name first, then qualified name; repository id
        breaks cross-repository ties deterministically), then fetch
        location rows restricted to the page's (repository_id,
        qualified_name) pairs (e12 R2: rows outside the page are
        never fetched or freshness-checked). Locations are never
        merged — overloads and decl/def pairs stay distinct locations
        with their own kind/signature/freshness — and the entry
        promotes the first location's fields and adds ``locations``
        plus the sorted distinct ``kinds`` (whole group, even when
        locations are truncated). A kind filter restricts the
        location set before grouping, as in the flat query.

        e12 SEC-A bounds: at most _GROUPED_LOCATIONS_PER_GROUP
        locations per group and _GROUPED_LOCATIONS_TOTAL across the
        page (every group keeps at least one, so group ranking and
        count are unchanged); freshness reads cover retained
        locations only. Each entry labels the bound with
        ``locations_total``, ``locations_returned`` and
        ``locations_truncated`` — completeness loss is never silent.
        """
        where = "instr(lower(s.qualified_name),lower(?))>0"
        args: list = [query]
        if repository is not None:
            where += " AND r.id=?"
            args.append(self.registry.get(repository)["id"])
        if kind is not None:
            where += " AND s.kind=?"
            args.append(kind)
        joins = (
            "FROM symbols s JOIN files f ON f.id=s.file_id "
            "JOIN repositories r ON r.id=f.repository_id"
        )
        groups = self.db.rows(
            f"SELECT r.id repository_id,s.qualified_name,MAX(s.name=?) exact_name,"
            f"COUNT(*) locations_total "
            f"{joins} WHERE {where} GROUP BY r.id,s.qualified_name "
            "ORDER BY exact_name DESC,s.qualified_name,r.id LIMIT ? OFFSET ?",
            tuple([query, *args, limit, offset]),
        )
        if not groups:
            return []
        # Restrict the location fetch to the page's pairs exactly
        # (row-value IN), capped per group by a window rank in the
        # same order locations were returned before the cap.
        pairs = ",".join("(?,?)" for _ in groups)
        pair_args = [
            value for group in groups for value in (group["repository_id"], group["qualified_name"])
        ]
        # Pair membership implies the query/repository predicates the
        # groups were selected with; only the kind filter still applies.
        pair_where = f"(r.id,s.qualified_name) IN ({pairs})"
        pair_filter_args: list = []
        if kind is not None:
            pair_where += " AND s.kind=?"
            pair_filter_args.append(kind)
        rows = self.db.rows(
            "SELECT * FROM ("
            "SELECT s.*,f.path,f.content_hash,f.parse_status,r.name repository,"
            f"r.root,r.id repository_id,ROW_NUMBER() OVER ("
            "PARTITION BY r.id,s.qualified_name ORDER BY (s.name=?) DESC,s.id"
            f") location_rank {joins} WHERE {pair_where}"
            ") WHERE location_rank<=? "
            "ORDER BY (name=?) DESC,qualified_name,repository_id,id",
            tuple([query, *pair_args, *pair_filter_args, _GROUPED_LOCATIONS_PER_GROUP, query]),
        )
        by_group: dict[tuple[int, str], list[dict]] = {}
        for row in rows:
            row.pop("location_rank", None)
            by_group.setdefault((row["repository_id"], row["qualified_name"]), []).append(row)
        # Total cap across the page: first location of every group is
        # always retained (group count/ranking preserved), remaining
        # budget fills groups in page order. Freshness runs only on
        # retained rows.
        retained: dict[tuple[int, str], list[dict]] = {}
        budget = _GROUPED_LOCATIONS_TOTAL
        for group in groups:
            key = (group["repository_id"], group["qualified_name"])
            locations = by_group.get(key, [])
            if locations and budget > 0:
                retained[key] = locations[:1]
                budget -= 1
        for group in groups:
            if budget <= 0:
                break
            key = (group["repository_id"], group["qualified_name"])
            locations = by_group.get(key, [])
            extra = locations[1 : 1 + budget]
            if extra:
                retained.setdefault(key, []).extend(extra)
                budget -= len(extra)
        flat_retained = [
            row
            for group in groups
            for row in retained.get((group["repository_id"], group["qualified_name"]), [])
        ]
        self._symbol_freshness(flat_retained)
        # Kinds describe the whole group, including truncated
        # locations; distinct (pair, kind) rows are variety-bounded.
        kind_rows = self.db.rows(
            f"SELECT DISTINCT r.id repository_id,s.qualified_name,s.kind "
            f"{joins} WHERE {pair_where}",
            tuple([*pair_args, *pair_filter_args]),
        )
        kinds_by_group: dict[tuple[int, str], set[str]] = {}
        for row in kind_rows:
            kinds_by_group.setdefault((row["repository_id"], row["qualified_name"]), set()).add(
                row["kind"]
            )
        entries = []
        for group in groups:
            key = (group["repository_id"], group["qualified_name"])
            locations = retained.get(key)
            if not locations:
                continue
            entry = dict(locations[0])
            entry["locations"] = [
                {
                    "id": row["id"],
                    "path": row["path"],
                    "start_line": row["start_line"],
                    "end_line": row["end_line"],
                    # Schema v3 (run-009): distinguishes same-line
                    # overload locations within a D1-A group.
                    "start_column": row.get("start_column", 0),
                    "kind": row["kind"],
                    "name": row["name"],
                    "signature": row["signature"],
                    "confidence": row["confidence"],
                    "parse_status": row["parse_status"],
                    "freshness": row["freshness"],
                    "source_reference": row["source_reference"],
                }
                for row in locations
            ]
            entry["kinds"] = sorted(kinds_by_group.get(key, set()))
            entry["locations_total"] = group["locations_total"]
            entry["locations_returned"] = len(locations)
            entry["locations_truncated"] = len(locations) < group["locations_total"]
            entries.append(entry)
        return entries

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
