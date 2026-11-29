"""Shared application operations for CLI and MCP. No arbitrary SQL or shell surface."""

from __future__ import annotations

import json
from pathlib import Path

from .architecture import Architecture
from .audit import configure_logging
from .config import Settings
from .db import Database
from .embeddings import Embeddings, tokens
from .graph import Graph
from .memory import Memory
from .registry import Registry
from .retrieval import Retrieval


class Service:
    def __init__(self, settings: Settings):
        self.db = Database(settings)
        self.registry = Registry(self.db)
        self.retrieval = Retrieval(self.db)
        self.graph = Graph(self.db)
        self.memory = Memory(self.db)
        configure_logging(self.db)

    def status(self, repository: str | int | None = None) -> dict:
        repo = self.registry.get(repository) if repository is not None else None
        counts = {}
        for table in (
            "repositories",
            "files",
            "symbols",
            "architecture_relationships",
            "knowledge_documents",
            "knowledge_chunks",
            "embeddings_metadata",
            "investigations",
            "architecture_decisions",
        ):
            if repo and table in {
                "files",
                "architecture_relationships",
                "knowledge_documents",
                "investigations",
                "architecture_decisions",
            }:
                sql = f"SELECT count(*) n FROM {table} WHERE repository_id=?"
                args = (repo["id"],)
            elif repo and table == "symbols":
                sql = "SELECT count(*) n FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.repository_id=?"
                args = (repo["id"],)
            elif repo and table in {"knowledge_chunks", "embeddings_metadata"}:
                sql = (
                    "SELECT count(*) n FROM knowledge_chunks c JOIN knowledge_documents d ON d.id=c.document_id"
                    + (
                        " JOIN embeddings_metadata e ON e.chunk_id=c.id"
                        if table == "embeddings_metadata"
                        else ""
                    )
                    + " WHERE d.repository_id=?"
                )
                args = (repo["id"],)
            elif repo and table == "repositories":
                counts[table] = 1
                continue
            else:
                sql = f"SELECT count(*) n FROM {table}"
                args = ()
            counts[table] = self.db.rows(sql, args)[0]["n"]
        jobs = self.db.rows(
            "SELECT * FROM index_jobs"
            + (" WHERE repository_id=?" if repo else "")
            + " ORDER BY id DESC LIMIT 10",
            (repo["id"],) if repo else (),
        )
        parsing = self.db.rows(
            "SELECT parse_status,count(*) count FROM files"
            + (" WHERE repository_id=?" if repo else "")
            + " GROUP BY parse_status",
            (repo["id"],) if repo else (),
        )
        return {
            "repository": repo,
            "database": str(self.db.path),
            "counts": counts,
            "parsing": parsing,
            "recent_jobs": jobs,
            "embeddings": Embeddings(self.db).status(),
        }

    def overview(self, repository: str | int) -> dict:
        repo = self.registry.get(repository)
        repo["metadata"] = json.loads(repo["metadata"])
        return {
            "project": repo,
            "status": self.status(repo["id"]),
            "languages": self.db.rows(
                "SELECT name FROM languages WHERE repository_id=?", (repo["id"],)
            ),
            "frameworks": self.db.rows(
                "SELECT name,evidence FROM frameworks WHERE repository_id=?", (repo["id"],)
            ),
        }

    def records(
        self, table: str, repository: str | int, limit: int = 50, offset: int = 0
    ) -> list[dict]:
        if (
            table
            not in {
                "api_endpoints",
                "database_tables",
                "database_models",
                "dependencies",
                "imports",
                "tests",
                "files",
            }
            or not 1 <= limit <= 100
            or not 0 <= offset <= 10000
        ):
            raise ValueError("Invalid collection or pagination")
        repo = self.registry.get(repository)
        if table == "files":
            return self.db.rows(
                "SELECT * FROM files WHERE repository_id=? ORDER BY path LIMIT ? OFFSET ?",
                (repo["id"], limit, offset),
            )
        rows = self.db.rows(
            f"SELECT t.*,f.path source_path,f.content_hash FROM {table} t JOIN files f ON f.id=t.file_id WHERE f.repository_id=? ORDER BY t.id LIMIT ? OFFSET ?",
            (repo["id"], limit, offset),
        )
        revision_ok = self.retrieval.revision_matches(repo)
        fresh_cache: dict[str, bool] = {}
        for row in rows:
            source_path = row["source_path"]
            if source_path not in fresh_cache:
                fresh_cache[source_path] = self.retrieval.file_fresh(
                    repo, source_path, row["content_hash"], revision_ok=revision_ok
                )
            row["freshness"] = "fresh" if fresh_cache[source_path] else "stale"
            row["source_reference"] = (
                str(Path(repo["root"]) / source_path) + ":" + str(row.get("line", 1))
            )
            if table == "database_tables":
                row["columns"] = self.db.rows(
                    "SELECT * FROM database_columns WHERE table_id=? ORDER BY id", (row["id"],)
                )
        return rows

    def context(self, repository: str | int, task: str, max_chars: int | None = None) -> dict:
        repo = self.registry.get(repository)
        maximum = max_chars or self.db.settings.context_char_limit
        if not 1000 <= maximum <= 100000:
            raise ValueError("Context budget must be 1000–100000 characters")
        architecture = Architecture(self.db).get(repo["id"])
        stop_words = {
            "the",
            "and",
            "for",
            "with",
            "from",
            "into",
            "that",
            "this",
            "have",
            "when",
            "where",
            "what",
            "which",
            "fix",
            "add",
            "update",
            "change",
            "check",
            "make",
            "use",
            "get",
            "set",
            "new",
            "all",
            "not",
        }
        raw_terms = list(dict.fromkeys(tokens(task)))
        meaningful = [t for t in raw_terms if len(t) >= 3 and t not in stop_words]
        terms = (meaningful or raw_terms or task.split())[:8]
        investigations = []
        decisions = []
        symbol_hits = []
        seen_symbols: set[int] = set()
        for term in terms:
            investigations.extend(self.memory.search("investigations", term, repo["id"], limit=2))
            decisions.extend(
                self.memory.search("architecture_decisions", term, repo["id"], limit=2)
            )
            if len(symbol_hits) < 5:
                for hit in self.retrieval.symbols(term, repo["id"], limit=5):
                    if hit["id"] not in seen_symbols:
                        seen_symbols.add(hit["id"])
                        symbol_hits.append(hit)
                        if len(symbol_hits) >= 5:
                            break
        candidates = {
            "files": self.retrieval.search(task, repo["id"], limit=5),
            "symbols": symbol_hits,
            "architecture": [
                {"topic": topic, **claim}
                for topic, claims in architecture["topics"].items()
                for claim in claims[:1]
                if claim["certainty"] != "unknown"
            ],
            "dependencies": self.records("dependencies", repo["id"], limit=10),
            "investigations": list({r["id"]: r for r in investigations}.values()),
            "decisions": list({r["id"]: r for r in decisions}.values()),
            "tests": self.records("tests", repo["id"], limit=10),
        }
        freshness = self.retrieval.freshness(repo["id"])
        # Include summary counts; large path lists would defeat the compact budget.
        package = {
            "project": {
                "id": repo["id"],
                "name": repo["name"],
                "root": repo["root"],
                "revision": repo["revision"],
            },
            "freshness": {
                k: v for k, v in freshness.items() if k not in {"stale", "missing", "unindexed"}
            },
            "stale_count": len(freshness["stale"]),
            "missing_count": len(freshness["missing"]),
            "unindexed_count": len(freshness["unindexed"]),
            "truncated": False,
        }
        for key, items in candidates.items():
            package[key] = []
            for item in items:
                package[key].append(item)
                if len(json.dumps(package, ensure_ascii=False)) > maximum - 100:
                    package[key].pop()
                    package["truncated"] = True
                    break
        package["character_count"] = len(json.dumps(package, ensure_ascii=False)) + 30
        return package
