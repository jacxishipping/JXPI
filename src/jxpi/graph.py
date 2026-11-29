"""Evidence-carrying, bounded traversal of a conservative static relationship graph."""

from __future__ import annotations

from .db import Database
from .registry import Registry
from .retrieval import Retrieval


class Graph:
    def __init__(self, db: Database):
        self.db = db
        self.registry = Registry(db)

    def _start(self, repository: str | int, node: str) -> tuple[dict, list[str]]:
        repo = self.registry.get(repository)
        rows = self.db.rows(
            "SELECT DISTINCT source node FROM architecture_relationships WHERE repository_id=? AND source=? UNION SELECT DISTINCT target node FROM architecture_relationships WHERE repository_id=? AND target=?",
            (repo["id"], node, repo["id"], node),
        )
        if rows:
            return repo, [row["node"] for row in rows]
        symbols = self.db.rows(
            "SELECT f.path||'::'||s.qualified_name node FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.repository_id=? AND (s.name=? OR s.qualified_name=?) LIMIT 100",
            (repo["id"], node, node),
        )
        if not symbols:
            raise ValueError(
                "Graph node not found; use an indexed path, symbol or path::qualified_name"
            )
        return repo, [row["node"] for row in symbols]

    def traverse(
        self,
        repository: str | int,
        node: str,
        direction: str = "outgoing",
        depth: int = 2,
        kinds: list[str] | None = None,
        limit: int = 100,
        min_confidence: float = 0.0,
    ) -> dict:
        if (
            direction not in {"outgoing", "incoming", "both"}
            or not 1 <= depth <= 8
            or not 1 <= limit <= 1000
        ):
            raise ValueError("Invalid direction, depth (1–8), or limit (1–1000)")
        repo, frontier = self._start(repository, node)
        visited = set(frontier)
        edges = {}
        truncated = False
        for distance in range(1, depth + 1):
            following = []
            for current in frontier:
                column = "source" if direction == "outgoing" else "target"
                predicate = (
                    f"(g.{column}=?)" if direction != "both" else "(g.source=? OR g.target=?)"
                )
                args = (
                    [repo["id"], current]
                    + ([current] if direction == "both" else [])
                    + [min_confidence]
                )
                sql = f"SELECT g.*,f.path,f.content_hash FROM architecture_relationships g LEFT JOIN files f ON f.id=g.file_id WHERE g.repository_id=? AND {predicate} AND g.confidence>=?"
                if kinds:
                    sql += " AND g.kind IN (" + ",".join("?" for _ in kinds) + ")"
                    args.extend(kinds)
                sql += " ORDER BY g.confidence DESC,g.id LIMIT ?"
                args.append(limit + 1)
                for row in self.db.rows(sql, tuple(args)):
                    if row["id"] in edges:
                        continue
                    if len(edges) >= limit:
                        truncated = True
                        break
                    row["distance"] = distance
                    edges[row["id"]] = row
                    next_nodes = (
                        [row["target"]]
                        if direction == "outgoing"
                        else [row["source"]]
                        if direction == "incoming"
                        else [row["source"], row["target"]]
                    )
                    for target in next_nodes:
                        if target not in visited:
                            visited.add(target)
                            following.append(target)
                if truncated:
                    break
            frontier = following
            if not frontier or truncated:
                break
        verifier = Retrieval(self.db)
        revision_ok = verifier.revision_matches(repo)
        freshness: dict[str, bool] = {}
        for edge in edges.values():
            path = edge.get("path")
            if path and path not in freshness:
                freshness[path] = verifier.file_fresh(
                    repo, path, edge.get("content_hash"), revision_ok=revision_ok
                )
            edge["freshness"] = "fresh" if freshness.get(path, False) else "stale"
        return {
            "repository": repo["name"],
            "start": node,
            "nodes": sorted(visited),
            "edges": list(edges.values()),
            "truncated": truncated,
            "limitations": [
                "Static graph is incomplete: dynamic dispatch, runtime injection and unresolved external calls are explicitly unresolved",
                "INHERITS does not by itself prove behavioral interface compatibility",
                "Edges describe the indexed revision; inspect fresh source before using stale edges",
            ],
        }

    def impact(self, repository: str | int, node: str, depth: int = 3, limit: int = 100) -> dict:
        repo = self.registry.get(repository)
        seeds = [node]
        if self.db.rows(
            "SELECT id FROM files WHERE repository_id=? AND path=?", (repo["id"], node)
        ):
            seeds.extend(
                r["node"]
                for r in self.db.rows(
                    "SELECT f.path||'::'||s.qualified_name node FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.repository_id=? AND f.path=? LIMIT 100",
                    (repo["id"], node),
                )
            )
        all_edges = {}
        nodes = set()
        for seed in seeds:
            if len(all_edges) >= limit:
                break
            graph = self.traverse(repo["id"], seed, "incoming", depth, limit=limit - len(all_edges))
            for edge in graph["edges"]:
                all_edges[edge["id"]] = edge
            nodes.update(graph["nodes"])
        return {
            "repository": repo["name"],
            "node": node,
            "affected_nodes": sorted(nodes),
            "relationships": list(all_edges.values()),
            "tests": self.db.rows(
                "SELECT t.name,f.path,t.line FROM tests t JOIN files f ON f.id=t.file_id WHERE f.repository_id=? ORDER BY f.path LIMIT 50",
                (repo["id"],),
            ),
            "limitations": [
                "Potential impact inferred from an incomplete static graph",
                "Test candidates are repository tests; execution and coverage are not inferred",
            ],
        }

    def edges(
        self, repository: str | int, kind: str | None = None, limit: int = 100, offset: int = 0
    ) -> list[dict]:
        if not 1 <= limit <= 1000 or not 0 <= offset <= 10000:
            raise ValueError("Invalid pagination")
        repo = self.registry.get(repository)
        sql = "SELECT * FROM architecture_relationships WHERE repository_id=?"
        args = [repo["id"]]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        sql += " ORDER BY id LIMIT ? OFFSET ?"
        args.extend([limit, offset])
        return self.db.rows(sql, tuple(args))
