"""Deterministic architecture investigation backed by indexed evidence."""

from __future__ import annotations

import json
from pathlib import Path

from .db import Database, now
from .registry import Registry
from .retrieval import Retrieval
from .security import digest

TOPICS = (
    "overall_system_architecture",
    "entry_points",
    "application_lifecycle",
    "major_modules",
    "service_boundaries",
    "module_responsibilities",
    "data_flow",
    "execution_flow",
    "api_communication",
    "database_interactions",
    "authentication",
    "authorization",
    "external_integrations",
    "background_jobs",
    "event_handling",
    "configuration_management",
    "error_handling",
    "logging_monitoring",
    "testing",
    "deployment",
)


class Architecture:
    def __init__(self, db: Database):
        self.db = db
        self.registry = Registry(db)

    def analyze(self, repository: str | int, persist: bool = True) -> dict:
        repo = self.registry.get(repository)
        topics = {name: [] for name in TOPICS}
        verifier = Retrieval(self.db)
        revision_ok = verifier.revision_matches(repo)
        files = self.db.rows(
            "SELECT path,language,parse_status,content_hash FROM files WHERE repository_id=? ORDER BY path",
            (repo["id"],),
        )
        hash_by_path = {f["path"]: f["content_hash"] for f in files}
        freshness: dict[str, bool] = {}

        def evidence(path, line=1):
            expected = hash_by_path.get(path)
            if path not in freshness:
                freshness[path] = (
                    verifier.file_fresh(repo, path, expected, revision_ok=revision_ok)
                    if expected is not None
                    else False
                )
            return {
                "path": path,
                "line": line,
                "source_reference": str(Path(repo["root"]) / path) + ":" + str(line),
                "content_hash": expected,
                "fresh": freshness[path],
            }

        def claim(topic, text, path, line=1, certainty="verified", confidence=0.95):
            ref = evidence(path, line)
            topics[topic].append(
                {
                    "claim": text,
                    "certainty": certainty if ref["fresh"] else "unverified",
                    "confidence": confidence if ref["fresh"] else min(confidence, 0.3),
                    "evidence": [ref],
                }
            )

        metadata = json.loads(repo["metadata"])
        for file in files[:500]:
            path = file["path"]
            lower = path.lower()
            if path in metadata.get("entry_points", []) or Path(path).name in {
                "__main__.py",
                "main.go",
                "main.rs",
                "Program.cs",
            }:
                claim(
                    "entry_points",
                    f"Entry point candidate: {path}",
                    path,
                    certainty="inference",
                    confidence=0.8,
                )
            if any(
                word in lower
                for word in (
                    "dockerfile",
                    "compose",
                    ".github/workflows",
                    "k8s/",
                    "kubernetes",
                    "deploy",
                    "helm/",
                )
            ):
                claim("deployment", f"Deployment/build configuration exists: {path}", path)
            if any(word in lower for word in ("test_", "_test.", ".test.", ".spec.", "tests/")):
                claim("testing", f"Test source: {path}", path)
        for item in self.db.rows(
            "SELECT s.*,f.path FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.repository_id=? ORDER BY s.id LIMIT 500",
            (repo["id"],),
        ):
            name = item["qualified_name"]
            lower = name.lower()
            if item["kind"] == "class":
                claim(
                    "major_modules",
                    f"Class {name} declared in {item['path']}",
                    item["path"],
                    item["start_line"],
                )
                if item["documentation"]:
                    claim(
                        "module_responsibilities",
                        f"Declared docstring for {name}: {item['documentation'][:300]}",
                        item["path"],
                        item["start_line"],
                        "inference",
                        0.6,
                    )
            for words, topic in (
                (("authenticat", "login", "signin"), "authentication"),
                (("authoriz", "permission", "access_control"), "authorization"),
                (("background", "worker", "scheduled", "cron"), "background_jobs"),
                (("event", "listener", "subscribe", "publish"), "event_handling"),
                (("startup", "lifespan", "shutdown", "initialize"), "application_lifecycle"),
            ):
                if any(word in lower for word in words):
                    claim(
                        topic,
                        f"Symbol name suggests a relevant implementation: {name}; inspect its callers",
                        item["path"],
                        item["start_line"],
                        "inference",
                        0.6,
                    )
        for row in self.db.rows(
            "SELECT a.*,f.path source_path FROM api_endpoints a JOIN files f ON f.id=a.file_id WHERE f.repository_id=? LIMIT 200",
            (repo["id"],),
        ):
            claim(
                "api_communication",
                f"Declared HTTP route {row['method']} {row['path']} handled by {row['handler']}",
                row["source_path"],
                row["line"],
            )
        for row in self.db.rows(
            "SELECT t.*,f.path FROM database_tables t JOIN files f ON f.id=t.file_id WHERE f.repository_id=? LIMIT 200",
            (repo["id"],),
        ):
            claim(
                "database_interactions",
                f"Database table declaration {row['name']}; declaration alone does not prove runtime use",
                row["path"],
                row["line"],
            )
        for row in self.db.rows(
            "SELECT c.*,f.path FROM configuration_items c JOIN files f ON f.id=c.file_id WHERE f.repository_id=? LIMIT 100",
            (repo["id"],),
        ):
            claim(
                "configuration_management",
                f"Environment variable name referenced: {row['name']}",
                row["path"],
                row["line"],
            )
        for row in self.db.rows(
            "SELECT i.*,f.path FROM imports i JOIN files f ON f.id=i.file_id WHERE f.repository_id=? ORDER BY i.id LIMIT 500",
            (repo["id"],),
        ):
            module = row["module"].lower()
            if any(
                w in module
                for w in ("logging", "structlog", "sentry", "opentelemetry", "prometheus")
            ):
                claim(
                    "logging_monitoring",
                    f"Imports {row['module']}; runtime configuration requires inspection",
                    row["path"],
                    row["line"],
                )
            if any(
                w in module
                for w in ("requests", "httpx", "boto", "stripe", "grpc", "redis", "celery")
            ):
                claim(
                    "external_integrations",
                    f"Imports integration library {row['module']}",
                    row["path"],
                    row["line"],
                    "inference",
                    0.75,
                )
        for row in self.db.rows(
            "SELECT g.*,f.path FROM architecture_relationships g JOIN files f ON f.id=g.file_id WHERE g.repository_id=? AND g.kind='CALLS' AND g.confidence>=0.8 ORDER BY g.id LIMIT 40",
            (repo["id"],),
        ):
            claim(
                "execution_flow",
                f"Static call {row['source']} → {row['target']}",
                row["path"],
                row["line"],
                "inference",
                row["confidence"],
            )
        frameworks = metadata.get("frameworks", {})
        for framework, path in frameworks.items():
            if path != "project file":
                claim(
                    "overall_system_architecture",
                    f"Manifest references {framework}; this suggests a framework dependency",
                    path,
                    certainty="inference",
                    confidence=0.8,
                )
        discrepancies = []
        docs = self.db.rows(
            "SELECT d.body,f.path FROM knowledge_documents d JOIN files f ON f.id=d.file_id WHERE d.repository_id=? AND d.kind='documentation' LIMIT 50",
            (repo["id"],),
        )
        if docs:
            imports = self.db.rows(
                "SELECT i.module FROM imports i JOIN files f ON f.id=i.file_id WHERE f.repository_id=?",
                (repo["id"],),
            )
            modules = " ".join(r["module"].lower() for r in imports)
            framework_names = " ".join(frameworks).lower()
            for doc in docs:
                body_lower = doc["body"].lower()
                for framework in ("django", "fastapi", "flask", "express", "react"):
                    if (
                        framework in body_lower
                        and framework not in modules
                        and framework not in framework_names
                    ):
                        discrepancies.append(
                            {
                                "claim": f"Documentation mentions {framework}; no indexed import or root manifest corroborates it",
                                "certainty": "inference",
                                "confidence": 0.5,
                                "evidence": [evidence(doc["path"])],
                                "limitation": "Could be an example, unsupported parser, nested manifest or omitted file",
                            }
                        )
        for topic, claims in topics.items():
            if not claims:
                claims.append(
                    {
                        "claim": "Unknown: indexed evidence is insufficient to describe this aspect",
                        "certainty": "unknown",
                        "confidence": 0.0,
                        "evidence": [],
                    }
                )
        report = {
            "repository_id": repo["id"],
            "repository": repo["name"],
            "revision": repo["revision"],
            "generated_at": now(),
            "topics": topics,
            "documentation_discrepancies": discrepancies,
            "limitations": [
                "Deterministic evidence investigation, not an AI-generated architecture narrative",
                "Names and docstrings indicate candidates; runtime data flow, service boundaries and error semantics may remain unknown",
                "Analysis samples at most 500 files/symbols/imports; reports expose unknowns instead of claiming completeness",
                "Source declarations do not verify deployed behavior",
            ],
        }
        if persist:
            body = json.dumps(report, ensure_ascii=False)
            with self.db.connect() as conn:
                conn.execute(
                    "DELETE FROM knowledge_documents WHERE repository_id=? AND kind='architecture'",
                    (repo["id"],),
                )
                conn.execute(
                    "INSERT INTO knowledge_documents(repository_id,kind,title,body,source_hash,created_at) VALUES(?,'architecture',?,?,?,?)",
                    (
                        repo["id"],
                        "Architecture: " + repo["name"],
                        body,
                        digest(body.encode()),
                        now(),
                    ),
                )
                conn.execute(
                    "DELETE FROM architecture_components WHERE repository_id=?", (repo["id"],)
                )
                for topic, claims in topics.items():
                    conn.execute(
                        "INSERT INTO architecture_components(repository_id,name,kind,summary,evidence,confidence) VALUES(?,?,?,?,?,?)",
                        (
                            repo["id"],
                            topic,
                            "architecture",
                            claims[0]["claim"],
                            json.dumps(claims),
                            max(c["confidence"] for c in claims),
                        ),
                    )
        return report

    def get(self, repository: str | int) -> dict:
        # Recompute the bounded report so no cached claim silently survives source changes.
        return self.analyze(repository, persist=False)
