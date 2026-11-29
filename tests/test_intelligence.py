from pathlib import Path

import pytest
from pydantic import ValidationError

from jxpi.architecture import TOPICS, Architecture
from jxpi.embeddings import Embeddings
from jxpi.graph import Graph
from jxpi.indexer import Indexer
from jxpi.memory import Decision, Evidence, Investigation, Memory
from jxpi.retrieval import Retrieval


def test_real_lsa_and_hybrid_with_freshness(db, project):
    result = Indexer(db).scan(project["id"])
    assert result["embeddings"]["status"] == "ready"
    retrieval = Retrieval(db)
    assert retrieval.search("authentication", mode="keyword")
    assert retrieval.search("account permission", mode="semantic")
    assert retrieval.search("authorize", mode="hybrid")[0]["repository"] == "project"
    assert Embeddings(db).build()["vectors_created"] == 0
    assert retrieval.freshness(project["id"])["fresh"]
    (Path(project["root"]) / "app.py").write_text("def changed():\n    return 1\n")
    assert not retrieval.freshness(project["id"])["fresh"]
    assert not retrieval.search("authenticate", path="app.py", mode="keyword")
    assert retrieval.file_context(project["id"], "app.py")["freshness"] == "stale"
    Indexer(db).scan(project["id"])
    assert not retrieval.symbols("authorize")
    assert Embeddings(db).status()["chunks"] == Embeddings(db).status()["vectors"]


def test_architecture_graph_and_unknowns(db, project):
    Indexer(db).scan(project["id"])
    report = Architecture(db).analyze(project["id"])
    assert set(report["topics"]) == set(TOPICS)
    assert report["topics"]["api_communication"][0]["evidence"][0]["fresh"]
    assert report["topics"]["service_boundaries"][0]["certainty"] == "unknown"
    graph = Graph(db).traverse(project["id"], "authorize", "incoming", kinds=["CALLS"])
    assert any(edge["source"] == "app.py::users" for edge in graph["edges"])
    assert Graph(db).impact(project["id"], "authorize")["tests"]


def test_durable_memory_verified_status_and_evidence(db, project):
    Indexer(db).scan(project["id"])
    memory = Memory(db)
    with pytest.raises(ValidationError):
        Investigation(repository=project["id"], title="bug", problem="broken", status="RESOLVED")
    record = Investigation(
        repository=project["id"],
        title="account lookup",
        problem="lookup failure",
        status="RESOLVED",
        root_cause="missing mapping",
        successful_approach="fix mapping",
        tests_performed=["pytest tests/test_lookup.py"],
        verification_results="1 passed",
        verified=True,
        evidence=[Evidence(path="app.py", line=10, claim="mapping")],
    )
    saved = memory.save_investigation(record)
    assert Memory(db).get("investigations", saved["id"])["status"] == "RESOLVED"
    assert memory.search("investigations", "lookup")[0]["id"] == saved["id"]
    decision = Decision(
        repository=project["id"],
        title="Use SQLite",
        context="local data",
        selected_solution="SQLite WAL",
        reasoning="transactional and local",
        status="Accepted",
    )
    saved_decision = memory.save_decision(decision)
    assert memory.get("architecture_decisions", saved_decision["id"])["status"] == "Accepted"
    (Path(project["root"]) / "app.py").write_text("# changed\n")
    assert (
        memory.get("investigations", saved["id"])["details"]["evidence"][0]["freshness"] == "stale"
    )


def test_backup_restore_and_cross_project(db, project, sandbox):
    from jxpi.registry import Registry

    Indexer(db).scan(project["id"])
    backup = db.backup()
    other = sandbox / "other"
    other.mkdir()
    (other / "auth.py").write_text(
        'def authenticate():\n    """Account authentication."""\n    return True\n'
    )
    other_repo = Registry(db).register(other)
    Indexer(db).scan(other_repo["id"])
    assert len({r["repository"] for r in Retrieval(db).search("authentication", limit=20)}) == 2
    with pytest.raises(ValueError):
        db.restore(backup)
    db.restore(backup, confirm=True)
    assert len(Registry(db).list()) == 1
    assert db.integrity()["ok"]
