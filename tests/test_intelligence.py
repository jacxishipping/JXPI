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


def _fts_reference_ids(
    db, expression, candidate_limit, repo_id, language, framework, path, documentation
):
    """The pre-restructure full-join keyword query (t12 Fix 2 oracle)."""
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
    sql += " ORDER BY relevance, c.id LIMIT ?"
    args.append(candidate_limit)
    return [row["id"] for row in db.rows(sql, tuple(args))]


def _fts_corpus(db, sandbox):
    """Mixed corpus with corpus-sized match sets for common terms."""
    from jxpi.registry import Registry

    root = sandbox / "fts"
    (root / "pkg_a").mkdir(parents=True)
    (root / "pkg_b").mkdir()
    for i in range(240):
        repeats = "value " * (i % 5 + 1)
        filler = " ".join(f"word{j}" for j in range(i % 13))
        pkg = "pkg_a" if i % 2 == 0 else "pkg_b"
        (root / pkg / f"mod_{i}.py").write_text(
            f"def fn_{i}(value):\n    # {repeats}render {filler}\n    return value + {i}\n"
        )
    for i in range(30):
        # Byte-identical files: exact bm25 ties straddling limits.
        (root / "pkg_a" / f"tie_{i}.py").write_text(
            "def tie(value):\n    # value value render\n    return value\n"
        )
    for i in range(30):
        (root / f"lib_{i}.rs").write_text(
            f"pub fn rs_{i}(value: i32) -> i32 {{ value + {i} }} // render value\n"
        )
    for i in range(20):
        (root / f"doc_{i}.md").write_text(f"# Doc {i}\nvalue render return guide {i}\n")
    repo = Registry(db).register(root)
    Indexer(db).scan(repo["id"], embeddings=False)

    web = sandbox / "fts-web"
    web.mkdir()
    (web / "pyproject.toml").write_text('[project]\nname="web"\ndependencies=["fastapi>=0.1"]\n')
    for i in range(40):
        (web / f"web_{i}.py").write_text(f"def web_{i}(value):\n    return value + {i}  # render\n")
    web_repo = Registry(db).register(web)
    Indexer(db).scan(web_repo["id"], embeddings=False)
    return repo, web_repo


def test_fts_score_first_matches_full_join(db, sandbox, monkeypatch):
    # t12 Fix 2 differential: with the over-fetch forced small so
    # truncation, survivors, and fallback all engage on a modest
    # corpus, score-first ids+order equal the full-join oracle for
    # every filter combination.
    import jxpi.retrieval as retrieval_module

    repo, web_repo = _fts_corpus(db, sandbox)
    retrieval = Retrieval(db)
    # Common-term coverage: "value" matches most chunks in the corpus.
    total_chunks = db.rows("SELECT count(*) n FROM knowledge_chunks")[0]["n"]
    value_matches = db.rows(
        "SELECT count(*) n FROM chunks_fts WHERE chunks_fts MATCH ?", ('"value"',)
    )[0]["n"]
    assert value_matches > total_chunks // 2
    monkeypatch.setattr(retrieval_module, "_FTS_OVER_FETCH_FACTOR", 2)
    monkeypatch.setattr(retrieval_module, "_FTS_OVER_FETCH_MIN", 40)

    combos = [
        (None, None, None, None, False),
        (repo["id"], None, None, None, False),
        (web_repo["id"], None, None, None, False),
        (None, "python", None, None, False),
        (None, "rust", None, None, False),
        (None, None, "FastAPI", None, False),
        (None, None, None, "pkg_a", False),
        (None, None, None, None, True),
        (repo["id"], "python", None, "pkg_b", False),
        (None, "python", "FastAPI", None, False),
        (repo["id"], "rust", None, None, True),
        (None, "markdown", None, "doc_1", True),
    ]
    for expression in ('"value" OR "render"', '"value"', '"render" OR "return" OR "guide"'):
        for candidate_limit in (10, 50):
            for repo_id, language, framework, path, documentation in combos:
                got = retrieval._fts_candidate_ids(
                    expression, candidate_limit, repo_id, language, framework, path, documentation
                )
                want = _fts_reference_ids(
                    db,
                    expression,
                    candidate_limit,
                    repo_id,
                    language,
                    framework,
                    path,
                    documentation,
                )
                assert got == want, (
                    expression,
                    candidate_limit,
                    repo_id,
                    language,
                    framework,
                    path,
                    documentation,
                )


def test_fts_search_identical_with_forced_fallback(db, sandbox, monkeypatch):
    # End-to-end: search() results (ids, order, scores) are the same
    # whether the score-first path or the forced full-join fallback
    # produced the candidates.
    import jxpi.retrieval as retrieval_module

    repo, _web_repo = _fts_corpus(db, sandbox)
    retrieval = Retrieval(db)
    searches = [
        ("value render", {}),
        ("value render", {"repository": repo["id"]}),
        ("value render", {"language": "rust"}),
        ("value render", {"language": "python", "path": "pkg_a"}),
        ("value render guide", {"documentation": True}),
        ("value render", {"framework": "FastAPI"}),
    ]
    monkeypatch.setattr(retrieval_module, "_FTS_OVER_FETCH_FACTOR", 2)
    monkeypatch.setattr(retrieval_module, "_FTS_OVER_FETCH_MIN", 40)
    fast = [
        [
            (hit["file_path"], hit["start_line"], hit["score"])
            for hit in retrieval.search(q, mode="keyword", limit=10, **kw)
        ]
        for q, kw in searches
    ]
    monkeypatch.setattr(retrieval_module, "_FTS_OVER_FETCH_FACTOR", 1)
    monkeypatch.setattr(retrieval_module, "_FTS_OVER_FETCH_MIN", 1)
    forced = [
        [
            (hit["file_path"], hit["start_line"], hit["score"])
            for hit in retrieval.search(q, mode="keyword", limit=10, **kw)
        ]
        for q, kw in searches
    ]
    assert fast == forced
    assert all(fast)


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
