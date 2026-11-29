from pathlib import Path

from jxpi.indexer import Indexer
from jxpi.parsers import parse


def test_python_evidence_apis_database_and_fts(db, project):
    result = Indexer(db).scan(project["id"], embeddings=False)
    assert result["changed"] == 4
    assert result["errors"] == 0
    names = {r["qualified_name"] for r in db.rows("SELECT qualified_name FROM symbols")}
    assert {"UserStore", "UserStore.lookup", "authorize", "users"} <= names
    assert db.rows("SELECT * FROM api_endpoints WHERE path='/users' AND method='GET'")
    assert db.rows("SELECT * FROM database_columns WHERE name='role_id'")
    assert db.rows("SELECT * FROM configuration_items WHERE name='DATABASE_URL'")
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE kind='CALLS' AND target='app.py::authorize'"
    )
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE kind='INHERITS' AND target='app.py::Base'"
    )
    assert db.rows("SELECT rowid FROM chunks_fts WHERE chunks_fts MATCH 'authentication'")
    assert db.integrity()["ok"]


def test_incremental_delete_rename_and_failure(db, project):
    indexer = Indexer(db)
    first = indexer.scan(project["id"], embeddings=False)
    assert indexer.scan(project["id"], embeddings=False)["unchanged"] == first["changed"]
    root = Path(project["root"])
    (root / "app.py").rename(root / "service.py")
    (root / "README.md").unlink()
    result = indexer.scan(project["id"], embeddings=False)
    assert result["changed"] == 1 and result["deleted"] == 2
    assert not db.rows("SELECT * FROM files WHERE path='app.py'")
    assert db.rows(
        "SELECT * FROM symbols s JOIN files f ON s.file_id=f.id WHERE f.path='service.py'"
    )
    (root / "broken.py").write_text("def broken(:\n")
    result = indexer.scan(project["id"], embeddings=False)
    assert result["errors"] == 1
    assert db.rows("SELECT * FROM files WHERE path='broken.py'")[0]["parse_status"] == "failed"
    assert db.integrity()["ok"]


def test_secrets_are_never_persisted(db, project):
    root = Path(project["root"])
    (root / ".env").write_text('PASSWORD="do-not-index-env"')
    (root / "settings.py").write_text('api_key="embedded-private-value"\n')
    Indexer(db).scan(project["id"], embeddings=False)
    assert not db.rows("SELECT * FROM files WHERE path='.env'")
    text = " ".join(r["body"] for r in db.rows("SELECT body FROM knowledge_documents"))
    assert "embedded-private-value" not in text
    assert "do-not-index-env" not in text
    assert "REDACTED" in text


def test_cross_module_alias_graph_and_recovery(db, project):
    root = Path(project["root"])
    (root / "lib.py").write_text("def helper():\n    return 1\n")
    (root / "client.py").write_text(
        "from lib import helper as action\ndef execute():\n    return action()\n"
    )
    with db.connect() as conn:
        conn.execute(
            "INSERT INTO index_jobs(repository_id,status,started_at) VALUES(?,'running','yesterday')",
            (project["id"],),
        )
    Indexer(db).scan(project["id"], embeddings=False)
    assert db.rows("SELECT * FROM index_jobs WHERE status='interrupted'")
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE source='client.py::execute' AND target='lib.py::helper'"
    )


def test_multilingual_fallback_is_honest():
    samples = {
        "javascript": 'export function login() { return true; }\napp.get("/login", login);',
        "typescript": "export interface User { name: string; }\nexport function authorize(user: User) { return user; }",
        "go": "package main\nfunc main() {}",
        "rust": "pub fn run() {}",
        "java": "public class Application {}",
        "csharp": "public class User {}",
        "ruby": "class User\nend",
        "kotlin": "class User {}",
        "swift": "class User {}",
        "php": "<?php\nclass User {}",
    }
    for language, text in samples.items():
        result = parse(Path("sample"), text, language)
        assert result.symbols, language
        assert result.status == "partial"
        assert result.confidence < 1
