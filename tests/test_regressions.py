import importlib.util
import os
import subprocess
import sys
from pathlib import Path

from jxpi.architecture import Architecture
from jxpi.audit import security_check
from jxpi.graph import Graph
from jxpi.indexer import Indexer
from jxpi.mcp_server import tool_definitions
from jxpi.parsers import parse
from jxpi.registry import Registry
from jxpi.security import SafetyError, read_source, redact
from jxpi.service import Service


def test_redaction_preserves_python_code_and_redacts_real_secrets(db, project):
    root = Path(project["root"])
    (root / "auth_service.py").write_text(
        '''import re

_SECRET_NAME_RE = re.compile(
    r"token|password"
)
SHELL_SECRET_ENV_KEYS = frozenset({
    "API_KEY",
    "TOKEN",
})

class TokenManager:
    def __init__(self, device_token: str, password: str):
        self.device_token = device_token
        self.password = password
        self._token_saver = save_token

    def issue(self, args):
        token = args.admin_token
        return dispatch(
            device_token=str(token),
            token=token,
        )

def save_token(token: str, default_secret: str = "real-inline-secret-value"):
    """Store token; never log password="docstring-secret-value"."""
    return token

def dispatch(device_token: str, token: str):
    return device_token or token
''',
        encoding="utf-8",
    )
    (root / "config.yaml").write_text(
        "token: yaml-private-token\nPASSWORD=shell-private-pass\n",
        encoding="utf-8",
    )
    result = Indexer(db).scan(project["id"], embeddings=False)
    assert result["errors"] == 0
    row = db.rows("SELECT parse_status,errors FROM files WHERE path='auth_service.py'")[0]
    assert row["parse_status"] == "parsed", row
    names = {
        r["qualified_name"]
        for r in db.rows(
            "SELECT s.qualified_name FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path='auth_service.py'"
        )
    }
    assert {"TokenManager", "TokenManager.issue", "save_token", "dispatch"} <= names
    assert db.rows(
        "SELECT * FROM architecture_relationships WHERE source='auth_service.py::TokenManager.issue' AND target='auth_service.py::dispatch'"
    )
    all_text = " ".join(
        r["body"] for r in db.rows("SELECT body FROM knowledge_documents")
    ) + " ".join(
        r["signature"] + " " + r["documentation"]
        for r in db.rows("SELECT signature,documentation FROM symbols")
    )
    assert "real-inline-secret-value" not in all_text
    assert "docstring-secret-value" not in all_text
    assert "yaml-private-token" not in all_text
    assert "shell-private-pass" not in all_text
    assert "_SECRET_NAME_RE = re.compile(" in all_text
    assert "self.device_token = device_token" in all_text
    assert "yaml-private-token" not in redact("token: yaml-private-token\n")
    assert "shell-private-pass" not in redact("PASSWORD=shell-private-pass\n")
    audit = security_check(db)
    assert all(c["ok"] for c in audit["checks"] if "listener" not in c["check"]), audit


def test_utf16_text_indexed_and_binary_still_rejected(db, project):
    root = Path(project["root"])
    (root / "ps_output.txt").write_bytes("pytest: 24 passed\r\n".encode("utf-16"))
    (root / "binary.txt").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")
    result = Indexer(db).scan(project["id"], embeddings=False)
    assert result["errors"] == 1
    assert db.rows("SELECT * FROM files WHERE path='ps_output.txt'")[0]["parse_status"] == "text"
    assert not db.rows("SELECT * FROM files WHERE path='binary.txt'")
    try:
        read_source(root, "binary.txt", 1024)
    except SafetyError:
        pass
    else:
        raise AssertionError("Binary file should be rejected")


def test_csharp_uses_treesitter_when_installed():
    result = parse(
        Path("User.cs"),
        "public class User { public void Authenticate() {} }\n",
        "csharp",
    )
    if importlib.util.find_spec("tree_sitter_language_pack"):
        assert result.parser == "tree-sitter"
        assert not result.errors
    assert any(s["name"] == "User" for s in result.symbols)


def test_no_git_fanout_in_architecture_records_and_graph(db, project, monkeypatch):
    root = Path(project["root"])
    for idx in range(6):
        (root / f"mod_{idx}.py").write_text(
            f'@app.get("/items/{idx}")\ndef route_{idx}():\n    return helper_{idx}()\n\ndef helper_{idx}():\n    return {idx}\n',
            encoding="utf-8",
        )
    Indexer(db).scan(project["id"], embeddings=False)
    calls = 0
    import jxpi.retrieval as retrieval_mod

    original = retrieval_mod.git_state

    def counted(path):
        nonlocal calls
        calls += 1
        return original(path)

    monkeypatch.setattr(retrieval_mod, "git_state", counted)

    calls = 0
    report = Architecture(db).get(project["id"])
    assert report["topics"]["api_communication"]
    assert calls == 1

    calls = 0
    service = Service(db.settings)
    endpoints = service.records("api_endpoints", project["id"], limit=50)
    assert len(endpoints) >= 6
    assert calls == 1

    calls = 0
    traversal = Graph(db).traverse(project["id"], "mod_0.py::route_0", "outgoing")
    assert traversal["edges"]
    assert calls == 1


def test_unchanged_scan_with_binary_error_does_not_rebuild_graph(db, project, monkeypatch):
    root = Path(project["root"])
    (root / "bad.txt").write_bytes(b"\x00\x01\x02binary")
    indexer = Indexer(db)
    indexer.scan(project["id"], embeddings=False)
    rebuilds = 0
    original = indexer._resolve_graph

    def counted(*args, **kwargs):
        nonlocal rebuilds
        rebuilds += 1
        return original(*args, **kwargs)

    monkeypatch.setattr(indexer, "_resolve_graph", counted)
    second = indexer.scan(project["id"], embeddings=False)
    assert second["changed"] == 0
    assert second["deleted"] == 0
    assert rebuilds == 0


def test_get_class_and_find_implementations_pagination(db, project, sandbox):
    root = Path(project["root"])
    (root / "widgets.py").write_text(
        "class BaseService:\n    pass\n\n"
        "def widget_a():\n    return 1\n"
        "def widget_b():\n    return 2\n"
        "def widget_c():\n    return 3\n"
        "class WidgetClass(BaseService):\n    pass\n",
        encoding="utf-8",
    )
    other = sandbox / "other_repo"
    other.mkdir()
    (other / "impl.py").write_text("class OtherService(BaseService):\n    pass\n", encoding="utf-8")
    other_repo = Registry(db).register(other)
    Indexer(db).scan(project["id"], embeddings=False)
    Indexer(db).scan(other_repo["id"], embeddings=False)

    service = Service(db.settings)
    defs = tool_definitions(service)

    model, fn, _, _ = defs["get_class"]
    classes = fn(model(repository=project["id"], symbol="widget", limit=2, offset=0))
    assert [c["name"] for c in classes] == ["WidgetClass"]

    impl_model, impl_fn, _, _ = defs["find_implementations"]
    page0 = impl_fn(impl_model(query="BaseService", limit=1, offset=0))["candidates"]
    page1 = impl_fn(impl_model(query="BaseService", limit=1, offset=1))["candidates"]
    assert len(page0) == 1 and len(page1) == 1
    assert {page0[0]["child"], page1[0]["child"]} == {"WidgetClass", "OtherService"}


def test_context_symbol_search_skips_stop_words(db, project):
    Indexer(db).scan(project["id"])
    ctx = Service(db.settings).context(project["id"], "fix authorize timeout", max_chars=12000)
    assert any(s["name"] == "authorize" for s in ctx["symbols"])


def test_cli_version_flag(db):
    proc = subprocess.run(
        [sys.executable, "-m", "jxpi", "--version"],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "jxpi 0.1.0" in proc.stdout


def _tree_sitter_symbols(text, language):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    from jxpi.parsers import Parsed, tree_sitter_parse

    result = Parsed()
    assert tree_sitter_parse(text, language, result)
    assert result.parser == "tree-sitter"
    assert result.confidence == 0.75
    return {(s["name"], s["qualified_name"], s["kind"]) for s in result.symbols}


def test_c_treesitter_extracts_main_and_pointer_function():
    symbols = _tree_sitter_symbols("int *make() { return 0; }\nint main() { return 0; }\n", "c")
    assert ("main", "main", "function") in symbols
    assert ("make", "make", "function") in symbols


def test_cpp_treesitter_extracts_class_method_and_qualified():
    symbols = _tree_sitter_symbols(
        "class User { public: void authenticate() {} };\n"
        "void User::login() {}\n"
        "int main() { return 0; }\n",
        "cpp",
    )
    assert ("User", "User", "class") in symbols
    assert ("authenticate", "User.authenticate", "method") in symbols
    assert ("login", "User.login", "method") in symbols
    assert ("main", "main", "function") in symbols


def test_ruby_treesitter_extracts_class():
    symbols = _tree_sitter_symbols("class User\n  def authenticate\n  end\nend\n", "ruby")
    assert ("User", "User", "class") in symbols
    assert ("authenticate", "User.authenticate", "method") in symbols


def test_cpp_treesitter_nested_qualified_and_declarator_forms():
    symbols = _tree_sitter_symbols(
        "void A::B::f() {}\n"
        "int& getRef() { static int v; return v; }\n"
        "int (main)() { return 0; }\n"
        "int (*getFn())() { return nullptr; }\n"
        "class User { public: ~User() {} };\n",
        "cpp",
    )
    assert ("f", "A.B.f", "method") in symbols
    assert ("getRef", "getRef", "function") in symbols
    assert ("main", "main", "function") in symbols
    assert ("getFn", "getFn", "function") in symbols
    assert ("~User", "User.~User", "method") in symbols
    global_symbols = _tree_sitter_symbols(
        "int ::f() { return 1; }\nvoid ::User::login() {}\n", "cpp"
    )
    assert ("f", "f", "function") in global_symbols
    assert ("login", "User.login", "method") in global_symbols
