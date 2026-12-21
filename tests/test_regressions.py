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


def _tree_sitter_symbol_list(text, language):
    """Document-ordered (name, qualified, kind, start_line) list variant.

    The set helper above collapses duplicates, so dedup/overload/count
    tests (run-006 F5/F8) use this list form instead.
    """
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    from jxpi.parsers import Parsed, tree_sitter_parse

    result = Parsed()
    assert tree_sitter_parse(text, language, result)
    assert result.parser == "tree-sitter"
    assert result.confidence == 0.75
    return [(s["name"], s["qualified_name"], s["kind"], s["start_line"]) for s in result.symbols]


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


# ---------------------------------------------------------------------------
# run-006 regression tests (t06, tests first). Every test below fails on
# dcfd98b unless its name/docstring marks it a guard; guards pass before and
# after and pin behaviour the fixes must not change. Tree-sitter tests assert
# the Tree-sitter path directly via the helpers above and skip cleanly when
# the language pack is absent. Samples are error-free (confidence 0.75)
# except the R2 guard, which is an intentional syntax-error input.
# ---------------------------------------------------------------------------


def test_parser_revision_is_jxpi3():
    from jxpi.parsers import parser_revision

    revision = parser_revision("c")
    assert revision.startswith("jxpi-3;"), revision
    assert "jxpi-2" not in revision


def test_rescan_reparses_when_parser_revision_changes(db, project):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    root = Path(project["root"])
    (root / "colors.cpp").write_text(
        "enum class Color { Red };\nint main() { return 0; }\n", encoding="utf-8"
    )
    Indexer(db).scan(project["id"], embeddings=False)
    file_row = db.rows("SELECT id,parser_version FROM files WHERE path='colors.cpp'")[0]
    assert file_row["parser_version"].startswith("jxpi-3"), file_row
    color_rows = db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='colors.cpp' AND s.name='Color'"
    )
    assert color_rows, "Color enum symbol missing after first scan"
    # Simulate a pre-run-006 index: stale revision, symbols from the old
    # parser removed, content hash untouched.
    with db.connect() as conn:
        conn.execute(
            "UPDATE files SET parser_version='jxpi-2;simulated-pre-run006' WHERE path='colors.cpp'"
        )
        conn.execute("DELETE FROM symbols WHERE file_id=?", (file_row["id"],))
    Indexer(db).scan(project["id"], embeddings=False)
    file_row = db.rows("SELECT parser_version FROM files WHERE path='colors.cpp'")[0]
    assert file_row["parser_version"].startswith("jxpi-3"), file_row
    color_rows = db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='colors.cpp' AND s.name='Color'"
    )
    assert color_rows, "rescan without force must reparse on revision change"


# --- F1: C++ enum_specifier -------------------------------------------------


def test_cpp_enum_specifier_enum_only_file():
    symbols = _tree_sitter_symbols(
        "enum class Color { Red };\nenum Plain { A };\nenum class E2 { X };\n", "cpp"
    )
    assert ("Color", "Color", "enum") in symbols
    assert ("Plain", "Plain", "enum") in symbols
    assert ("E2", "E2", "enum") in symbols


def test_cpp_enum_specifier_with_function():
    symbols = _tree_sitter_symbols("enum class Color { Red };\nint main() { return 0; }\n", "cpp")
    assert ("Color", "Color", "enum") in symbols
    assert ("main", "main", "function") in symbols


def test_cpp_enum_parse_level_no_bogus_class_symbol():
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    result = parse(
        Path("colors.cpp"),
        "enum class Color { Red };\nenum Plain { A };\n",
        "cpp",
    )
    assert result.parser == "tree-sitter"
    assert result.confidence == 0.75
    names = {s["name"] for s in result.symbols}
    assert "class" not in names
    assert {"Color", "Plain"} <= names


def test_cpp_enum_use_sites_emit_once():
    symbols = _tree_sitter_symbol_list(
        "enum class Color { Red };\nenum Color c;\nvoid f(enum Color e) {}\n", "cpp"
    )
    colors = [s for s in symbols if s[0] == "Color"]
    assert colors == [("Color", "Color", "enum", 1)]
    assert ("f", "f", "function", 3) in symbols


def test_cpp_enum_forward_declaration():
    symbols = _tree_sitter_symbols("enum class Color;\nint main() { return 0; }\n", "cpp")
    assert ("Color", "Color", "enum") in symbols
    assert ("main", "main", "function") in symbols


def test_cpp_enum_nested_in_struct():
    symbols = _tree_sitter_symbols("struct S { enum class Inner { X }; };\n", "cpp")
    assert ("S", "S", "class") in symbols
    assert ("Inner", "S.Inner", "enum") in symbols


def test_cpp_enum_definition_with_declarator_no_variable_symbol():
    symbols = _tree_sitter_symbol_list("enum Plain { A } q;\n", "cpp")
    assert symbols == [("Plain", "Plain", "enum", 1)]


# --- F2: Ruby module + singleton_method -------------------------------------


def test_ruby_module_and_singleton_methods():
    symbols = _tree_sitter_symbols(
        "module M\n"
        "  def self.make\n"
        "  end\n"
        "  class C\n"
        "    def self.build\n"
        "    end\n"
        "    def run\n"
        "    end\n"
        "  end\n"
        "end\n",
        "ruby",
    )
    assert ("M", "M", "module") in symbols
    assert ("make", "M.make", "method") in symbols
    assert ("C", "M.C", "class") in symbols
    assert ("build", "M.C.build", "method") in symbols
    assert ("run", "M.C.run", "method") in symbols


def test_ruby_module_scope_resolution_normalised():
    symbols = _tree_sitter_symbols("module Outer::Inner\n  def self.make\n  end\nend\n", "ruby")
    assert ("Inner", "Outer.Inner", "module") in symbols
    assert ("make", "Outer.Inner.make", "method") in symbols


def test_ruby_class_scope_resolution_normalised():
    symbols = _tree_sitter_symbols("class Outer::Inner\n  def run\n  end\nend\n", "ruby")
    assert ("Inner", "Outer.Inner", "class") in symbols
    assert ("run", "Outer.Inner.run", "method") in symbols


def test_ruby_singleton_receiver_class_name():
    symbols = _tree_sitter_symbols("class C\n  def C.make\n  end\nend\n", "ruby")
    assert ("C", "C", "class") in symbols
    assert ("make", "C.make", "method") in symbols


def test_ruby_singleton_receiver_constant():
    symbols = _tree_sitter_symbols("def Foo.make\nend\n", "ruby")
    assert ("make", "Foo.make", "method") in symbols
    nested = _tree_sitter_symbols("module M\n  def Foo.make\n  end\nend\n", "ruby")
    assert ("make", "M.Foo.make", "method") in nested


def test_ruby_singleton_receiver_identifier():
    symbols = _tree_sitter_symbols("def obj.make\nend\n", "ruby")
    assert ("make", "obj.make", "method") in symbols


def test_ruby_singleton_class_still_qualifies():
    symbols = _tree_sitter_symbols(
        "class C\n"
        "  def self.build\n"
        "  end\n"
        "  class << self\n"
        "    def via_sclass\n"
        "    end\n"
        "  end\n"
        "end\n",
        "ruby",
    )
    assert ("build", "C.build", "method") in symbols
    assert ("via_sclass", "C.via_sclass", "method") in symbols


def test_ruby_module_consumer_get_class_and_search(db, project):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    root = Path(project["root"])
    (root / "mod.rb").write_text(
        "module M\n  def self.make\n  end\n  class C\n    def run\n    end\n  end\nend\n",
        encoding="utf-8",
    )
    Indexer(db).scan(project["id"], embeddings=False)
    defs = tool_definitions(Service(db.settings))
    class_model, class_fn, _, _ = defs["get_class"]
    classes = class_fn(class_model(repository=project["id"], symbol="M", limit=50, offset=0))
    # get_class is a substring search filtered to kind="class": the nested
    # class M.C legitimately matches "M"; the module M itself must not.
    assert [c["qualified_name"] for c in classes] == ["M.C"]
    assert all(c["kind"] == "class" for c in classes)
    search_model, search_fn, _, _ = defs["search_symbols"]
    found = search_fn(search_model(query="M", repository=project["id"], limit=50, offset=0))
    assert any(r["name"] == "M" and r["kind"] == "module" for r in found), found


# --- F3: JS/TS arrow / function-expression bindings --------------------------


def test_js_arrow_bindings_and_class_field():
    symbols = _tree_sitter_symbols(
        "const f = () => 1;\n"
        "export const g = (x) => x;\n"
        "const x = 5;\n"
        "function h() {}\n"
        "class C {\n"
        "  field = () => 4;\n"
        "  method() {}\n"
        "}\n",
        "javascript",
    )
    assert ("f", "f", "function") in symbols
    assert ("g", "g", "function") in symbols
    assert ("h", "h", "function") in symbols
    assert ("C", "C", "class") in symbols
    assert ("field", "C.field", "method") in symbols
    assert ("method", "C.method", "method") in symbols
    assert all(s[0] != "x" for s in symbols)


def test_ts_async_arrow_binding():
    symbols = _tree_sitter_symbols(
        "export const fetchUser = async (id: string) => id;\n", "typescript"
    )
    assert ("fetchUser", "fetchUser", "function") in symbols


def test_js_function_expression_bindings_named_wins():
    symbols = _tree_sitter_symbols(
        "const f = function g() {};\nconst e = function() {};\n", "javascript"
    )
    assert ("f", "f", "function") in symbols
    assert ("e", "e", "function") in symbols
    assert all(s[0] != "g" for s in symbols)


def test_js_generator_bindings():
    symbols = _tree_sitter_symbols(
        "const f = function*() {};\nconst g = async function*() {};\n", "javascript"
    )
    assert ("f", "f", "function") in symbols
    assert ("g", "g", "function") in symbols


def test_js_parenthesized_arrow_binding():
    symbols = _tree_sitter_symbols("const f = (() => 1);\n", "javascript")
    assert ("f", "f", "function") in symbols


def test_js_nested_bindings_qualify():
    symbols = _tree_sitter_symbols(
        "const outer = () => {\n"
        "  const inner = () => 2;\n"
        "  return inner;\n"
        "};\n"
        "class C {\n"
        "  m() {\n"
        "    const local = () => 3;\n"
        "    return local;\n"
        "  }\n"
        "}\n",
        "javascript",
    )
    assert ("outer", "outer", "function") in symbols
    assert ("inner", "outer.inner", "function") in symbols
    assert ("m", "C.m", "method") in symbols
    assert ("local", "C.m.local", "function") in symbols


def test_js_multi_declarator_bindings():
    symbols = _tree_sitter_symbols("const a = () => 1, b = 5, c = function() {};\n", "javascript")
    assert ("a", "a", "function") in symbols
    assert ("c", "c", "function") in symbols
    assert all(s[0] != "b" for s in symbols)


def test_js_destructuring_defaults_emit_nothing():
    symbols = _tree_sitter_symbols(
        "const {a = () => 1} = {};\nconst [d = () => 2] = [];\nconst ok = () => 3;\n",
        "javascript",
    )
    assert ("ok", "ok", "function") in symbols
    assert all(s[0] not in {"a", "d"} for s in symbols)


def test_js_ternary_value_emits_nothing():
    symbols = _tree_sitter_symbols(
        "const f = true ? () => 1 : () => 2;\nconst ok = () => 3;\n", "javascript"
    )
    assert ("ok", "ok", "function") in symbols
    assert all(s[0] != "f" for s in symbols)


def test_js_class_fields_arrow_and_function():
    symbols = _tree_sitter_symbols(
        "class C {\n  f = () => 1;\n  g = function() {};\n  static s = () => 2;\n  h = 5;\n}\n",
        "javascript",
    )
    assert ("f", "C.f", "method") in symbols
    assert ("g", "C.g", "method") in symbols
    assert ("s", "C.s", "method") in symbols
    assert all(s[0] != "h" for s in symbols)


def test_ts_class_fields_static_readonly_private():
    symbols = _tree_sitter_symbols(
        "class C {\n  static s = () => 1;\n  readonly r = () => 2;\n  private p = () => 3;\n}\n",
        "typescript",
    )
    assert ("s", "C.s", "method") in symbols
    assert ("r", "C.r", "method") in symbols
    assert ("p", "C.p", "method") in symbols


def test_js_private_field_arrow_verbatim():
    symbols = _tree_sitter_symbols("class C {\n  #priv = () => 1;\n}\n", "javascript")
    assert ("#priv", "C.#priv", "method") in symbols


def test_js_string_and_computed_fields_skipped():
    symbols = _tree_sitter_symbols(
        "class C {\n  'str' = () => 1;\n  ['comp'] = () => 2;\n  ok = () => 3;\n}\n",
        "javascript",
    )
    assert ("ok", "C.ok", "method") in symbols
    assert {s[0] for s in symbols} == {"C", "ok"}


def test_ts_type_only_fields_emit_nothing():
    symbols = _tree_sitter_symbols(
        "declare class D {\n"
        "  f: () => void;\n"
        "}\n"
        "class C {\n"
        "  declare g: () => void;\n"
        "  h: () => void;\n"
        "  real = () => 1;\n"
        "}\n",
        "typescript",
    )
    assert ("real", "C.real", "method") in symbols
    assert {s[0] for s in symbols} == {"D", "C", "real"}


def test_js_object_pair_arrows():
    symbols = _tree_sitter_symbols(
        "const o = {\n  f: () => 1,\n  g: function() {},\n  m() {},\n  ['h']: () => 2\n};\n",
        "javascript",
    )
    assert ("f", "f", "method") in symbols
    assert ("g", "g", "method") in symbols
    assert ("m", "m", "method") in symbols
    assert all(s[0] != "h" for s in symbols)


def test_ts_abstract_class_signature_and_field():
    symbols = _tree_sitter_symbols(
        "abstract class C {\n  abstract m(): void;\n  f = () => 1;\n  g: () => void;\n}\n",
        "typescript",
    )
    assert ("C", "C", "class") in symbols
    assert ("m", "C.m", "method") in symbols
    assert ("f", "C.f", "method") in symbols
    assert all(s[0] != "g" for s in symbols)


def test_ts_interface_method_signature():
    symbols = _tree_sitter_symbols(
        "interface I {\n  go(): void;\n  f: () => void;\n}\n", "typescript"
    )
    assert ("I", "I", "interface") in symbols
    assert ("go", "I.go", "method") in symbols
    assert all(s[0] != "f" for s in symbols)


def test_tsx_arrow_bindings():
    symbols = _tree_sitter_symbols(
        "const f = () => 1;\nclass C {\n  g = () => 2;\n}\nconst el = <div>{f()}</div>;\n",
        "tsx",
    )
    assert ("f", "f", "function") in symbols
    assert ("g", "C.g", "method") in symbols


def test_js_for_initializer_binding_not_for_of():
    symbols = _tree_sitter_symbols(
        "function run() {\n"
        "  for (let f = () => 1; false;) {}\n"
        "  for (const g of [() => 2]) {}\n"
        "}\n",
        "javascript",
    )
    assert ("run", "run", "function") in symbols
    assert ("f", "run.f", "function") in symbols
    assert all(s[0] != "g" for s in symbols)


def test_js_commonjs_assignment_exports_guard():
    """Guard (R1 report-only): assignment exports emit nothing, before/after."""
    symbols = _tree_sitter_symbols(
        "exports.f = () => 1;\nmodule.exports = function() {};\n", "javascript"
    )
    assert symbols == set()


# --- F4: Rust impl / trait ----------------------------------------------------


def test_rust_impl_and_trait_methods():
    symbols = _tree_sitter_symbols(
        "struct S;\n"
        "impl S {\n"
        "  fn run(&self) {}\n"
        "}\n"
        "trait T {\n"
        "  fn go(&self);\n"
        "  fn def(&self) {}\n"
        "}\n"
        "fn main() {}\n",
        "rust",
    )
    assert ("S", "S", "class") in symbols
    assert ("run", "S.run", "method") in symbols
    assert ("T", "T", "interface") in symbols
    assert ("go", "T.go", "method") in symbols
    assert ("def", "T.def", "method") in symbols
    assert ("main", "main", "function") in symbols


def test_rust_generic_impl_methods():
    symbols = _tree_sitter_symbols(
        "struct Box<T>(T);\nimpl<T> Box<T> {\n  fn get(&self) {}\n}\n", "rust"
    )
    assert ("get", "Box.get", "method") in symbols
    nested = _tree_sitter_symbols(
        "struct Box<T>(T);\nimpl<T> Box<Vec<T>> {\n  fn get(&self) {}\n}\n", "rust"
    )
    assert ("get", "Box.get", "method") in nested
    scoped = _tree_sitter_symbols("impl<T> a::Box<T> {\n  fn get(&self) {}\n}\n", "rust")
    assert ("get", "a.Box.get", "method") in scoped


def test_rust_trait_impl_qualifies_by_self_type():
    symbols = _tree_sitter_symbols(
        "struct S;\ntrait T { fn go(&self); }\nimpl T for S {\n  fn go(&self) {}\n}\n",
        "rust",
    )
    assert ("go", "S.go", "method") in symbols
    str_impl = _tree_sitter_symbols(
        "trait T { fn go(&self); }\nimpl T for &str {\n  fn go(&self) {}\n}\n", "rust"
    )
    assert ("go", "str.go", "method") in str_impl
    i32_impl = _tree_sitter_symbols(
        "trait T { fn fmt(&self); }\nimpl T for i32 {\n  fn fmt(&self) {}\n}\n", "rust"
    )
    assert ("fmt", "i32.fmt", "method") in i32_impl


def test_rust_nested_function_inside_impl_method():
    symbols = _tree_sitter_symbols(
        "struct S;\nimpl S {\n  fn outer(&self) {\n    fn inner() {}\n  }\n}\n",
        "rust",
    )
    assert ("outer", "S.outer", "method") in symbols
    assert ("inner", "S.outer.inner", "function") in symbols


def test_rust_extern_signature_is_function_trait_is_method():
    symbols = _tree_sitter_symbols(
        'extern "C" {\n  fn ext();\n}\ntrait T {\n  fn go(&self);\n}\n', "rust"
    )
    assert ("ext", "ext", "function") in symbols
    assert ("ext", "ext", "method") not in symbols
    assert ("go", "T.go", "method") in symbols


def test_rust_mod_not_a_scope_limitation():
    """Limitation guard: mod m is dropped, but the impl method qualifies."""
    symbols = _tree_sitter_symbols(
        "mod m {\n  struct S;\n  impl S {\n    fn run(&self) {}\n  }\n}\n",
        "rust",
    )
    assert ("S", "S", "class") in symbols
    assert ("run", "S.run", "method") in symbols
    assert all(not s[1].startswith("m.") for s in symbols)


def test_rust_sibling_after_impl_stays_unqualified():
    symbols = _tree_sitter_symbols(
        "struct S;\nimpl S {\n  fn run(&self) {}\n}\nfn main() {}\n", "rust"
    )
    assert ("run", "S.run", "method") in symbols
    assert ("main", "main", "function") in symbols


# --- F5: C/C++ prototypes + dedup --------------------------------------------


def test_c_prototypes_pointer_and_parenthesized():
    symbols = _tree_sitter_symbols(
        "int helper(int x);\nint *star(int x);\nint (paren)(int x);\n", "c"
    )
    assert ("helper", "helper", "function") in symbols
    assert ("star", "star", "function") in symbols
    assert ("paren", "paren", "function") in symbols


def test_cpp_prototypes_reference_return_and_trailing():
    symbols = _tree_sitter_symbols("int& ref();\nauto trail() -> int;\n", "cpp")
    assert ("ref", "ref", "function") in symbols
    assert ("trail", "trail", "function") in symbols


def test_c_prototype_exclusions():
    symbols = _tree_sitter_symbols(
        "int (*fp)(int);\n"
        "int (*fps[3])(int);\n"
        "int *(*fp2)(int);\n"
        "int x;\n"
        "int *p;\n"
        "int arr[3];\n"
        "int y = 5;\n"
        "typedef int F(int);\n"
        "typedef int (*Callback)(int);\n"
        "int apply(int cb(int));\n"
        "int (*fp3)(int) = 0;\n",
        "c",
    )
    assert ("apply", "apply", "function") in symbols
    assert {s[0] for s in symbols} == {"apply"}


def test_cpp_reference_declarator_excluded():
    symbols = _tree_sitter_symbols("int (&rf)(int);\nint ok(int);\n", "cpp")
    assert ("ok", "ok", "function") in symbols
    assert all(s[0] != "rf" for s in symbols)


def test_c_function_returning_function_pointer_prototype():
    symbols = _tree_sitter_symbols("int (*make_fp(void))(int);\n", "c")
    assert ("make_fp", "make_fp", "function") in symbols


def test_c_multi_declarator_prototypes():
    symbols = _tree_sitter_symbols("int f(), g();\nint x, *y(), z;\n", "c")
    assert ("f", "f", "function") in symbols
    assert ("g", "g", "function") in symbols
    assert ("y", "y", "function") in symbols
    assert all(s[0] not in {"x", "z"} for s in symbols)


def test_cpp_in_class_prototypes():
    symbols = _tree_sitter_symbols(
        "struct S {\n  void m();\n  int n();\n  void a(), b();\n};\n", "cpp"
    )
    assert ("m", "S.m", "method") in symbols
    assert ("n", "S.n", "method") in symbols
    assert ("a", "S.a", "method") in symbols
    assert ("b", "S.b", "method") in symbols


def test_cpp_ctor_dtor_pure_virtual_prototypes():
    symbols = _tree_sitter_symbols(
        "struct S {\n  S();\n  ~S();\n  virtual void v() = 0;\n};\n", "cpp"
    )
    assert ("S", "S.S", "method") in symbols
    assert ("~S", "S.~S", "method") in symbols
    assert ("v", "S.v", "method") in symbols


def test_cpp_operator_declarations_prototypes():
    symbols = _tree_sitter_symbols(
        "struct S {\n  bool operator==(const S& o) const;\n  operator int() const;\n};\n",
        "cpp",
    )
    assert ("operator==", "S.operator==", "method") in symbols
    assert ("operator int", "S.operator int", "method") in symbols


def test_prototype_dedup_decl_def_keeps_definition():
    symbols = _tree_sitter_symbol_list(
        "int helper(int x);\nint solo(int x);\nint helper(int x) { return x; }\n",
        "c",
    )
    helpers = [s for s in symbols if s[1] == "helper"]
    assert helpers == [("helper", "helper", "function", 3)]
    assert ("solo", "solo", "function", 2) in symbols


def test_prototype_dedup_overload_pair_keeps_both():
    symbols = _tree_sitter_symbol_list(
        "struct S {\n  void m();\n  void m(int x);\n};\nvoid S::m(int x) {}\n", "cpp"
    )
    methods = [s for s in symbols if s[1] == "S.m"]
    assert methods == [("m", "S.m", "method", 2), ("m", "S.m", "method", 5)]


def test_prototype_dedup_redeclarations_collapse():
    symbols = _tree_sitter_symbol_list(
        "int f(int);\nint f(int x);\nint solo(int);\nint f(int y) { return y; }\n",
        "c",
    )
    fs = [s for s in symbols if s[1] == "f"]
    assert fs == [("f", "f", "function", 4)]
    assert ("solo", "solo", "function", 3) in symbols


def test_prototype_dedup_default_argument_merges():
    symbols = _tree_sitter_symbol_list(
        "int f(int x = 5);\nint solo(int);\nint f(int x) { return x; }\n", "cpp"
    )
    fs = [s for s in symbols if s[1] == "f"]
    assert fs == [("f", "f", "function", 3)]
    assert ("solo", "solo", "function", 2) in symbols


def test_prototype_dedup_param_name_merges():
    symbols = _tree_sitter_symbol_list(
        "int f(int a);\nint solo(int);\nint f(int b) { return b; }\n", "c"
    )
    fs = [s for s in symbols if s[1] == "f"]
    assert fs == [("f", "f", "function", 3)]
    assert ("solo", "solo", "function", 2) in symbols


def test_prototype_dedup_const_vs_ref_both_kept():
    symbols = _tree_sitter_symbol_list("struct S {\n  void m() const;\n  void m() &;\n};\n", "cpp")
    methods = [s for s in symbols if s[1] == "S.m"]
    assert methods == [("m", "S.m", "method", 2), ("m", "S.m", "method", 3)]


def test_prototype_dedup_noexcept_merges():
    symbols = _tree_sitter_symbol_list(
        "struct S {\n  void m() noexcept;\n  void only() noexcept;\n};\nvoid S::m() noexcept {}\n",
        "cpp",
    )
    methods = [s for s in symbols if s[1] == "S.m"]
    assert methods == [("m", "S.m", "method", 5)]
    assert ("only", "S.only", "method", 3) in symbols


def test_cpp_friend_declaration_is_free_function():
    symbols = _tree_sitter_symbols("struct S {\n  friend void fr(S& s);\n};\n", "cpp")
    assert ("fr", "fr", "function") in symbols
    assert all(s[1] != "S.fr" for s in symbols)
    nested = _tree_sitter_symbols(
        "namespace N {\n  struct S {\n    friend void fr(S& s);\n  };\n}\n", "cpp"
    )
    assert ("fr", "N.fr", "function") in nested


def test_cpp_friend_decl_def_dedup():
    symbols = _tree_sitter_symbol_list(
        "struct S {\n  friend void fr(S& s);\n  friend void fr2(S& s);\n};\nvoid fr(S& s) {}\n",
        "cpp",
    )
    frs = [s for s in symbols if s[0] == "fr"]
    assert frs == [("fr", "fr", "function", 5)]
    assert ("fr2", "fr2", "function", 3) in symbols


def test_cpp_block_scope_prototype_is_namespace_function():
    symbols = _tree_sitter_symbols("void f() {\n  int g();\n}\n", "cpp")
    assert ("f", "f", "function") in symbols
    assert ("g", "g", "function") in symbols
    assert all(s[1] != "f.g" for s in symbols)


def test_cpp_namespace_prototype_qualified_function():
    symbols = _tree_sitter_symbols("namespace N {\n  int g();\n}\n", "cpp")
    assert ("g", "N.g", "function") in symbols


def test_cpp_qualified_prototype_is_method():
    symbols = _tree_sitter_symbols("struct S {};\nvoid S::m();\n", "cpp")
    assert ("S", "S", "class") in symbols
    assert ("m", "S.m", "method") in symbols


def test_cpp_template_and_extern_c_prototypes():
    symbols = _tree_sitter_symbols(
        'template <typename T> T tf(T x);\nextern "C" {\n  int extf(int x);\n}\n',
        "cpp",
    )
    assert ("tf", "tf", "function") in symbols
    assert ("extf", "extf", "function") in symbols


def test_cpp_in_class_prototype_out_of_line_def_dedup():
    symbols = _tree_sitter_symbol_list(
        "struct S {\n  void m();\n  void only();\n};\nvoid S::m() {}\n", "cpp"
    )
    methods = [s for s in symbols if s[1] == "S.m"]
    assert methods == [("m", "S.m", "method", 5)]
    assert ("only", "S.only", "method", 3) in symbols


# --- F6: C++ operators ---------------------------------------------------------


def test_cpp_operator_definitions_in_class_and_out_of_line():
    symbols = _tree_sitter_symbols(
        "struct S {\n"
        "  bool operator==(const S& o) const { return true; }\n"
        "  S& operator=(const S& o) { return *this; }\n"
        "  int operator()(int x) { return x; }\n"
        "};\n"
        "S S::operator+(const S& o) const { return *this; }\n",
        "cpp",
    )
    assert ("operator==", "S.operator==", "method") in symbols
    assert ("operator=", "S.operator=", "method") in symbols
    assert ("operator()", "S.operator()", "method") in symbols
    assert ("operator+", "S.operator+", "method") in symbols


def test_cpp_conversion_operator_decl_def_dedup():
    symbols = _tree_sitter_symbol_list(
        "struct S {\n  operator int() const;\n};\nS::operator int() const { return 0; }\n",
        "cpp",
    )
    casts = [s for s in symbols if s[0] == "operator int"]
    assert casts == [("operator int", "S.operator int", "method", 4)]


def test_cpp_conversion_operator_in_class_definition():
    symbols = _tree_sitter_symbols("struct S {\n  operator int() const { return 0; }\n};\n", "cpp")
    assert ("operator int", "S.operator int", "method") in symbols


def test_cpp_friend_operator_is_free_function():
    symbols = _tree_sitter_symbols(
        "struct S {\n  friend bool operator==(const S& a, const S& b) { return true; }\n};\n",
        "cpp",
    )
    assert ("operator==", "operator==", "function") in symbols
    assert all(s[1] != "S.operator==" for s in symbols)


# --- F7: namespaces + classification + unions ---------------------------------


def test_cpp_namespace_scope_and_classification():
    symbols = _tree_sitter_symbol_list(
        "namespace N {\n"
        "  int f() { return 1; }\n"
        "  int g();\n"
        "  class User {\n"
        "  public:\n"
        "    void login() {}\n"
        "  };\n"
        "  namespace M {\n"
        "    int f() { return 2; }\n"
        "  }\n"
        "}\n"
        "int N::g() { return 2; }\n"
        "class User {\n"
        "public:\n"
        "  void login();\n"
        "};\n"
        "void User::login() {}\n",
        "cpp",
    )
    symbol_set = {(s[0], s[1], s[2]) for s in symbols}
    assert ("f", "N.f", "function") in symbol_set
    assert ("f", "N.M.f", "function") in symbol_set
    assert ("User", "N.User", "class") in symbol_set
    assert ("login", "N.User.login", "method") in symbol_set
    assert ("User", "User", "class") in symbol_set
    assert ("login", "User.login", "method") in symbol_set
    gs = [s for s in symbols if s[1] == "N.g"]
    assert gs == [("g", "N.g", "function", 12)]
    logins = [s for s in symbols if s[1] == "User.login"]
    assert logins == [("login", "User.login", "method", 17)]


def test_cpp_sibling_after_namespace_unqualified():
    symbols = _tree_sitter_symbols(
        "namespace N {\n  int f() { return 1; }\n}\nint after() { return 3; }\n", "cpp"
    )
    assert ("f", "N.f", "function") in symbols
    assert ("after", "after", "function") in symbols


def test_cpp_anonymous_namespace():
    symbols = _tree_sitter_symbols(
        "namespace {\n"
        "  int f() { return 1; }\n"
        "}\n"
        "namespace N {\n"
        "  namespace {\n"
        "    int hidden() { return 2; }\n"
        "  }\n"
        "}\n",
        "cpp",
    )
    assert ("f", "f", "function") in symbols
    assert ("hidden", "N.hidden", "function") in symbols


def test_cpp17_nested_namespace_and_inline():
    symbols = _tree_sitter_symbols("namespace N::M {\n  int f() { return 1; }\n}\n", "cpp")
    assert ("f", "N.M.f", "function") in symbols
    inline = _tree_sitter_symbols("inline namespace V {\n  int f() { return 1; }\n}\n", "cpp")
    assert ("f", "V.f", "function") in inline


def test_cpp_class_after_definition_classifies_method():
    symbols = _tree_sitter_symbol_list(
        "void N::S::m() {}\nnamespace N {\n  struct S {\n    void m();\n  };\n}\n",
        "cpp",
    )
    assert ("S", "N.S", "class", 3) in symbols
    methods = [s for s in symbols if s[1] == "N.S.m"]
    assert methods == [("m", "N.S.m", "method", 1)]


def test_cpp_inside_namespace_qualified_definition():
    symbols = _tree_sitter_symbol_list(
        "namespace N {\n"
        "  class User {\n"
        "  public:\n"
        "    void login();\n"
        "  };\n"
        "  void User::login() {}\n"
        "}\n",
        "cpp",
    )
    assert ("User", "N.User", "class", 2) in symbols
    logins = [s for s in symbols if s[1] == "N.User.login"]
    assert logins == [("login", "N.User.login", "method", 6)]


def test_cpp_global_qualified_inside_namespace():
    symbols = _tree_sitter_symbols(
        "namespace N {\n"
        "  int ::f() { return 1; }\n"
        "  int g() { return 2; }\n"
        "}\n"
        "int ::N::h() { return 3; }\n",
        "cpp",
    )
    assert ("f", "f", "function") in symbols
    assert ("g", "N.g", "function") in symbols
    assert ("h", "N.h", "function") in symbols


def test_cpp_namespace_alias_classifies_function():
    symbols = _tree_sitter_symbols(
        "namespace N {\n"
        "  namespace M {\n"
        "    int f() { return 1; }\n"
        "  }\n"
        "}\n"
        "namespace X = N::M;\n"
        "void X::f() {}\n",
        "cpp",
    )
    assert ("f", "N.M.f", "function") in symbols
    assert ("f", "X.f", "function") in symbols


def test_cpp_union_class_and_method_dedup():
    symbols = _tree_sitter_symbol_list(
        "union U {\n  int i;\n  void m();\n};\nvoid U::m() {}\n", "cpp"
    )
    assert ("U", "U", "class", 1) in symbols
    methods = [s for s in symbols if s[1] == "U.m"]
    assert methods == [("m", "U.m", "method", 5)]


def test_cpp_nested_class_in_namespace_method():
    symbols = _tree_sitter_symbol_list(
        "namespace N {\n"
        "  struct Outer {\n"
        "    struct Inner {\n"
        "      void m();\n"
        "    };\n"
        "  };\n"
        "}\n"
        "void N::Outer::Inner::m() {}\n",
        "cpp",
    )
    assert ("Outer", "N.Outer", "class", 2) in symbols
    assert ("Inner", "N.Outer.Inner", "class", 3) in symbols
    methods = [s for s in symbols if s[1] == "N.Outer.Inner.m"]
    assert methods == [("m", "N.Outer.Inner.m", "method", 8)]


def test_cpp_unknown_scope_stays_method_guard():
    """Guard: unknown-scope qualified definitions stay methods (header case)."""
    symbols = _tree_sitter_symbols("void Unknown::thing() {}\n", "cpp")
    assert ("thing", "Unknown.thing", "method") in symbols


# --- F8: template scope stripping ----------------------------------------------


def test_cpp_template_scope_stripped_box_get():
    symbols = _tree_sitter_symbol_list(
        "template <typename T>\n"
        "struct Box {\n"
        "  T get();\n"
        "};\n"
        "template <typename T>\n"
        "T Box<T>::get() { return T(); }\n",
        "cpp",
    )
    assert ("Box", "Box", "class", 2) in symbols
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [("get", "Box.get", "method", 6)]
    assert all("<" not in s[1] for s in symbols)


def test_cpp_template_scope_stripped_in_namespace():
    symbols = _tree_sitter_symbols(
        "namespace N {\n"
        "  template <typename T>\n"
        "  struct Box {\n"
        "    T get();\n"
        "  };\n"
        "}\n"
        "template <typename T>\n"
        "T N::Box<T>::get() { return T(); }\n",
        "cpp",
    )
    assert ("Box", "N.Box", "class") in symbols
    assert ("get", "N.Box.get", "method") in symbols


def test_cpp_template_scope_with_vector_argument():
    symbols = _tree_sitter_symbol_list(
        "template <typename T>\n"
        "struct Box {\n"
        "  T get();\n"
        "};\n"
        "int Box<std::vector<int>>::get() { return 0; }\n",
        "cpp",
    )
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [("get", "Box.get", "method", 5)]


def test_cpp_template_specialisation_alongside_primary():
    symbols = _tree_sitter_symbol_list(
        "template <typename T>\n"
        "T f(T x) { return x; }\n"
        "template <>\n"
        "int f<int>(int x) { return x; }\n",
        "cpp",
    )
    fs = [s for s in symbols if s[0] == "f"]
    assert fs == [("f", "f", "function", 2), ("f", "f", "function", 4)]


def test_cpp_template_specialisation_prototype_dedup():
    symbols = _tree_sitter_symbol_list(
        "template <>\nint f<int>(int x);\ntemplate <>\nint f<int>(int x) { return x; }\n",
        "cpp",
    )
    fs = [s for s in symbols if s[0] == "f"]
    assert fs == [("f", "f", "function", 4)]


# --- F9: declarator depth bounds + R2 guard -------------------------------------


def test_c_twelve_pointer_declarator():
    symbols = _tree_sitter_symbols("int ************make() { return 0; }\n", "c")
    assert ("make", "make", "function") in symbols


def test_cpp_ten_deep_qualified_scope():
    symbols = _tree_sitter_symbols("void S0::S1::S2::S3::S4::S5::S6::S7::S8::S9::f() {}\n", "cpp")
    assert ("f", "S0.S1.S2.S3.S4.S5.S6.S7.S8.S9.f", "method") in symbols


def test_c_forty_pointer_declarator_guard():
    """Guard: beyond the depth bound, no symbol (never a wrong symbol)."""
    symbols = _tree_sitter_symbols(
        "int " + "*" * 40 + "make() { return 0; }\nint main() { return 0; }\n", "c"
    )
    assert ("main", "main", "function") in symbols
    assert all(s[0] != "make" for s in symbols)


def test_cpp_empty_qualified_name_guard_r2():
    """Guard (R2): missing-name input yields no empty/trailing-dot symbol."""
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    from jxpi.parsers import Parsed, tree_sitter_parse

    result = Parsed()
    assert tree_sitter_parse("void A::() {}\n", "cpp", result)
    assert result.parser == "tree-sitter"
    assert result.confidence == 0.4
    assert all(s["name"] for s in result.symbols)
    assert all(not s["qualified_name"].endswith(".") for s in result.symbols)


# --- Security return-loop regressions (SEC-1 / SEC-2) -----------------------


def test_cpp_deep_namespace_nesting_is_linear_time():
    import time

    depth = 2000
    text = "".join(f"namespace N{i} {{\n" for i in range(depth))
    text += "int deep_fn() { return 1; }\n" + "}\n" * depth
    start = time.monotonic()
    symbols = _tree_sitter_symbol_list(text, "cpp")
    elapsed = time.monotonic() - start
    assert elapsed < 5.0, f"namespace pre-scan too slow: {elapsed:.2f}s"
    expected = ".".join(f"N{i}" for i in range(depth)) + ".deep_fn"
    assert ("deep_fn", expected, "function", depth + 1) in symbols


def test_cpp_pathological_declarator_does_not_lose_other_symbols():
    pointers = "*" * 3000
    text = (
        f"int {pointers}deep_ptr(int x);\n"
        "int helper(int x);\n"
        "int helper(int x) { return x; }\n"
        "int main() { return helper(1); }\n"
    )
    symbols = _tree_sitter_symbols(text, "cpp")
    assert ("helper", "helper", "function") in symbols
    assert ("main", "main", "function") in symbols


def test_cpp_deep_function_pointer_params_do_not_lose_symbols():
    # Build a deeply nested function-pointer parameter declarator chain.
    param = "int"
    for _ in range(300):
        param = f"int (*cb)({param})"
    text = f"int apply({param});\nint main() {{ return 0; }}\n"
    symbols = _tree_sitter_symbols(text, "cpp")
    assert ("main", "main", "function") in symbols


def test_ruby_deep_scope_resolution_does_not_lose_symbols():
    segments = "::".join(f"M{i}" for i in range(1500))
    text = f"module {segments}\n  def self.make\n  end\nend\nclass User\nend\n"
    symbols = _tree_sitter_symbols(text, "ruby")
    assert ("User", "User", "class") in symbols
    assert any(name == "make" and kind == "method" for name, _q, kind in symbols)


def test_cpp_conversion_operator_pointer_and_reference_names():
    symbols = _tree_sitter_symbols(
        "struct S {\n"
        "  operator const char*() const { return nullptr; }\n"
        "  operator int&() { static int v; return v; }\n"
        "};\n",
        "cpp",
    )
    assert ("operator const char*", "S.operator const char*", "method") in symbols
    assert ("operator int&", "S.operator int&", "method") in symbols


def test_cpp17_nested_namespace_three_segments():
    symbols = _tree_sitter_symbols(
        "namespace A::B::C {\n  int f() { return 1; }\n}\nint A::B::C::f();\n",
        "cpp",
    )
    assert ("f", "A.B.C.f", "function") in symbols


def test_cpp_deep_class_nesting_bounded_storage():
    depth = 3000
    text = "".join(f"struct S{i} {{\n" for i in range(depth)) + "};\n" * depth
    symbols = _tree_sitter_symbol_list(text, "cpp")
    assert symbols
    assert symbols[0][1] == "S0"


def test_cpp_same_line_overloads_collapse_to_unique_symbols():
    symbols = _tree_sitter_symbol_list("struct S { void m(); void m(int); };\n", "cpp")
    keys = [(qualified, line) for _n, qualified, _k, line in symbols]
    assert len(keys) == len(set(keys))
    assert [s for s in symbols if s[1] == "S.m"]


def test_c_same_line_prototypes_collapse_to_unique_symbols():
    symbols = _tree_sitter_symbol_list("int f(int), f(double);\n", "c")
    keys = [(qualified, line) for _n, qualified, _k, line in symbols]
    assert len(keys) == len(set(keys))
    assert [s for s in symbols if s[1] == "f"]


def test_js_same_line_field_and_pair_collapse_to_unique_symbols():
    symbols = _tree_sitter_symbol_list(
        "class C { f = () => 1; opts = { f: () => 2 }; }\n", "javascript"
    )
    keys = [(qualified, line) for _n, qualified, _k, line in symbols]
    assert len(keys) == len(set(keys))
    assert [s for s in symbols if s[1] == "C.f"]


def test_ruby_same_line_reopened_module_collapses_to_unique_symbols():
    symbols = _tree_sitter_symbol_list("module M; end; module M; end\n", "ruby")
    keys = [(qualified, line) for _n, qualified, _k, line in symbols]
    assert len(keys) == len(set(keys))
    assert [s for s in symbols if s[1] == "M"] == [("M", "M", "module", 1)]


def test_indexer_scan_same_line_overloads_does_not_crash(db, project):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    root = Path(project["root"])
    (root / "overloads.cpp").write_text(
        "struct S { void m(); void m(int); };\nint f(int), f(double);\n", encoding="utf-8"
    )
    result = Indexer(db).scan(project["id"], embeddings=False)
    assert result["errors"] == 0
    rows = db.rows(
        "SELECT s.qualified_name,s.start_line FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='overloads.cpp'"
    )
    keys = [(r["qualified_name"], r["start_line"]) for r in rows]
    assert len(keys) == len(set(keys))
    assert any(r["qualified_name"] == "S.m" for r in rows)
