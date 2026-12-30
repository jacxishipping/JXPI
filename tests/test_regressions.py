import importlib.util
import os
import subprocess
import sys
import time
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


def test_parser_revision_is_jxpi7():
    from jxpi.parsers import parser_revision

    revision = parser_revision("c")
    assert revision.startswith("jxpi-7;"), revision  # D3 attribute constants
    assert "jxpi-6" not in revision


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
    assert file_row["parser_version"].startswith("jxpi-7"), file_row
    color_rows = db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='colors.cpp' AND s.name='Color'"
    )
    assert color_rows, "Color enum symbol missing after first scan"
    # Simulate a pre-run-007 index: stale revision, symbols from the old
    # parser removed, content hash untouched.
    with db.connect() as conn:
        conn.execute(
            "UPDATE files SET parser_version='jxpi-3;simulated-pre-run007' WHERE path='colors.cpp'"
        )
        conn.execute("DELETE FROM symbols WHERE file_id=?", (file_row["id"],))
    Indexer(db).scan(project["id"], embeddings=False)
    file_row = db.rows("SELECT parser_version FROM files WHERE path='colors.cpp'")[0]
    assert file_row["parser_version"].startswith("jxpi-7"), file_row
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
    # run-007 G4: plain (non-function) fields emit as kind "field".
    assert ("h", "C.h", "field") in symbols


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


def test_js_string_and_computed_fields_emit():
    # run-008 H6 (B6) flips test_js_string_and_computed_fields_skipped:
    # string and literal-computed field names resolve like method
    # names (raw text, quotes/brackets kept); function-valued ones
    # are methods, plain ones are fields.
    symbols = _tree_sitter_symbols(
        "class C {\n"
        "  'str' = () => 1;\n"
        "  ['comp'] = () => 2;\n"
        "  ok = () => 3;\n"
        "  'plainStr' = 1;\n"
        "  ['plainComp'] = 2;\n"
        "  plainOk = 3;\n"
        "}\n",
        "javascript",
    )
    assert ("ok", "C.ok", "method") in symbols
    assert ("'str'", "C.'str'", "method") in symbols
    assert ("['comp']", "C.['comp']", "method") in symbols
    # run-007 G4: a plain identifier-named field emits as kind "field".
    assert ("plainOk", "C.plainOk", "field") in symbols
    assert ("'plainStr'", "C.'plainStr'", "field") in symbols
    assert ("['plainComp']", "C.['plainComp']", "field") in symbols
    assert {s[0] for s in symbols} == {
        "C",
        "ok",
        "plainOk",
        "'str'",
        "['comp']",
        "'plainStr'",
        "['plainComp']",
    }


def test_ts_type_only_and_declare_fields_emit_as_fields():
    # run-007 G4 (B9): declare/type-only fields are declaration surface and
    # emit as kind "field"; function-typed fields without a value are
    # fields, not methods. Flips test_ts_type_only_fields_emit_nothing.
    symbols = _tree_sitter_symbol_list(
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
    symbol_set = {(s[0], s[1], s[2]) for s in symbols}
    assert ("f", "D.f", "field") in symbol_set
    assert ("g", "C.g", "field") in symbol_set
    assert ("h", "C.h", "field") in symbol_set
    assert ("real", "C.real", "method") in symbol_set
    assert [s for s in symbols if s[1] == "C.real"] == [("real", "C.real", "method", 7)]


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
        "abstract class C {\n"
        "  abstract m(): void;\n"
        "  abstract a: number;\n"
        "  f = () => 1;\n"
        "  g: () => void;\n"
        "}\n",
        "typescript",
    )
    assert ("C", "C", "class") in symbols
    assert ("m", "C.m", "method") in symbols
    assert ("f", "C.f", "method") in symbols
    # run-007 G4 (B9): abstract and type-only fields emit as fields, the
    # exact analogue of abstract method signatures.
    assert ("a", "C.a", "field") in symbols
    assert ("g", "C.g", "field") in symbols


def test_ts_interface_property_signatures_are_fields():
    # run-007 G4 (B9 extension): property_signature is interface API
    # surface, emitted as kind "field" (function-typed ones included).
    # Flips test_ts_interface_method_signature.
    symbols = _tree_sitter_symbols(
        "interface I {\n"
        "  readonly a: string;\n"
        "  b?: number;\n"
        "  f: () => void;\n"
        "  'c-d': string;\n"
        "  [key: string]: unknown;\n"
        "  go(): void;\n"
        "}\n",
        "typescript",
    )
    assert ("I", "I", "interface") in symbols
    assert ("go", "I.go", "method") in symbols
    assert ("a", "I.a", "field") in symbols
    assert ("b", "I.b", "field") in symbols
    assert ("f", "I.f", "field") in symbols
    # run-008 H6 (B6): string-named property signatures emit as
    # fields, mirroring string-named class methods; index
    # signatures still never emit.
    assert ("'c-d'", "I.'c-d'", "field") in symbols
    assert all(s[0] != "key" for s in symbols)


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


def test_js_commonjs_assignment_exports():
    # run-007 G6 (B12): contained CommonJS assignment exports emit
    # function symbols. Flips test_js_commonjs_assignment_exports_guard.
    symbols = _tree_sitter_symbols(
        "exports.login = (u) => u;\n"
        "module.exports.run = () => 1;\n"
        "module.exports.default = () => 2;\n"
        "exports.gen = function*() {};\n"
        "exports.asyn = async () => 3;\n"
        "exports.paren = (() => 4);\n",
        "javascript",
    )
    assert ("login", "login", "function") in symbols
    assert ("run", "run", "function") in symbols
    assert ("default", "default", "function") in symbols
    assert ("gen", "gen", "function") in symbols
    assert ("asyn", "asyn", "function") in symbols
    assert ("paren", "paren", "function") in symbols
    # Default export: module.exports = fn emits ("exports",
    # "module.exports", "function").
    default_symbols = _tree_sitter_symbols("module.exports = function() {};\n", "javascript")
    assert ("exports", "module.exports", "function") in default_symbols
    # The emission parents its subtree: nested bindings qualify.
    nested = _tree_sitter_symbols(
        "exports.login = (u) => {\n  const inner = () => 1;\n  return inner;\n};\n",
        "javascript",
    )
    assert ("login", "login", "function") in nested
    assert ("inner", "login.inner", "function") in nested
    # Repeated assignments to one property at different lines both emit.
    repeated = _tree_sitter_symbol_list(
        "exports.login = () => 1;\nexports.login = () => 2;\n", "javascript"
    )
    assert [s for s in repeated if s[1] == "login"] == [
        ("login", "login", "function", 1),
        ("login", "login", "function", 2),
    ]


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


def test_rust_mod_scopes_children():
    # run-007 G2 (B6): mod_item is a scope parent with kind "module".
    # Flips test_rust_mod_not_a_scope_limitation.
    symbols = _tree_sitter_symbols(
        "mod m {\n  struct S;\n  impl S {\n    fn run(&self) {}\n  }\n}\n",
        "rust",
    )
    assert ("m", "m", "module") in symbols
    assert ("S", "m.S", "class") in symbols
    # Impl-in-mod composes through the impl scope: m.S.run.
    assert ("run", "m.S.run", "method") in symbols
    inner = _tree_sitter_symbols("mod inner {\n  pub fn go() {}\n  pub struct S;\n}\n", "rust")
    assert ("inner", "inner", "module") in inner
    assert ("go", "inner.go", "function") in inner
    assert ("S", "inner.S", "class") in inner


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
    """Run-008 B10 supersedes the run-007 expectation: the
    Box<std::vector<int>> definition keys as that specialisation
    and no longer drops the primary prototype, so both survive."""
    symbols = _tree_sitter_symbol_list(
        "template <typename T>\n"
        "struct Box {\n"
        "  T get();\n"
        "};\n"
        "int Box<std::vector<int>>::get() { return 0; }\n",
        "cpp",
    )
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [("get", "Box.get", "method", 3), ("get", "Box.get", "method", 5)]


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
    # SEC-2 cap: composition keeps the innermost 64 namespace segments
    # plus the leaf; outermost segments beyond the cap are dropped.
    expected = ".".join(f"N{i}" for i in range(depth - 64, depth)) + ".deep_fn"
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


def test_cpp_same_line_overloads_both_stored():
    # Schema v3 (run-009): same-line overloads carry distinct
    # start_columns and both store (was collapse to one).
    symbols = _tree_sitter_symbol_list("struct S { void m(); void m(int); };\n", "cpp")
    assert [s for s in symbols if s[1] == "S.m"] == [("m", "S.m", "method", 1)] * 2


def test_c_same_line_prototypes_both_stored():
    # Schema v3 (run-009): multi-declarator prototypes distinguish by
    # declarator column and both store.
    symbols = _tree_sitter_symbol_list("int f(int), f(double);\n", "c")
    assert [s for s in symbols if s[1] == "f"] == [("f", "f", "function", 1)] * 2


def test_js_same_line_field_and_pair_collapse_to_unique_symbols():
    symbols = _tree_sitter_symbol_list(
        "class C { f = () => 1; opts = { f: () => 2 }; }\n", "javascript"
    )
    keys = [(qualified, line) for _n, qualified, _k, line in symbols]
    assert len(keys) == len(set(keys))
    assert [s for s in symbols if s[1] == "C.f"]


def test_ruby_same_line_reopened_module_both_stored():
    # Schema v3 (run-009): reopened modules on one line distinguish by
    # column, consistent with distinct-line reopenings storing both.
    symbols = _tree_sitter_symbol_list("module M; end; module M; end\n", "ruby")
    assert [s for s in symbols if s[1] == "M"] == [("M", "M", "module", 1)] * 2


# ---------------------------------------------------------------------------
# run-007 regression tests (t06, tests first; binding design t04 B1-B14).
# Every test fails on 279f44a unless its docstring marks it a guard; guards
# pass before and after and pin behaviour the fixes must not change.
# Flipped run-006 tests (revision, G4 fields, G6 exports, Rust mod) are
# edited in place above. Tree-sitter tests assert the Tree-sitter path
# directly and skip cleanly without the pack. Samples are error-free
# (confidence 0.75) except the G5 linkage/template-instantiation legs,
# whose grammar shapes carry ERROR nodes (design §6.1/§9) and therefore
# assert triples without a confidence assertion.
# ---------------------------------------------------------------------------


def _python_symbol_list(text):
    result = parse(Path("sample.py"), text, "python")
    assert not result.errors, result.errors
    return [(s["name"], s["qualified_name"], s["kind"], s["start_line"]) for s in result.symbols]


def _tree_sitter_symbol_dicts(text, language):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    from jxpi.parsers import Parsed, tree_sitter_parse

    result = Parsed()
    assert tree_sitter_parse(text, language, result)
    assert result.parser == "tree-sitter"
    assert result.confidence == 0.75
    return result.symbols


def _tree_sitter_symbols_error_tree(text, language):
    """Triples for samples whose grammar shape contains ERROR nodes.

    Confidence is 0.4 for these inputs by design (run-007 t02 verdict 6);
    the assertions are on the emitted triples, not the confidence.
    """
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    from jxpi.parsers import Parsed, tree_sitter_parse

    result = Parsed()
    assert tree_sitter_parse(text, language, result)
    assert result.parser == "tree-sitter"
    return [(s["name"], s["qualified_name"], s["kind"], s["start_line"]) for s in result.symbols]


# --- G1: Python same-line constants + AnnAssign + tuple targets (B1-B3) -----


def test_python_same_line_constants_both_stored():
    # Schema v3 (run-009): same-line redefinitions distinguish by
    # target column and both store (was collapse to one).
    semi = _python_symbol_list("FOO = 1; FOO = 2\n")
    assert [s for s in semi if s[1] == "FOO"] == [("FOO", "FOO", "constant", 1)] * 2
    chain = _python_symbol_list("FOO = FOO = 1\n")
    assert [s for s in chain if s[1] == "FOO"] == [("FOO", "FOO", "constant", 1)] * 2
    class_body = _python_symbol_list("class C:\n    LIMIT = 5; LIMIT = 6\n")
    assert [s for s in class_body if s[1] == "C.LIMIT"] == [("LIMIT", "C.LIMIT", "constant", 2)] * 2
    distinct = _python_symbol_list("A = 1; B = 2\n")
    assert ("A", "A", "constant", 1) in distinct
    assert ("B", "B", "constant", 1) in distinct
    two_lines = _python_symbol_list("FOO = 1\nFOO = 2\n")
    assert [s for s in two_lines if s[1] == "FOO"] == [
        ("FOO", "FOO", "constant", 1),
        ("FOO", "FOO", "constant", 2),
    ]


def test_python_annassign_constants():
    symbols = _python_symbol_list(
        "FOO: int = 1\n"
        "BAR: int\n"
        "foo: int = 3\n"
        "class C:\n"
        "    BAZ: int = 2\n"
        "    def m(self):\n"
        "        self.QUX: int = 1\n"
        "ITEMS = [0]\n"
        "ITEMS[0]: int = 1\n"
    )
    symbol_set = {(s[0], s[1], s[2]) for s in symbols}
    assert ("FOO", "FOO", "constant") in symbol_set
    # Bare annotations (no value) emit: declared constant surface (B2).
    assert ("BAR", "BAR", "constant") in symbol_set
    assert ("BAZ", "C.BAZ", "constant") in symbol_set
    # Lowercase names and attribute/subscript targets never emit.
    assert all(s[0] not in {"foo", "QUX"} for s in symbols)
    assert [s for s in symbols if s[1] == "ITEMS"] == [("ITEMS", "ITEMS", "constant", 8)]


def test_python_tuple_list_constants():
    symbols = _python_symbol_list(
        "BAR, BAZ = 1, 2\n"
        "[Q1, Q2] = [1, 2]\n"
        "(A, (B, C)) = (1, (2, 3))\n"
        "D, *REST = [1, 2, 3]\n"
        "(FOO, FOO) = (1, 2)\n"
        "lower, UPPER = 1, 2\n"
    )
    symbol_set = {(s[0], s[1], s[2]) for s in symbols}
    for name in ("BAR", "BAZ", "Q1", "Q2", "A", "B", "C", "D", "REST", "UPPER"):
        assert (name, name, "constant") in symbol_set, name
    # Schema v3 (run-009): duplicates inside one unpacking carry
    # distinct start_columns and both store (was first-wins collapse).
    assert [s for s in symbols if s[1] == "FOO"] == [("FOO", "FOO", "constant", 5)] * 2
    assert all(s[0] != "lower" for s in symbols)


def test_parse_exit_collapse_invariant():
    # parse() exit guarantees unique (qualified_name, start_line,
    # start_column) on every path (B1; column added schema v3 run-009,
    # so same-line duplicates are distinct keys, not collapsed).
    constructions = [
        (Path("a.py"), "FOO = 1; FOO = 2\n", "python"),
        (Path("b.py"), "FOO = FOO = 1\n", "python"),
        (Path("c.py"), "class C:\n    LIMIT = 5; LIMIT = 6\n", "python"),
        (Path("d.py"), "(FOO, FOO) = (1, 2)\n", "python"),
    ]
    for path, text, language in constructions:
        result = parse(path, text, language)
        keys = [(s["qualified_name"], s["start_line"], s["start_column"]) for s in result.symbols]
        assert len(keys) == len(set(keys)), (path, keys)
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    ts_result = parse(Path("e.cpp"), "struct S { void m(); void m(int); };\n", "cpp")
    assert ts_result.parser == "tree-sitter"
    keys = [(s["qualified_name"], s["start_line"], s["start_column"]) for s in ts_result.symbols]
    assert len(keys) == len(set(keys))


def test_indexer_scan_python_same_line_constants_does_not_crash(db, project):
    root = Path(project["root"])
    (root / "crash.py").write_text(
        "FOO = 1; FOO = 2\nFOO = FOO = 3\nclass C:\n    LIMIT = 5; LIMIT = 6\n",
        encoding="utf-8",
    )
    (root / "good.py").write_text("def helper():\n    return 1\n", encoding="utf-8")
    result = Indexer(db).scan(project["id"], embeddings=False)
    assert result["errors"] == 0, result
    rows = db.rows(
        "SELECT s.qualified_name,s.start_line,s.start_column FROM symbols s "
        "JOIN files f ON f.id=s.file_id WHERE f.path='crash.py'"
    )
    keys = [(r["qualified_name"], r["start_line"], r["start_column"]) for r in rows]
    assert len(keys) == len(set(keys))
    # Schema v3 (run-009): both same-line assignments store per line.
    assert [r["qualified_name"] for r in rows].count("FOO") == 4  # 2 per line, lines 1-2
    assert [r["qualified_name"] for r in rows].count("C.LIMIT") == 2
    assert db.rows(
        "SELECT s.name FROM symbols s JOIN files f ON f.id=s.file_id "
        "WHERE f.path='good.py' AND s.name='helper'"
    ), "other files must still be indexed"


# --- G2: Rust mod scope + associated items (B6) -------------------------------


def test_rust_mod_file_nested_and_sibling():
    symbols = _tree_sitter_symbols(
        "mod outer;\n"
        "mod a {\n"
        "  pub mod b {\n"
        "    pub fn f() {}\n"
        "  }\n"
        "}\n"
        "pub(crate) mod y {\n"
        "  pub fn g() {}\n"
        "}\n"
        "mod empty {}\n"
        "fn after() {}\n"
        "fn outer_fn() {\n"
        "  mod inner {\n"
        "    pub fn f() {}\n"
        "  }\n"
        "}\n",
        "rust",
    )
    # File modules emit the module symbol from the name field alone.
    assert ("outer", "outer", "module") in symbols
    assert ("empty", "empty", "module") in symbols
    # Nested mods compose.
    assert ("a", "a", "module") in symbols
    assert ("b", "a.b", "module") in symbols
    assert ("f", "a.b.f", "function") in symbols
    # Free functions inside a mod stay functions, not methods.
    assert ("y", "y", "module") in symbols
    assert ("g", "y.g", "function") in symbols
    assert ("g", "y.g", "method") not in symbols
    # Sibling after a mod stays unqualified.
    assert ("after", "after", "function") in symbols
    # Fn-local mods qualify lexically.
    assert ("outer_fn", "outer_fn", "function") in symbols
    assert ("inner", "outer_fn.inner", "module") in symbols
    assert ("f", "outer_fn.inner.f", "function") in symbols


def test_rust_associated_types_and_consts():
    symbols = _tree_sitter_symbols(
        "trait Tr {\n"
        "  type Item;\n"
        "  type WithDef = u32;\n"
        "  type Bounded: Clone;\n"
        "  type Gen<T>;\n"
        "  const N: u32;\n"
        "  const M: u32 = 3;\n"
        "}\n"
        "struct S;\n"
        "impl S {\n"
        "  type X = u32;\n"
        "  const Y: u32 = 1;\n"
        "}\n"
        "struct MyBox<T>(T);\n"
        "impl<T> MyBox<T> {\n"
        "  const Z: u32 = 2;\n"
        "}\n"
        "impl Tr for MyBox<u32> {\n"
        "  type Item = u32;\n"
        "  const N: u32 = 4;\n"
        "}\n",
        "rust",
    )
    assert ("Tr", "Tr", "interface") in symbols
    assert ("Item", "Tr.Item", "type") in symbols
    assert ("WithDef", "Tr.WithDef", "type") in symbols
    assert ("Bounded", "Tr.Bounded", "type") in symbols
    assert ("Gen", "Tr.Gen", "type") in symbols
    assert ("N", "Tr.N", "constant") in symbols
    assert ("M", "Tr.M", "constant") in symbols
    assert ("X", "S.X", "type") in symbols
    assert ("Y", "S.Y", "constant") in symbols
    assert ("Z", "MyBox.Z", "constant") in symbols
    # Trait impls qualify associated items by self type.
    assert ("Item", "MyBox.Item", "type") in symbols
    assert ("N", "MyBox.N", "constant") in symbols


def test_rust_item_gate_top_and_mod_emit_fn_local_excluded():
    """Run-008 B4 supersedes the run-007 B6 exclusion for top-level
    and mod-level items: const/static/type emit there (mod items
    scope-qualified), while fn-local and foreign items stay
    unemitted and the trait/impl associated gate is unchanged."""
    symbols = _tree_sitter_symbols(
        "const TOP: u32 = 1;\n"
        "type Alias = u32;\n"
        "static STAT: u32 = 1;\n"
        "fn f() {\n"
        "  const LOCAL: u32 = 1;\n"
        "  type LocalAlias = u32;\n"
        "}\n"
        "mod m {\n"
        "  pub const INMOD: u32 = 1;\n"
        "  pub type InMod = u32;\n"
        "}\n"
        'extern "C" { static ES: u32; }\n'
        "trait T { const TC: u32; type TT; }\n"
        "struct S;\n"
        "impl S { const IC: u32 = 1; }\n",
        "rust",
    )
    assert ("f", "f", "function") in symbols
    assert ("TOP", "TOP", "constant") in symbols
    assert ("Alias", "Alias", "type") in symbols
    assert ("STAT", "STAT", "constant") in symbols
    assert ("INMOD", "m.INMOD", "constant") in symbols
    assert ("InMod", "m.InMod", "type") in symbols
    # Associated gate unchanged: trait/impl items still emit.
    assert ("TC", "T.TC", "constant") in symbols
    assert ("TT", "T.TT", "type") in symbols
    assert ("IC", "S.IC", "constant") in symbols
    excluded = {"LOCAL", "LocalAlias", "ES"}
    assert all(s[0] not in excluded for s in symbols)


def test_rust_module_consumer_search(db, project):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    root = Path(project["root"])
    (root / "lib.rs").write_text(
        "mod m {\n  pub struct S;\n  impl S {\n    pub fn run(&self) {}\n  }\n}\n",
        encoding="utf-8",
    )
    Indexer(db).scan(project["id"], embeddings=False)
    defs = tool_definitions(Service(db.settings))
    class_model, class_fn, _, _ = defs["get_class"]
    classes = class_fn(class_model(repository=project["id"], symbol="m", limit=50, offset=0))
    # get_class is kind-filtered: the module m must not appear; m.S does.
    assert [c["qualified_name"] for c in classes] == ["m.S"]
    assert all(c["kind"] == "class" for c in classes)
    search_model, search_fn, _, _ = defs["search_symbols"]
    found = search_fn(search_model(query="m", repository=project["id"], limit=50, offset=0))
    assert any(r["name"] == "m" and r["kind"] == "module" for r in found), found


# --- run-007 SEC-2/SEC-3: qualified-name caps + stack-carried gate ------------


def _nested_mods_source(depth, leaf="fn leaf() {}", consts=False):
    parts = []
    for i in range(depth):
        parts.append(f"mod m{i} {{")
        if consts:
            parts.append(f"const C{i}: u32 = {i};")
    parts.append(leaf)
    parts.append("}" * depth)
    return "".join(parts)


def _parse_rust_symbols(source):
    import pytest

    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")
    result = parse(Path("deep.rs"), source, "rust")
    assert result.parser == "tree-sitter"
    return result.symbols


def test_qualified_name_cap_boundary():
    # SEC-2: 64 ancestors are preserved exactly; the 65th ancestor
    # pushes the outermost segment out (innermost 64 + leaf kept).
    symbols64 = _tree_sitter_symbols(_nested_mods_source(64), "rust")
    expected64 = ".".join([f"m{i}" for i in range(64)] + ["leaf"])
    assert ("leaf", expected64, "function") in symbols64
    symbols65 = _tree_sitter_symbols(_nested_mods_source(65), "rust")
    expected65 = ".".join([f"m{i}" for i in range(1, 65)] + ["leaf"])
    assert ("leaf", expected65, "function") in symbols65
    # The innermost mod itself still has only 64 ancestors: unchanged.
    innermost_mod = ".".join(f"m{i}" for i in range(65))
    assert ("m64", innermost_mod, "module") in symbols65


def test_qualified_name_cap_bounds_deep_nesting():
    # SEC-2: 2000 nested mods previously produced ~10MB of qualified
    # names (quadratic); every name is now <=1024 chars and the total
    # is linear in the symbol count.
    started = time.monotonic()
    symbols = _parse_rust_symbols(_nested_mods_source(2000))
    elapsed = time.monotonic() - started
    assert len(symbols) == 2001
    assert all(len(s["qualified_name"]) <= 1024 for s in symbols)
    assert sum(len(s["qualified_name"]) for s in symbols) <= 2001 * 1024
    leaf = [s for s in symbols if s["name"] == "leaf"]
    assert len(leaf) == 1
    assert leaf[0]["qualified_name"] == ".".join(
        [f"m{i}" for i in range(2000 - 64, 2000)] + ["leaf"]
    )
    assert elapsed < 10, f"deep mod parse took {elapsed:.2f}s"


def test_qualified_name_length_cap():
    # SEC-2 length cap: 30 mods with 100-char names compose to ~3034
    # chars at only 31 segments; leftmost segments drop until the
    # name fits 1024, and the leaf segment is never dropped.
    names = [f"m{i:03d}" + "x" * 96 for i in range(30)]
    source = "".join(f"mod {name} {{" for name in names) + "fn leaf() {}" + "}" * 30
    symbols = _parse_rust_symbols(source)
    leaf = [s for s in symbols if s["name"] == "leaf"][0]
    assert leaf["qualified_name"] == ".".join(names[20:] + ["leaf"])
    assert len(leaf["qualified_name"]) <= 1024
    # A single segment longer than the cap is truncated to fit.
    long_name = "a" * 2000
    symbols = _parse_rust_symbols(f"fn {long_name}() {{}}")
    assert symbols[0]["qualified_name"] == "a" * 1024


def test_rust_associated_gate_deep_nesting_is_linear():
    # SEC-3: the associated-item gate reads stack-carried parent types,
    # so 5000 gate-checked consts at depth stay linear (the node.parent
    # version is quadratic: 47s at 10k on the audit VM).
    started = time.monotonic()
    symbols = _parse_rust_symbols(_nested_mods_source(5000, consts=True))
    elapsed = time.monotonic() - started
    assert elapsed < 5, f"deep const-gate parse took {elapsed:.2f}s"
    # Run-008 B4: mod-level consts emit at any depth, with capped
    # qualified names, and the gate stays linear.
    constants = [s for s in symbols if s["kind"] == "constant"]
    assert len(constants) == 5000
    assert all(len(s["qualified_name"]) <= 1024 for s in constants)
    # And the gate still admits trait items at depth, with capped names.
    symbols = _parse_rust_symbols(
        _nested_mods_source(200, leaf="trait Tr { const N: u32 = 1; type Item; }")
    )
    prefix = ".".join([f"m{i}" for i in range(200 - 63, 200)] + ["Tr"])
    triples = {(s["name"], s["qualified_name"], s["kind"]) for s in symbols}
    assert ("N", prefix + ".N", "constant") in triples
    assert ("Item", prefix + ".Item", "type") in triples


def test_commonjs_assignment_chain_deep_nesting_is_linear():
    # SEC-4: the G6 gate reads stack-carried parent/grandparent types,
    # so a 20000-deep assignment chain stays linear (the node.parent
    # version is quadratic: ~27s at this size on the audit VM).
    # Design-correct output for small chains: a chained assignment
    # emits nothing (the outer RHS is an assignment, not a function
    # value; inner assignments are not program children), while a
    # plain top-level export still emits.
    chained = _tree_sitter_symbols("exports.run = exports.other = () => 1;\n", "javascript")
    assert chained == set()
    top_level = _tree_sitter_symbols("exports.x = () => 1;\n", "javascript")
    assert ("x", "x", "function") in top_level
    started = time.monotonic()
    result = parse(Path("chain.js"), "a" + " = b" * 20000 + " = () => {};", "javascript")
    elapsed = time.monotonic() - started
    assert result.parser == "tree-sitter"
    assert result.symbols == []
    assert elapsed < 5, f"deep assignment-chain parse took {elapsed:.2f}s"


def test_ts_object_type_deep_nesting_is_linear():
    # SEC-5: the property_signature field gate reads the stack-carried
    # parent type, so 10000 nested object types stay linear (the
    # node.parent version is quadratic: ~18s at this size).
    # Gate semantics unchanged: object_type members never emit fields;
    # interface_body members do, including function/object-typed ones,
    # but their nested object_type members do not.
    obj_symbols = _tree_sitter_symbols("type T = { a: { b: string } };\n", "typescript")
    assert obj_symbols == {("T", "T", "type")}
    iface_symbols = _tree_sitter_symbols(
        "interface I { a: string; b: { c: number } }\n", "typescript"
    )
    assert ("a", "I.a", "field") in iface_symbols
    assert ("b", "I.b", "field") in iface_symbols
    assert all(s[0] != "c" for s in iface_symbols)
    source = "type T = " + "{ a: " * 10000 + "string" + " }" * 10000 + ";"
    started = time.monotonic()
    result = parse(Path("obj.ts"), source, "typescript")
    elapsed = time.monotonic() - started
    assert result.parser == "tree-sitter"
    assert [(s["name"], s["qualified_name"], s["kind"]) for s in result.symbols] == [
        ("T", "T", "type")
    ]
    assert elapsed < 5, f"deep object-type parse took {elapsed:.2f}s"


def test_ts_parameter_property_deep_nesting_is_linear():
    # SEC-5: the parameter-property gate reads a stack-carried
    # constructor-parameters flag, so 5000 nested constructor-bearing
    # classes stay linear (the node.parent version is quadratic:
    # ~10s at this size). Field emission at shallow depth is exact.
    def nested_source(depth):
        parts = [
            f"function f{i}() {{ class C{i} {{ constructor(private x: number) {{}} }}"
            for i in range(depth)
        ]
        parts.append("}" * depth)
        return "\n".join(parts)

    shallow = _tree_sitter_symbols(nested_source(3), "typescript")
    assert ("x", "f0.C0.x", "field") in shallow
    assert ("x", "f0.f1.C1.x", "field") in shallow
    assert ("x", "f0.f1.f2.C2.x", "field") in shallow
    started = time.monotonic()
    result = parse(Path("nest.ts"), nested_source(5000), "typescript")
    elapsed = time.monotonic() - started
    assert result.parser == "tree-sitter"
    fields = [s for s in result.symbols if s["kind"] == "field"]
    assert len(fields) == 5000
    assert fields[0]["qualified_name"] == "f0.C0.x"
    assert fields[-1]["qualified_name"].endswith(".C4999.x")
    assert all(len(s["qualified_name"]) <= 1024 for s in fields)
    assert elapsed < 5, f"deep parameter-property parse took {elapsed:.2f}s"


# --- G3: Go receiver qualification (B7) ---------------------------------------


def test_go_receiver_qualification():
    symbols = _tree_sitter_symbols(
        "package main\n"
        "\n"
        "type S struct{}\n"
        "\n"
        "func (s S) Run() {}\n"
        "func (s *S) Stop() {}\n"
        "func main() {}\n",
        "go",
    )
    assert ("S", "S", "type") in symbols
    assert ("Run", "S.Run", "method") in symbols
    assert ("Stop", "S.Stop", "method") in symbols
    assert ("main", "main", "function") in symbols


def test_go_generic_receivers():
    symbols = _tree_sitter_symbols(
        "package main\n"
        "\n"
        "type S[T any] struct{}\n"
        "type Pair[K, V any] struct{}\n"
        "\n"
        "func (s S[T]) Run() {}\n"
        "func (s *S[T]) Stop() {}\n"
        "func (p Pair[K, V]) Get() {}\n"
        "func (S[T]) NoName() {}\n"
        "func (p *Pair[K, V]) PtrPair() {}\n",
        "go",
    )
    assert ("Run", "S.Run", "method") in symbols
    assert ("Stop", "S.Stop", "method") in symbols
    assert ("Get", "Pair.Get", "method") in symbols
    assert ("NoName", "S.NoName", "method") in symbols
    assert ("PtrPair", "Pair.PtrPair", "method") in symbols


def test_go_qualified_receiver_drops_package():
    symbols = _tree_sitter_symbols(
        "package main\n\nfunc (s pkg.S[T]) Qual() {}\nfunc (s *pkg.S) QualPtr() {}\n",
        "go",
    )
    assert ("Qual", "S.Qual", "method") in symbols
    assert ("QualPtr", "S.QualPtr", "method") in symbols
    assert all(not s[1].startswith("pkg.") for s in symbols)


def test_go_unresolvable_receiver_stays_bare():
    """Guard: an unresolvable receiver emits the bare method name,
    never a guessed qualified name, before and after (B7 fail-closed)."""
    symbols = _tree_sitter_symbols(
        "package main\n\nfunc (s []int) Run() {}\nfunc (s map[string]int) Get() {}\n",
        "go",
    )
    assert ("Run", "Run", "method") in symbols
    assert ("Get", "Get", "method") in symbols


# --- G4: TS parameter properties + class fields (B8, B9) ----------------------


def test_js_plain_fields_and_private():
    symbols = _tree_sitter_symbols(
        "class C {\n  x;\n  #priv = 1;\n  static y = 2;\n}\n", "javascript"
    )
    assert symbols == {
        ("C", "C", "class"),
        ("x", "C.x", "field"),
        ("#priv", "C.#priv", "field"),
        ("y", "C.y", "field"),
    }


def test_ts_plain_fields_modifiers():
    symbols = _tree_sitter_symbols(
        "class C {\n"
        "  static s = 1;\n"
        "  readonly r = 2;\n"
        "  private p = 3;\n"
        "  protected q = 4;\n"
        "  public u = 5;\n"
        "  override o = 6;\n"
        "  accessor a = 7;\n"
        "  x!: number;\n"
        "  n: number;\n"
        "  #priv = 8;\n"
        "  static #sp = 9;\n"
        "}\n",
        "typescript",
    )
    for name in ("s", "r", "p", "q", "u", "o", "a", "x", "n"):
        assert (name, f"C.{name}", "field") in symbols, name
    assert ("#priv", "C.#priv", "field") in symbols
    assert ("#sp", "C.#sp", "field") in symbols
    # Signatures record modifiers via the existing first-line rule.
    dicts = _tree_sitter_symbol_dicts(
        "class C {\n  static s = 1;\n  private p = 3;\n}\n", "typescript"
    )
    by_name = {s["name"]: s for s in dicts}
    assert "static" in by_name["s"]["signature"]
    assert "private" in by_name["p"]["signature"]


def test_ts_parameter_properties():
    text = (
        "class C {\n"
        "  constructor(\n"
        "    private name: string,\n"
        "    public readonly id: number,\n"
        "    protected opt?: boolean,\n"
        "    readonly y: number,\n"
        "    private x = 1,\n"
        "    protected override z: number,\n"
        "    plain: string,\n"
        "    ...rest: string[]\n"
        "  ) {}\n"
        "  method(private bad: string) {}\n"
        "}\n"
        "function free(private nope: string) {}\n"
        "interface I {\n"
        "  new (private cp: string): C;\n"
        "}\n"
    )
    symbols = _tree_sitter_symbol_list(text, "typescript")
    symbol_set = {(s[0], s[1], s[2]) for s in symbols}
    for name in ("name", "id", "opt", "y", "x", "z"):
        assert (name, f"C.{name}", "field") in symbol_set, name
    # Multiline constructor: the field sits on its parameter's line.
    assert ("name", "C.name", "field", 3) in symbols
    # Plain/rest parameters and non-constructor modifiers never emit.
    assert all(s[0] not in {"plain", "rest", "bad", "nope", "cp"} for s in symbols)
    # Signatures carry the modifiers.
    dicts = _tree_sitter_symbol_dicts(text, "typescript")
    by_name = {s["name"]: s for s in dicts}
    assert "private" in by_name["name"]["signature"]
    assert "public readonly" in by_name["id"]["signature"]
    assert "readonly" in by_name["y"]["signature"]
    # Destructured parameter patterns never emit (identifier gate).
    destructured = _tree_sitter_symbols(
        "class C {\n  constructor(private {a}: {a: string}) {}\n}\n", "typescript"
    )
    assert all(s[0] != "a" for s in destructured)


def test_ts_function_valued_field_not_double_emitted():
    symbols = _tree_sitter_symbol_list(
        "class C {\n  fnField = () => 1;\n  parenField = (() => 2);\n  plainField = 5;\n}\n",
        "typescript",
    )
    # Exactly one symbol per field node: function-valued fields stay
    # methods (no field+method pair), plain fields are fields.
    assert [s for s in symbols if s[1] == "C.fnField"] == [("fnField", "C.fnField", "method", 2)]
    assert [s for s in symbols if s[1] == "C.parenField"] == [
        ("parenField", "C.parenField", "method", 3)
    ]
    assert [s for s in symbols if s[1] == "C.plainField"] == [
        ("plainField", "C.plainField", "field", 4)
    ]


# --- G5: specifier gate + forward/def dedup (B10, B11) ------------------------


def test_cpp_class_struct_use_sites_emit_once():
    symbols = _tree_sitter_symbol_list(
        "struct S { int x; };\n"
        "struct S other;\n"
        "class C { public: int y; };\n"
        "class C c2;\n"
        "struct S make() { return other; }\n"
        "void use(struct S s) {}\n"
        "struct Outer { struct S inner; };\n",
        "cpp",
    )
    assert symbols == [
        ("S", "S", "class", 1),
        ("C", "C", "class", 3),
        ("make", "make", "function", 5),
        ("use", "use", "function", 6),
        ("Outer", "Outer", "class", 7),
    ]


def test_c_struct_use_site_emits_once():
    symbols = _tree_sitter_symbol_list(
        "struct S { int x; };\nstruct S other;\nint main() { return 0; }\n", "c"
    )
    assert [s for s in symbols if s[0] == "S"] == [("S", "S", "class", 1)]
    assert ("main", "main", "function", 3) in symbols


def test_cpp_forward_and_definition_dedup():
    symbols = _tree_sitter_symbol_list(
        "class User;\n"
        "class User { public: void login() {} };\n"
        "class Solo;\n"
        "class Twice;\n"
        "class Twice;\n"
        "struct Dup { int a; };\n"
        "struct Dup { int b; };\n",
        "cpp",
    )
    # Forward + definition: the definition is kept.
    assert [s for s in symbols if s[1] == "User"] == [("User", "User", "class", 2)]
    assert ("login", "User.login", "method", 2) in symbols
    # Forward-only still emits (header API surface).
    assert [s for s in symbols if s[1] == "Solo"] == [("Solo", "Solo", "class", 3)]
    # Two forwards: the first is kept.
    assert [s for s in symbols if s[1] == "Twice"] == [("Twice", "Twice", "class", 4)]
    # Two body definitions are both kept (fail-safe, B11).
    assert [s for s in symbols if s[1] == "Dup"] == [
        ("Dup", "Dup", "class", 6),
        ("Dup", "Dup", "class", 7),
    ]
    # Namespace forwards dedup on the qualified name.
    nested = _tree_sitter_symbol_list(
        "namespace N {\n  class User;\n  class User { public: void login() {} };\n}\n",
        "cpp",
    )
    assert [s for s in nested if s[1] == "N.User"] == [("User", "N.User", "class", 3)]


def test_cpp_nested_and_qualified_specifier_dedup():
    symbols = _tree_sitter_symbol_list(
        "struct S {\n"
        "  struct Inner;\n"
        "  struct Inner { int v; };\n"
        "};\n"
        "class Outer {\n"
        "  class Inner;\n"
        "};\n"
        "class Outer::Inner { public: int w; };\n",
        "cpp",
    )
    assert ("S", "S", "class", 1) in symbols
    # Nested forward + nested definition dedup on S.Inner (definition kept).
    assert [s for s in symbols if s[1] == "S.Inner"] == [("Inner", "S.Inner", "class", 3)]
    # Nested forward + out-of-line Outer::Inner definition dedup on the
    # dotted qualified name, leaf name kept (B11 normalization).
    assert [s for s in symbols if s[1] == "Outer.Inner"] == [("Inner", "Outer.Inner", "class", 8)]
    assert all("::" not in s[1] for s in symbols)


def test_cpp_template_forward_and_definition():
    symbols = _tree_sitter_symbol_list(
        "template <typename T>\nclass Box;\ntemplate <typename T>\nclass Box { public: T v; };\n",
        "cpp",
    )
    assert [s for s in symbols if s[1] == "Box"] == [("Box", "Box", "class", 4)]
    # Explicit instantiation is a use site and adds nothing. Its grammar
    # shape carries ERROR nodes, so triples are asserted directly.
    instantiated = _tree_sitter_symbols_error_tree(
        "template <typename T> class Box { public: T v; };\ntemplate class Box<int>;\n",
        "cpp",
    )
    assert [s for s in instantiated if s[1] == "Box"] == [("Box", "Box", "class", 1)]


def test_cpp_linkage_forwards_emit():
    # extern "C" forwards carry a MISSING declarator; the is_missing
    # filter (B10) makes the enum/union forwards emit. Grammar shape
    # contains ERROR nodes: assert triples, not confidence.
    symbols = _tree_sitter_symbols_error_tree(
        'extern "C" enum E;\nextern "C" union U;\nextern "C" class C;\nint main() { return 0; }\n',
        "cpp",
    )
    symbol_set = {(s[0], s[1], s[2]) for s in symbols}
    assert ("E", "E", "enum") in symbol_set
    assert ("U", "U", "class") in symbol_set
    assert ("C", "C", "class") in symbol_set
    assert ("main", "main", "function") in symbol_set


def test_cpp_enum_forward_definition_dedup():
    symbols = _tree_sitter_symbol_list(
        "enum class Color;\nenum class Color { Red };\nunion U;\nunion U { int i; float f; };\n",
        "cpp",
    )
    assert [s for s in symbols if s[1] == "Color"] == [("Color", "Color", "enum", 2)]
    assert [s for s in symbols if s[1] == "U"] == [("U", "U", "class", 4)]


def test_cpp_specifier_use_site_parents_excluded():
    symbols = _tree_sitter_symbol_list(
        "struct S { int x; };\n"
        "template <typename T> struct Box { T v; };\n"
        "Box<struct S> b;\n"
        "void f() { struct S* p = new struct S(); }\n"
        "typedef struct S SAlias;\n"
        "void g() { (void)(struct S){1}; }\n",
        "cpp",
    )
    # Template-argument, new-expression, typedef, and cast use sites add
    # no S symbol (and no function-scoped S).
    assert [s for s in symbols if s[0] == "S"] == [("S", "S", "class", 1)]
    assert ("Box", "Box", "class", 2) in symbols
    assert ("f", "f", "function", 4) in symbols
    assert ("g", "g", "function", 6) in symbols


# --- G6: CommonJS assignment exports, contained (B12) -------------------------


def test_js_commonjs_exclusions():
    """Guard: every out-of-cap shape emits no G6 symbol, before and after."""
    symbols = _tree_sitter_symbols(
        "exports['x'] = () => 1;\n"
        "exports.x.y = () => 1;\n"
        "module.exports.x.y = () => 1;\n"
        "(exports).paren = () => 1;\n"
        "module['exports'].sub = () => 1;\n"
        "function f() { exports.inner = () => 1; }\n"
        "if (true) { exports.cond = () => 1; }\n"
        "{ exports.blocked = () => 1; }\n"
        "exports.seq = () => 1, exports.seq2 = () => 2;\n"
        "let a = exports.chained = () => 1;\n"
        "exports = () => 1;\n"
        "exports.num = 5;\n"
        "exports.ref = someFn;\n"
        "exports.call = makeFn();\n"
        "this.x = () => 1;\n"
        "const alias = exports;\n"
        "alias.via = () => 1;\n"
        "exports.aug += 1;\n",
        "javascript",
    )
    assert symbols == {("f", "f", "function")}


def test_js_commonjs_class_and_object_rhs_no_double():
    """Guard-adjacent: class/object RHS emit once via their existing
    paths; G6 adds no duplicate function symbol, before and after."""
    class_symbols = _tree_sitter_symbol_list("module.exports = class Named {};\n", "javascript")
    assert [s for s in class_symbols if s[0] == "Named"] == [("Named", "Named", "class", 1)]
    assert all(s[1] != "module.exports" for s in class_symbols)
    object_symbols = _tree_sitter_symbol_list(
        "module.exports = {\n  run() {},\n  login: () => {}\n};\n"
        "Object.assign(exports, { x: () => {} });\n",
        "javascript",
    )
    assert [s for s in object_symbols if s[1] == "run"] == [("run", "run", "method", 2)]
    assert [s for s in object_symbols if s[1] == "login"] == [("login", "login", "method", 3)]
    assert [s for s in object_symbols if s[1] == "x"] == [("x", "x", "method", 5)]
    assert all(s[2] != "function" for s in object_symbols)


def test_ts_commonjs_assignment_exports():
    symbols = _tree_sitter_symbols(
        "exports.x = () => 1;\nmodule.exports = function() {};\n", "typescript"
    )
    assert ("x", "x", "function") in symbols
    assert ("exports", "module.exports", "function") in symbols
    tsx_symbols = _tree_sitter_symbols("exports.y = () => 1;\nconst el = <div/>;\n", "tsx")
    assert ("y", "y", "function") in tsx_symbols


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
        "SELECT s.qualified_name,s.start_line,s.start_column FROM symbols s "
        "JOIN files f ON f.id=s.file_id WHERE f.path='overloads.cpp'"
    )
    keys = [(r["qualified_name"], r["start_line"], r["start_column"]) for r in rows]
    assert len(keys) == len(set(keys))
    # Schema v3 (run-009): both same-line overloads store, incl. the
    # multi-declarator free-function pair.
    assert [r["qualified_name"] for r in rows].count("S.m") == 2
    assert [r["qualified_name"] for r in rows].count("f") == 2
