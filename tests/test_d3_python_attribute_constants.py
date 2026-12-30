"""D3 (run-008 design item, executed under MINJESCU's JXPI blanket grant).

Adopted option: ``self.UPPER`` assignments inside ``__init__`` emit kind
``field`` qualified ``C.FOO`` (mirrors TS field semantics). Every positive
test below fails on base ``7b8b6e6`` (attribute constants emitted nothing);
tests marked guard pass before and after and pin the bounds of the model:

- UPPER is the existing constant model's ``str.isupper()`` test.
- The receiver must be the literal name ``self`` and ``__init__``'s first
  positional parameter must be named ``self`` (``cls``/``obj``/renamed
  receivers stay out, as does a stray ``self`` that is not the receiver).
- Only ``__init__`` directly: other methods, ``__new__``, module-level
  ``__init__`` functions, and nested functions/classes' bodies inside
  ``__init__`` do not emit for the enclosing class (a nested class's own
  ``__init__`` qualifies through the existing scope path).
- Assignment forms mirror the Name-constant model: chained/multiple
  targets, tuple/list/nested/starred unpacking, annotated assignment
  with or without a value (bare annotations are declared surface, B2).
  Augmented assignment and ``for`` targets never create a field.
- Duplicates follow schema v3: distinct lines and distinct same-line
  columns are distinct locations; only an exact
  ``(qualified_name, start_line, start_column)`` collapses at parse exit.
"""

from pathlib import Path

from jxpi.indexer import Indexer
from jxpi.parsers import parse, parser_revision


def _symbols(text):
    result = parse(Path("module.py"), text, "python")
    assert not result.errors, result.errors
    return result.symbols


def _tuples(text):
    return [(s["name"], s["qualified_name"], s["kind"], s["start_line"]) for s in _symbols(text)]


def _fields(text):
    return [s for s in _symbols(text) if s["kind"] == "field"]


def test_d3_self_upper_in_init_emits_field():
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        self.FOO = 1\n"
        "        self.foo = 2\n"
        "        self.Foo = 3\n"
    )
    assert ("FOO", "C.FOO", "field", 3) in symbols
    # Lowercase/mixed-case attributes stay out (R4 bound, unchanged).
    assert all(s[0] not in {"foo", "Foo"} for s in symbols)


def test_d3_upper_definition_matches_constant_model():
    # str.isupper(), exactly as _constant_names: digits/underscores and a
    # leading underscore are fine, any lowercase letter disqualifies, and
    # __FOO__ qualifies while __all__ (lowercase) does not.
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        self.FOO1 = 1\n"
        "        self.FOO_BAR = 2\n"
        "        self._FOO = 3\n"
        "        self.F = 4\n"
        "        self.__FOO__ = 5\n"
        "        self.FOO_bar = 6\n"
        "        self.__all__ = []\n"
    )
    for name in ("FOO1", "FOO_BAR", "_FOO", "F", "__FOO__"):
        assert (name, f"C.{name}", "field") in {(s[0], s[1], s[2]) for s in symbols}, name
    assert all(s[0] not in {"FOO_bar", "__all__"} for s in symbols)


def test_d3_annotated_assignment_with_and_without_value():
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        self.FOO: int = 1\n"
        "        self.BAR: int\n"
        "        self.baz: int = 3\n"
    )
    assert ("FOO", "C.FOO", "field", 3) in symbols
    # Bare annotation emits: declared surface, mirroring Name AnnAssign (B2).
    assert ("BAR", "C.BAR", "field", 4) in symbols
    assert all(s[0] != "baz" for s in symbols)


def test_d3_chained_and_mixed_targets():
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        self.FOO = self.BAR = 1\n"
        "        self.BAZ = QUX = 2\n"
    )
    assert ("FOO", "C.FOO", "field", 3) in symbols
    assert ("BAR", "C.BAR", "field", 3) in symbols
    assert ("BAZ", "C.BAZ", "field", 4) in symbols
    # The Name target keeps its existing constant emission/qualification.
    assert ("QUX", "C.__init__.QUX", "constant", 4) in symbols


def test_d3_tuple_list_nested_and_starred_targets():
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        self.FOO, self.BAR = 1, 2\n"
        "        [self.BAZ, (self.QUX, lower)] = [1, (2, 3)]\n"
        "        first, *self.REST = [1, 2, 3]\n"
    )
    triples = {(s[0], s[1], s[2]) for s in symbols}
    for name in ("FOO", "BAR", "BAZ", "QUX", "REST"):
        assert (name, f"C.{name}", "field") in triples, name
    assert all(s[0] != "lower" for s in symbols)


def test_d3_duplicate_assignments_are_distinct_locations():
    two_lines = _fields(
        "class C:\n    def __init__(self):\n        self.FOO = 1\n        self.FOO = 2\n"
    )
    assert [(s["qualified_name"], s["start_line"]) for s in two_lines] == [
        ("C.FOO", 3),
        ("C.FOO", 4),
    ]
    same_line = _fields("class C:\n    def __init__(self):\n        self.FOO = 1; self.FOO = 2\n")
    assert len(same_line) == 2
    assert same_line[0]["start_line"] == same_line[1]["start_line"] == 3
    assert same_line[0]["start_column"] < same_line[1]["start_column"]
    chained = _fields("class C:\n    def __init__(self):\n        self.FOO = self.FOO = 1\n")
    assert len(chained) == 2
    assert chained[0]["start_column"] < chained[1]["start_column"]


def test_d3_nested_class_and_function_qualification():
    symbols = _tuples(
        "class Outer:\n"
        "    class Inner:\n"
        "        def __init__(self):\n"
        "            self.FOO = 1\n"
        "def make():\n"
        "    class Local:\n"
        "        def __init__(self):\n"
        "            self.BAR = 2\n"
    )
    assert ("FOO", "Outer.Inner.FOO", "field", 4) in symbols
    assert ("BAR", "make.Local.BAR", "field", 8) in symbols


def test_d3_nested_class_inside_init_qualifies_through_scope():
    # A class defined in __init__ is C.__init__.Inner in the existing
    # scope model, so its field composes the same way; the enclosing
    # __init__ gains no field from the nested body.
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        class Inner:\n"
        "            def __init__(self):\n"
        "                self.FOO = 1\n"
    )
    assert ("FOO", "C.__init__.Inner.FOO", "field", 5) in symbols
    assert ("FOO", "C.FOO", "field", 5) not in symbols


def test_d3_control_flow_inside_init_still_emits():
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self, flag):\n"
        "        if flag:\n"
        "            self.FOO = 1\n"
        "        try:\n"
        "            self.BAR = 2\n"
        "        except ValueError:\n"
        "            self.BAZ = 3\n"
    )
    triples = {(s[0], s[1], s[2]) for s in symbols}
    for name in ("FOO", "BAR", "BAZ"):
        assert (name, f"C.{name}", "field") in triples, name


def test_d3_async_init_emits():
    # Syntax-level model: an async def named __init__ in a class body is
    # still the constructor surface (kind method in the existing model).
    symbols = _tuples("class C:\n    async def __init__(self):\n        self.FOO = 1\n")
    assert ("FOO", "C.FOO", "field", 3) in symbols


def test_d3_class_constant_and_init_field_coexist():
    symbols = _tuples("class C:\n    FOO = 1\n    def __init__(self):\n        self.FOO = 2\n")
    assert ("FOO", "C.FOO", "constant", 2) in symbols
    assert ("FOO", "C.FOO", "field", 4) in symbols


def test_d3_qualified_name_cap_applies():
    depth = 70
    lines = []
    for i in range(depth):
        lines.append("    " * i + f"class C{i}:")
    lines.append("    " * depth + "def __init__(self):")
    lines.append("    " * (depth + 1) + "self.FOO = 1")
    fields = _fields("\n".join(lines) + "\n")
    assert len(fields) == 1
    qualified = fields[0]["qualified_name"]
    assert qualified.endswith(".FOO")
    assert len(qualified) <= 1024
    assert qualified.count(".") <= 64


def test_d3_only_init_guard():
    """Guard: other methods, __new__, module __init__, nested defs emit none."""
    symbols = _tuples(
        "class C:\n"
        "    def setup(self):\n"
        "        self.FOO = 1\n"
        "    def __new__(cls):\n"
        "        cls.BAR = 2\n"
        "    def __init__(self):\n"
        "        def helper():\n"
        "            self.BAZ = 3\n"
        "def __init__(self):\n"
        "    self.QUX = 4\n"
    )
    assert not [s for s in symbols if s[2] == "field"], symbols


def test_d3_receiver_must_be_self_guard():
    """Guard: cls/obj/class/attribute-chain/renamed receivers emit none."""
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self, obj):\n"
        "        cls.FOO = 1\n"
        "        obj.BAR = 2\n"
        "        C.BAZ = 3\n"
        "        self.inner.QUX = 4\n"
        "class D:\n"
        "    def __init__(this):\n"
        "        this.FOO = 5\n"
        "        self.BAR = 6\n"
    )
    assert not [s for s in symbols if s[2] == "field"], symbols


def test_d3_augmented_and_for_targets_guard():
    """Guard: augmented assignment and for-targets never create a field."""
    symbols = _tuples(
        "class C:\n"
        "    def __init__(self):\n"
        "        self.FOO += 1\n"
        "        for self.BAR in [1]:\n"
        "            pass\n"
    )
    assert not [s for s in symbols if s[2] == "field"], symbols


def test_d3_parser_revision_is_jxpi7():
    revision = parser_revision("python")
    assert revision.startswith("jxpi-7;"), revision
    assert "jxpi-6" not in revision


def test_d3_indexer_scan_stores_field(db, project):
    root = Path(project["root"])
    (root / "attrs.py").write_text(
        "class C:\n    def __init__(self):\n        self.FOO = 1\n",
        encoding="utf-8",
    )
    result = Indexer(db).scan(project["id"], embeddings=False)
    assert result["errors"] == 0, result
    rows = db.rows(
        "SELECT s.name,s.qualified_name,s.kind,s.start_line,f.parser_version "
        "FROM symbols s JOIN files f ON f.id=s.file_id WHERE f.path='attrs.py'"
    )
    assert ("FOO", "C.FOO", "field", 3) in [
        (r["name"], r["qualified_name"], r["kind"], r["start_line"]) for r in rows
    ]
    assert rows and all(r["parser_version"].startswith("jxpi-7") for r in rows)
