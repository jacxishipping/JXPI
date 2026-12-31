"""run-008 regression tests (t06, tests first, Phase 5 Implementation).

Binding design: ``t04-design.md`` items B1-B15 (H1-H12, D1-B/D1-A, V1).
Every test fails on base ``656b3d1`` unless its name or docstring marks it a
guard; guards pass before and after and pin behaviour the fixes must not
change. Tree-sitter tests assert the Tree-sitter path directly and skip
cleanly when the language pack is absent. Samples are error-free
(confidence 0.75) unless noted. Multi-line fixtures are used wherever dedup
is asserted, because the parse-exit ``(qualified_name, start_line)`` collapse
masks dedup on a single line.
"""

import importlib.util
import json
import random
import re
import sys
import time
from pathlib import Path

import pytest

from jxpi.indexer import Indexer
from jxpi.parsers import Parsed, parse, tree_sitter_parse
from jxpi.registry import Registry
from jxpi.retrieval import Retrieval
from jxpi.security import SECRET_PATTERNS, redact

sys.path.insert(0, str(Path(__file__).resolve().parent))


def _require_pack():
    if not importlib.util.find_spec("tree_sitter_language_pack"):
        pytest.skip("tree-sitter language pack not installed")


def _sym_list(text, language):
    """Document-ordered (name, qualified_name, kind, start_line) list."""
    _require_pack()
    result = Parsed()
    assert tree_sitter_parse(text, language, result)
    assert result.parser == "tree-sitter"
    assert result.confidence == 0.75, result.errors
    return [(s["name"], s["qualified_name"], s["kind"], s["start_line"]) for s in result.symbols]


def _sym_set(text, language):
    return {(name, qualified, kind) for name, qualified, kind, _ in _sym_list(text, language)}


def _quals(text, language):
    return {qualified for _, qualified, _, _ in _sym_list(text, language)}


def _py_syms(text):
    result = parse(Path("module.py"), text, "python")
    return [(s["name"], s["qualified_name"], s["kind"], s["start_line"]) for s in result.symbols]


def _scan_files(db, sandbox, files, name="repo"):
    root = sandbox / name
    for relative, text in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    repository = Registry(db).register(root)
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    return root, repository, result


def _stored(db, repository_id):
    return db.rows(
        "SELECT f.path, s.name, s.qualified_name, s.kind, s.start_line, s.signature "
        "FROM symbols s JOIN files f ON f.id = s.file_id "
        "WHERE f.repository_id = ? ORDER BY f.path, s.start_line, s.qualified_name",
        (repository_id,),
    )


def _stored_kinds(db, repository_id, path, qualified):
    return [
        row["kind"]
        for row in _stored(db, repository_id)
        if row["path"] == path and row["qualified_name"] == qualified
    ]


# ---------------------------------------------------------------------------
# B15: parser revision bump (jxpi-4 -> jxpi-5 at the end of the parsers chain)
# ---------------------------------------------------------------------------


def test_parser_revision_is_jxpi7():
    # B15 bumped to jxpi-5 in run-008; schema v3 (run-009) to jxpi-6;
    # D3 attribute constants bump to jxpi-7.
    from jxpi.parsers import parser_revision

    revision = parser_revision("cpp")
    assert revision.startswith("jxpi-7;"), revision


# ---------------------------------------------------------------------------
# B1 / H1: manual UNQUOTED matcher — timing, per-pattern timing, equivalence
# ---------------------------------------------------------------------------

# Frozen reference: verbatim copy of the base (656b3d1) UNQUOTED pattern and
# guard logic from security.py. The manual matcher must reproduce its output
# exactly; SECRET_PATTERNS are shared live because B1 leaves them unchanged.
_FROZEN_UNQUOTED_PATTERN = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?([\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*)[ \t]*([:=])[ \t]*([^\s\"'#$({\[\n][^\s#\r\n]{2,})[ \t]*\r?$"
)
_FROZEN_NON_SECRET_KEY_SUFFIXES = (
    "_path",
    "_file",
    "_dir",
    "_url",
    "_uri",
    "_endpoint",
    "_name",
    "_names",
    "_keys",
    "_header",
    "_headers",
    "_param",
    "_field",
    "_fields",
    "_column",
    "_type",
    "_kind",
    "_mode",
    "_ttl",
    "_timeout",
    "_seconds",
    "_ms",
    "_at",
    "_count",
    "_len",
    "_length",
    "_size",
    "_prefix",
    "_suffix",
    "_re",
    "_regex",
    "_pattern",
    "_saver",
    "_loader",
    "_manager",
    "_handler",
    "_provider",
    "_store",
    "_cache",
    "_config",
    "_env",
    "_var",
    "_id",
    "_ids",
    "_hash",
    "_digest",
    "_enabled",
    "_required",
    "_valid",
    "_verified",
    "_expired",
    "_status",
    "_state",
)
_FROZEN_CODE_VALUE_TOKENS = frozenset(
    {
        "none",
        "null",
        "nil",
        "true",
        "false",
        "undefined",
        "str",
        "string",
        "int",
        "integer",
        "float",
        "bool",
        "boolean",
        "bytes",
        "any",
        "object",
        "dict",
        "list",
        "set",
        "tuple",
        "void",
        "auto",
        "self",
        "this",
        "cls",
        "pass",
        "optional",
        "required",
        "default",
        "unknown",
        "[redacted]",
    }
)
_FROZEN_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
_FROZEN_PLAIN_LOWER_IDENT_RE = re.compile(r"^[a-z_][a-z_]*$")


def _frozen_replace_unquoted_secret(match):
    key, sep, value = match.group(1), match.group(2), match.group(3)
    lower_key = key.lower()
    if lower_key.startswith(("self.", "this.", "cls.")):
        return match.group(0)
    last_segment = lower_key.rsplit(".", 1)[-1]
    if last_segment.endswith(_FROZEN_NON_SECRET_KEY_SUFFIXES):
        return match.group(0)
    if any(ch in value for ch in "()[]{}\"',;|<>"):
        return match.group(0)
    if value.lower() in _FROZEN_CODE_VALUE_TOKENS:
        return match.group(0)
    if _FROZEN_DOTTED_IDENT_RE.match(value):
        return match.group(0)
    if sep == "=" and not key.isupper() and _FROZEN_PLAIN_LOWER_IDENT_RE.match(value):
        return match.group(0)
    start, end = match.span(3)
    return (
        match.group()[: start - match.start()] + "[REDACTED]" + match.group()[end - match.start() :]
    )


def _reference_redact(text):
    for pattern in SECRET_PATTERNS:

        def replace(match):
            if match.lastindex:
                start, end = match.span(1)
                return (
                    match.group()[: start - match.start()]
                    + "[REDACTED]"
                    + match.group()[end - match.start() :]
                )
            return "[REDACTED]" + "\n" * match.group().count("\n")

        text = pattern.sub(replace, text)
    return _FROZEN_UNQUOTED_PATTERN.sub(_frozen_replace_unquoted_secret, text)


def test_h1_redact_64kb_keyword_run_under_100ms():
    start = time.perf_counter()
    redact("token" * 12800)
    elapsed = time.perf_counter() - start
    assert elapsed < 0.1, f"redact() on 64 KB keyword run took {elapsed:.3f}s"


_PATTERN_SHAPES = [
    # (pattern index, shape) — adversarial shapes per pattern at body scale.
    (0, "-----BEGIN PRIVATE KEY-----\n" + "A" * 64000),
    (0, "-----BEGIN PRIVATE KEY-----\n" * 2000),
    (0, "-----BEGIN RSA PRIVATE KEY-----\n" + "B" * 32000 + "\n-----END RSA PRIVATE KEY-----\n"),
    (1, "AKIA" + "A" * 64000),
    (1, ("AKIA" + "A" * 20 + " ") * 2000),
    (2, "ghp_" + "A" * 64000),
    (2, "sk-" + "A" * 64000),
    (2, "github_pat_" + "A_" * 32000),
    # Quoted-assignment pattern: quoted near-misses and annotation shapes.
    # The bare no-separator keyword run is covered by the redact() timing
    # test above (it is the UNQUOTED shape; see the t06 report flag).
    (3, 'token = "' + "a" * 64000),
    (3, 'token = "abc12345"\n' * 3000),
    (3, "token" * 2000 + ": " + "x" * 60000),
    (3, ".".join(["token"] * 170) + ' = "abc12345"'),
    (3, "token" * 3200),
    (4, "https://user:" + "a" * 64000),
    (4, "postgres://u:p@" * 4000),
    (4, "https://" + "a" * 64000),
    (5, "eyJ" + "A" * 64000),
    (5, "eyJ" + "A" * 20000 + "." + "B" * 20000 + "." + "C" * 20000),
    (5, "eyJ" + "A" * 100 + "." + "B" * 64000),
]


@pytest.mark.parametrize("pattern_index,shape", _PATTERN_SHAPES)
def test_h1_secret_pattern_timing_guard(pattern_index, shape):
    """Guard: every SECRET_PATTERNS entry stays fast on its adversarial shapes."""
    pattern = SECRET_PATTERNS[pattern_index]
    start = time.perf_counter()
    pattern.sub("[R]", shape)
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, f"pattern {pattern_index} took {elapsed:.3f}s on {len(shape)} chars"


_FUZZ_KEYWORDS = [
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "api-key",
    "apikey",
    "access_key",
    "access-key",
    "TOKEN",
    "Password",
    "API_KEY",
    "ApiKey",
    "accessKey",
    "SECRET",
]
_FUZZ_KEY_TEMPLATES = [
    "{k}",
    "my_{k}",
    "{k}2",
    "config.{k}",
    "self.{k}",
    "this.{k}",
    "cls.{k}",
    "{k}_path",
    "{k}_count",
    "{k}_ttl",
    "{k}_name",
    "{k}_re",
    "x{k}y",
    "{k}s",
    "{k}izer",
    "app.{k}.value",
    "{k}-{k}",
    "{k}_{k}",
]
_FUZZ_SEPARATORS = ["=", ":", " = ", ": ", " := ", "=\t", " :\t"]
_FUZZ_VALUES = [
    "abc12345",
    "S3cr3tValue!",
    "hunter2hunter",
    "None",
    "null",
    "true",
    "args.token",
    "config.secret.value",
    "device_token",
    "str",
    "re.compile(",
    "foo(bar)",
    "a;b",
    "x|y",
    "<tag>",
    "ab",
    "a",
    "=starts-equals",
    ":starts-colon",
    "val#hash",
    "p@ss:w0rd",
    "[REDACTED]",
    "token",
    "self.token",
    "this.secret",
    "cls.token",
    "lowercasevalue",
    "UPPERVALUE",
    "mixedCase123",
    "x" * 100,
    "a.b",
    "_private",
    "0abc",
    "v1.2.3",
    "postgres://user:pass@example.com/db",
    "AKIAIOSFODNN7EXAMPLE",
]
_FUZZ_PREFIXES = ["", "export ", "  ", "\t", "export\t", " EXPORT "]
_FUZZ_ENDINGS = ["", "\n", " \n", "\r\n", " # comment\n", " #comment", "\t\n", " \r\n"]


def _fuzz_corpus():
    rng = random.Random(20261221)
    cases = []
    # Systematic core: keyword x key template x separator x value.
    for keyword in _FUZZ_KEYWORDS:
        for template in _FUZZ_KEY_TEMPLATES:
            key = template.format(k=keyword)
            for sep in ("=", ":", " = "):
                for value in _FUZZ_VALUES:
                    cases.append(f"{key}{sep}{value}\n")
    # Sampled realistic lines with prefixes and endings.
    for _ in range(8000):
        key = rng.choice(_FUZZ_KEY_TEMPLATES).format(k=rng.choice(_FUZZ_KEYWORDS))
        cases.append(
            rng.choice(_FUZZ_PREFIXES)
            + key
            + rng.choice(_FUZZ_SEPARATORS)
            + rng.choice(_FUZZ_VALUES)
            + rng.choice(_FUZZ_ENDINGS)
        )
    # Generated keys: keyword embedded in random [\w.-] runs, incl. long keys.
    alphabet = "abcxyz_.-"
    for _ in range(5000):
        length = rng.choice([5, 12, 40, 120, 300, 550, 700])
        run = "".join(rng.choice(alphabet) for _ in range(length))
        keyword = rng.choice(_FUZZ_KEYWORDS)
        pos = rng.randint(0, max(0, length - len(keyword)))
        key = run[:pos] + keyword + run[pos + len(keyword) :]
        cases.append(key + rng.choice(_FUZZ_SEPARATORS) + rng.choice(_FUZZ_VALUES) + "\n")
    # Generated values: excluded first chars, embedded separators and hashes.
    value_alphabet = "abcXYZ019_.-=:#$({[\"'@! "
    for _ in range(3000):
        length = rng.randint(0, 40)
        value = "".join(rng.choice(value_alphabet) for _ in range(length))
        key = rng.choice(_FUZZ_KEY_TEMPLATES).format(k=rng.choice(_FUZZ_KEYWORDS))
        cases.append(key + rng.choice(_FUZZ_SEPARATORS) + value + rng.choice(_FUZZ_ENDINGS))
    # Named shapes: asymmetry, comments, quoted/URL/JWT lines, JSON dumps.
    named = [
        "token=lowercasevalue\n",
        "TOKEN=lowercasevalue\n",
        "Token=lowercasevalue\n",
        "token: lowercasevalue\n",
        "token=abc12345 # comment\n",
        "# token=abc12345\n",
        "export TOKEN=abc12345\n",
        "token := abc12345\n",
        'my_token: str = "abc12345"\n',
        "token = 'single-quoted-value'\n",
        'token="double-quoted-value"\n',
        "url: https://user:pass@example.com/x\n",
        "jwt = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturepart123\n",
        "key = AKIAIOSFODNN7EXAMPLE\n",
        "gh = ghp_1234567890abcdefghij1234\n",
        "sk = sk-1234567890abcdefghij1234\n",
        "-----BEGIN PRIVATE KEY-----\nabc123\n-----END PRIVATE KEY-----\n",
        "-----BEGIN PRIVATE KEY-----\nabc123\n",
        "self.device_token = device_token\n",
        "_SECRET_RE = re.compile(\n",
        "token_path=/etc/token\n",
        "TOKEN_PATH=/etc/token\n",
        "config.token: abc12345\n",
        "token.token.token=abc12345\n",
        "api-key: abc12345\r\n",
        "access_key=abc12345\r\n",
        "no keyword here\n",
        "token\n",
        "token=\n",
        "token=ab\n",
        "token=abc\n",
        "=abc12345\n",
        "token abc12345\n",
        "token==abc12345\n",
        "token::abc12345\n",
        # B1b adversarial quoted shapes (t07): type annotations incl.
        # the \s*/TYPE space-partition backtrack, quote variants,
        # short values, sep-dense text, keyword-in-value, multiline
        # \s* around separators, and the resume boundary.
        'password: string = "typed-secret-1"\n',
        'token: str | None = "union-secret-1"\n',
        'token: Dict[str, int] = "comma-secret-1"\n',
        'token: list[str] = "bracket-secret-1"\n',
        "token: " + "a" * 60 + ' = "core60-secret"\n',
        "token: " + "a" * 61 + ' = "core61-secret"\n',
        "token: " + "a" * 60 + '   = "core60-spaces-secret"\n',
        "token: " + "a" * 61 + '   = "core61-spaces-secret"\n',
        "token: " + "a" * 30 + " " + "b" * 29 + ' = "core60-mid-secret"\n',
        "token: " + "a" * 30 + " " + "b" * 30 + ' = "core61-mid-secret"\n',
        'token: = "space-type-secret"\n',
        'token:  = "spaces-type-secret"\n',
        'token:\t= "tab-type-secret"\n',
        'token: : "second-colon-secret"\n',
        "secrets: :'= ['Zc1Z.c9[{Y(9:XY #comment",
        "token = \"mismatched-secret-1'\n",
        "token = 'mismatched-secret-2\"\n",
        'token = "ab"\n',
        'token = "abc"\n',
        'token = ""\n',
        'token = "unclosed-secret\n',
        'token = "keyword token secret inside"\n',
        'token = "sep:inside=quotes"\n',
        'a token = "x token" = "after-resume-secret"\n',
        'token = "abc token2 = "def456"\n',
        'token:\n  "multiline-secret-1"\n',
        'token\n=\n"multiline-secret-2"\n',
        'token: string\n=\n"multiline-secret-3"\n',
        'token:\n string\n =\n "multiline-secret-4"\n',
        '"token": "json-secret-1"\n',
        "'token': 'json-secret-2'\n",
        'token"" = "double-quote-secret"\n',
        'token: a\tb = "tab-in-type-secret"\n',
        'token: ab\t = "tab-after-type-secret"\n',
        'token = "first-secret" token2 = "second-secret"\n',
        'x = "token: not-a-secret" token = "real-secret-1"\n',
    ]
    cases += named
    for payload in (
        {"token": "abc12345"},
        {"api_key": "xyz98765", "n": 1},
        {"nested": {"secret": "shhh-value"}},
    ):
        cases.append(json.dumps(payload) + "\n")
    # Whole bodies: 2-5 lines joined, mixed endings, optional trailing newline.
    pool = cases[:4000]
    for _ in range(1500):
        lines = [rng.choice(pool).rstrip("\r\n") for _ in range(rng.randint(2, 5))]
        body = "\n".join(lines)
        if rng.random() < 0.5:
            body += "\n"
        if rng.random() < 0.2:
            body = body.replace("\n", "\r\n")
        cases.append(body)
    return cases


def test_h1_redact_equivalence_fuzz_guard():
    """Guard on base (trivially true); the B1 equivalence gate after the fix.

    Compares live ``redact()`` against the frozen base reference over a
    deterministic corpus of at least 20,000 cases. Zero mismatches required.
    """
    cases = _fuzz_corpus()
    assert len(cases) >= 20000, len(cases)
    mismatches = []
    for case in cases:
        expected = _reference_redact(case)
        actual = redact(case)
        if actual != expected:
            mismatches.append((case, expected, actual))
            if len(mismatches) >= 5:
                break
    assert not mismatches, f"redact() diverges from frozen reference: {mismatches!r}"


# ---------------------------------------------------------------------------
# B2 / H2: CJS program binding pre-scan (per-root, file-wide suppression)
# ---------------------------------------------------------------------------

_H2_SHADOW_CASES = [
    ("const-exports", "const exports = {};\nexports.login = () => 1;\n", "login"),
    ("let-exports", "let exports = {};\nexports.login = () => 1;\n", "login"),
    ("var-exports", "var exports = {};\nexports.login = () => 1;\n", "login"),
    ("let-module", "let module;\nmodule.exports = () => 1;\n", "module.exports"),
    ("const-module-member", "const module = {};\nmodule.exports.q = () => 1;\n", "q"),
    ("import-default", "import exports from 'x';\nexports.q = () => 1;\n", "q"),
    ("import-named-alias", "import {a as exports} from 'x';\nexports.q = () => 1;\n", "q"),
    ("import-namespace", "import * as module from 'x';\nmodule.exports.q = () => 1;\n", "q"),
    ("function-exports", "function exports() {}\nexports.q = () => 1;\n", "q"),
    ("class-module", "class module {}\nmodule.exports.q = () => 1;\n", "q"),
    ("destructure-shorthand", "const {exports} = foo;\nexports.q = () => 1;\n", "q"),
    ("destructure-pair", "const {a: exports} = foo;\nexports.q = () => 1;\n", "q"),
    ("destructure-array", "const [exports] = foo;\nexports.q = () => 1;\n", "q"),
    ("var-block-hoist", "{ var exports = {}; }\nexports.q = () => 1;\n", "q"),
    ("var-for-in-hoist", "for (var exports of []) {}\nexports.q = () => 1;\n", "q"),
    ("var-for-hoist", "for (var exports = 0;;) { break; }\nexports.q = () => 1;\n", "q"),
    ("bare-assignment", "exports = {};\nexports.q = () => 1;\n", "q"),
    ("bare-assignment-module", "module = {};\nmodule.exports.q = () => 1;\n", "q"),
    ("shadow-after-use", "exports.q = () => 1;\nconst exports = {};\n", "q"),
    ("export-const", "export const exports = {};\nexports.q = () => 1;\n", "q"),
]


@pytest.mark.parametrize(
    "case_id,text,absent", _H2_SHADOW_CASES, ids=[c[0] for c in _H2_SHADOW_CASES]
)
def test_h2_shadowed_root_emits_no_cjs_symbol(case_id, text, absent):
    assert absent not in _quals(text, "javascript"), case_id


def test_h2_per_root_exports_bound_module_still_emits():
    symbols = _sym_set("const exports = {};\nmodule.exports.r = () => 2;\n", "javascript")
    assert ("r", "r", "function") in symbols


def test_h2_per_root_module_bound_exports_still_emits():
    symbols = _sym_set("const module = {exports:{}};\nexports.q = () => 1;\n", "javascript")
    assert ("q", "q", "function") in symbols


def test_h2_unbound_exports_login_emits_guard():
    """Guard: unbound CJS roots keep emitting exactly as today."""
    symbols = _sym_set("exports.login = () => 1;\n", "javascript")
    assert ("login", "login", "function") in symbols
    bare = _sym_set("module.exports = () => 1;\n", "javascript")
    assert ("exports", "module.exports", "function") in bare


def test_h2_nested_function_shadow_does_not_suppress_guard():
    """Guard: a shadow inside a nested function is not a program binding."""
    symbols = _sym_set("function f() { const exports = {}; }\nexports.q = () => 1;\n", "javascript")
    assert ("q", "q", "function") in symbols


def test_h2_destructuring_use_does_not_suppress_guard():
    """Guard: ``const {x} = exports`` binds only ``x``; it is a use of exports."""
    symbols = _sym_set("const {x} = exports;\nexports.q = () => 1;\n", "javascript")
    assert ("q", "q", "function") in symbols


def test_h2_block_scoped_let_does_not_suppress_guard():
    """Guard: block-scoped ``const``/``let`` are not program bindings (var only)."""
    symbols = _sym_set("{ const exports = {}; }\nexports.q = () => 1;\n", "javascript")
    assert ("q", "q", "function") in symbols
    symbols = _sym_set("for (const exports of []) {}\nexports.q = () => 1;\n", "javascript")
    assert ("q", "q", "function") in symbols


# ---------------------------------------------------------------------------
# B3 / H3: parameter-property class-ancestry gate
# ---------------------------------------------------------------------------


def test_h3_object_literal_param_property_emits_no_bare_field():
    symbols = _sym_list("const o = { constructor(private x) {} };\n", "typescript")
    assert not [s for s in symbols if s[2] == "field" and s[0] == "x"], symbols


def test_h3_bound_anonymous_class_param_property_qualified():
    symbols = _sym_set("const C = class { constructor(private y) {} };\n", "typescript")
    assert ("y", "C.y", "field") in symbols
    assert ("y", "y", "field") not in symbols


def test_h3_assignment_bound_anonymous_class_param_property_qualified():
    symbols = _sym_set("let C;\nC = class { constructor(private y) {} };\n", "typescript")
    assert ("y", "C.y", "field") in symbols


def test_h3_unbound_anonymous_class_param_property_suppressed():
    symbols = _sym_list("foo(class { constructor(private y) {} });\n", "typescript")
    assert not [s for s in symbols if s[2] == "field"], symbols


def test_h3_named_class_param_property_guard():
    """Guard: named-class parameter properties keep their qualification."""
    symbols = _sym_set("class C { constructor(private z) {} }\n", "typescript")
    assert ("z", "C.z", "field") in symbols


def test_h3_normal_class_members_unchanged_guard():
    """Guard: ordinary fields and methods are unaffected by the gate."""
    symbols = _sym_set("class C { a = 1; m() {} constructor(private z) {} }\n", "typescript")
    assert ("a", "C.a", "field") in symbols
    assert ("m", "C.m", "method") in symbols
    assert ("z", "C.z", "field") in symbols


# ---------------------------------------------------------------------------
# B4 / H4: Rust top-level and mod-level const/static/type emission
# ---------------------------------------------------------------------------


def test_h4_rust_top_level_const_static_type_emit():
    symbols = _sym_set(
        "const TOP: i32 = 1;\nstatic S1: i32 = 2;\nstatic mut S2: i32 = 3;\ntype Alias = i32;\n",
        "rust",
    )
    assert ("TOP", "TOP", "constant") in symbols
    assert ("S1", "S1", "constant") in symbols
    assert ("S2", "S2", "constant") in symbols
    assert ("Alias", "Alias", "type") in symbols


def test_h4_rust_static_mut_signature_records_mut():
    _require_pack()
    result = Parsed()
    assert tree_sitter_parse("static mut S2: i32 = 3;\n", "rust", result)
    matches = [s for s in result.symbols if s["qualified_name"] == "S2"]
    assert matches and "mut" in matches[0]["signature"], matches


def test_h4_rust_mod_level_items_qualified():
    symbols = _sym_set(
        "mod m {\npub const INNER: i32 = 1;\npub type IT = i32;\npub static IS: i32 = 2;\n}\n",
        "rust",
    )
    assert ("INNER", "m.INNER", "constant") in symbols
    assert ("IT", "m.IT", "type") in symbols
    assert ("IS", "m.IS", "constant") in symbols


def test_h4_rust_fn_local_items_absent_guard():
    """Guard: fn-body const/static stay unemitted."""
    symbols = _sym_list("fn f() {\nconst LOCAL: i32 = 1;\nstatic LS: i32 = 2;\n}\n", "rust")
    assert ("f", "f", "function", 1) in symbols
    assert not [s for s in symbols if s[0] in {"LOCAL", "LS"}], symbols


def test_h4_rust_associated_items_unchanged_guard():
    """Guard: trait/impl associated const/type emission is unchanged."""
    symbols = _sym_set(
        "trait T { const TC: i32; type TT; fn go(&self); }\n"
        "struct S;\n"
        "impl S { const IC: i32 = 1; fn m(&self) {} }\n",
        "rust",
    )
    assert ("TC", "T.TC", "constant") in symbols
    assert ("TT", "T.TT", "type") in symbols
    assert ("IC", "S.IC", "constant") in symbols


# ---------------------------------------------------------------------------
# B5 / H5: friend class forwards
# ---------------------------------------------------------------------------


def test_h5_friend_class_forward_emits():
    symbols = _sym_set("struct S { friend class F; };\n", "cpp")
    assert ("F", "F", "class") in symbols
    assert ("S", "S", "class") in symbols


def test_h5_friend_forward_dedups_to_definition():
    symbols = _sym_list("struct S { friend class F; };\nstruct F { int x; };\n", "cpp")
    forwards = [s for s in symbols if s[1] == "F"]
    assert forwards == [("F", "F", "class", 2)], symbols


def test_h5_template_friend_emits():
    symbols = _sym_set("struct S { template<typename T> friend class F; };\n", "cpp")
    assert ("F", "F", "class") in symbols


def test_h5_qualified_friend_emits_qualified():
    symbols = _sym_set("struct S { friend class N::F; };\n", "cpp")
    assert ("F", "N.F", "class") in symbols


def test_h5_specialised_friend_emits_base_name():
    symbols = _sym_set("struct S { friend class F<int>; };\n", "cpp")
    assert ("F", "F", "class") in symbols


def test_h5_friend_in_namespace_uses_enclosing_namespace():
    symbols = _sym_set("namespace N { struct S { friend class F; }; }\n", "cpp")
    assert ("F", "N.F", "class") in symbols


def test_h5_friend_function_unchanged_guard():
    """Guard: function friends keep emitting as plain functions."""
    symbols = _sym_set("struct S { friend void h(); };\n", "cpp")
    assert ("h", "h", "function") in symbols
    assert ("S", "S", "class") in symbols


# ---------------------------------------------------------------------------
# B6 / H6: string and literal-computed class fields
# ---------------------------------------------------------------------------


def test_h6_string_field_emits():
    symbols = _sym_set("class C { 'str-name' = 1; }\n", "typescript")
    assert ("'str-name'", "C.'str-name'", "field") in symbols


def test_h6_literal_computed_field_emits():
    symbols = _sym_set("class C { ['comp'] = 2; }\n", "typescript")
    assert ("['comp']", "C.['comp']", "field") in symbols


def test_h6_nonliteral_computed_field_absent_guard():
    """Guard: non-literal computed field names stay unemitted."""
    symbols = _sym_list("class C { [Symbol.iterator] = 1; }\n", "typescript")
    assert symbols == [("C", "C", "class", 1)], symbols


def test_h6_interface_index_signature_absent_guard():
    """Guard: interface index signatures stay unemitted; plain fields remain."""
    symbols = _sym_set("interface I { [k: string]: number; x: number; }\n", "typescript")
    assert ("I", "I", "interface") in symbols
    assert ("x", "I.x", "field") in symbols
    assert len(symbols) == 2, symbols


def test_h6_string_method_unchanged_guard():
    """Guard: string-named methods keep their existing emission."""
    symbols = _sym_set("class C { 'sm'() {} normal = 3; }\n", "typescript")
    assert ("'sm'", "C.'sm'", "method") in symbols
    assert ("normal", "C.normal", "field") in symbols


# ---------------------------------------------------------------------------
# B7 / H7: static-block function kind
# ---------------------------------------------------------------------------


def test_h7_static_block_function_kind():
    symbols = _sym_set("class C { static { function sf() {} } }\n", "javascript")
    assert ("sf", "C.sf", "function") in symbols
    assert ("sf", "C.sf", "method") not in symbols


def test_h7_static_block_block_nested_function_kind():
    symbols = _sym_set("class C { static { { function inner() {} } } }\n", "javascript")
    assert ("inner", "C.inner", "function") in symbols


def test_h7_static_block_async_function_kind():
    symbols = _sym_set("class C { static { async function af() {} } }\n", "javascript")
    assert ("af", "C.af", "function") in symbols


def test_h7_static_block_nested_function_stays_function():
    symbols = _sym_set(
        "class C { static { function outer() { function inner() {} } } }\n", "javascript"
    )
    assert ("outer", "C.outer", "function") in symbols
    assert ("inner", "C.outer.inner", "function") in symbols


def test_h7_static_arrow_and_methods_unchanged_guard():
    """Guard: static arrow bindings and normal methods keep their kinds."""
    symbols = _sym_set("class C { static { const sa = () => 1; } m() {} }\n", "javascript")
    assert ("sa", "C.sa", "function") in symbols
    assert ("m", "C.m", "method") in symbols


# ---------------------------------------------------------------------------
# B8 / H8: Ruby singleton_class owner
# ---------------------------------------------------------------------------


def test_h8_singleton_identifier_owner():
    symbols = _sym_set("class C\n  class << obj\n    def via_obj; end\n  end\nend\n", "ruby")
    assert ("via_obj", "obj.via_obj", "method") in symbols


def test_h8_singleton_self_inside_identifier_owner():
    symbols = _sym_set(
        "class C\n  class << obj\n    class << self\n      def nested; end\n    end\n  end\nend\n",
        "ruby",
    )
    assert ("nested", "obj.nested", "method") in symbols


def test_h8_singleton_constant_owner():
    symbols = _sym_set("class << C\n  def via_c; end\nend\n", "ruby")
    assert ("via_c", "C.via_c", "method") in symbols


def test_h8_singleton_scope_resolution_owner():
    symbols = _sym_set("class << M::C\n  def via_mc; end\nend\n", "ruby")
    assert ("via_mc", "M.C.via_mc", "method") in symbols
    nested = _sym_set("class C\n  class << C::D\n    def via_cd; end\n  end\nend\n", "ruby")
    assert ("via_cd", "C.D.via_cd", "method") in nested


def test_h8_singleton_parenthesised_and_ivar_owners():
    symbols = _sym_set("class C\n  class << (obj)\n    def via_paren; end\n  end\nend\n", "ruby")
    assert ("via_paren", "obj.via_paren", "method") in symbols
    symbols = _sym_set("class C\n  class << @ivar\n    def via_iv; end\n  end\nend\n", "ruby")
    assert ("via_iv", "@ivar.via_iv", "method") in symbols


def test_h8_singleton_self_in_class_guard():
    """Guard: ``class << self`` inside a class keeps the enclosing owner."""
    symbols = _sym_set("class C\n  class << self\n    def x; end\n  end\nend\n", "ruby")
    assert ("x", "C.x", "method") in symbols


def test_h8_singleton_call_value_keeps_enclosing_owner_guard():
    """Guard (named residual): ``class << obj.foo`` has no static owner."""
    symbols = _sym_set("class C\n  class << obj.foo\n    def via_call; end\n  end\nend\n", "ruby")
    assert ("via_call", "C.via_call", "method") in symbols


# ---------------------------------------------------------------------------
# B9 / H9: array-parameter adjustment in prototype dedup
# ---------------------------------------------------------------------------

_H9_DEDUP_CASES = [
    ("int-array", "void f(int x[3]);\nvoid f(int* x) {}\n"),
    ("int-array-unsized", "void f(int x[]);\nvoid f(int* x) {}\n"),
    ("const-element", "void f(const int x[3]);\nvoid f(const int* x) {}\n"),
    ("multi-dim", "void f(int x[3][4]);\nvoid f(int (*x)[4]) {}\n"),
    ("pointer-array", "void f(int* x[3]);\nvoid f(int** x) {}\n"),
    ("abstract", "void f(int[3]);\nvoid f(int*) {}\n"),
    ("abstract-multi-dim", "void f(int[3][4]);\nvoid f(int(*)[4]) {}\n"),
]


@pytest.mark.parametrize("case_id,text", _H9_DEDUP_CASES, ids=[c[0] for c in _H9_DEDUP_CASES])
def test_h9_array_prototype_dedups_to_definition(case_id, text):
    symbols = [s for s in _sym_list(text, "cpp") if s[1] == "f"]
    assert symbols == [("f", "f", "function", 2)], case_id


def test_h9_pointer_to_array_stays_distinct_guard():
    """Guard: ``int x[3]`` (adjusts to ``int*``) differs from ``int (*x)[4]``."""
    symbols = [
        s for s in _sym_list("void f(int x[3]);\nvoid f(int (*x)[4]) {}\n", "cpp") if s[1] == "f"
    ]
    assert len(symbols) == 2, symbols


def test_h9_differing_element_types_stay_distinct_guard():
    """Guard: adjustment preserves the element type."""
    symbols = [
        s for s in _sym_list("void f(int x[3]);\nvoid f(double* x) {}\n", "cpp") if s[1] == "f"
    ]
    assert len(symbols) == 2, symbols
    symbols = [
        s
        for s in _sym_list("void f(const int x[3]);\nvoid f(int* const x) {}\n", "cpp")
        if s[1] == "f"
    ]
    assert len(symbols) == 2, symbols


# ---------------------------------------------------------------------------
# B10 / H10: template specialisation dedup keys
# ---------------------------------------------------------------------------


def test_h10_three_specialisation_members_survive():
    symbols = _sym_list(
        "template<typename T> struct Box { T get(); };\n"
        "template<> struct Box<int> { int get(); };\n"
        "template<> struct Box<double> { double get(); };\n",
        "cpp",
    )
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [
        ("get", "Box.get", "method", 1),
        ("get", "Box.get", "method", 2),
        ("get", "Box.get", "method", 3),
    ], symbols


def test_h10_primary_out_of_line_definition_dedups_guard():
    """Guard: primary ``Box<T>::get`` still dedups against its prototype."""
    symbols = _sym_list(
        "template<typename T> struct Box { T get(); };\n"
        "template<typename T> T Box<T>::get() { return T(); }\n",
        "cpp",
    )
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [("get", "Box.get", "method", 2)], symbols


def test_h10_specialisation_definition_keeps_primary_prototype():
    symbols = _sym_list(
        "template<typename T> struct Box { T get(); };\n"
        "template<> struct Box<int> { int get(); };\n"
        "int Box<int>::get() { return 1; }\n",
        "cpp",
    )
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [
        ("get", "Box.get", "method", 1),
        ("get", "Box.get", "method", 3),
    ], symbols


def test_h10_differing_params_specialisation_survives_guard():
    """Guard: differing parameter lists already distinguish specialisations."""
    symbols = _sym_list(
        "template<typename T> struct Box { T get(int); };\n"
        "template<> struct Box<int> { int get(double); };\n",
        "cpp",
    )
    gets = [s for s in symbols if s[1] == "Box.get"]
    assert gets == [
        ("get", "Box.get", "method", 1),
        ("get", "Box.get", "method", 2),
    ], symbols


# ---------------------------------------------------------------------------
# B11 / H11: doubled-head rule (t02 section 6, 22 variants)
# ---------------------------------------------------------------------------

_H11_CASES = [
    ("S ::S::make() {}\n", "make", "S.make"),
    ("S* ::S::make() {}\n", "make", "S.make"),
    ("const S& ::S::make() {}\n", "make", "S.make"),
    ("N::S N::S::make() {}\n", "make", "N.S.make"),
    ("::N::S ::N::S::make() {}\n", "make", "N.S.make"),
    ("A::B::S ::A::B::S::make() {}\n", "make", "A.B.S.make"),
    ("S ::S::S::make() {}\n", "make", "S.S.make"),
    ("S::S ::S::S::make() {}\n", "make", "S.S.make"),
    ("B<T> ::B<T>::make() {}\n", "make", "B.make"),
    ("S ::S::make() const {}\n", "make", "S.make"),
    ("S ::S::operator+(const S&) {}\n", "operator+", "S.operator+"),
    ("S S::make() {}\n", "make", "S.make"),
    ("int S::S::make() {}\n", "make", "S.S.make"),
    ("S::S() {}\n", "S", "S.S"),
    ("S::S::S() {}\n", "S", "S.S.S"),
    ("N::S::S() {}\n", "S", "N.S.S"),
    ("S::~S() {}\n", "~S", "S.~S"),
    ("S::S::~S() {}\n", "~S", "S.S.~S"),
    ("S::S::operator int() {}\n", "operator int", "S.S.operator int"),
    ("S::operator int() {}\n", "operator int", "S.operator int"),
    ("auto ::S::make() -> S {}\n", "make", "S.make"),
    ("S ::make() {}\n", "make", "S.make"),
]


@pytest.mark.parametrize("text,name,qualified", _H11_CASES, ids=[c[0].strip() for c in _H11_CASES])
def test_h11_doubled_head_variants(text, name, qualified):
    symbols = _sym_set(text, "cpp")
    assert (name, qualified, "method") in symbols, symbols


def test_h11_inline_and_noexcept_variants():
    for text in ("inline S ::S::make() {}\n", "S ::S::make() noexcept {}\n"):
        symbols = _sym_set(text, "cpp")
        assert ("make", "S.make", "method") in symbols, (text, symbols)


# ---------------------------------------------------------------------------
# B12 / H12: Python module-scope __all__
# ---------------------------------------------------------------------------


def test_h12_module_all_assign_emits_constant():
    symbols = _py_syms("__all__ = ['f']\n")
    assert ("__all__", "__all__", "constant", 1) in symbols


def test_h12_module_all_tuple_and_annassign_emit():
    symbols = _py_syms("__all__ = ('f',)\n")
    assert ("__all__", "__all__", "constant", 1) in symbols
    symbols = _py_syms("__all__: list = ['f']\n")
    assert ("__all__", "__all__", "constant", 1) in symbols


def test_h12_other_dunders_absent_guard():
    """Guard: other dunders stay unemitted; plain constants are unchanged."""
    symbols = _py_syms("__version__ = '1'\nMAX = 1\n")
    assert ("MAX", "MAX", "constant", 2) in symbols
    assert not [s for s in symbols if s[0] == "__version__"], symbols


def test_h12_function_local_all_absent_guard():
    """Guard: __all__ is module scope only."""
    symbols = _py_syms("def f():\n    __all__ = []\n")
    assert not [s for s in symbols if s[0] == "__all__"], symbols


def test_h12_class_body_all_absent_guard():
    """Guard: class-body __all__ stays unemitted."""
    symbols = _py_syms("class C:\n    __all__ = []\n")
    assert not [s for s in symbols if s[0] == "__all__"], symbols


# ---------------------------------------------------------------------------
# B13 / D1-B + D1-A: two-pass classification, .h sniff, grouping
# ---------------------------------------------------------------------------

_D1_HEADER = "namespace N {\nvoid g();\nstruct S {\nvoid m();\n};\n}\n"
_D1_IMPL = "void N::g() {}\nvoid N::S::m() {}\n"


def test_d1_cross_file_decl_def_kinds_agree(db, sandbox):
    _require_pack()
    _, repository, _ = _scan_files(db, sandbox, {"a.h": _D1_HEADER, "a.cpp": _D1_IMPL})
    assert _stored_kinds(db, repository["id"], "a.h", "N.g") == ["function"]
    assert _stored_kinds(db, repository["id"], "a.cpp", "N.g") == ["function"]
    assert _stored_kinds(db, repository["id"], "a.h", "N.S.m") == ["method"]
    assert _stored_kinds(db, repository["id"], "a.cpp", "N.S.m") == ["method"]


def test_d1_header_sniff_languages(db, sandbox):
    _require_pack()
    files = {
        "ns.h": _D1_HEADER,
        "plain.h": "struct P { int x; };\nint pf(int x);\n",
        "tmpl.h": "int template;\nint tf(int template);\n",
        "defarg.h": "int df(int x = 3);\n",
    }
    _, repository, _ = _scan_files(db, sandbox, files)
    languages = {
        row["path"]: row["language"]
        for row in db.rows(
            "SELECT path, language FROM files WHERE repository_id = ?", (repository["id"],)
        )
    }
    assert languages["ns.h"] == "cpp", languages
    assert languages["plain.h"] == "c", languages
    assert languages["tmpl.h"] == "c", languages
    assert languages["defarg.h"] == "cpp", languages
    stored = _stored(db, repository["id"])
    assert not [row for row in stored if row["path"] == "ns.h" and row["qualified_name"] == "N"], (
        stored
    )
    assert _stored_kinds(db, repository["id"], "tmpl.h", "tf") == ["function"]


def test_d1_scope_hash_reparses_cpp_on_header_change(db, sandbox):
    _require_pack()
    header_v1 = "namespace N {\nvoid g();\n}\n"
    impl = "void N::g() {}\nvoid N2::h() {}\n"
    root, repository, _ = _scan_files(db, sandbox, {"a.h": header_v1, "a.cpp": impl})
    assert _stored_kinds(db, repository["id"], "a.cpp", "N2.h") == ["method"]
    # Edit only the header: the .cpp classification must follow via the
    # scope hash in its cache key, without touching the .cpp file.
    (root / "a.h").write_text(
        "namespace N {\nvoid g();\n}\nnamespace N2 {\nvoid h();\n}\n", encoding="utf-8"
    )
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    assert _stored_kinds(db, repository["id"], "a.cpp", "N2.h") == ["function"]
    version = db.rows(
        "SELECT parser_version FROM files WHERE path = 'a.cpp' AND repository_id = ?",
        (repository["id"],),
    )[0]["parser_version"]
    assert ";scopes-" in version, version
    # An unchanged rescan keeps the kinds and reparses nothing.
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["changed"] == 0, result
    assert _stored_kinds(db, repository["id"], "a.cpp", "N2.h") == ["function"]
    assert _stored_kinds(db, repository["id"], "a.cpp", "N.g") == ["function"]


def test_d1_grouped_symbols_one_entry_two_locations(db, sandbox):
    _require_pack()
    _, repository, _ = _scan_files(db, sandbox, {"a.h": _D1_HEADER, "a.cpp": _D1_IMPL})
    grouped = Retrieval(db).symbols("N.S.m", repository["id"], grouped=True)
    matches = [entry for entry in grouped if entry["qualified_name"] == "N.S.m"]
    assert len(matches) == 1, grouped
    entry = matches[0]
    assert {loc["path"] for loc in entry["locations"]} == {"a.h", "a.cpp"}, entry
    assert set(entry["kinds"]) == {"method"}, entry
    for loc in entry["locations"]:
        assert loc["kind"] == "method", loc
        assert "start_line" in loc, loc


def test_d1_flat_symbols_default_two_rows_guard(db, sandbox):
    """Guard: the flat default keeps returning one row per location."""
    _require_pack()
    _, repository, _ = _scan_files(db, sandbox, {"a.h": _D1_HEADER, "a.cpp": _D1_IMPL})
    flat = Retrieval(db).symbols("N.S.m", repository["id"])
    matches = [row for row in flat if row["qualified_name"] == "N.S.m"]
    assert len(matches) == 2, flat
    assert {row["path"] for row in matches} == {"a.h", "a.cpp"}


def test_d1_mcp_search_symbols_returns_grouped_shape(db, sandbox):
    _require_pack()
    from jxpi.mcp_server import tool_definitions
    from jxpi.service import Service

    _, repository, _ = _scan_files(db, sandbox, {"a.h": _D1_HEADER, "a.cpp": _D1_IMPL})
    model, fn, _, _ = tool_definitions(Service(db.settings))["search_symbols"]
    output = fn(model(query="N.S.m", repository=repository["id"]))
    matches = [entry for entry in output if entry["qualified_name"] == "N.S.m"]
    assert len(matches) == 1, output
    assert {loc["path"] for loc in matches[0]["locations"]} == {"a.h", "a.cpp"}, matches


def test_d1_collect_scopes_and_repo_scopes_union():
    _require_pack()
    from jxpi.parsers import collect_scopes

    namespaces, classes = collect_scopes(_D1_HEADER, "cpp")
    assert "N" in namespaces, namespaces
    assert "N.S" in classes, classes
    assert collect_scopes("x = 1\n", "python") == (set(), set())
    result = parse(Path("a.cpp"), _D1_IMPL, "cpp", repo_scopes=(namespaces, classes))
    kinds = {s["qualified_name"]: s["kind"] for s in result.symbols}
    assert kinds.get("N.g") == "function", result.symbols
    assert kinds.get("N.S.m") == "method", result.symbols


def test_d1_sniff_header_pure_decision():
    from jxpi.registry import sniff_header

    assert sniff_header(_D1_HEADER, False, False) == "cpp"
    assert sniff_header("struct P { int x; };\nint pf(int x);\n", False, False) == "c"
    assert sniff_header("int template;\nint tf(int template);\n", True, False) == "c"
    assert sniff_header("int df(int x = 3);\n", False, True) == "cpp"


def test_d1_header_error_flags():
    _require_pack()
    from jxpi.parsers import header_error_flags

    cpp_error, c_error = header_error_flags("int template;\n")
    assert cpp_error is True and c_error is False
    cpp_error, c_error = header_error_flags(_D1_HEADER)
    assert cpp_error is False and c_error is False


def test_d1_sniff_header_marker_set():
    """t02 section 8 corpus rows the t06 decision test does not cover."""
    from jxpi.registry import sniff_header

    # Strong markers route C++ even when both grammars parse clean
    # (the C grammar accepts these but emits bogus symbols).
    assert sniff_header("class C {\npublic:\nint m();\n};\n", False, False) == "cpp"
    assert sniff_header("enum class E { A, B };\n", False, False) == "cpp"
    assert sniff_header("using Int = int;\nInt f();\n", False, False) == "cpp"
    assert sniff_header('extern "C" {\nvoid f();\n}\n', False, False) == "cpp"
    assert sniff_header("struct S { int m(); };\nint S::m();\n", False, False) == "cpp"
    assert sniff_header("template<typename T> T id(T t);\n", False, False) == "cpp"
    assert sniff_header("struct B { virtual int m(); };\n", False, False) == "cpp"
    assert sniff_header("struct S { friend class F; };\n", False, False) == "cpp"
    assert sniff_header("constexpr int f(int x);\n", False, False) == "cpp"
    assert sniff_header("int f() noexcept;\n", False, False) == "cpp"
    assert sniff_header("static_assert(1);\nint f();\n", False, False) == "cpp"
    # Marker-less C++ reaches rule 3 through the C grammar's error.
    assert sniff_header("int rf(int& x);\n", False, True) == "cpp"
    # Ties stay C: overloads only, bool, attributes, __cplusplus alone.
    assert sniff_header("int of(int x);\nint of(double x);\n", False, False) == "c"
    assert sniff_header("bool bf(int* p);\n[[nodiscard]] int nf();\n", False, False) == "c"
    assert sniff_header("#ifdef __cplusplus\nint f();\n#endif\n", False, False) == "c"
    # A dual C/C++ header routes C++ through its extern "C" marker;
    # the symbols are identical either way (t02 tie row).
    dual = (
        '#ifdef __cplusplus\nextern "C" {\n#endif\nvoid df(void);\n#ifdef __cplusplus\n}\n#endif\n'
    )
    assert sniff_header(dual, False, False) == "cpp"


def test_d1_sniff_header_strips_comments_and_strings():
    """Markers inside comments/literals must not misroute a C header."""
    from jxpi.registry import sniff_header

    assert sniff_header("/* namespace N { class C; } */\nint f(int x);\n", False, False) == "c"
    assert sniff_header("// template virtual friend\nint f(int x);\n", False, False) == "c"
    assert sniff_header('const char *s = "namespace class ::";\nint f();\n', False, False) == "c"
    assert sniff_header('const char *s = "a \\" namespace";\nint f();\n', False, False) == "c"
    assert sniff_header('const char *s = R"(namespace class)";\nint f();\n', False, False) == "c"
    assert sniff_header("int names/*x*/pace;\nint f();\n", False, False) == "c"
    # Comment markers plus the template-identifier error rule: still C.
    assert sniff_header("/* class */\nint template;\n", True, False) == "c"
    # A quote inside a char literal or a comment opener inside a
    # string must not swallow a real marker that follows.
    assert sniff_header("char q = '\"';\nnamespace N { void g(); }\n", False, False) == "cpp"
    assert sniff_header('const char *s = "/*";\nnamespace N { void g(); }\n', False, False) == "cpp"


def test_d1_sniff_header_unknown_flags_degrade_to_markers():
    """Pack absent (None flags): markers decide, plain C is the default."""
    from jxpi.registry import sniff_header

    assert sniff_header(_D1_HEADER, None, None) == "cpp"
    assert sniff_header("struct P { int x; };\nint pf(int x);\n", None, None) == "c"
    # No marker and no definite error flags: the C default stands
    # even for marker-less C++ shapes.
    assert sniff_header("int df(int x = 3);\n", None, None) == "c"
    # Rules 1 and 3 need definite booleans on both sides.
    assert sniff_header("namespace N { void g(); }\n", True, None) == "cpp"
    assert sniff_header("int df(int x = 3);\n", None, True) == "c"


def test_d1_sniff_header_adversarial_scale():
    """1 MB of comment markers stays C; the 256 KB scan cap is honoured."""
    from jxpi.registry import sniff_header

    comment_dense = "/* namespace class template virtual friend */\n" * 24000
    assert len(comment_dense) > 1_000_000
    assert sniff_header(comment_dense + "int f();\n", False, False) == "c"
    beyond_cap = "int x;\n" * 40000 + "namespace N { void g(); }\n"
    assert sniff_header(beyond_cap, False, False) == "c"
    within_cap = "int x;\n" * 1000 + "namespace N { void g(); }\n"
    assert sniff_header(within_cap, False, False) == "cpp"


def test_d1_header_sniff_corpus_languages(db, sandbox):
    _require_pack()
    files = {
        "class.h": "class C {\npublic:\nint m();\n};\n",
        "comment.h": "/* namespace N { class C; } */\n// template\nint cf(int x);\n",
        "overload.h": "int of(int x);\nint of(double x);\n",
        "ref.h": "int rf(int& x);\n",
        "boolattr.h": "bool bf(int* p);\n[[nodiscard]] int nf();\n",
        "dual.h": '#ifdef __cplusplus\nextern "C" {\n#endif\nvoid df(void);\n#ifdef __cplusplus\n}\n#endif\n',
    }
    _, repository, _ = _scan_files(db, sandbox, files)
    languages = {
        row["path"]: row["language"]
        for row in db.rows(
            "SELECT path, language FROM files WHERE repository_id = ?", (repository["id"],)
        )
    }
    assert languages["class.h"] == "cpp", languages
    assert languages["comment.h"] == "c", languages
    assert languages["overload.h"] == "c", languages
    assert languages["ref.h"] == "cpp", languages
    assert languages["boolattr.h"] == "c", languages
    assert languages["dual.h"] == "cpp", languages
    # The class header yields class/method symbols, not the bogus
    # C-grammar reading (``C`` as a function).
    assert _stored_kinds(db, repository["id"], "class.h", "C") == ["class"]
    assert _stored_kinds(db, repository["id"], "class.h", "C.m") == ["method"]
    assert _stored_kinds(db, repository["id"], "comment.h", "cf") == ["function"]


# ---------------------------------------------------------------------------
# B14 / V1: scale harness calibration (500 files)
# ---------------------------------------------------------------------------


def test_v1_scale_calibration_500_files_guard(db, sandbox):
    """Guard on base: 0 errors, spot symbols and fixture presence at scale.

    The decl/def *kind agreement* assertion is split into its own test below
    because it fails on base by design (D1).
    """
    _require_pack()
    import scale_harness

    root = sandbox / "scale"
    manifest = scale_harness.generate(root, 500, seed=20261221)
    repository = Registry(db).register(root)
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result

    stored = _stored(db, repository["id"])
    stored_pairs = {(row["path"], row["qualified_name"], row["kind"]) for row in stored}
    sampled = manifest["spot"][::37] + manifest["spot"][:5]
    for path, qualified, kind in sampled:
        assert (path, qualified, kind) in stored_pairs, (path, qualified, kind)

    depths = [len(Path(path).parts) for path, _, _ in manifest["spot"]]
    assert max(depths) >= 13, max(depths)
    assert manifest["large_files"], manifest
    for relative in manifest["large_files"]:
        assert (root / relative).stat().st_size > 100_000, relative
    assert (root / manifest["keyword_dense"]).stat().st_size > 60_000

    same_line = [
        row
        for row in stored
        if row["path"] == manifest["fixtures"]["same_line_overload"]
        and row["qualified_name"] == "S.f"
    ]
    # Schema v3 (run-009): same-line overloads both store now.
    assert len(same_line) == 2, same_line
    separate = [
        row
        for row in stored
        if row["path"] == manifest["fixtures"]["separate_line_overload"]
        and row["qualified_name"] == "T.f"
    ]
    assert len(separate) == 2, separate
    for path in (manifest["fixtures"]["header"], manifest["fixtures"]["impl"]):
        assert _stored_kinds(db, repository["id"], path, "N.S.m"), path


def test_v1_scale_calibration_decl_def_kind_agreement(db, sandbox):
    _require_pack()
    import scale_harness

    root = sandbox / "scale-kinds"
    manifest = scale_harness.generate(root, 60, seed=20261221, include_keyword_dense=False)
    repository = Registry(db).register(root)
    result = Indexer(db).scan(repository["id"], embeddings=False)
    assert result["errors"] == 0, result
    header, impl = manifest["fixtures"]["header"], manifest["fixtures"]["impl"]
    assert _stored_kinds(db, repository["id"], header, "N.g") == ["function"]
    assert _stored_kinds(db, repository["id"], impl, "N.g") == ["function"]
    assert _stored_kinds(db, repository["id"], header, "N.S.m") == ["method"]
    assert _stored_kinds(db, repository["id"], impl, "N.S.m") == ["method"]


# --- t12 return loop 2: worker sizing + materialized read batches -----------
# Design basis (10k corpus, 1.5-shared-CPU VM): stores concurrent with
# readers stretched the _store median 0.84 -> ~4.0 ms and a second reader
# stretched the _read median 3.1 -> 6.6 ms, so scan now caps parse threads
# by the CPU budget and materializes each read batch before storing it.
# These tests pin the sizing logic (incl. missing/unlimited quota
# fallbacks), final-state equivalence across worker counts, interrupted-
# scan resume identity under the new scheduling, and the batch bounds.


def _loop2_state(db, repository_id):
    """Comparable index snapshot: files, symbols, directories, docs."""
    files = {
        row["path"]: (
            row["content_hash"],
            row["language"],
            row["parser_version"],
            row["parse_status"],
        )
        for row in db.rows(
            "SELECT path,content_hash,language,parser_version,parse_status "
            "FROM files WHERE repository_id=?",
            (repository_id,),
        )
    }
    symbols = {}
    for row in db.rows(
        "SELECT f.path,s.qualified_name,s.kind,s.start_line FROM symbols s "
        "JOIN files f ON f.id=s.file_id WHERE f.repository_id=?",
        (repository_id,),
    ):
        symbols.setdefault(row["path"], set()).add(
            (row["qualified_name"], row["kind"], row["start_line"])
        )
    directories = {
        row["path"]
        for row in db.rows("SELECT path FROM directories WHERE repository_id=?", (repository_id,))
    }
    documents = {
        (row["path"], row["kind"], row["title"])
        for row in db.rows(
            "SELECT f.path,d.kind,d.title FROM knowledge_documents d "
            "JOIN files f ON f.id=d.file_id WHERE d.repository_id=?",
            (repository_id,),
        )
    }
    chunks = db.rows(
        "SELECT count(*) n FROM knowledge_chunks c JOIN knowledge_documents d "
        "ON d.id=c.document_id WHERE d.repository_id=?",
        (repository_id,),
    )[0]["n"]
    return files, symbols, directories, documents, chunks


def test_loop2_parse_cpu_max_variants():
    import math

    import jxpi.indexer as indexer_module

    parse = indexer_module._parse_cpu_max
    assert parse("150000 100000") == 1.5
    assert parse("400000 100000") == 4.0
    assert parse("max 100000") == math.inf
    assert parse("max 100000\n") == math.inf
    assert parse("") is None
    assert parse("150000") is None
    assert parse("abc def") is None
    assert parse("0 100000") is None
    assert parse("150000 0") is None
    assert parse("-5 100000") is None


def test_loop2_parse_cfs_quota_variants():
    import math

    import jxpi.indexer as indexer_module

    parse = indexer_module._parse_cfs_quota
    assert parse(150000, 100000) == 1.5
    assert parse(-1, 100000) == math.inf
    assert parse(0, 100000) is None
    assert parse(150000, 0) is None
    assert parse(150000, -1) is None


@pytest.mark.parametrize(
    "configured,quota,affinity,platform,expected",
    [
        (2, 1.5, 4, "linux", 1),  # this VM class: quota caps below configured
        (2, 4.0, 4, "linux", 2),
        (8, 4.0, 8, "linux", 4),  # floor(quota) binds
        (8, 0.5, 8, "linux", 1),  # sub-CPU quota still yields one worker
        (1, 16.0, 16, "linux", 1),  # configured is an upper bound
        (2, float("inf"), 4, "linux", 2),  # unlimited: affinity cap, configured binds
        (8, float("inf"), 4, "linux", 4),  # unlimited: affinity binds
        (2, None, 4, "linux", 1),  # undetectable on Linux: conservative single worker
        (8, None, 4, "linux", 1),
        (2, None, 8, "win32", 2),  # no cgroup off Linux: affinity is the budget
        (8, None, 8, "darwin", 8),
    ],
)
def test_loop2_effective_workers_matrix(configured, quota, affinity, platform, expected):
    import jxpi.indexer as indexer_module

    assert indexer_module._effective_workers(configured, quota, affinity, platform) == expected


def test_loop2_cgroup_quota_detection(sandbox):
    import math

    import jxpi.indexer as indexer_module

    root = sandbox / "cgroup"
    root.mkdir()
    proc = sandbox / "proc-cgroup"

    # Missing /proc file: undetectable.
    assert indexer_module._cgroup_cpu_quota(root, proc) is None

    # v2 path present but no cpu.max anywhere (this VM): undetectable.
    proc.write_text("0::/\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) is None

    # Unlimited at root.
    (root / "cpu.max").write_text("max 100000\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) == math.inf

    # Finite at root.
    (root / "cpu.max").write_text("150000 100000\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) == 1.5

    # Leaf quota tighter than ancestor: the minimum binds.
    leaf = root / "slice" / "cell"
    leaf.mkdir(parents=True)
    (root / "slice" / "cpu.max").write_text("400000 100000\n", encoding="utf-8")
    (leaf / "cpu.max").write_text("200000 100000\n", encoding="utf-8")
    proc.write_text("0::/slice/cell\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) == 1.5  # root 1.5 is the min

    (root / "cpu.max").write_text("max 100000\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) == 2.0  # leaf binds

    # v1 fallback: cpu controller line with cfs files.
    v1 = root / "cpu" / "docker"
    v1.mkdir(parents=True)
    (v1 / "cpu.cfs_quota_us").write_text("300000\n", encoding="utf-8")
    (v1 / "cpu.cfs_period_us").write_text("100000\n", encoding="utf-8")
    proc.write_text("5:cpu,cpuacct:/docker\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) == 3.0

    (v1 / "cpu.cfs_quota_us").write_text("-1\n", encoding="utf-8")
    assert indexer_module._cgroup_cpu_quota(root, proc) == math.inf


def test_loop2_scan_workers_capped_by_cpu_budget(sandbox, monkeypatch):
    import jxpi.indexer as indexer_module
    from jxpi.config import Settings
    from jxpi.db import Database

    root = sandbox / "budget-repo"
    root.mkdir()
    (root / "a.py").write_text("def a():\n    return 1\n", encoding="utf-8")

    real_effective = indexer_module._effective_workers

    def scan_with(quota, affinity, configured, platform="linux"):
        monkeypatch.setattr(indexer_module, "_cgroup_cpu_quota", lambda: quota)
        monkeypatch.setattr(indexer_module, "_affinity_count", lambda: affinity)
        # Pin the platform the budget logic sees: undetectable quota
        # means "container quota invisible" only on Linux; off Linux
        # there is no cgroup and affinity is the budget. Without
        # pinning, this test asserted Linux semantics on every OS
        # and failed on macOS/Windows CI (run 4).
        monkeypatch.setattr(
            indexer_module,
            "_effective_workers",
            lambda cfg, q, aff, _platform: real_effective(cfg, q, aff, platform),
        )
        db = Database(
            Settings(
                storage_dir=sandbox / f"budget-{quota}-{affinity}-{configured}-{platform}",
                workers=configured,
            )
        )
        repo = Registry(db).register(root)
        result = Indexer(db).scan(repo["id"], embeddings=False)
        assert result["errors"] == 0, result
        details = db.rows("SELECT details FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
        return result["workers"], json.loads(details["details"])["workers"]

    assert scan_with(1.5, 4, 4) == (1, 1)
    # Undetectable quota: Linux falls back to 1 (invisible container
    # quota); macOS/Windows cap at affinity instead.
    assert scan_with(None, 4, 4, "linux") == (1, 1)
    assert scan_with(None, 4, 4, "darwin") == (4, 4)
    assert scan_with(None, 2, 4, "win32") == (2, 2)
    assert scan_with(float("inf"), 4, 4) == (4, 4)
    assert scan_with(4.0, 8, 2) == (2, 2)


def _loop2_fixture_files():
    files = {}
    for i in range(12):
        files[f"pkg/mod_{i}.py"] = f"def fn_{i}(value):\n    return value + {i}\n"
    for i in range(6):
        files[f"web/view_{i}.js"] = f"export function view{i}() {{ return {i}; }}\n"
    files["src/a.h"] = "namespace N {\nvoid g();\nstruct S {\nvoid m();\n};\n}\n"
    files["src/a.cpp"] = "void N::g() {}\nvoid N::S::m() {}\n"
    files["src/b.rs"] = "pub fn spot() -> i32 { 1 }\n"
    files["README.md"] = "# Fixture\nLoop-2 equivalence fixture.\n"
    return files


def test_loop2_final_state_equivalence_across_worker_counts(sandbox, monkeypatch):
    import jxpi.indexer as indexer_module
    from jxpi.config import Settings
    from jxpi.db import Database

    root = sandbox / "equiv-repo"
    for relative, text in _loop2_fixture_files().items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    # Force the configured count through, so both schedulings really run.
    monkeypatch.setattr(
        indexer_module, "_effective_workers", lambda configured, *a, **k: configured
    )
    states = {}
    for workers in (1, 3):
        db = Database(Settings(storage_dir=sandbox / f"equiv-{workers}", workers=workers))
        repo = Registry(db).register(root)
        result = Indexer(db).scan(repo["id"], embeddings=False)
        assert result["errors"] == 0, result
        assert result["workers"] == workers
        assert result["changed"] == len(_loop2_fixture_files())
        states[workers] = _loop2_state(db, repo["id"])
        assert db.integrity()["ok"]
    assert states[1] == states[3]


def test_loop2_interrupted_scan_resumes_identical_under_new_scheduling(db, sandbox, monkeypatch):
    # Loop-1 durability contract under loop-2 scheduling (3 parse
    # workers, materialized batches): a crash inside a commit unit
    # rolls back only that unit, the sweep never runs on partial
    # seen_job state, and the recovery scan converges to the
    # uninterrupted state.
    import jxpi.indexer as indexer_module
    from jxpi.config import Settings
    from jxpi.db import Database

    names = [f"{chr(ord('a') + i)}.py" for i in range(14)]  # a.py..n.py

    def build(root, version):
        root.mkdir(parents=True, exist_ok=True)
        for name in names:
            (root / name).write_text(
                f"def {name[0]}_v{version}():\n    return {version}\n", encoding="utf-8"
            )
        if version == 1:
            (root / "gone.py").write_text("def gone_v1():\n    return 1\n", encoding="utf-8")
        else:
            (root / "gone.py").unlink(missing_ok=True)
            (root / "new.py").write_text("def new_v2():\n    return 2\n", encoding="utf-8")

    monkeypatch.setattr(indexer_module, "_effective_workers", lambda configured, *a, **k: 3)
    monkeypatch.setattr(indexer_module, "_COMMIT_BATCH_FILES", 4)

    # Reference: uninterrupted v1 -> v2.
    ref_root = sandbox / "loop2-ref"
    build(ref_root, 1)
    ref_db = Database(Settings(storage_dir=sandbox / "loop2-ref-data", workers=3))
    ref_repo = Registry(ref_db).register(ref_root)
    Indexer(ref_db).scan(ref_repo["id"], embeddings=False)
    build(ref_root, 2)
    Indexer(ref_db).scan(ref_repo["id"], embeddings=False)
    reference = _loop2_state(ref_db, ref_repo["id"])

    # Interrupted: crash after storing k.py (units of 4: a-d, e-h
    # committed; i-l rolls back; m, n, new never stored).
    root = sandbox / "loop2-live"
    build(root, 1)
    repo = Registry(db).register(root)
    indexer = Indexer(db)
    indexer.scan(repo["id"], embeddings=False)
    first_job = db.rows("SELECT id FROM index_jobs ORDER BY id DESC LIMIT 1")[0]["id"]
    build(root, 2)

    original = indexer._store

    def crash(conn, repo_, job, path, *args, **kwargs):
        original(conn, repo_, job, path, *args, **kwargs)
        if path == "k.py":
            raise RuntimeError("forced loop-2 interruption")

    monkeypatch.setattr(indexer, "_store", crash)
    with pytest.raises(RuntimeError):
        indexer.scan(repo["id"], embeddings=False)
    monkeypatch.setattr(indexer, "_store", original)

    dead = db.rows("SELECT id,status,processed FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert dead["status"] == "failed"
    assert dead["processed"] == 8  # only the two committed units are durable
    seen = {
        row["path"]: row["seen_job"]
        for row in db.rows("SELECT path,seen_job FROM files WHERE repository_id=?", (repo["id"],))
    }
    assert seen["a.py"] == dead["id"] and seen["h.py"] == dead["id"]
    assert seen["i.py"] == first_job and seen["l.py"] == first_job
    assert "gone.py" in seen  # sweep never ran on partial state
    assert "new.py" not in seen
    assert db.integrity()["ok"]

    result = indexer.scan(repo["id"], embeddings=False)
    assert result["errors"] == 0, result
    job = db.rows("SELECT status FROM index_jobs ORDER BY id DESC LIMIT 1")[0]
    assert job["status"] == "complete"
    assert _loop2_state(db, repo["id"]) == reference


def test_loop2_read_batch_materializes_before_stores(sandbox, monkeypatch):
    # Scheduling proof: within a batch, every read completes before
    # the batch's first store runs (stores never contend with
    # readers), and in-flight parse results stay within one batch.
    import threading

    import jxpi.indexer as indexer_module
    from jxpi.config import Settings
    from jxpi.db import Database

    root = sandbox / "batch-repo"
    root.mkdir()
    for i in range(20):
        (root / f"f{i:02d}.py").write_text(f"def f{i}():\n    return {i}\n", encoding="utf-8")

    monkeypatch.setattr(indexer_module, "_effective_workers", lambda configured, *a, **k: 1)
    db = Database(Settings(storage_dir=sandbox / "batch-data", workers=1))
    repo = Registry(db).register(root)
    indexer = Indexer(db)

    lock = threading.Lock()
    events: list[tuple[str, str]] = []
    active = 0
    max_active = 0
    reads_done = 0
    stores_done = 0
    max_inflight = 0
    original_read, original_store = indexer._read, indexer._store

    def read(*args, **kwargs):
        nonlocal active, max_active, reads_done, max_inflight
        with lock:
            active += 1
            max_active = max(max_active, active)
        result = original_read(*args, **kwargs)
        with lock:
            active -= 1
            reads_done += 1
            max_inflight = max(max_inflight, reads_done - stores_done)
            events.append(("read", result[0]))
        return result

    def store(conn, repo_, job, path, *args, **kwargs):
        nonlocal stores_done
        with lock:
            events.append(("store", path))
        original_store(conn, repo_, job, path, *args, **kwargs)
        with lock:
            stores_done += 1

    monkeypatch.setattr(indexer, "_read", read)
    monkeypatch.setattr(indexer, "_store", store)
    result = indexer.scan(repo["id"], embeddings=False)
    assert result["errors"] == 0, result
    assert result["changed"] == 20

    batch_size = 8  # workers(1) * 8
    kinds = [kind for kind, _ in events]
    expected = (["read"] * 8 + ["store"] * 8) * 2 + ["read"] * 4 + ["store"] * 4
    assert kinds == expected, events
    assert max_active == 1
    assert max_inflight <= batch_size
