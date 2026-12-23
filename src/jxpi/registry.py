"""Repository discovery, metadata and fixed-command Git inspection."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from .db import Database
from .security import EXCLUDED_DIRS, SafetyError, no_links, read_source, validate_storage

LANGUAGES = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".hpp": "cpp",
    ".cs": "csharp",
    ".go": "go",
    ".rs": "rust",
    ".php": "php",
    ".rb": "ruby",
    ".swift": "swift",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".dart": "dart",
    ".html": "html",
    ".css": "css",
    ".scss": "css",
    ".sql": "sql",
    ".sh": "bash",
    ".bash": "bash",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".json": "json",
    ".toml": "toml",
    ".md": "markdown",
    ".mdx": "markdown",
    ".rst": "text",
    ".txt": "text",
    ".vue": "vue",
    ".svelte": "svelte",
    ".xml": "xml",
    ".csproj": "xml",
    ".fsproj": "xml",
    ".gradle": "groovy",
    ".ini": "ini",
    ".cfg": "ini",
}
MARKERS = {
    "pyproject.toml",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    "build.gradle",
    "composer.json",
    "Gemfile",
    "pubspec.yaml",
    "CMakeLists.txt",
    "Makefile",
    "setup.py",
    "requirements.txt",
    "Package.swift",
}


def language(path: Path) -> str:
    if path.name.lower().startswith("dockerfile"):
        return "dockerfile"
    if path.name in {"Makefile", "CMakeLists.txt"}:
        return "build"
    return LANGUAGES.get(path.suffix.lower(), "unknown")


# Run-008 D1-B (t04 B13, t02 section 8): ``.h`` files route to ``c``
# by suffix, but a C++ header parsed as C yields bogus symbols (the C
# grammar reads ``namespace N { ... }`` as a function definition), so
# the indexer sniffs header content. The decision is pure: it takes
# the two grammars' error flags (``parsers.header_error_flags``;
# ``None`` when the tree-sitter pack is absent) and applies the
# ordered rule from t02 section 8 -- a definite C++-only error wins
# first (protecting C headers that use ``template`` as an identifier),
# then strong C++ markers, then a definite C-only error (marker-less
# C++ such as default arguments and references), else plain C.
# Markers are word-boundary regexes over comment/string-stripped
# text so markers inside comments or literals cannot misroute a C
# header; ``bool`` and ``[[...]]`` attributes are deliberately not
# markers (both parse identically under either grammar).
_HEADER_MARKER_SCAN_CAP = 256 * 1024

_HEADER_MARKER_PATTERNS = (
    re.compile(r"\bnamespace\b"),
    re.compile(r"\bclass\b"),
    re.compile(r"\btemplate\b"),
    re.compile(r"\b(?:public|private|protected)\s*:"),
    re.compile(r"::"),
    re.compile(r"\bvirtual\b"),
    re.compile(r"\bfriend\b"),
    re.compile(r"\bconstexpr\b"),
    re.compile(r"\bnullptr\b"),
    re.compile(r'\bextern\s*"C(?:\+\+)?"'),
    re.compile(r"\bnoexcept\b"),
    re.compile(r"\boverride\b"),
    re.compile(r"\benum\s+class\b"),
    re.compile(r"\busing\s+[A-Za-z_]\w*\s*="),
    re.compile(r"\bstatic_assert\b"),
    re.compile(r"\bconcept\b"),
    re.compile(r"\brequires\b"),
    re.compile(r"\bco_await\b"),
    re.compile(r"\bco_yield\b"),
)


def _raw_string_end(text: str, start: int) -> int | None:
    """End index of a C++ raw string at ``start`` (``R``), or None."""
    n = len(text)
    i = start + 2
    while i < n and i <= start + 18:
        ch = text[i]
        if ch == "(":
            terminator = ")" + text[start + 2 : i] + '"'
            close = text.find(terminator, i + 1)
            return n if close < 0 else close + len(terminator)
        if ch in ' \t\r\n()\\"':
            return None
        i += 1
    return None


def _string_literal(text: str, start: int) -> tuple[str, int]:
    """Blank one string literal, keeping the ``"C"`` linkage payload.

    ``extern "C"`` is itself a marker, so a literal whose content is
    exactly ``C`` or ``C++`` survives as ``"C"``; every other string
    becomes ``""`` so marker words inside literals cannot match.
    """
    i = start + 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            content = text[start + 1 : i]
            return ('"C"' if content in {"C", "C++"} else '""'), i + 1
        if ch == "\n":
            break
        i += 1
    return '""', min(i, n)


def _char_literal_end(text: str, start: int) -> int | None:
    """End index of the char literal at ``start`` (``'``), or None.

    The search is bounded and stops at a newline, so an apostrophe
    that is not a literal (digit separators are excluded by the
    caller) is left in the text instead of blanking a long run.
    """
    i = start + 1
    limit = min(len(text), start + 34)
    while i < limit:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            return i + 1
        if ch == "\n":
            return None
        i += 1
    return None


def _strip_comments_and_literals(text: str) -> str:
    """Replace comments and string/char literals with blanks.

    A single linear state-machine pass (no regex backtracking):
    ``//`` and ``/* ... */`` comments become one space (newlines
    inside block comments are kept), string literals become ``""``
    (``"C"``/``"C++"`` linkage payloads are preserved), raw strings
    become ``""``, and char literals become ``''``. Everything else
    is copied verbatim, so word boundaries around a stripped span
    behave as they do for the compiler, which also treats a comment
    as whitespace.
    """
    out: list[str] = []
    i = 0
    n = len(text)
    run = 0
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            out.append(text[run:i])
            out.append(" ")
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            run = i
            continue
        if ch == "/" and nxt == "*":
            out.append(text[run:i])
            out.append(" ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            run = i
            continue
        if ch == "R" and nxt == '"':
            end = _raw_string_end(text, i)
            if end is not None:
                out.append(text[run:i])
                out.append('""')
                i = end
                run = i
                continue
        if ch == '"':
            out.append(text[run:i])
            literal, i = _string_literal(text, i)
            out.append(literal)
            run = i
            continue
        if ch == "'" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            end = _char_literal_end(text, i)
            if end is not None:
                out.append(text[run:i])
                out.append("''")
                i = end
                run = i
                continue
        i += 1
    out.append(text[run:])
    return "".join(out)


def sniff_header(text: str, cpp_error: bool | None, c_error: bool | None) -> str:
    """Decide whether a ``.h`` file is C or C++ (run-008 D1-B).

    Pure decision over the two grammars' error flags and the strong
    marker set, in t02 section 8 order:

    1. C++ parse errors and C parse is clean -> ``"c"`` (protects C
       headers using ``template`` as an identifier).
    2. Any strong marker in the comment/string-stripped text (first
       256 KB) -> ``"cpp"``.
    3. C parse errors and C++ parse is clean -> ``"cpp"`` (marker-
       less C++: default arguments, references, trailing returns).
    4. Otherwise -> ``"c"`` (ties are symbol-identical either way).

    A ``None`` flag means "unknown" (tree-sitter pack absent):
    rules 1 and 3 require definite booleans, so markers decide and
    the plain-C default stands when no marker matches.
    """
    if cpp_error is True and c_error is False:
        return "c"
    stripped = _strip_comments_and_literals(text[:_HEADER_MARKER_SCAN_CAP])
    if any(pattern.search(stripped) for pattern in _HEADER_MARKER_PATTERNS):
        return "cpp"
    if c_error is True and cpp_error is False:
        return "cpp"
    return "c"


def git(root: Path, *args: str) -> str | None:
    """Private fixed-command adapter, never exposed as a command execution tool."""
    try:
        run = subprocess.run(
            ["git", "--no-optional-locks", "-C", str(root), *args],
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=8,
            check=False,
            env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
        )
        return run.stdout.decode("utf-8", errors="replace").strip() if run.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def git_state(root: Path) -> dict:
    return {
        "branch": git(root, "symbolic-ref", "--short", "HEAD"),
        "revision": git(root, "rev-parse", "HEAD"),
        "is_git": git(root, "rev-parse", "--show-toplevel") is not None,
    }


def project_metadata(root: Path) -> dict:
    names = {p.name for p in root.iterdir() if p.is_file()}
    frameworks: dict[str, str] = {}
    package_managers: list[str] = []
    entry_points = [
        p
        for p in (
            "main.py",
            "app.py",
            "manage.py",
            "src/main.py",
            "src/main.ts",
            "src/main.js",
            "src/index.ts",
            "src/index.js",
            "src/main.rs",
            "main.go",
            "Program.cs",
        )
        if (root / p).is_file()
    ]
    checks = {
        "package.json": {
            "react": "React",
            "next": "Next.js",
            "@angular/core": "Angular",
            "vue": "Vue",
            "svelte": "Svelte",
            "express": "Express",
            "@nestjs/core": "NestJS",
            "electron": "Electron",
        },
        "pyproject.toml": {"fastapi": "FastAPI", "django": "Django", "flask": "Flask"},
        "requirements.txt": {"fastapi": "FastAPI", "django": "Django", "flask": "Flask"},
        "composer.json": {"laravel/framework": "Laravel"},
        "pom.xml": {"spring-boot": "Spring Boot"},
        "build.gradle": {"springframework.boot": "Spring Boot"},
    }
    for file, patterns in checks.items():
        if file not in names:
            continue
        try:
            data, _ = read_source(root, file, 1_048_576)
            content = data.decode("utf-8").lower()
            for needle, framework in patterns.items():
                if needle in content:
                    frameworks[framework] = file
        except (ValueError, OSError, UnicodeError):
            pass
    for marker, manager in (
        ("pyproject.toml", "pip"),
        ("uv.lock", "uv"),
        ("package.json", "npm"),
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("Cargo.toml", "cargo"),
        ("go.mod", "go"),
        ("pom.xml", "maven"),
        ("build.gradle", "gradle"),
        ("composer.json", "composer"),
        ("Gemfile", "bundler"),
        ("pubspec.yaml", "pub"),
    ):
        if marker in names:
            package_managers.append(manager)
    if any(n.endswith((".csproj", ".sln")) for n in names):
        frameworks[".NET"] = "project file"
        package_managers.append("nuget")
    return {
        "frameworks": frameworks,
        "package_managers": package_managers,
        "entry_points": entry_points,
        "build_systems": sorted(
            names & {"Makefile", "CMakeLists.txt", "build.gradle", "pom.xml", "Dockerfile"}
        ),
        "limitations": ["Manifest framework detection is an inference, not runtime verification"],
    }


class Registry:
    def __init__(self, db: Database):
        self.db = db
        validate_storage(db.settings.storage_dir, [Path(r["root"]) for r in self.list()])

    def list(self) -> list[dict]:
        return self.db.rows("SELECT * FROM repositories ORDER BY name,id")

    def get(self, repository: str | int) -> dict:
        rows = self.list()
        selected = [
            r for r in rows if str(r["id"]) == str(repository) or r["root"] == str(repository)
        ]
        if not selected:
            selected = [r for r in rows if r["name"] == str(repository)]
        if not selected:
            try:
                selected = [r for r in rows if Path(r["root"]) == Path(str(repository)).resolve()]
            except (ValueError, OSError):
                pass
        if len(selected) != 1:
            raise ValueError("Repository not found or name is ambiguous; use its ID or root path")
        return selected[0]

    def register(self, path: Path) -> dict:
        root = no_links(path)
        if not root.is_dir():
            raise ValueError("Repository must be an existing directory")
        if any(p.lower() in EXCLUDED_DIRS for p in root.parts):
            raise SafetyError("Dependency, private and generated directories cannot be registered")
        validate_storage(self.db.settings.storage_dir, [root])
        metadata = project_metadata(root)
        state = git_state(root)
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO repositories(name,root,metadata,branch,revision) VALUES(?,?,?,?,?) ON CONFLICT(root) DO NOTHING",
                (root.name, str(root), json.dumps(metadata), state["branch"], state["revision"]),
            )
        return self.get(str(root))

    def discover(self, directory: Path, register: bool = False, max_depth: int = 8) -> list[dict]:
        directory = no_links(directory)
        if not directory.is_dir():
            raise ValueError("Discovery requires a directory")
        results = []
        for current, dirs, files in os.walk(directory, followlinks=False):
            current = Path(current)
            depth = len(current.relative_to(directory).parts)
            dirs[:] = (
                sorted(
                    d
                    for d in dirs
                    if d.lower() not in EXCLUDED_DIRS
                    and not (current / d).is_symlink()
                    and not getattr(current / d, "is_junction", lambda: False)()
                )
                if depth < max_depth
                else []
            )
            if (
                (current / ".git").exists()
                or MARKERS.intersection(files)
                or any(f.endswith((".csproj", ".sln")) for f in files)
            ):
                results.append(
                    self.register(current)
                    if register
                    else {
                        "root": str(current),
                        "name": current.name,
                        "is_git": (current / ".git").exists(),
                    }
                )
        return results

    def unregister(self, repository: str | int) -> None:
        repo = self.get(repository)
        with self.db.connect() as conn:
            conn.execute("DELETE FROM repositories WHERE id=?", (repo["id"],))
