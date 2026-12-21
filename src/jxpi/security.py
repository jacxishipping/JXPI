"""Fail-closed source access, exclusions, redaction and storage boundaries."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
from pathlib import Path


class SafetyError(ValueError):
    """An operation crossed a local privacy or filesystem boundary."""


EXCLUDED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "coverage",
        "vendor",
        ".next",
        ".nuxt",
        ".cache",
        ".pytest_cache",
        ".tox",
        "target",
        "bin",
        "obj",
        ".idea",
        ".codex",
        ".aws",
        ".agents",
        ".install-temp",
    }
)
SECRET_FILES = (
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    "*credentials*",
    "*password*",
    "*.keystore",
    "*.jks",
    "*.kdbx",
    "*.crt",
    "*.cer",
    ".netrc",
    ".npmrc",
    ".pypirc",
    "secrets.*",
    "*.db",
    "*.sqlite*",
    "*.npz",
    "*.log",
    "*.db-wal",
    "*.db-shm",
)
# Detection deliberately includes low-entropy assignments; never persist matched values.
SECRET_PATTERNS = (
    re.compile(
        r"-----BEGIN (?:[A-Z ]+)?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z ]+)?PRIVATE KEY-----|$)"
    ),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|sk-[A-Za-z0-9_-]{20,})\b"
    ),
    # No [\w.-]* run before the keyword alternation and a possessive
    # suffix run (run-007 SEC-2): unbounded runs on both sides of the
    # alternation backtrack superlinearly on long dotted strings
    # (0.19s at 1024 chars, 21s when keyword segments repeat). Both
    # changes preserve matches and redacted output exactly. A prefix
    # run only extends the match start backwards over key-name
    # characters, which redact() preserves verbatim, and any match's
    # keyword is itself a valid match start, so dropping the run
    # finds the same value group. The tokens after the suffix run
    # (quote, type colon, [:=]) can never match inside a [\w.-] run,
    # so suffix backtracking never succeeds and possessive is safe.
    re.compile(
        r"(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*+[\"']?(?:\s*:\s*[\w.\[\]| ]{1,60})?\s*[:=]\s*[\"']([^\"'\r\n]{3,})[\"']"
    ),
    re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|https?)://[^\s/:]+:([^\s/@]+)@"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
)
# Unquoted config/env/YAML assignments are matched conservatively so ordinary code
# (e.g. `token = args.token`, `device_token: str,`, `_SECRET_RE = re.compile(`) is preserved.
UNQUOTED_SECRET_PATTERN = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?([\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*)[ \t]*([:=])[ \t]*([^\s\"'#$({\[\n][^\s#\r\n]{2,})[ \t]*\r?$"
)
_NON_SECRET_KEY_SUFFIXES = (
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
_CODE_VALUE_TOKENS = frozenset(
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
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+$")
_PLAIN_LOWER_IDENT_RE = re.compile(r"^[a-z_][a-z_]*$")


def _replace_unquoted_secret(match: re.Match) -> str:
    key, sep, value = match.group(1), match.group(2), match.group(3)
    lower_key = key.lower()
    if lower_key.startswith(("self.", "this.", "cls.")):
        return match.group(0)
    last_segment = lower_key.rsplit(".", 1)[-1]
    if last_segment.endswith(_NON_SECRET_KEY_SUFFIXES):
        return match.group(0)
    if any(ch in value for ch in "()[]{}\"',;|<>"):
        return match.group(0)
    if value.lower() in _CODE_VALUE_TOKENS:
        return match.group(0)
    if _DOTTED_IDENT_RE.match(value):
        return match.group(0)
    if sep == "=" and not key.isupper() and _PLAIN_LOWER_IDENT_RE.match(value):
        return match.group(0)
    start, end = match.span(3)
    return (
        match.group()[: start - match.start()] + "[REDACTED]" + match.group()[end - match.start() :]
    )


def redact(text: str) -> str:
    for pattern in SECRET_PATTERNS:

        def replace(match: re.Match) -> str:
            if match.lastindex:
                start, end = match.span(1)
                return (
                    match.group()[: start - match.start()]
                    + "[REDACTED]"
                    + match.group()[end - match.start() :]
                )
            return "[REDACTED]" + "\n" * match.group().count("\n")

        text = pattern.sub(replace, text)
    return UNQUOTED_SECRET_PATTERN.sub(_replace_unquoted_secret, text)


def decode_source(data: bytes) -> str:
    """Decode UTF-8 (with optional BOM) or UTF-16 BOM text files safely."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")) and not data.startswith(b"\xff\xfe\x00\x00"):
        text = data.decode("utf-16")
        if "\x00" in text:
            raise SafetyError("Binary files are not indexed")
        return text
    return data.decode("utf-8-sig")


def has_secret(text: str) -> bool:
    return redact(text) != text


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_link(path: Path) -> bool:
    return path.is_symlink() or bool(getattr(path, "is_junction", lambda: False)())


def no_links(path: Path) -> Path:
    path = path.expanduser().absolute()
    for part in [path, *path.parents]:
        if is_link(part):
            raise SafetyError("Symbolic links and junctions are not allowed")
    return path.resolve()


def validate_storage(storage: Path, roots: list[Path] = ()) -> Path:
    storage = no_links(storage)
    if storage == Path(storage.anchor) or storage == Path.home().resolve():
        raise SafetyError("Storage must be a dedicated external directory")
    for parent in [storage, *storage.parents]:
        if (parent / ".git").exists():
            raise SafetyError("Intelligence storage cannot be inside a Git repository")
        if any(
            (parent / name).is_file()
            for name in (
                "pyproject.toml",
                "package.json",
                "Cargo.toml",
                "go.mod",
                "pom.xml",
                "composer.json",
            )
        ):
            raise SafetyError("Intelligence storage cannot be inside a software project")
    for root in roots:
        root = root.resolve()
        if storage.is_relative_to(root) or root.is_relative_to(storage):
            raise SafetyError("Repository and intelligence storage must be disjoint")
    return storage


def excluded(relative: Path, extra: list[str] = ()) -> bool:
    return any(p.lower() in EXCLUDED_DIRS for p in relative.parts) or any(
        fnmatch.fnmatch(relative.name.lower(), p.lower())
        or fnmatch.fnmatch(relative.as_posix().lower(), p.lower())
        for p in (
            *SECRET_FILES,
            "*.egg-info",
            "*.egg-info/*",
            "*.whl",
            "pytest-cache-files-*",
            *extra,
        )
    )


def source_path(root: Path, relative: str, extra: list[str] = ()) -> Path:
    rel = Path(relative)
    if rel.is_absolute() or ".." in rel.parts or ":" in relative or not rel.parts:
        raise SafetyError("Expected a repository-relative path without traversal")
    if excluded(rel, extra):
        raise SafetyError("Path is excluded by privacy policy")
    target = no_links(root / rel)
    if not target.is_relative_to(root.resolve()):
        raise SafetyError("Path escapes registered repository")
    return target


def read_source(
    root: Path, relative: str, limit: int, extra: list[str] = ()
) -> tuple[bytes, os.stat_result]:
    path = source_path(root, relative, extra)
    before = path.stat()
    if before.st_size > limit:
        raise SafetyError("File exceeds configured byte limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        opened = os.fstat(stream.fileno())
        data = stream.read(limit + 1)
        closed_stat = os.fstat(stream.fileno())
    after = path.stat()
    if (
        len(data) > limit
        or (before.st_mtime_ns, before.st_size, before.st_ino, before.st_dev)
        != (after.st_mtime_ns, after.st_size, after.st_ino, after.st_dev)
        or (opened.st_ino, opened.st_dev, opened.st_size, opened.st_mtime_ns)
        != (closed_stat.st_ino, closed_stat.st_dev, closed_stat.st_size, closed_stat.st_mtime_ns)
        or (opened.st_ino, opened.st_dev) != (after.st_ino, after.st_dev)
    ):
        raise SafetyError("File changed during bounded read; retry reconciliation")
    source_path(root, relative, extra)
    if b"\0" in data:
        if data.startswith((b"\xff\xfe", b"\xfe\xff")) and not data.startswith(b"\xff\xfe\x00\x00"):
            try:
                if "\x00" not in data.decode("utf-16"):
                    return data, after
            except UnicodeError:
                pass
        raise SafetyError("Binary files are not indexed")
    return data, after
