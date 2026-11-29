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
    re.compile(
        r"(?i)(?:[\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*)[\"']?\s*[:=]\s*[\"']([^\"'\r\n]{3,})[\"']"
    ),
    re.compile(
        r"(?im)^\s*[\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*\s*[:=]\s*([^\s\"'#$({\[\n][^\s#\r\n]{2,})\s*$"
    ),
    re.compile(
        r"(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|https?)://[^\s/:]+:([^\s/@]+)@"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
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
    return text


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
        raise SafetyError("Binary files are not indexed")
    return data, after
