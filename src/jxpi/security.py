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
    # Quoted-assignment pattern (run-008 B1b): retained in the tuple
    # for API compatibility and as the frozen equivalence reference,
    # but redact() no longer applies it as a regex. Even with the
    # possessive suffix run (run-007 SEC-2), the regex rescans the
    # suffix run per keyword attempt and is quadratic on long keyword
    # runs (1.79s at 64 KB). redact() uses the sep-driven manual
    # matcher _redact_quoted_secrets instead, which reproduces this
    # pattern's value-group replacements in linear time. Do not apply
    # this entry directly to untrusted-length text.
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
# Retained for API compatibility and as the frozen equivalence reference;
# redact() uses the line-based manual matcher _redact_unquoted (run-008
# B1) instead, because this pattern backtracks superlinearly on long
# keyword runs. Do not apply it directly to untrusted-length text.
UNQUOTED_SECRET_PATTERN = re.compile(
    r"(?im)^[ \t]*(?:export[ \t]+)?([\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[\w.-]*)[ \t]*([:=])[ \t]*([^\s\"'#$({\[\n][^\s#\r\n]{2,})[ \t]*\r?$"
)
# Shared pieces for the linear manual matchers. The keyword search is a
# bounded alternation (no unbounded quantifiers), so searching a single
# key run is linear; run regexes below each match one maximal run.
_KEYWORD_RE = re.compile(r"password|passwd|secret|token|api[_-]?key|access[_-]?key", re.IGNORECASE)
_KEY_RUN_RE = re.compile(r"[\w.-]+")
_EXPORT_RE = re.compile(r"export[ \t]+", re.IGNORECASE)
_UNQUOTED_VALUE_TAIL_RE = re.compile(r"[^\s#\r\n]*")
_WS_RUN_RE = re.compile(r"\s*")
_QUOTED_VALUE_RUN_RE = re.compile(r"[^\"'\r\n]*")
_SEP_RE = re.compile(r"[:=]")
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


def _unquoted_value_is_secret(key: str, sep: str, value: str) -> bool:
    """Guard decision for unquoted assignments; every guard is unchanged
    from the regex-based implementation (run-008 B1)."""
    lower_key = key.lower()
    if lower_key.startswith(("self.", "this.", "cls.")):
        return False
    last_segment = lower_key.rsplit(".", 1)[-1]
    if last_segment.endswith(_NON_SECRET_KEY_SUFFIXES):
        return False
    if any(ch in value for ch in "()[]{}\"',;|<>"):
        return False
    if value.lower() in _CODE_VALUE_TOKENS:
        return False
    if _DOTTED_IDENT_RE.match(value):
        return False
    if sep == "=" and not key.isupper() and _PLAIN_LOWER_IDENT_RE.match(value):
        return False
    return True


def _try_unquoted_at(line: str, start: int) -> str | None:
    """Replicate the anchored UNQUOTED pattern at ``start`` in one line.

    Returns the rewritten line when the pattern matches (redacted or
    guard-preserved), or None when it does not match. Only single-run
    scans are used: the key is the maximal [\\w.-] run (the regex key
    group is always that whole run, since [ \\t]*[:=] cannot match a
    run character), and the value tail is the maximal [^\\s#\\r\\n] run
    (backtracking it shorter can never satisfy [ \\t]*\\r?$).
    """
    n = len(line)
    key_match = _KEY_RUN_RE.match(line, start)
    if key_match is None:
        return None
    key = key_match.group()
    if _KEYWORD_RE.search(key) is None:
        return None
    pos = key_match.end()
    while pos < n and line[pos] in " \t":
        pos += 1
    if pos >= n or line[pos] not in ":=":
        return None
    sep = line[pos]
    pos += 1
    while pos < n and line[pos] in " \t":
        pos += 1
    if pos >= n:
        return None
    first = line[pos]
    if first.isspace() or first in "\"'#$({[":
        return None
    value_end = _UNQUOTED_VALUE_TAIL_RE.match(line, pos + 1).end()
    if value_end - pos < 3:
        return None
    tail = value_end
    while tail < n and line[tail] in " \t":
        tail += 1
    if tail < n and line[tail] == "\r":
        tail += 1
    if tail != n:
        return None
    value = line[pos:value_end]
    if not _unquoted_value_is_secret(key, sep, value):
        return line
    return line[:pos] + "[REDACTED]" + line[value_end:]


def _redact_unquoted_line(line: str) -> str:
    n = len(line)
    pos = 0
    while pos < n and line[pos] in " \t":
        pos += 1
    export_match = _EXPORT_RE.match(line, pos)
    starts = [export_match.end(), pos] if export_match else [pos]
    for start in starts:
        result = _try_unquoted_at(line, start)
        if result is not None:
            return result
    return line


def _redact_unquoted(text: str) -> str:
    if ":" not in text and "=" not in text:
        return text
    return "\n".join(_redact_unquoted_line(line) for line in text.split("\n"))


def _is_key_char(ch: str) -> bool:
    # [\w.-]: Python's \w is exactly alnum + underscore (verified over
    # all codepoints), so this predicate is equivalent.
    return ch.isalnum() or ch in "_.-"


def _is_type_char(ch: str) -> bool:
    # [\w.\[\]| ]: \w plus dot, brackets, pipe, and literal space.
    return ch.isalnum() or ch in "_.[]| "


def _skip_ws_backward(text: str, pos: int, bound: int) -> int:
    # \s is exactly str.isspace (verified over all codepoints).
    while pos > bound and text[pos - 1].isspace():
        pos -= 1
    return pos


def _key_run_contains_keyword(text: str, end: int, bound: int) -> bool:
    start = end
    while start > bound and _is_key_char(text[start - 1]):
        start -= 1
    if start == end:
        return False
    return _KEYWORD_RE.search(text, start, end) is not None


def _quoted_forward_value(text: str, sep: int) -> tuple[int, int, int] | None:
    """Forward parse from a separator: \\s*, quote, value, closing quote.

    The opening quote sits at the first non-\\s character (\\s*
    backtracking cannot expose a quote), and the value is the maximal
    [^\\"'\r\n] run (a shorter value would expose a non-quote where the
    closing quote must be), so the parse is deterministic.
    """
    n = len(text)
    pos = _WS_RUN_RE.match(text, sep + 1).end()
    if pos >= n or text[pos] not in "\"'":
        return None
    value_start = pos + 1
    value_end = _QUOTED_VALUE_RUN_RE.match(text, value_start).end()
    if value_end - value_start < 3:
        return None
    if value_end >= n or text[value_end] not in "\"'":
        return None
    return value_start, value_end, value_end + 1


def _quoted_no_type_ok(text: str, sep: int, bound: int) -> bool:
    pos = _skip_ws_backward(text, sep, bound)
    if pos > bound and text[pos - 1] in "\"'":
        pos -= 1
    return _key_run_contains_keyword(text, pos, bound)


def _quoted_with_type_ok(text: str, sep: int, bound: int) -> bool:
    # Backward mirror of (?:\s*:\s*[\w.\[\]| ]{1,60})? before the sep.
    # The region between the type colon and the sep must partition as
    # \s* TYPE{1,60} \s*. Spaces belong to both \s and TYPE, so the
    # regex can backtrack \s* to let TYPE be spaces alone (e.g.
    # "secrets: :'= ['..." matches with TYPE=" "). The scan therefore
    # walks the maximal \s-or-TYPE region before the sep and checks
    # the partition directly: every non-\s character must lie in the
    # TYPE segment (so no tab/newline may sit between two non-\s
    # characters), the segment spanning the first..last non-\s
    # characters is at most 60 long, and an all-\s region needs at
    # least one space for TYPE to consume.
    last_nonws = -1
    first_nonws = -1
    has_space = False
    pending_ws = False
    scan = sep
    while scan > bound:
        ch = text[scan - 1]
        if ch.isspace():
            if ch == " ":
                has_space = True
            elif last_nonws >= 0:
                pending_ws = True
        elif _is_type_char(ch):
            if pending_ws:
                return False
            if last_nonws < 0:
                last_nonws = scan - 1
            first_nonws = scan - 1
            if last_nonws - first_nonws + 1 > 60:
                return False
        else:
            break
        scan -= 1
    if scan <= bound or text[scan - 1] != ":":
        return False
    if last_nonws < 0 and not has_space:
        return False
    pos = _skip_ws_backward(text, scan - 1, bound)
    if pos > bound and text[pos - 1] in "\"'":
        pos -= 1
    return _key_run_contains_keyword(text, pos, bound)


def _redact_quoted_secrets(text: str) -> str:
    """Sep-driven replacement for SECRET_PATTERNS[3] (run-008 B1b).

    Separators are visited left to right; each candidate must pass the
    deterministic forward value parse and a backward key parse (with
    type annotation first, then without). Backward scans never cross
    the resume bound (the end of the previous match), preserving
    re.sub leftmost/non-overlapping semantics. Key and type runs
    between separators are disjoint, so total work is linear.
    """
    if ('"' not in text and "'" not in text) or (":" not in text and "=" not in text):
        return text
    replacements: list[tuple[int, int]] = []
    resume = 0
    for sep_match in _SEP_RE.finditer(text):
        sep = sep_match.start()
        if sep < resume:
            continue
        forward = _quoted_forward_value(text, sep)
        if forward is None:
            continue
        value_start, value_end, match_end = forward
        if _quoted_with_type_ok(text, sep, resume) or _quoted_no_type_ok(text, sep, resume):
            replacements.append((value_start, value_end))
            resume = match_end
    if not replacements:
        return text
    parts: list[str] = []
    last = 0
    for value_start, value_end in replacements:
        parts.append(text[last:value_start])
        parts.append("[REDACTED]")
        last = value_end
    parts.append(text[last:])
    return "".join(parts)


def redact(text: str) -> str:
    for index, pattern in enumerate(SECRET_PATTERNS):
        if index == 3:
            text = _redact_quoted_secrets(text)
            continue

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
    return _redact_unquoted(text)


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


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _has_reparse_point(stat_result) -> bool:
    """True when a Windows stat result carries the reparse-point attribute."""
    return bool(getattr(stat_result, "st_file_attributes", 0) & _FILE_ATTRIBUTE_REPARSE_POINT)


# Reparse tags that are links: IO_REPARSE_TAG_SYMLINK and
# IO_REPARSE_TAG_MOUNT_POINT (junctions). Other reparse points (e.g.
# OneDrive Files On-Demand placeholders) are regular files and must not
# be skipped or rejected as links.
_LINK_REPARSE_TAGS = frozenset({0xA000000C, 0xA0000003})


def _is_link_reparse(stat_result) -> bool:
    """True when a Windows stat result is a symlink/junction reparse point.

    When the reparse tag is available it decides; without it, fall back
    to the reparse-point attribute alone (conservative rejection).
    """
    if not _has_reparse_point(stat_result):
        return False
    tag = getattr(stat_result, "st_reparse_tag", None)
    if tag is None:
        return True
    return tag in _LINK_REPARSE_TAGS


def is_link(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if is_junction is not None:
        return bool(is_junction())
    # Python 3.11 has no Path.is_junction (added 3.12); on Windows fall
    # back to the reparse tag so junctions are still rejected on the
    # declared floor instead of silently allowed, without treating
    # non-link reparse points (OneDrive placeholders) as links.
    if os.name == "nt":
        try:
            return _is_link_reparse(path.lstat())
        except OSError:
            return False
    return False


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
