"""Repository discovery, metadata and fixed-command Git inspection."""

from __future__ import annotations

import json
import os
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
