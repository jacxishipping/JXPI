"""Typed, offline-by-default TOML configuration."""

from __future__ import annotations

import json
import os
import tomllib
from pathlib import Path, PureWindowsPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from .security import no_links, validate_storage


def _local_app_data_base(value: str | None, home: PureWindowsPath) -> PureWindowsPath:
    # Mirror the XDG branch: a relative LOCALAPPDATA is ignored rather
    # than yielding a CWD-dependent home. Windows always sets it
    # absolute; anything else is a broken environment.
    if value and PureWindowsPath(value).is_absolute():
        return PureWindowsPath(value)
    return home / "AppData/Local"


def default_home() -> Path:
    if os.environ.get("JXPI_HOME"):
        return Path(os.environ["JXPI_HOME"]).expanduser().absolute()
    if os.name == "nt":
        base = _local_app_data_base(os.environ.get("LOCALAPPDATA"), PureWindowsPath(Path.home()))
        return Path(base) / "JXPI"
    # XDG Base Directory spec: relative XDG_DATA_HOME values are ignored.
    # An empty or relative value therefore falls back to ~/.local/share
    # instead of yielding a CWD-dependent relative home.
    xdg_data_home = os.environ.get("XDG_DATA_HOME")
    base = (
        Path(xdg_data_home)
        if xdg_data_home and Path(xdg_data_home).is_absolute()
        else Path.home() / ".local/share"
    )
    return base / "jxpi"


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    storage_dir: Path = Field(default_factory=default_home)
    workers: int = Field(default=2, ge=1, le=16)
    max_file_size: int = Field(default=1_048_576, ge=1024, le=16_777_216)
    exclusions: list[str] = Field(default_factory=list)
    embedding_backend: Literal["lsa", "sentence-transformers", "disabled"] = "lsa"
    embedding_model: str = "local-lsa-v1"
    embedding_device: str = "cpu"
    embedding_dimensions: int = Field(default=64, ge=2, le=768)
    embedding_batch_size: int = Field(default=32, ge=1, le=256)
    semantic_max_documents: int = Field(default=4096, ge=32, le=16384)
    semantic_max_vocabulary: int = Field(default=4096, ge=64, le=16384)
    result_limit: int = Field(default=10, ge=1, le=100)
    context_char_limit: int = Field(default=16000, ge=1000, le=100000)
    indexing_strategy: Literal["incremental"] = "incremental"
    debounce_seconds: float = Field(default=1.5, ge=0.1, le=60)
    reconciliation_seconds: float = Field(default=300, ge=1, le=86400)
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    telemetry: Literal[False] = False
    network_access: Literal[False] = False
    mcp_transport: Literal["stdio"] = "stdio"
    registered_repository_paths: list[str] = Field(default_factory=list)

    @property
    def database(self) -> Path:
        return self.storage_dir / "database/knowledge.db"

    @classmethod
    def load(cls, home: Path | None = None) -> "Settings":
        directory = validate_storage(home or default_home())
        config = no_links(directory / "config/settings.toml")
        values = tomllib.loads(config.read_text("utf-8")) if config.exists() else {}
        values["storage_dir"] = directory
        return cls.model_validate(values)

    def initialize(self) -> None:
        self.storage_dir = validate_storage(self.storage_dir)
        if os.name != "nt":
            # The storage root itself must match the doctor claim (0700);
            # mkdir(parents=True) below would otherwise create it with the
            # process umask, and a pre-existing root keeps its looser mode.
            root = no_links(self.storage_dir)
            root.mkdir(parents=True, exist_ok=True, mode=0o700)
            root.chmod(0o700)
        for name in (
            "config",
            "database",
            "indexes/repositories",
            "indexes/symbols",
            "indexes/relationships",
            "models/embeddings",
            "cache",
            "logs",
            "backups",
            "exports",
            "runtime",
        ):
            directory = no_links(self.storage_dir / name)
            # On Windows inherit the per-user parent ACL; mode 0700 on recent
            # CPython is incompatible with some restricted execution tokens.
            directory.mkdir(parents=True, exist_ok=True, mode=0o755 if os.name == "nt" else 0o700)
            if os.name != "nt":
                # Tighten intermediate parents (e.g. indexes/, models/)
                # created implicitly by parents=True, stopping at the
                # storage root; no_links fails closed on symlinked parts
                # before chmod can follow them.
                parent = directory.parent
                while parent != self.storage_dir and self.storage_dir in parent.parents:
                    no_links(parent).chmod(0o700)
                    parent = parent.parent
                directory.chmod(0o700)
        config = no_links(self.storage_dir / "config/settings.toml")
        if not config.exists():
            data = self.model_dump(mode="json")
            text = "# JXPI: no network access, no telemetry; registry is authoritative in SQLite.\n"
            text += (
                "\n".join(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in data.items())
                + "\n"
            )
            with config.open("x", encoding="utf-8") as stream:
                stream.write(text)
        for filename, content in {
            "privacy.toml": "# Secret file exclusions are mandatory; settings.exclusions adds patterns.\nsource_uploads = false\ntelemetry = false\n",
            "repositories.toml": "# Registry is transactional in database/knowledge.db; export with jxpi repositories.\n",
        }.items():
            path = self.storage_dir / "config" / filename
            if not path.exists():
                path.write_text(content, "utf-8")
