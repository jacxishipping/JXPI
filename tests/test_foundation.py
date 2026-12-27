import json
import os
import stat
from pathlib import Path

import pytest

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.registry import Registry, language
from jxpi.security import SafetyError, excluded, has_secret, redact, source_path, validate_storage


def test_database_configuration_and_integrity(db):
    assert db.integrity()["ok"]
    settings = Settings.load(db.settings.storage_dir)
    assert settings.telemetry is False
    assert settings.network_access is False
    assert settings.database.is_file()
    assert len(db.rows("SELECT name FROM sqlite_master WHERE type='table'")) > 35


@pytest.mark.skipif(os.name == "nt", reason="POSIX directory modes")
def test_initialize_tightens_storage_directories(tmp_path):
    storage = tmp_path / "home"
    (storage / "indexes").mkdir(parents=True)
    storage.chmod(0o777)
    (storage / "indexes").chmod(0o777)
    tmp_path.chmod(0o755)
    parent_mode = stat.S_IMODE(tmp_path.stat().st_mode)
    old_umask = os.umask(0o002)
    try:
        Settings(storage_dir=storage).initialize()
    finally:
        os.umask(old_umask)
    directories = [storage, *[path for path in storage.rglob("*") if path.is_dir()]]
    assert {path.relative_to(storage).as_posix() for path in directories[1:]} == {
        "backups",
        "cache",
        "config",
        "database",
        "exports",
        "indexes",
        "indexes/relationships",
        "indexes/repositories",
        "indexes/symbols",
        "logs",
        "models",
        "models/embeddings",
        "runtime",
    }
    for directory in directories:
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700, directory
    assert stat.S_IMODE(tmp_path.stat().st_mode) == parent_mode


def test_registry_multiple_discovery_and_unregistration(db, sandbox, project):
    registry = Registry(db)
    root = sandbox / "other"
    root.mkdir()
    (root / "package.json").write_text('{"dependencies":{"react":"18"}}')
    nested = root / "nested"
    nested.mkdir()
    (nested / "go.mod").write_text("module nested")
    dependency = root / "node_modules/bad"
    dependency.mkdir(parents=True)
    (dependency / "package.json").write_text("{}")
    found = registry.discover(sandbox, register=True)
    assert len(found) == 3
    assert len(registry.list()) == 3
    assert "React" in json.loads(registry.get("other")["metadata"])["frameworks"]
    registry.unregister("other")
    assert len(registry.list()) == 2
    assert root.exists()


def test_unsafe_storage_and_source_rejected(db, project):
    root = Path(project["root"])
    with pytest.raises(SafetyError):
        validate_storage(root / "intelligence", [root])
    for path in ("../outside", ".env", ".git/config", "C:/secret.txt", "node_modules/a.js"):
        with pytest.raises(SafetyError):
            source_path(root, path)
    with pytest.raises(SafetyError):
        Registry(db).register(db.settings.storage_dir / "cache")


def test_mandatory_exclusions_redaction_and_classification():
    for path in (
        ".env",
        ".env.local",
        "keys/private.pem",
        "credentials.json",
        "id_rsa",
        "vendor/a.py",
    ):
        assert excluded(Path(path))
    sample = 'api_key = "a-very-private-value"\nurl="postgresql://admin:private-value@localhost/db"'
    safe = redact(sample)
    assert "private-value" not in safe
    assert "REDACTED" in safe
    assert has_secret(sample)
    assert not has_secret(safe)
    assert "yaml-private-value" not in redact("token: yaml-private-value\n")
    assert "shell-private-value" not in redact("PASSWORD=shell-private-value\n")
    assert language(Path("a.kt")) == "kotlin"


def test_redaction_keyword_pattern_bounds_and_equivalence():
    # SEC-2: the quoted-secret pattern no longer backtracks over long
    # dotted runs, but detection is unchanged: keywords embedded in
    # long key names (either side) and after dotted prefixes still
    # redact, and ordinary dotted names pass through untouched.
    import time

    assert "longprefix-value" not in redact("x" * 500 + 'token = "longprefix-value"')
    assert "longsuffix-value" not in redact("token" + "y" * 500 + ' = "longsuffix-value"')
    assert "dotted-value" not in redact('config.token = "dotted-value"')
    assert "twice-value" not in redact('token.token = "twice-value"')
    assert "typed-value" not in redact('my_token: str = "typed-value"')
    assert "many-value" not in redact(".".join(["token"] * 50) + ' = "many-value"')
    dotted = ".".join(f"m{i}" for i in range(200))
    assert redact(dotted) == dotted
    started = time.monotonic()
    redact(".".join(["token"] * 170))
    redact(".".join(f"m{i}" for i in range(400))[:1024])
    elapsed = time.monotonic() - started
    assert elapsed < 2, f"redact on dotted names took {elapsed:.2f}s"


def test_schema_upgrade_preserves_registry_and_rejects_future_versions(db, project):
    with db.connect() as conn:
        conn.execute("DROP INDEX files_seen_job")
        conn.execute("ALTER TABLE files DROP COLUMN seen_job")
        conn.execute("DELETE FROM schema_migrations WHERE version=2")
        conn.execute("PRAGMA user_version=1")
    upgraded = Database(db.settings)
    assert "seen_job" in {row["name"] for row in upgraded.rows("PRAGMA table_info(files)")}
    assert upgraded.rows("PRAGMA user_version")[0]["user_version"] == 3  # v1 chains to v3 (run-009)
    assert Registry(upgraded).get(project["id"])["root"] == project["root"]
    assert upgraded.integrity()["ok"]
    with upgraded.connect() as conn:
        conn.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError):
        Database(db.settings)


@pytest.mark.skipif(os.name == "nt", reason="POSIX XDG branch")
def test_default_home_ignores_empty_and_relative_xdg(monkeypatch):
    from jxpi.config import default_home

    monkeypatch.delenv("JXPI_HOME", raising=False)
    fallback = Path.home() / ".local/share" / "jxpi"
    monkeypatch.setenv("XDG_DATA_HOME", "")
    assert default_home() == fallback
    monkeypatch.setenv("XDG_DATA_HOME", "relative/data")
    assert default_home() == fallback
    assert default_home().is_absolute()
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    assert default_home() == fallback
    monkeypatch.setenv("XDG_DATA_HOME", "/tmp/jxpi-xdg-test")
    assert default_home() == Path("/tmp/jxpi-xdg-test/jxpi")


# --- run-006 F10: relative JXPI_HOME override --------------------------------


@pytest.mark.skipif(os.name == "nt", reason="POSIX home semantics")
def test_default_home_relative_jxpi_home_absolutized(monkeypatch, tmp_path):
    from jxpi.config import default_home

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("JXPI_HOME", "relative/home")
    home = default_home()
    assert home.is_absolute()
    assert home == Path.cwd() / "relative/home"


@pytest.mark.skipif(os.name == "nt", reason="POSIX home semantics")
def test_default_home_tilde_jxpi_home_expanded(monkeypatch):
    from jxpi.config import default_home

    monkeypatch.setenv("JXPI_HOME", "~/jxpi-test")
    home = default_home()
    assert home == Path.home() / "jxpi-test"
    assert "~" not in str(home)


def test_default_home_absolute_jxpi_home_unchanged(monkeypatch, tmp_path):
    from jxpi.config import default_home

    absolute = tmp_path / "jxpi-abs-test"
    monkeypatch.setenv("JXPI_HOME", str(absolute))
    assert default_home() == absolute


def test_default_home_repo_internal_still_rejected(monkeypatch, project):
    """Guard: absolutizing JXPI_HOME must not weaken validate_storage."""
    from jxpi.config import default_home

    root = Path(project["root"])
    monkeypatch.setenv("JXPI_HOME", str(root / "jxpi-home"))
    with pytest.raises(SafetyError):
        validate_storage(default_home())
