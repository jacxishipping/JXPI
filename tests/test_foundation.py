import json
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


def test_schema_upgrade_preserves_registry_and_rejects_future_versions(db, project):
    with db.connect() as conn:
        conn.execute("DROP INDEX files_seen_job")
        conn.execute("ALTER TABLE files DROP COLUMN seen_job")
        conn.execute("DELETE FROM schema_migrations WHERE version=2")
        conn.execute("PRAGMA user_version=1")
    upgraded = Database(db.settings)
    assert "seen_job" in {row["name"] for row in upgraded.rows("PRAGMA table_info(files)")}
    assert upgraded.rows("PRAGMA user_version")[0]["user_version"] == 2
    assert Registry(upgraded).get(project["id"])["root"] == project["root"]
    assert upgraded.integrity()["ok"]
    with upgraded.connect() as conn:
        conn.execute("PRAGMA user_version=99")
    with pytest.raises(RuntimeError):
        Database(db.settings)
