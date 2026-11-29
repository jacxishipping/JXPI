import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from jxpi.indexer import Indexer
from jxpi.integration import REQUIRED, install, verify
from jxpi.security import SafetyError
from jxpi.service import Service


def cli(db, *args):
    return subprocess.run(
        [sys.executable, "-m", "jxpi", "--home", str(db.settings.storage_dir), *args],
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_cli_init_scan_search_and_errors(db, project):
    assert json.loads(cli(db, "init").stdout)["ok"]
    result = cli(db, "scan", str(project["id"]))
    assert result.returncode == 0, result.stderr
    assert json.loads(cli(db, "search", "authentication").stdout)
    assert json.loads(cli(db, "semantic", "account permission").stdout)
    result = cli(db, "register", str(db.settings.storage_dir))
    assert result.returncode == 2 and "SafetyError" in result.stderr


def test_skill_install_collision_backup_and_helpers(db, sandbox, project):
    user = sandbox / "user"
    user.mkdir()
    codex = user / ".codex"
    codex.mkdir()
    (codex / "config.toml").write_text('model = "existing-model"\n')
    (codex / "AGENTS.md").write_text("Existing user instructions.\n")
    with pytest.raises(SafetyError):
        install(db.settings, user)
    result = install(db.settings, user, allow_config_update=True)
    assert result["ok"]
    assert result["config_backup"]
    assert result["instructions_backup"]
    assert result["global_policy_installed"]
    assert "Existing user instructions." in (codex / "AGENTS.md").read_text()
    assert "existing-model" in (codex / "config.toml").read_text()
    assert verify(db.settings, user)["ok"]
    assert install(db.settings, user)["ok"]  # Idempotent and no overwrite.
    skill = Path(result["skill_path"])
    assert all((skill / path).is_file() for path in REQUIRED)
    env = {
        **os.environ,
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "JXPI_HOME": str(db.settings.storage_dir),
    }
    health = subprocess.run(
        [sys.executable, str(skill / "scripts/health-check.py")],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert health.returncode == 0, health.stderr
    Indexer(db).scan(project["id"])
    context = subprocess.run(
        [sys.executable, str(skill / "scripts/query-project.py"), str(project["id"]), "account"],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert context.returncode == 0, context.stderr
    (skill / "SKILL.md").write_text("User changes")
    with pytest.raises(SafetyError):
        install(db.settings, user, allow_config_update=True)


def test_context_is_bounded_and_security_audit(db, project):
    from jxpi.audit import security_check

    Indexer(db).scan(project["id"])
    context = Service(db.settings).context(project["id"], "authorization account", max_chars=3000)
    assert len(json.dumps(context, ensure_ascii=False)) <= 3000
    audit = security_check(db)
    assert all(item["ok"] for item in audit["checks"] if "listener" not in item["check"]), audit


def test_corrupt_database_has_structured_cli_error(db):
    db.path.write_bytes(b"not a SQLite database")
    response = cli(db, "doctor")
    assert response.returncode == 1
    assert json.loads(response.stderr)["error"] == "DatabaseError"
