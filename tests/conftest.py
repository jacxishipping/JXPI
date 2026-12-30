import logging
import os
import shutil
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.registry import Registry

_CI_COUNTS = {"passed": 0, "failed": 0, "skipped": 0, "collect_failed": 0}


def _annotate(level, title, message):
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    escaped = message.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::{level} title={title}::{escaped}", flush=True)


def pytest_runtest_logreport(report):
    """Surface failures as GitHub Actions annotations.

    Job logs require repository admin access; annotations are visible
    on the check run itself, so a red leg names its failing tests
    without log access. No-op outside GitHub Actions.
    """
    if report.when == "call" or report.failed:
        if report.passed:
            _CI_COUNTS["passed"] += 1
        elif report.failed:
            _CI_COUNTS["failed"] += 1
        elif report.skipped:
            _CI_COUNTS["skipped"] += 1
    if not report.failed:
        return
    detail = str(report.longrepr) if report.longrepr else ""
    _annotate("error", "pytest failure", f"{report.nodeid} [{report.when}]\n{detail[-1500:]}")


def pytest_collectreport(report):
    """Annotate collection errors (import errors name themselves)."""
    if report.failed:
        _CI_COUNTS["collect_failed"] += 1
        detail = str(report.longrepr) if report.longrepr else ""
        _annotate("error", "pytest collection failure", f"{report.nodeid}\n{detail[-1500:]}")


def pytest_internalerror(excrepr):
    _annotate("error", "pytest internal error", str(excrepr)[-1500:])


def pytest_sessionfinish(session, exitstatus):
    """Always annotate the session outcome.

    A leg that fails with no failure annotations then proves the
    failure was outside pytest reports (install/guard step, crash
    before session finish, or kill), while this notice distinguishes
    a completed session with counts from one that never finished.
    """
    _annotate(
        "error" if exitstatus else "notice",
        "pytest session finish",
        f"exitstatus={exitstatus} counts={_CI_COUNTS}",
    )


@pytest.fixture
def sandbox():
    # All intelligence artifacts live outside the repository, including test data.
    directory = Path(tempfile.gettempdir()).resolve() / ("jxpi-test-" + uuid.uuid4().hex)
    directory.mkdir(mode=0o755)
    try:
        yield directory
    finally:
        logger = logging.getLogger("jxpi")
        for handler in list(logger.handlers):
            handler.close()
            logger.removeHandler(handler)
        assert directory.resolve().is_relative_to(Path(tempfile.gettempdir()).resolve())

        def remove_readonly(func, path, exc):
            assert Path(path).resolve().is_relative_to(directory.resolve())
            os.chmod(path, 0o666)
            func(path)

        if sys.version_info >= (3, 12):
            shutil.rmtree(directory, onexc=remove_readonly)
        else:  # onexc added in 3.12; onerror passes exc_info tuple
            shutil.rmtree(
                directory,
                onerror=lambda func, path, exc_info: remove_readonly(func, path, exc_info[1]),
            )


@pytest.fixture
def db(sandbox):
    return Database(Settings(storage_dir=sandbox / "data"))


@pytest.fixture
def project(sandbox, db):
    root = sandbox / "project"
    root.mkdir()
    (root / "pyproject.toml").write_text(
        '[project]\nname="sample"\ndependencies=["fastapi>=0.1"]\n', encoding="utf-8"
    )
    (root / "app.py").write_text(
        '''from fastapi import FastAPI
import os
app = FastAPI()

class Base:
    pass

class UserStore(Base):
    """Database account storage."""
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    def lookup(self, name: str):
        return name

def authorize(name: str):
    """Authenticate account permission."""
    return UserStore().lookup(name)

@app.get("/users", response_model=list[str])
def users():
    return authorize("demo")

def test_authorize():
    assert authorize("demo") == "demo"

url = os.getenv("DATABASE_URL")
''',
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        "# Sample\nUser authentication and account storage.\n", encoding="utf-8"
    )
    (root / "schema.sql").write_text(
        "CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT NOT NULL, role_id INTEGER REFERENCES roles(id));",
        encoding="utf-8",
    )
    return Registry(db).register(root)
