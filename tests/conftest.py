import logging
import os
import shutil
import tempfile
import uuid
from pathlib import Path

import pytest

from jxpi.config import Settings
from jxpi.db import Database
from jxpi.registry import Registry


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

        shutil.rmtree(directory, onexc=remove_readonly)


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
