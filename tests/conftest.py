"""Shared helpers. Specifications live in tests/specs as JSON."""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

pytest_plugins = ["tests.world"]
SPECS = Path(__file__).parent / "specs"


def spec(name: str) -> dict:
    return json.loads((SPECS / f"{name}.json").read_text(encoding="utf-8"))


def pytest_collection_modifyitems(items):
    needs = {"pg": "AUTOPWN_TEST_PG", "redis": "AUTOPWN_TEST_REDIS", "lab": "AUTOPWN_TEST_LAB"}
    for item in items:
        for mark, var in needs.items():
            if item.get_closest_marker(mark) and not os.environ.get(var):
                item.add_marker(pytest.mark.skip(reason=f"{var} is not set"))


@pytest.fixture(scope="session")
def _pg():
    """One migrated PostgreSQL schema for the whole run."""
    from sqlalchemy import text

    from autopwn.db import Database
    url = os.environ.get("AUTOPWN_TEST_PG")
    if not url:
        pytest.skip("AUTOPWN_TEST_PG is not set")
    db = Database.open(url)
    with db.engine.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    db.migrate()
    yield db
    db.close()


@pytest.fixture
def pg(_pg):
    from sqlalchemy import text

    from autopwn.db.tables import Base
    with _pg.engine.begin() as c:
        c.execute(text("TRUNCATE " + ", ".join(t.name for t in Base.metadata.sorted_tables) + " RESTART IDENTITY CASCADE"))
    return _pg


@pytest.fixture
def sqlite(tmp_path):
    from autopwn.db import Database
    db = Database.open(tmp_path / "test.db", migrate=True)
    yield db
    db.close()


@pytest.fixture(params=["sqlite", pytest.param("pg", marks=pytest.mark.pg)])
def db(request):
    return request.getfixturevalue(request.param)
