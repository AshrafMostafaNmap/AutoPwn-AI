"""The committed dashboard/openapi.json must match the live app, so generated TS types (G3) never
drift from the API. If this fails: `python tools/dump_openapi.py` then `cd dashboard && npm run gen`."""
from __future__ import annotations

import json
from pathlib import Path

from autopwn.api.app import create_app

COMMITTED = Path(__file__).resolve().parents[2] / "dashboard" / "openapi.json"


def test_committed_openapi_matches_the_app(world):
    live = json.dumps(create_app(world.core).openapi(), indent=2, sort_keys=True) + "\n"
    assert COMMITTED.read_text(encoding="utf-8") == live, (
        "dashboard/openapi.json is stale — run `python tools/dump_openapi.py` then "
        "`cd dashboard && npm run gen`")
