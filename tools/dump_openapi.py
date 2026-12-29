"""Write the API's OpenAPI spec to dashboard/openapi.json (the frozen contract the TS types read).

Run after any API change, then `cd dashboard && npm run gen`:

    python tools/dump_openapi.py

tests/api/test_openapi_drift.py fails if the committed file drifts from the live app, so the
generated TypeScript can never silently fall behind the API (G3).
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "dashboard" / "openapi.json"


def spec() -> dict:
    """The OpenAPI document of a throwaway app (routes are static, so a scratch DB is enough)."""
    import fakeredis

    from autopwn.api.app import create_app
    from autopwn.db import Database
    from autopwn.db.files import FileStore
    from autopwn.services.core import Core
    from autopwn.settings import Settings

    class _Queue:
        def send(self, *a: object, **k: object) -> None: ...

    with tempfile.TemporaryDirectory() as tmp_str:
        tmp = Path(tmp_str)
        db = Database.open(tmp / "openapi.db", migrate=True)
        try:
            core = Core(db, Settings(data_dir=tmp, secret="x" * 40), FileStore(tmp / "ev"),
                        _Queue(), fakeredis.FakeRedis(decode_responses=True), lambda: 0.0)
            return create_app(core).openapi()
        finally:
            db.close()


def text() -> str:
    return json.dumps(spec(), indent=2, sort_keys=True) + "\n"


if __name__ == "__main__":
    TARGET.write_text(text(), encoding="utf-8")
    print(f"wrote {TARGET.relative_to(ROOT)}")
