"""The dashboard's WebSocket event union is not covered by OpenAPI, so pin its agent-event names to
the Python source. If events.PRIVATE changes (as in the P9 renames), the TS must change with it."""
from __future__ import annotations

import re
from pathlib import Path

from autopwn.services import events

ROOT = Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "dashboard" / "src" / "shared" / "api" / "events-schema.ts"
# An event kind is a dotted lower-case literal; the names of the publish/emit helpers are skipped.
KIND = re.compile(r'"([a-z][a-z_]*\.[a-z_]+)"')


def _listed(const: str) -> set[str]:
    block = re.search(rf"export const {const} = \[(.*?)\] as const;", SCHEMA.read_text(encoding="utf-8"), re.S)
    assert block, f"{const} not found in events-schema.ts"
    return set(re.findall(r'"([^"]+)"', block.group(1)))


def _published() -> set[str]:
    """Every event kind the backend publishes, read from the publish()/emit() call sites."""
    kinds: set[str] = set()
    for py in (ROOT / "autopwn").rglob("*.py"):
        for line in py.read_text(encoding="utf-8").splitlines():
            if ("publish(" in line or "emit(" in line) and not line.lstrip().startswith(("def ", "async def ")):
                kinds.update(KIND.findall(line))
    return kinds


def test_agent_event_union_matches_events_private():
    assert _listed("AGENT_EVENTS") == set(events.PRIVATE), (
        "dashboard/src/shared/api/events-schema.ts AGENT_EVENTS is out of step with services.events.PRIVATE")


def test_lab_event_union_matches_the_backend():
    published = _published()
    lab_only = published - set(events.PRIVATE)
    assert lab_only == _listed("LAB_EVENTS"), (
        "dashboard/src/shared/api/events-schema.ts LAB_EVENTS is out of step with the kinds the backend publishes; "
        f"backend lab kinds = {sorted(lab_only)}")
