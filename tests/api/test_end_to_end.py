"""One scripted agent run through the whole chain: API -> session -> loop -> worker -> finding (P9 close)."""
from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import select

from autopwn.adapters import AdapterResult
from autopwn.agent import turn
from autopwn.db.tables import FindingRow, ToolRun
from autopwn.domain import Observation
from autopwn.llm import scripted
from autopwn.llm.config import ConfigFile, Model
from autopwn.services import agent_plans
from autopwn.services.llm_gateway import gateway_for
from autopwn.toolkit import plan_from_args
from autopwn.worker import tools


@pytest.fixture
def ready(world, monkeypatch):
    ConfigFile(world.core.settings.llm_config).change(
        lambda c: (c.models.__setitem__("test/m", Model(approved=True, tools=True)), c.defaults.update(agent="test/m")))
    monkeypatch.setattr(tools, "get", lambda name: type("F", (), {
        "name": name, "run": lambda self, job, limits=None, **kw: AdapterResult(
            "nuclei", findings=[Observation("nuclei", "git-config", "Git config exposed", "10.0.0.5", 80, severity="high",
                                            url="http://10.0.0.5/.git/config")])})())
    return world


def test_a_whole_agent_run_from_the_api_to_a_finding(ready, world, client):
    ana = client("ana")
    # 1. the operator opens a session over HTTP and sends a request
    sid = ana.post("/api/agent/sessions", json={"lab_id": "web"}).json()["id"]
    assert ana.post(f"/api/agent/sessions/{sid}/messages", json={"text": "check web01 for a git leak"}).status_code == 202
    assert world.queue.sent[-1] == ("autopwn.agent_turn", sid)      # a turn was enqueued

    # 2. the agent proposes a plan and the operator approves it (its first turn would call propose_plan)
    plan = {"kind": "full", "goal": "find the git leak", "phases": [{"id": "P2", "title": "Detect", "tasks": [
        {"id": "T1", "title": "scan", "klass": "touch", "tools": ["nuclei"], "targets": ["10.0.0.5"], "max_calls": 3}]}]}
    agent_plans.propose(world.core, world.actor("ana"), sid, plan_from_args(plan))
    assert ana.post(f"/api/agent/sessions/{sid}/plan/approve", json={"rev": 1}).status_code == 200
    with world.core.db.session() as s:
        from autopwn.db.tables import AgentSession
        s.get(AgentSession, sid).status = "running"

    # 3. the agent's turn runs (scripted): it submits nuclei, then waits
    model = scripted.ScriptedProvider([scripted.call("nuclei", targets=["10.0.0.5"]), scripted.say("submitted; checking next")])
    assert asyncio.run(turn.run_turn(world.core, gateway_for(world.core), sid, provider=model)) == "waiting_user"
    (run,) = world.rows(select(ToolRun))
    assert run.tool == "nuclei" and run.status == "queued"

    # 4. the worker runs the queued tool and records the finding as the agent, linking the task
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        finding = s.scalars(select(FindingRow)).one()
        assert finding.source == "agent" and finding.owner_id == "ana"

    # 5. the operator sees the finding over HTTP, and it is theirs alone
    listed = ana.get("/api/labs/web/findings").json()["items"]
    assert any(f["title"] == "Git config exposed" and f["address"] == "10.0.0.5" for f in listed)
    assert client("ben").get("/api/labs/web/findings").json()["items"] == []
    detail = ana.get(f"/api/findings/{finding.id}").json()
    assert detail["source"] == "agent" and detail["raw_allowed"] is False     # a student sees no raw response
