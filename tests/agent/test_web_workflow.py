"""TDD tests for Track 2D: state web surface summary, prompt tool docs, and end-to-end web workflow."""
from __future__ import annotations

import asyncio
import base64
import json

from sqlalchemy import select

from autopwn.agent import state, turn
from autopwn.db.tables import AgentMessage, AgentSession, FindingRow, HttpFlow
from autopwn.domain.agent_plan import Mode
from autopwn.llm import scripted
from autopwn.llm.config import ConfigFile, Model
from autopwn.services import agent_plans
from autopwn.services.llm_gateway import gateway_for
from autopwn.services.vault_store import VaultStore
from tests.services.test_agent import running, session_of


def _b64(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()


def test_state_block_includes_compact_web_surface_summary_without_leaking_secrets(world):
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    raw_secret = "super-secret-cookie-value-xyz"
    store = VaultStore.from_settings(world.core.settings)
    vault = store.load(sid)
    vault.tokenize(raw_secret, kind="cookie")
    store.save(sid, vault)

    with world.core.db.session() as s:
        s.add_all([
            HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="GET",
                     url="http://10.0.0.5:3000/api/users", host="10.0.0.5", ip="10.0.0.5", status=200, verdict="allowed"),
            HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="POST",
                     url="http://10.0.0.5:3000/rest/user/login", host="10.0.0.5", ip="10.0.0.5", status=200, verdict="allowed"),
            HttpFlow(lab_id="web", owner_id="ana", session_id=sid, method="GET",
                     url="http://8.8.8.8/", host="8.8.8.8", ip="8.8.8.8", status=403, verdict="denied"),
        ])
        s.flush()
        sess = s.get(AgentSession, sid)
        s.expunge(sess)

    rendered = state.block(world.core, world.actor("ana"), sess, state.Budget(100_000, 20, 10))
    assert len(rendered) <= state.MAX_CHARS
    assert "## Web surface" in rendered
    assert "2 allowed" in rendered and "1 denied" in rendered
    assert "/api/users" in rendered
    assert "1 vaulted token" in rendered
    assert raw_secret not in rendered


def test_prompts_document_new_web_tools():
    from autopwn.agent.prompts import system_prompt
    from autopwn.services import toolcatalog

    plan_p = f"{system_prompt(Mode.PLAN)}\n\n{toolcatalog.tier1_directory(None)}"
    for name in ("traffic_diff", "jwt_audit", "http_replay_mutate"):
        assert name in plan_p, f"{name} missing from PLAN prompt + directory"

    exec_p = system_prompt(Mode.EXECUTE)
    for name in ("traffic_diff", "jwt_audit", "record_agent_finding", "api-common"):
        assert name in exec_p, f"{name} missing from execute.md"

    val_p = system_prompt(Mode.VALIDATE)
    for name in ("validate_finding", "http_replay_mutate"):
        assert name in val_p, f"{name} missing from validate.md"


def test_end_to_end_web_pentest_workflow_with_pydantic_harness(world):
    cfg = ConfigFile(world.core.settings.llm_config)
    cfg.change(lambda c: (
        c.models.__setitem__("test/m", Model(approved=True)),
        c.defaults.update(agent="test/m", agent_fast="test/m", agent_reason="test/m"),
    ))
    sid = session_of(world, "ana")
    with world.core.db.session() as s:
        s.add(AgentMessage(session_id=sid, role="user", content="audit web app on 10.0.0.5", created_at=world.core.clock()))
        s.get(AgentSession, sid).status = "running"

    # 1) PLAN mode proposes an `explore` task with the optimized web toolkit
    proposal = {
        "kind": "full",
        "goal": "Web auth & access control audit on 10.0.0.5",
        "phases": [{"title": "Detect", "tasks": [{
            "title": "Explore web surface",
            "klass": "explore",
            "tools": ["http_request", "http_headers_audit", "jwt_audit", "traffic_diff", "record_agent_finding"],
            "targets": ["10.0.0.5"],
            "max_calls": 10,
        }]}],
    }
    p1 = scripted.ScriptedProvider([scripted.call("propose_plan", **proposal), scripted.say("Plan ready.")])
    assert asyncio.run(turn.run_turn(world.core, gateway_for(world.core), sid, provider=p1)) == "waiting_user"
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    task_id = agent_plans.state(world.core, world.actor("ana"), sid).plan.current.id

    # Seed recorded flows and a weak JWT to analyze inline
    ref_a = world.core.files.put(b'{"id":1,"role":"user"}')
    ref_b = world.core.files.put(b'{"id":2,"role":"admin"}')
    with world.core.db.session() as s:
        fa = HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, method="GET",
            url="https://10.0.0.5/api/users/1", host="10.0.0.5", ip="10.0.0.5", status=200,
            req_headers={"origin": "https://evil.test"},
            resp_headers={"access-control-allow-origin": "https://evil.test", "access-control-allow-credentials": "true"},
            resp_body_ref=ref_a, verdict="allowed",
        )
        fb = HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, method="GET",
            url="https://10.0.0.5/api/users/2", host="10.0.0.5", ip="10.0.0.5", status=200,
            resp_headers={"content-type": "application/json"},
            resp_body_ref=ref_b, verdict="allowed",
        )
        s.add_all([fa, fb])
        s.flush()
        id_a, id_b = fa.id, fb.id
        s.add(AgentMessage(session_id=sid, role="user", content="proceed", created_at=world.core.clock()))
        s.get(AgentSession, sid).status = "running"

    store = VaultStore.from_settings(world.core.settings)
    vault = store.load(sid)
    vault.tokenize(f"{_b64({'alg': 'none'})}.{_b64({'sub': '1'})}.sig", kind="jwt")
    store.save(sid, vault)

    # 2) EXECUTE mode runs parallel read audits + records verified finding + closes task
    p2 = scripted.ScriptedProvider([
        scripted.calls(
            ("http_headers_audit", {}),
            ("jwt_audit", {}),
            ("traffic_diff", {"flow_a": id_a, "flow_b": id_b}),
        ),
        scripted.call("record_agent_finding", title="Unsigned JWT (alg:none)", target="10.0.0.5",
                      severity="critical", cwe="CWE-347", evidence="jwt_audit flagged alg_none"),
        scripted.call("update_task", task_id=task_id, status="done", note="Confirmed header/JWT/IDOR issues"),
        scripted.say("Audit complete."),
    ])
    assert asyncio.run(turn.run_turn(world.core, gateway_for(world.core), sid, provider=p2)) == "waiting_user"
    assert agent_plans.state(world.core, world.actor("ana"), sid).plan.task(task_id).status.value == "done"
    with world.core.db.session() as s:
        found = s.scalars(select(FindingRow).where(FindingRow.source == "agent")).all()
        assert len(found) == 1 and found[0].title == "Unsigned JWT (alg:none)"
