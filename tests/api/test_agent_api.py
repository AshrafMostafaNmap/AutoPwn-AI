"""The agent's HTTP surface (03 section 5): sessions, messages, plan, tool runs, flows, AI buttons.

Agent objects are the owner's alone, so the role matrix does not fit; they are tested here (N5, F7).
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import FindingRow
from autopwn.llm.config import ConfigFile, Model
from autopwn.services import agent_plans
from tests.services.test_findings import found


@pytest.fixture
def model(world):
    ConfigFile(world.core.settings.llm_config).change(
        lambda c: (c.models.__setitem__("test/m", Model(approved=True, tools=True)), c.defaults.update(agent="test/m")))
    return world


def make_session(client, who="ana", lab="web"):
    answer = client(who).post("/api/agent/sessions", json={"lab_id": lab})
    assert answer.status_code == 201, answer.text
    return answer.json()["id"]


def test_only_ai_users_open_a_session(world, client):
    assert client("ana").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 201   # student has ai
    assert client("sam").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 201
    assert client("vic").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 403   # viewer: no ai
    assert client("zed").post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 404   # not in the lab


def test_a_session_and_its_pieces_are_the_owners_alone(world, client):
    sid = make_session(client, "ana")
    assert client("ana").get(f"/api/agent/sessions/{sid}").json()["mode"] == "plan"
    for who in ("root", "sam", "vic", "ben", "zed"):
        assert client(who).get(f"/api/agent/sessions/{sid}").status_code == 404
        assert client(who).get(f"/api/agent/sessions/{sid}/plan").status_code == 404
        assert client(who).post(f"/api/agent/sessions/{sid}/messages", json={"text": "hi"}).status_code == 404
        assert client(who).get(f"/api/agent/sessions/{sid}/tool-runs").status_code == 404
    assert [s["id"] for s in client("ana").get("/api/agent/sessions", params={"lab_id": "web"}).json()["items"]] == [sid]
    assert client("ben").get("/api/agent/sessions", params={"lab_id": "web"}).json()["items"] == []


def test_sending_a_message_wakes_the_agent(world, client):
    sid = make_session(client, "ana")
    answer = client("ana").post(f"/api/agent/sessions/{sid}/messages", json={"text": "scan web01"})
    assert answer.status_code == 202 and answer.json()["status"] == "running"
    assert world.queue.sent == [("autopwn.agent_turn", sid)]
    assert client("ana").post(f"/api/agent/sessions/{sid}/messages", json={"text": ""}).status_code == 422
    detail = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert [m["content"] for m in detail["messages"]] == ["scan web01"]


def test_the_plan_contract_over_http(world, client):
    sid = make_session(client, "ana")
    plan = {"kind": "full", "goal": "find CVEs", "phases": [
        {"id": "P2", "title": "Detect", "tasks": [
            {"id": "T1", "title": "CVEs", "klass": "touch", "tools": ["nuclei"], "targets": ["10.0.0.5"], "max_calls": 3}]}]}
    # the agent proposes through its service; the operator approves over HTTP
    agent_plans.propose(world.core, world.actor("ana"), sid, _plan(plan))
    got = client("ana").get(f"/api/agent/sessions/{sid}/plan").json()
    assert got["rev"] == 1 and got["mode"] == "plan" and got["plan"]["goal"] == "find CVEs"
    assert client("ana").post(f"/api/agent/sessions/{sid}/plan/approve", json={"rev": 99}).status_code == 409
    approved = client("ana").post(f"/api/agent/sessions/{sid}/plan/approve", json={"rev": 1})
    assert approved.status_code == 200
    assert client("ana").get(f"/api/agent/sessions/{sid}/plan").json()["mode"] == "execute"
    task_id = approved.json()["phases"][0]["tasks"][0]["id"]
    assert client("ana").post(f"/api/agent/sessions/{sid}/tasks/{task_id}/skip").status_code == 200
    # a supervisor cannot drive the student's session
    assert client("sam").post(f"/api/agent/sessions/{sid}/plan/approve", json={"rev": 1}).status_code == 404


def _plan(body):
    from autopwn.toolkit import plan_from_args
    return plan_from_args(body)


def test_choosing_a_model_needs_it_approved(model, client):
    sid = make_session(client, "ana")
    assert client("ana").patch(f"/api/agent/sessions/{sid}", json={"model_id": "test/m"}).json()["model_id"] == "test/m"
    assert client("ana").patch(f"/api/agent/sessions/{sid}", json={"model_id": "evil/m"}).status_code == 403
    available = client("ana").get("/api/llm/available", params={"lab_id": "web"}).json()
    assert any(m["id"] == "test/m" for m in available)
    assert client("vic").get("/api/llm/available", params={"lab_id": "web"}).status_code == 403


def test_renaming_a_session_and_strict_csp(world, client):
    from autopwn.db.tables import AgentSession

    sid = make_session(client, "ana")
    res = client("ana").patch(f"/api/agent/sessions/{sid}", json={"title": "  Juice Shop API Audit  "})
    assert res.status_code == 200
    assert res.json()["title"] == "Juice Shop API Audit"
    csp = res.headers.get("content-security-policy", "")
    assert "connect-src 'self';" in csp and "wss:" not in csp
    assert client("ana").patch(f"/api/agent/sessions/{sid}", json={"title": "   "}).status_code == 400
    assert client("ben").patch(f"/api/agent/sessions/{sid}", json={"title": "Nope"}).status_code == 404
    assert client("ben").patch(f"/api/agent/sessions/{sid}", json={"model_id": "unapproved/x"}).status_code == 404
    secret_sid = client("ana").post("/api/agent/sessions", json={"lab_id": "web", "title": "«SECRET:abc» leak"}).json()["id"]
    with world.core.db.session() as s:
        assert s.get(AgentSession, secret_sid).title == ""
        row = s.get(AgentSession, sid)
        assert row.memory.get("title_auto_done") is True


def test_the_ai_buttons_enqueue_and_cache(model, world, client):
    (finding_id,) = found(world, "ana", ("10.0.0.5", 80, 9.8))
    answer = client("ana").post(f"/api/findings/{finding_id}/explain")
    assert answer.status_code == 202 and answer.json()["ready"] is False
    assert world.queue.sent and world.queue.sent[-1][0] == "autopwn.ai_job"
    assert client("ben").post(f"/api/findings/{finding_id}/explain").status_code == 404      # not ben's finding
    with world.core.db.session() as s:
        assert s.scalar(select(FindingRow.id)) == finding_id


def test_ai_endpoints_block_viewer_and_ai_disabled_student(model, world, client):
    from autopwn.db.tables import LabAccess
    (finding_id,) = found(world, "ana", ("10.0.0.5", 80, 9.8))
    # viewer is forbidden on /explain, /summary, and /llm/available
    assert client("vic").post(f"/api/findings/{finding_id}/explain").status_code == 403
    assert client("vic").post("/api/scans/s1-ana/summary").status_code == 403
    assert client("vic").get("/api/llm/available", params={"lab_id": "web"}).status_code == 403
    # student with ai=False is forbidden on /explain, /summary, and /llm/available
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    r_exp = client("ana").post(f"/api/findings/{finding_id}/explain")
    assert r_exp.status_code == 403 and r_exp.json()["code"] == "not_permitted"
    r_sum = client("ana").post("/api/scans/s1-ana/summary")
    assert r_sum.status_code == 403 and r_sum.json()["code"] == "not_permitted"
    r_avail = client("ana").get("/api/llm/available", params={"lab_id": "web"})
    assert r_avail.status_code == 403 and r_avail.json()["code"] == "not_permitted"
    # cross-lab 404 message matches nonexistent subject 404 message
    r_cross = client("zed").post(f"/api/findings/{finding_id}/explain")
    r_none = client("zed").post("/api/findings/does-not-exist/explain")
    assert r_cross.status_code == 404 and r_cross.json()["message"] == r_none.json()["message"]


def test_a_tool_run_is_the_owners(world, client):
    from autopwn.services import tool_runs
    sid = make_session(client, "ana")
    plan = {"kind": "full", "goal": "g", "phases": [{"id": "P2", "title": "Detect", "tasks": [
        {"id": "T1", "title": "CVEs", "klass": "touch", "tools": ["nuclei"], "targets": ["10.0.0.5"], "max_calls": 3}]}]}
    agent_plans.propose(world.core, world.actor("ana"), sid, _plan(plan))
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=lambda n: [])
    assert client("ana").get(f"/api/agent/tool-runs/{run.id}").json()["tool"] == "nuclei"
    assert client("sam").get(f"/api/agent/tool-runs/{run.id}").status_code == 404
    assert [r["id"] for r in client("ana").get(f"/api/agent/sessions/{sid}/tool-runs").json()["items"]] == [run.id]


def test_agent_tools_endpoint_and_pending_question_persistence(world, client):
    from autopwn.db.tables import AgentMessage, AgentSession
    tools_resp = client("ana").get("/api/agent/tools")
    assert tools_resp.status_code == 200
    names = {t["name"] for t in tools_resp.json()}
    assert {"nmap", "nuclei", "http_request", "browser_session", "browser_eval_capture"} <= names
    assert "propose_plan" not in names and "tool_status" not in names

    sid = make_session(client, "ana")
    with world.core.db.session() as s:
        s.add(AgentMessage(
            session_id=sid, role="assistant", content="",
            tool_calls=[{"id": "q1", "name": "ask_user", "arguments": {"question": "Depth?", "options": ["Fast", "Deep"]}}],
            created_at=world.core.clock(),
        ))
        s.get(AgentSession, sid).status = "waiting_user"
    detail = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert detail["pending_question"] == {"question": "Depth?", "options": ["Fast", "Deep"]}

    # Once user answers, pending_question clears automatically
    assert client("ana").post(f"/api/agent/sessions/{sid}/messages", json={"text": "Fast"}).status_code == 202
    detail2 = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert detail2["pending_question"] is None


def test_compact_endpoint_and_context_stats(world, client):
    from autopwn.db.tables import AgentMessage, AgentSession
    sid = make_session(client, "ana")
    with world.core.db.session() as s:
        for i in range(10):
            s.add(AgentMessage(session_id=sid, role="user" if i % 2 == 0 else "assistant",
                               content=f"Turn {i} discovered port 80 on 10.0.0.5", created_at=float(i)))
        s.get(AgentSession, sid).status = "waiting_user"

    resp = client("ana").post(f"/api/agent/sessions/{sid}/compact")
    assert resp.status_code == 200
    body = resp.json()
    assert body["has_summary"] is True and body["compacted_messages"] == 4
    detail = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert detail["context"]["has_summary"] is True
    assert "summary" not in detail["memory"] and "compacted_before_id" not in detail["memory"]
    assert client("ben").post(f"/api/agent/sessions/{sid}/compact").status_code == 404


def test_image_artifact_endpoint_enforces_owner_magic_bytes_and_headers(world, client):
    from autopwn.db.tables import ToolRun
    from autopwn.services import agent_sessions, tool_runs

    sid = make_session(client, "ana")
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 24
    svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
    png_sha = world.core.files.put(png)
    svg_sha = world.core.files.put(svg)
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, png_sha)
        agent_sessions.record_artifact(s, sid, svg_sha)

    ok = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{png_sha}")
    assert ok.status_code == 200
    assert ok.content == png
    assert ok.headers["content-type"].startswith("image/png")
    assert ok.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert ok.headers["x-content-type-options"] == "nosniff"
    assert "content-disposition" not in ok.headers

    dl = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{png_sha}", params={"download": "1"})
    assert dl.status_code == 200
    assert dl.headers["content-disposition"] == f'attachment; filename="artifact-{png_sha[:12]}.png"'
    assert dl.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert dl.headers["x-content-type-options"] == "nosniff"

    # SVG / non-image blobs are strictly rejected (XSS defense)
    bad_media = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{svg_sha}")
    assert bad_media.status_code == 400 and bad_media.json()["code"] == "unsupported_media"

    # Foreign user knowing exact SHA gets identical 404 to missing SHA
    foreign = client("ben").get(f"/api/agent/sessions/{sid}/artifacts/{png_sha}")
    missing = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{'0' * 64}")
    assert foreign.status_code == 404 and missing.status_code == 404
    assert foreign.json()["message"] == missing.json()["message"]

    # tool-runs exposes screenshot_ref from ToolRun.args["_screenshot"]
    plan = {"kind": "full", "goal": "g", "phases": [{"id": "P1", "title": "Recon", "tasks": [
        {"id": "T1", "title": "Shot", "klass": "touch", "tools": ["browser_eval_capture"], "targets": ["10.0.0.5"], "max_calls": 2}]}]}
    agent_plans.propose(world.core, world.actor("ana"), sid, _plan(plan))
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "browser_eval_capture",
                           {"action": "screenshot", "url": "http://10.0.0.5/"}, resolver=lambda _n: [])
    with world.core.db.session() as s:
        row = s.get(ToolRun, run.id)
        row.args = {**(row.args or {}), "_screenshot": png_sha}
    runs_body = client("ana").get(f"/api/agent/sessions/{sid}/tool-runs").json()["items"]
    assert runs_body[0]["screenshot_ref"] == png_sha


def test_upload_attachment_endpoint_cdr_owner_and_persistence(world, client, monkeypatch):
    from autopwn.services import agent_sessions

    sid = make_session(client, "ana")
    png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\x00\x00\x00" + b"\x00" * 16
    monkeypatch.setattr(agent_sessions, "_pillow_reencode", lambda _raw, _mime: (png, 2, 2))

    # SVG disguised as image/png and HTML/GIF are rejected regardless of filename/Content-Type
    svg = b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"
    bad_svg = client("ana").post(f"/api/agent/sessions/{sid}/attachments",
                                 files={"file": ("evil.png", svg, "image/png")})
    assert bad_svg.status_code == 400 and bad_svg.json()["code"] == "unsupported_media"

    # Viewer and foreign users get identical 404 on another user's session (no existence oracle)
    assert client("vic").post(f"/api/agent/sessions/{sid}/attachments",
                              files={"file": ("a.png", png, "image/png")}).status_code == 404
    assert client("ben").post(f"/api/agent/sessions/{sid}/attachments",
                              files={"file": ("a.png", png, "image/png")}).status_code == 404
    # Owner with ai=False gets 403
    from autopwn.db.tables import LabAccess
    world.change(LabAccess, ("web", "ana"), permissions={"ai": False})
    assert client("ana").post(f"/api/agent/sessions/{sid}/attachments",
                              files={"file": ("a.png", png, "image/png")}).status_code == 403
    world.change(LabAccess, ("web", "ana"), permissions={"ai": True})

    # Oversize upload is rejected (400 from service or 413 from Guard MAX_BODY)
    big = b"\x89PNG\r\n\x1a\n" + b"\x00" * (agent_sessions.MAX_UPLOAD_BYTES + 1)
    too_big = client("ana").post(f"/api/agent/sessions/{sid}/attachments",
                                 files={"file": ("big.png", big, "image/png")})
    assert too_big.status_code in (400, 413)

    # Valid upload returns sanitized metadata
    up = client("ana").post(f"/api/agent/sessions/{sid}/attachments",
                            files={"file": ("../../path/login.png", png, "application/octet-stream")})
    assert up.status_code == 201, up.text
    meta = up.json()
    assert meta["mime"] == "image/png" and meta["name"] == "login.png"
    assert meta["width"] == 2 and meta["height"] == 2 and meta["size"] == len(png)
    sha = meta["sha256"]

    # Reject > 4 attachments on send
    five = [{**meta, "alt": f"i{i}"} for i in range(5)]
    assert client("ana").post(f"/api/agent/sessions/{sid}/messages",
                              json={"text": "look", "attachments": five}).status_code == 422

    # Send persists attachment and GET session returns it
    sent = client("ana").post(f"/api/agent/sessions/{sid}/messages",
                              json={"text": "analyze shot", "attachments": [{**meta, "alt": "login page"}]})
    assert sent.status_code == 202, sent.text
    detail = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert detail["messages"][0]["attachments"] == [{**meta, "alt": "login page"}]

    # Evict from session.memory["artifacts"] (> MEMORY_CAP) and confirm artifact endpoint still serves it
    with world.core.db.session() as s:
        for i in range(agent_sessions.MEMORY_CAP + 20):
            agent_sessions.record_artifact(s, sid, world.core.files.put(f"evict-{i}".encode()))

    dl = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{sha}", params={"download": "1"})
    assert dl.status_code == 200
    assert dl.headers["content-disposition"] == f'attachment; filename="artifact-{sha[:12]}.png"'
    assert dl.headers["content-security-policy"] == "default-src 'none'; sandbox"
    assert dl.headers["x-content-type-options"] == "nosniff"


def test_attachment_upload_allows_6mb_guard_limit_only_on_attachments(world, client, monkeypatch):
    from autopwn.services import agent_sessions

    sid = make_session(client, "ana")
    png_3mb = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\x00\x00\x00" + b"\x00" * (3 * 1024 * 1024)
    small_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x02\x08\x02\x00\x00\x00" + b"\x00" * 16
    monkeypatch.setattr(agent_sessions, "_pillow_reencode", lambda _raw, _mime: (small_png, 2, 2))
    res = client("ana").post(f"/api/agent/sessions/{sid}/attachments",
                             files={"file": ("big-valid.png", png_3mb, "image/png")})
    assert res.status_code == 201, res.text

    png_7mb = b"\x89PNG\r\n\x1a\n" + b"\x00" * (7 * 1024 * 1024)
    too_big = client("ana").post(f"/api/agent/sessions/{sid}/attachments",
                                 files={"file": ("too-big.png", png_7mb, "image/png")})
    assert too_big.status_code == 413


def test_session_archive_delete_historical_and_enriched_fields(world, client):
    from autopwn.db.tables import ToolRun
    from autopwn.services import tool_runs

    sid = make_session(client, "ana")
    detail = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert detail["read_only"] is False and detail["read_only_reason"] == ""
    assert detail["autonomy_mode"] == "supervised"

    tools = client("ana").get("/api/agent/tools").json()
    assert {"capability", "mentionable", "deprecated"} <= set(tools[0])

    # Tool run enrichment fields
    plan = {"kind": "full", "goal": "g", "phases": [{"id": "P2", "title": "Detect", "tasks": [
        {"id": "T1", "title": "CVEs", "klass": "touch", "tools": ["nuclei"], "targets": ["10.0.0.5"], "max_calls": 3}]}]}
    agent_plans.propose(world.core, world.actor("ana"), sid, _plan(plan))
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "nuclei", {"targets": ["10.0.0.5"]}, resolver=lambda _n: [])
    with world.core.db.session() as s:
        row = s.get(ToolRun, run.id)
        row.started_at, row.finished_at = 100.0, 101.25
        row.args = {**(row.args or {}), "_screenshot": "a" * 64, "_flow_id": 42}
    enriched = client("ana").get(f"/api/agent/tool-runs/{run.id}").json()
    assert enriched["duration_ms"] == 1250.0
    assert "a" * 64 in enriched["artifact_refs"]
    assert enriched["flow_id"] == 42

    # Archive hides from default listing; delete rejects active session (409) then succeeds after cancel
    arch = client("ana").post(f"/api/agent/sessions/{sid}/archive")
    assert arch.status_code == 200
    assert client("ana").get("/api/agent/sessions", params={"lab_id": "web"}).json()["items"] == []
    assert client("ana").delete(f"/api/agent/sessions/{sid}").status_code == 409
    assert client("ana").post(f"/api/agent/sessions/{sid}/cancel").status_code == 200
    assert client("ana").delete(f"/api/agent/sessions/{sid}").status_code == 204
    assert client("ana").get(f"/api/agent/sessions/{sid}").status_code == 404

    # Removed member historical query
    sid2 = make_session(client, "ana")
    assert client("sam").delete("/api/labs/web/members/ana").status_code == 204
    hist = client("ana").get("/api/agent/sessions", params={"historical": "true"})
    assert hist.status_code == 200
    assert [s["id"] for s in hist.json()["items"]] == [sid2]
    assert hist.json()["items"][0]["read_only"] is True
    assert hist.json()["items"][0]["read_only_reason"] == "removed_from_lab"
    det2 = client("ana").get(f"/api/agent/sessions/{sid2}").json()
    assert det2["read_only"] is True and det2["read_only_reason"] == "removed_from_lab"
    assert det2["pending_question"] is None
    assert client("ana").post(f"/api/agent/sessions/{sid2}/archive").status_code == 403
    assert client("ana").delete(f"/api/agent/sessions/{sid2}").status_code == 403


def test_json_envelope_artifact_endpoint_auth_caps_and_historical(world, client):
    import json

    from autopwn.services import agent_sessions

    sid = make_session(client, "ana")
    env = {
        "schema_version": 1,
        "kind": "application",
        "subkind": "get",
        "origin": "http://10.0.0.5",
        "captured_at": "2026-12-26T00:00:00+00:00",
        "truncated": False,
        "data": {"cookies": [], "localStorage": {"theme": "dark"}},
    }
    env_sha = world.core.files.put(json.dumps(env).encode("utf-8"))
    unlinked_sha = world.core.files.put(json.dumps({**env, "subkind": "unlinked"}).encode("utf-8"))
    png_sha = world.core.files.put(b"\x89PNG\r\n\x1a\n" + b"\x00" * 24)
    text_sha = world.core.files.put(b"not json at all")
    no_ver_sha = world.core.files.put(json.dumps({"foo": "bar"}).encode("utf-8"))
    bool_ver_sha = world.core.files.put(json.dumps({"schema_version": True, "data": {}}).encode("utf-8"))
    v2_sha = world.core.files.put(json.dumps({"schema_version": 2, "data": {}}).encode("utf-8"))
    nan_sha = world.core.files.put(b'{"schema_version": 1, "data": {"x": NaN}}')
    big_sha = world.core.files.put(json.dumps({**env, "data": {"pad": "x" * (2 * 1024 * 1024)}}).encode("utf-8"))
    with world.core.db.session() as s:
        for sha in (env_sha, png_sha, text_sha, no_ver_sha, bool_ver_sha, v2_sha, nan_sha, big_sha):
            agent_sessions.record_artifact(s, sid, sha)

    ok = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{env_sha}/json")
    assert ok.status_code == 200
    assert ok.json() == env
    assert ok.headers["content-type"].startswith("application/json")
    assert ok.headers["x-content-type-options"] == "nosniff"
    assert ok.headers["cache-control"] == "private, max-age=3600"
    assert ok.headers["content-security-policy"] == "default-src 'none'; sandbox"

    for bad_sha in (png_sha, text_sha, no_ver_sha, bool_ver_sha, v2_sha, nan_sha):
        resp = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{bad_sha}/json")
        assert resp.status_code == 400 and resp.json()["code"] == "unsupported_artifact", bad_sha

    too_big = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{big_sha}/json")
    assert too_big.status_code == 400 and too_big.json()["code"] == "artifact_too_large"

    missing = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{'0' * 64}/json")
    unlinked = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{unlinked_sha}/json")
    assert missing.status_code == 404 and unlinked.status_code == 404
    assert unlinked.json()["message"] == missing.json()["message"]
    for who in ("ben", "sam", "root", "vic"):
        foreign = client(who).get(f"/api/agent/sessions/{sid}/artifacts/{env_sha}/json")
        assert foreign.status_code == 404 and foreign.json()["message"] == missing.json()["message"]

    # Removed lab member retains Q4 historical read-only access to their own JSON envelope
    assert client("sam").delete("/api/labs/web/members/ana").status_code == 204
    hist_ok = client("ana").get(f"/api/agent/sessions/{sid}/artifacts/{env_sha}/json")
    assert hist_ok.status_code == 200 and hist_ok.json() == env


def test_session_message_tool_calls_summary_and_archived_fields(world, client):
    from autopwn.db.tables import AgentMessage

    sid = make_session(client, "ana")
    with world.core.db.session() as s:
        s.add(AgentMessage(
            session_id=sid,
            role="assistant",
            content="checking",
            tool_calls=[
                {"id": "c1", "name": "nmap", "arguments": {"password": "TOP_SECRET_ARG_VALUE"}},
                {"id": "c2", "name": "ask_user", "arguments": {"question": "Depth?", "options": ["Fast", "Deep"]}},
                {"missing_name": True},
                "malformed",
            ],
            created_at=world.core.clock(),
        ))

    detail_resp = client("ana").get(f"/api/agent/sessions/{sid}")
    assert detail_resp.status_code == 200
    assert "TOP_SECRET_ARG_VALUE" not in detail_resp.text
    detail = detail_resp.json()
    assert detail["archived"] is False and detail["archived_at"] is None
    assert detail["messages"][0]["tool_calls"] == [
        {"id": "c1", "name": "nmap"},
        {"id": "c2", "name": "ask_user"},
    ]

    arch = client("ana").post(f"/api/agent/sessions/{sid}/archive")
    assert arch.status_code == 200
    arch_body = arch.json()
    assert arch_body["archived"] is True and isinstance(arch_body["archived_at"], (int, float))

    listed = client("ana").get("/api/agent/sessions", params={"lab_id": "web", "include_archived": "true"}).json()["items"]
    assert listed[0]["archived"] is True and listed[0]["archived_at"] == arch_body["archived_at"]
    detail_arch = client("ana").get(f"/api/agent/sessions/{sid}").json()
    assert detail_arch["archived"] is True and detail_arch["archived_at"] == arch_body["archived_at"]

    unarch = client("ana").post(f"/api/agent/sessions/{sid}/archive", json={"archived": False})
    assert unarch.status_code == 200
    assert unarch.json()["archived"] is False and unarch.json()["archived_at"] is None


def test_tool_run_exposes_result_ref_for_lazy_envelope_fetch(world, client):
    from autopwn.db.tables import ToolRun
    from autopwn.services import tool_runs

    sid = make_session(client, "ana")
    plan = {"kind": "full", "goal": "g", "phases": [{"id": "P1", "title": "Recon", "tasks": [
        {"id": "T1", "title": "Net", "klass": "touch", "tools": ["browser_inspect_network"],
         "targets": ["10.0.0.5"], "max_calls": 2}]}]}
    agent_plans.propose(world.core, world.actor("ana"), sid, _plan(plan))
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    run = tool_runs.submit(world.core, world.actor("ana"), sid, "browser_inspect_network",
                           {"action": "requests", "url": "http://10.0.0.5/"}, resolver=lambda _n: [])
    env_sha = "b" * 64
    with world.core.db.session() as s:
        s.get(ToolRun, run.id).result_ref = env_sha
    items = client("ana").get(f"/api/agent/sessions/{sid}/tool-runs").json()["items"]
    assert items[0]["result_ref"] == env_sha
    assert env_sha in items[0]["artifact_refs"]
