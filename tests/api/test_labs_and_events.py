"""What the matrix does not show: partial changes, answers that hide, downloads, and live events."""
from __future__ import annotations

import json
from contextlib import ExitStack, asynccontextmanager
from threading import Event

import pytest
from starlette.websockets import WebSocketDisconnect

from autopwn.api.routes import events as route
from autopwn.services import events
from tests.services.test_findings import found


def test_a_change_never_clears_what_was_left_out(client):
    """Sending only half of the rules must not drop the exclusions or allow more techniques."""
    root = client("root")
    for half in ({"scope": {"in_scope": ["10.0.0.0/16"]}}, {"roe": {"rate": "quiet"}}, {"scope": None}, {"roe": None}, {"owner_id": "sam"}):
        assert root.patch("/api/labs/web", json=half).status_code == 422, half
    lab = root.patch("/api/labs/web", json={"exposure": "isolated"}).json()
    assert lab["scope"] == {"in_scope": ["10.0.0.0/24"], "out_of_scope": ["10.0.0.1"]} and lab["exposure"] == "isolated"
    assert root.patch("/api/labs/web", json={"exposure": None}).json()["exposure"] is None


def test_a_student_sees_their_own_limits_and_staff_have_none(client):
    mine = client("ana").get("/api/labs/web").json()
    assert mine["role"] == "student" and mine["slice"] == ["10.0.0.5", "10.0.0.6"] and mine["permissions"]["validation"] == "approval"
    theirs = client("sam").get("/api/labs/web").json()
    assert theirs["permissions"] is None and theirs["slice"] is None


def test_student_lab_detail_filters_hosts_to_slice(world, client):
    from autopwn.db.tables import Lab
    world.change(Lab, "web", hosts={"web.lab": "10.0.0.5", "router.lab": "10.0.0.1", "secret.lab": "10.0.0.99"})
    ana_lab = client("ana").get("/api/labs/web").json()
    assert ana_lab["hosts"] == {"web.lab": "10.0.0.5"}
    sam_lab = client("sam").get("/api/labs/web").json()
    assert sam_lab["hosts"] == {"web.lab": "10.0.0.5", "router.lab": "10.0.0.1", "secret.lab": "10.0.0.99"}


def test_raw_answers_are_hidden_from_students_and_never_run_in_the_browser(world, client):
    """G19."""
    (finding_id,) = found(world, "ana", ("10.0.0.5", 80, 9.8))
    world.change_raw(finding_id, {"response": "<script>alert(1)</script>"})
    assert client("ana").get(f"/api/findings/{finding_id}").json()["observations"][0]["data"] is None
    assert "script" in client("sam").get(f"/api/findings/{finding_id}").text
    from autopwn.db.tables import EvidenceRow
    sha = world.core.files.put(b"<script>alert(1)</script>")
    with world.core.db.session() as s:
        s.add(EvidenceRow(finding_id=finding_id, kind="proof", sha256=sha, path="x"))
    answer = client("sam").get(f"/api/findings/{finding_id}/evidence/{sha}")
    assert answer.headers["content-type"] == "text/plain; charset=utf-8" and answer.headers["content-disposition"].startswith("attachment")


def test_a_report_comes_with_its_hash(client):
    from autopwn.domain import sha256_bytes
    sam = client("sam")
    made = sam.post("/api/labs/web/reports", json={"kind": "executive"}).json()
    answer = sam.get(f"/api/reports/{made['id']}/download")
    assert sha256_bytes(answer.content) == made["sha256"] == answer.headers["x-sha256"] and answer.text.startswith("# Executive summary")


def test_a_new_student_gets_a_password_once(client):
    answer = client("sam").post("/api/labs/web/members", json={"student": {"username": "fresh"}, "slice": ["10.0.0.9"]})
    assert answer.json()["password"] and answer.json()["slice"] == ["10.0.0.9"]
    members = client("sam").get("/api/labs/web/members").json()
    assert "password" not in members[0] and client("sam").post("/api/labs/web/members", json={}).status_code == 400


# ── live events ──

@pytest.fixture
def listen(app, client, monkeypatch):
    """listen("ana"): a page of this user on the lab "web"."""
    subscribe = app.state.hub.listen
    subscriptions = []
    sockets = []

    @asynccontextmanager
    async def tracked_listener():
        done = Event()
        subscriptions.append(done)
        try:
            async with subscribe() as queue:
                yield queue
        finally:
            done.set()

    monkeypatch.setattr(app.state.hub, "listen", tracked_listener)

    def open_page(who, lab="web", since=None, token=None, origin=None):
        c = client(who)
        url = f"/api/events?lab_id={lab}" + (f"&since={since}" if since is not None else "")
        headers = {"Origin": origin} if origin is not None else {}
        socket = stack.enter_context(c.websocket_connect(url, headers=headers))
        sockets.append(socket)
        socket.send_text(token or c.headers["Authorization"].removeprefix("Bearer "))
        return socket

    with ExitStack() as stack:
        stack.callback(app.state.hub.close)
        try:
            yield open_page
        finally:
            # Stop background access checks before another test counts SQL on the shared engine.
            for socket in sockets:
                socket.close()
            for done in subscriptions:
                assert done.wait(timeout=5), "WebSocket listener did not unsubscribe"


def heard(socket):
    return json.loads(socket.receive_text())


def closed(socket):
    with pytest.raises(WebSocketDisconnect) as e:
        socket.receive_text()
    return e.value.code


def test_a_page_hears_its_lab(world, listen):
    page = listen("sam")
    assert heard(page) == {"kind": "ready"}
    events.publish(world.core, "other", "scan.started", scan="x")
    events.publish(world.core, "web", "scan.started", scan="y")
    message = heard(page)
    assert (message["lab_id"], message["kind"], message["data"]) == ("web", "scan.started", {"scan": "y"})


def test_a_student_hears_only_what_is_theirs_and_nobody_hears_their_agent(world, listen):
    ana, sam = listen("ana"), listen("sam")
    assert heard(ana) == heard(sam) == {"kind": "ready"}
    events.publish(world.core, "web", "stage.finished", owner="ben", n=1)
    events.publish(world.core, "web", "message.delta", owner="ana", n=2)
    events.publish(world.core, "web", "stage.finished", owner="ana", n=3)
    assert [heard(ana)["data"]["n"] for _ in range(2)] == [2, 3] and [heard(sam)["data"]["n"] for _ in range(2)] == [1, 3]


def test_a_page_that_comes_back_gets_what_it_missed(world, listen):
    for n in range(3):
        events.publish(world.core, "web", "stage.finished", owner="ana", n=n)
    page = listen("ana", since=1)
    assert [heard(page)["data"]["n"] for _ in range(2)] == [1, 2] and heard(page) == {"kind": "ready"}


def test_who_may_listen(listen):
    assert closed(listen("sam", token="nonsense")) == 4401 and closed(listen("zed")) == 4404


def test_signing_out_closes_the_page(client, listen, monkeypatch):
    monkeypatch.setattr(route, "CHECK_EVERY", 0.05)
    page = listen("ana")
    assert heard(page) == {"kind": "ready"} and client("ana").post("/api/auth/logout").status_code == 204
    assert closed(page) == 4401


def test_leaving_the_lab_closes_the_page(client, listen, monkeypatch):
    monkeypatch.setattr(route, "CHECK_EVERY", 0.05)
    page = listen("ana")
    assert heard(page) == {"kind": "ready"} and client("sam").delete("/api/labs/web/members/ana").status_code == 204
    assert closed(page) == 4401


def test_a_page_too_slow_to_read_is_told_to_load_again():
    import asyncio

    async def flood():
        queue = asyncio.Queue(3)
        for n in range(5):
            events._offer(queue, {"kind": "x", "n": n})
        return [queue.get_nowait() for _ in range(queue.qsize())]
    assert asyncio.run(flood()) == [{"kind": "resync"}, {"kind": "x", "n": 4}]


def test_refresh_cookie_secure_flag_follows_settings(world, app):
    from fastapi.testclient import TestClient

    from tests.world import PASSWORD

    anon = TestClient(app)
    object.__setattr__(world.core.settings, "cookie_secure", True)
    r_sec = anon.post("/api/auth/login", json={"username": "ana", "password": PASSWORD})
    assert r_sec.status_code == 200
    assert "secure" in r_sec.headers["set-cookie"].lower()

    object.__setattr__(world.core.settings, "cookie_secure", False)
    r_dev = anon.post("/api/auth/login", json={"username": "ana", "password": PASSWORD})
    assert r_dev.status_code == 200
    assert "secure" not in r_dev.headers["set-cookie"].lower()
    tok = r_dev.json()["access_token"]
    r_out = anon.post("/api/auth/logout", headers={"Authorization": f"Bearer {tok}"})
    assert r_out.status_code == 204
    assert "secure" not in r_out.headers["set-cookie"].lower()


def test_websocket_ping_pong_keeps_connection_alive_and_truncation_emits_resync(world, listen, monkeypatch):
    monkeypatch.setattr(route, "PING_EVERY", 0.05)
    page = listen("sam")
    assert heard(page) == {"kind": "ready"}
    # Server emits ping; client replies pong; socket stays open and receives subsequent events!
    assert heard(page) == {"kind": "ping"}
    page.send_text("pong")
    events.publish(world.core, "web", "scan.started", scan="after-pong")
    nxt = heard(page)
    while nxt.get("kind") == "ping":
        page.send_text("pong")
        nxt = heard(page)
    assert nxt["kind"] == "scan.started" and nxt["data"]["scan"] == "after-pong"

    # MAX_MISSED truncation triggers a resync frame before ready.
    monkeypatch.setattr(events, "MAX_MISSED", 2)
    for i in range(4):
        events.publish(world.core, "web", "alerts.changed", n=i)
    reconn = listen("sam", since=0)
    frames = []
    while True:
        f = heard(reconn)
        frames.append(f)
        if f.get("kind") == "ready":
            break
    assert any(f.get("kind") == "resync" for f in frames)


def test_labs_listing_and_technical_report_avoid_n_plus_1_and_skills_single_scan(world, monkeypatch):
    from sqlalchemy import event as sa_event

    from autopwn.services import labs as labs_svc
    from autopwn.services import reports as reports_svc
    from autopwn.services import skills as skills_svc

    # Create 4 extra labs and confirm admin labs.listing stays constant queries (<= 2).
    root = world.actor("root")
    for i in range(4):
        labs_svc.create(world.core, root, {"name": f"extra-{i}", "scope": {"in_scope": ["10.0.0.0/24"]}, "roe": {}})
    sql_count = 0

    def _count(*_a, **_kw):
        nonlocal sql_count
        sql_count += 1

    sa_event.listen(world.core.db.engine, "before_cursor_execute", _count)
    try:
        items = labs_svc.listing(world.core, root)
        assert len(items) >= 5
        assert sql_count <= 2
    finally:
        sa_event.remove(world.core.db.engine, "before_cursor_execute", _count)

    # Technical report across 5 findings must not execute 2N queries per finding.
    found(world, "sam", *[("10.0.0.5", 8000 + i, 7.5) for i in range(5)])
    sql_count = 0
    sa_event.listen(world.core.db.engine, "before_cursor_execute", _count)
    try:
        reports_svc.create(world.core, world.actor("sam"), "web", "technical")
        # Without batching, 5 findings = 10+ extra queries; batched stays <= 18 total including
        # audit/insert and the constant user_permission_overrides lookup in effective_permissions.
        assert sql_count <= 18
    finally:
        sa_event.remove(world.core.db.engine, "before_cursor_execute", _count)

    # skills.for_services calls listing() ONCE, not 3 times.
    calls = 0
    orig_listing = skills_svc.listing

    def _counted_listing(core, actor):
        nonlocal calls
        calls += 1
        return orig_listing(core, actor)

    monkeypatch.setattr(skills_svc, "listing", _counted_listing)
    skills_svc.for_services(world.core, root, ["http"])
    assert calls == 1


def test_websocket_rejects_cross_origin_and_null_origin_and_csp_blocks_objects(client, listen):
    # Cross-origin WS handshake -> rejected (CSWSH defense)
    c = client("ana")
    with pytest.raises(WebSocketDisconnect) as exc_evil:
        with c.websocket_connect("/api/events?lab_id=web", headers={"Origin": "https://evil.example"}):
            pass
    assert exc_evil.value.code == 4403

    with pytest.raises(WebSocketDisconnect) as exc_null:
        with c.websocket_connect("/api/events?lab_id=web", headers={"Origin": "null"}):
            pass
    assert exc_null.value.code == 4403

    assert heard(listen("ana", origin="http://testserver")) == {"kind": "ready"}

    # CSP header includes object-src 'none'
    resp = c.get("/api/labs/web")
    csp = resp.headers.get("content-security-policy", "")
    assert "object-src 'none'" in csp


def test_user_and_me_permission_override_endpoints(client):
    root, vic, ana = client("root"), client("vic"), client("ana")

    # /me/permissions works for everyone; non-member lab is 404
    me_ana = ana.get("/api/me/permissions", params={"lab_id": "web"})
    assert me_ana.status_code == 200 and me_ana.json()["role"] == "student"
    assert ana.get("/api/me/permissions", params={"lab_id": "other"}).status_code == 404

    # Only admin manages /users/{id}/permissions
    assert ana.get("/api/users/ben/permissions").status_code == 403
    assert vic.put("/api/users/ben/permissions/scans.start", json={"effect": "deny"}).status_code == 403

    # Admin sets and clears override; viewer mutating allow is 400
    put = root.put("/api/users/ben/permissions/scans.start", json={"effect": "deny", "reason": "cooldown"})
    assert put.status_code == 200 and put.json()["effective"]["scans.start"] == "none"
    got = root.get("/api/users/ben/permissions", params={"lab_id": "web"})
    assert got.status_code == 200 and got.json()["effective"]["scans.start"] == "none"
    assert root.delete("/api/users/ben/permissions/scans.start").status_code == 204
    assert root.get("/api/users/ben/permissions").json()["effective"]["scans.start"] == "slice"
    assert root.put("/api/users/vic/permissions/tools.browser_eval", json={"effect": "allow"}).status_code == 400
    assert root.put("/api/users/root/permissions/scans.start", json={"effect": "deny"}).status_code == 400


def test_my_approvals_request_status_validation_autonomy_and_openapi_schemas(world, client, app):
    from autopwn.db.tables import Approval

    with world.core.db.session() as s:
        s.add(Approval(lab_id="web", technique="nuclei", target="10.0.0.5", requested_by="ana"))
        s.add(Approval(lab_id="web", technique="nuclei", target="10.0.0.6", requested_by="ben"))
    mine = client("ana").get("/api/labs/web/approvals/mine")
    assert mine.status_code == 200
    assert len(mine.json()["items"]) == 1 and mine.json()["items"][0]["requested_by"] == "ana"
    assert client("zed").get("/api/labs/web/approvals/mine").status_code == 404

    # /requests?status= validated with Literal
    assert client("root").get("/api/requests", params={"status": "pending"}).status_code == 200
    assert client("root").get("/api/requests", params={"status": "bogus"}).status_code == 422

    # LabDetail exposes autonomy_mode + auto_approve_intrusive inside roe
    updated = client("root").patch("/api/labs/web", json={
        "roe": {"allowed": ["discovery", "web"], "rate": "balanced",
                "autonomy_mode": "cyber_range_auto", "auto_approve_intrusive": True},
    })
    assert updated.status_code == 200
    assert updated.json()["roe"]["autonomy_mode"] == "cyber_range_auto"
    assert updated.json()["roe"]["auto_approve_intrusive"] is True

    # LabChange does not reset locked when omitted
    assert client("root").patch("/api/labs/web", json={"locked": True}).json()["locked"] is True
    assert client("root").patch("/api/labs/web", json={"name": "WebRenamed"}).json()["locked"] is True

    # ScheduleCreate rejects missing kind/targets; SchedulePatch allows partial update
    assert client("sam").post("/api/labs/web/schedules", json={}).status_code == 422

    # OpenAPI components.schemas includes typed models + WS event models
    schemas = app.openapi()["components"]["schemas"]
    for name in (
        "EventMessageOut", "WsControlOut", "ScopeOut", "EngagementOut", "WindowOut", "AuthorizationOut",
        "PlanStateOut", "PlanOut", "ModeOut", "LlmConfigOut", "CatalogStatusOut", "ModelIdOut",
        "ModelTestQueuedOut", "ModelTestResultOut", "LlmUsageOut", "LabBudgetOut",
        "UserPermissionsOut", "MyPermissionsOut", "ScheduleCreate", "SchedulePatch",
    ):
        assert name in schemas, f"missing OpenAPI schema {name}"


def test_lab_change_nullable_rules_hosts_and_empty_scope_create(client, app):
    lab_change = app.openapi()["components"]["schemas"]["LabChange"]
    props = lab_change["properties"]
    assert "hosts" in props
    assert "default" not in props["scope"]
    assert "default" not in props["roe"]
    assert not lab_change.get("required")

    root = client("root")
    before = root.get("/api/labs/web").json()
    assert root.patch("/api/labs/web", json={"hosts": None}).status_code == 422

    renamed = root.patch("/api/labs/web", json={"name": "Web Renamed"}).json()
    assert renamed["name"] == "Web Renamed"
    assert renamed["scope"] == before["scope"]
    assert renamed["roe"] == before["roe"]
    assert renamed["hosts"] == before["hosts"]

    rehosted = root.patch("/api/labs/web", json={"hosts": {"app.lab": "10.0.0.8"}}).json()
    assert rehosted["hosts"] == {"app.lab": "10.0.0.8"}
    assert rehosted["scope"] == before["scope"]
    assert rehosted["roe"] == before["roe"]
    assert rehosted["name"] == "Web Renamed"

    empty = root.post("/api/labs", json={"name": "Empty Lab", "scope": {"in_scope": [], "out_of_scope": []}})
    assert empty.status_code == 400 and empty.json()["code"] == "empty_scope"

    created = root.post("/api/labs", json={"name": "Valid Lab", "scope": {"in_scope": ["10.9.0.0/24"], "out_of_scope": []}})
    assert created.status_code == 201 and created.json()["scope"]["in_scope"] == ["10.9.0.0/24"]


def test_delete_lab_authorization_endpoint(client):
    assert client("zed").delete("/api/labs/web/authorization").status_code == 404
    for who in ("sam", "vic", "ana"):
        assert client(who).delete("/api/labs/web/authorization").status_code == 403

    root = client("root")
    old_auth = root.get("/api/labs/web").json()["authorization"]
    assert old_auth is not None

    cleared = root.delete("/api/labs/web/authorization")
    assert cleared.status_code == 204 and cleared.content == b""

    after = root.get("/api/labs/web").json()
    assert after["authorized"] is False and after["authorization"] is None

    audit_items = root.get("/api/labs/web/audit", params={"action": "lab.authorization_cleared"}).json()["items"]
    assert len(audit_items) == 1 and audit_items[0]["data"]["before"] == old_auth

    assert root.delete("/api/labs/web/authorization").status_code == 204


def test_delete_lab_blocked_by_active_tool_run_or_agent_session(world, client):
    from autopwn.db.tables import AgentSession, ToolRun

    with world.core.db.session() as s:
        run = ToolRun(lab_id="web", owner_id="ana", tool="nmap_scan", klass="touch", status="queued")
        s.add(run)
        s.flush()
        run_id = run.id

    root = client("root")
    busy_run = root.delete("/api/labs/web")
    assert busy_run.status_code == 409 and busy_run.json()["code"] == "lab_busy"

    world.change(ToolRun, run_id, status="completed")
    with world.core.db.session() as s:
        sess = AgentSession(lab_id="web", owner_id="ana", status="awaiting_approval")
        s.add(sess)
        s.flush()
        sess_id = sess.id

    busy_sess = root.delete("/api/labs/web")
    assert busy_sess.status_code == 409 and busy_sess.json()["code"] == "lab_busy"

    world.change(AgentSession, sess_id, status="idle")
    assert root.delete("/api/labs/web").status_code == 204


def test_sse_stream_auth_rbac_replay_and_disconnect(world, client, app, monkeypatch):
    import asyncio

    from fastapi.testclient import TestClient

    # Unauthenticated -> 401; unauthorized lab -> 404
    anon = TestClient(app)
    assert anon.get("/api/events/stream", params={"lab_id": "web"}).status_code == 401
    assert client("zed").get("/api/events/stream", params={"lab_id": "web"}).status_code == 404

    # Replay missed events + ready + live event + ping, stopping when client disconnects.
    monkeypatch.setattr(route, "PING_EVERY", 0.05)
    monkeypatch.setattr(route, "STREAM_POLL_MAX", 0.05)
    for n in range(3):
        events.publish(world.core, "web", "stage.finished", owner="ana", n=n)

    class _FakeState:
        hub = app.state.hub

    class _FakeApp:
        state = _FakeState()

    class _FakeRequest:
        app = _FakeApp()

        def __init__(self):
            self.checks = 0

        async def is_disconnected(self) -> bool:
            self.checks += 1
            return self.checks > 4

    async def collect() -> list[dict]:
        req = _FakeRequest()
        actor = world.actor("ana")
        aud = events.audience(world.core, actor, "web")
        frames: list[dict] = []
        async for chunk in route._sse_stream(req, world.core, actor, aud, since=1):
            assert chunk.startswith("data: ") and chunk.endswith("\n\n")
            frames.append(json.loads(chunk[6:].strip()))
            if frames[-1].get("kind") == "ready":
                events.publish(world.core, "web", "stage.finished", owner="ana", n=99)
        return frames

    frames = asyncio.run(collect())
    replayed = [f["data"]["n"] for f in frames if f.get("kind") == "stage.finished"]
    assert 1 in replayed and 2 in replayed and 99 in replayed
    assert any(f.get("kind") == "ready" for f in frames)
    assert any(f.get("kind") == "ping" for f in frames)
