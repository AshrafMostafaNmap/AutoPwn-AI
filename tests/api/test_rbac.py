"""T7.5: every endpoint, for every role. A lab that is not yours is 404, an action your role lacks is 403.

Each row: method, path, body, and the answers for admin, supervisor, viewer, student (of the lab "web"),
then for a supervisor and a student of another lab.
"""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.tables import Alert, Approval, AssetRow, EvidenceRow, ScanRow, ScanSchedule
from autopwn.services import reports
from tests.services.test_findings import found
from tests.world import PASSWORD

WHO = ("root", "sam", "vic", "ana", "sue", "zed")
NO, GONE = 403, 404
NEW_LAB = {"name": "Third", "scope": {"in_scope": ["10.5.0.0/24"], "out_of_scope": []}}
SCHEDULE = {"targets": ["web.lab"], "kind": "hours", "every_hours": 6}

MATRIX = [
    # accounts
    ("GET", "/me", None, 200, 200, 200, 200, 200, 200),
    ("GET", "/me/permissions", None, 200, 200, 200, 200, 200, 200),
    ("PATCH", "/me", {"display_name": "X"}, 200, 200, 200, 200, 200, 200),
    ("GET", "/me/sessions", None, 200, 200, 200, 200, 200, 200),
    ("GET", "/me/tokens", None, 200, 200, 200, 200, 200, 200),
    ("POST", "/me/tokens", {"name": "t"}, 201, 201, NO, 201, 201, 201),
    ("GET", "/users", None, 200, NO, NO, NO, NO, NO),
    ("POST", "/users", {"username": "someone", "role": "viewer"}, 201, NO, NO, NO, NO, NO),
    ("POST", "/users/import", {"csv": "n1"}, 200, NO, NO, NO, NO, NO),
    ("GET", "/users/ben", None, 200, NO, NO, NO, NO, NO),
    ("PATCH", "/users/ben", {"group_name": "G"}, 200, NO, NO, NO, NO, NO),
    ("POST", "/users/ben/reset-password", None, 200, 200, NO, NO, GONE, NO),
    ("POST", "/users/vic/reset-password", None, 200, GONE, NO, NO, GONE, NO),
    ("POST", "/users/ben/active", {"active": False}, 200, NO, NO, NO, NO, NO),
    ("POST", "/users/vic/role", {"role": "supervisor"}, 200, NO, NO, NO, NO, NO),
    ("GET", "/users/ben/permissions", None, 200, NO, NO, NO, NO, NO),
    ("PUT", "/users/ben/permissions/scans.start", {"effect": "deny"}, 200, NO, NO, NO, NO, NO),
    ("DELETE", "/users/ben/permissions/scans.start", None, 204, NO, NO, NO, NO, NO),
    # labs
    ("GET", "/labs", None, 200, 200, 200, 200, 200, 200),
    ("POST", "/labs", NEW_LAB, 201, NO, NO, NO, NO, NO),
    ("GET", "/labs/web", None, 200, 200, 200, 200, GONE, GONE),
    ("PATCH", "/labs/web", {"name": "Web 2"}, 200, NO, NO, NO, GONE, GONE),
    ("PUT", "/labs/web/authorization", {"authorized_by": "D", "ref": "r"}, 200, NO, NO, NO, GONE, GONE),
    ("DELETE", "/labs/web/authorization", None, 204, NO, NO, NO, GONE, GONE),
    ("PUT", "/labs/web/hosts", {"a.lab": "10.0.0.7"}, 200, NO, NO, NO, GONE, GONE),
    ("POST", "/labs/web/unlock", None, 200, NO, NO, NO, GONE, GONE),
    ("GET", "/labs/web/overview", None, 200, 200, 200, NO, GONE, GONE),
    ("GET", "/labs/web/members", None, 200, 200, NO, NO, GONE, GONE),
    ("POST", "/labs/web/members", {"username": "zed"}, 201, 201, NO, NO, GONE, GONE),
    ("POST", "/labs/web/members", {"student": {"username": "fresh"}}, 201, 201, NO, NO, GONE, GONE),
    ("POST", "/labs/web/members", {"username": "sue", "access": "supervisor"}, 201, NO, NO, NO, GONE, GONE),
    ("POST", "/labs/web/members/import", {"csv": "n2"}, 200, 200, NO, NO, GONE, GONE),
    ("PUT", "/labs/web/members/ben/permissions", {"ai": False}, 200, 200, NO, NO, GONE, GONE),
    ("PUT", "/labs/web/members/ben/slice", {"slice": ["10.0.0.5"]}, 200, 200, NO, NO, GONE, GONE),
    ("POST", "/labs/web/members/slices/preview", {"csv": "username,slice\nben,10.0.0.5\n"}, 200, 200, NO, NO, GONE, GONE),
    ("POST", "/labs/web/members/slices/apply", {"csv": "username,slice\nben,10.0.0.5\n", "snapshot_hash": "0" * 64}, 409, 409, NO, NO, GONE, GONE),
    ("DELETE", "/labs/web/members/ben", None, 204, 204, NO, NO, GONE, GONE),
    ("GET", "/labs/web/assets", None, 200, 200, 200, 200, GONE, GONE),
    ("PATCH", "/assets/{asset}", {"criticality": "high"}, 204, 204, NO, NO, GONE, GONE),
    # scans
    ("GET", "/labs/web/scans", None, 200, 200, 200, 200, GONE, GONE),
    ("POST", "/scans", {"lab_id": "web", "targets": ["10.0.0.5"]}, 202, 202, NO, 202, GONE, GONE),
    ("GET", "/scans/s1-ana", None, 200, 200, 200, 200, GONE, GONE),
    ("POST", "/scans/s1-ana/cancel", None, 200, 200, NO, 200, GONE, GONE),
    ("GET", "/labs/web/schedules", None, 200, 200, 200, NO, GONE, GONE),
    ("POST", "/labs/web/schedules", SCHEDULE, 201, 201, NO, NO, GONE, GONE),
    ("PATCH", "/schedules/{schedule}", {"enabled": False}, 200, 200, NO, NO, GONE, GONE),
    ("DELETE", "/schedules/{schedule}", None, 204, 204, NO, NO, GONE, GONE),
    # findings
    ("GET", "/labs/web/findings", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/findings/{finding}", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/findings/{finding}/evidence/{sha}", None, 200, 200, 200, NO, GONE, GONE),
    ("POST", "/findings/{finding}/status", {"status": "false_positive", "reason": "x"}, 204, 204, NO, NO, GONE, GONE),
    ("POST", "/findings/{finding}/remediation", {"note": "x"}, 204, 204, NO, NO, GONE, GONE),
    ("POST", "/findings/{finding}/defensive", {"outcome": "logged"}, 201, 201, NO, NO, GONE, GONE),
    ("POST", "/findings/{finding}/retest", None, 202, 202, NO, 202, GONE, GONE),
    ("POST", "/findings/{seen}/signoff", {}, 204, 204, NO, NO, GONE, GONE),
    ("GET", "/labs/web/approvals", None, 200, 200, 200, NO, GONE, GONE),
    ("GET", "/labs/web/approvals/mine", None, 200, 200, 200, 200, GONE, GONE),
    ("POST", "/approvals/{approval}/decide", {"approve": True}, 204, 204, NO, NO, GONE, GONE),
    ("GET", "/labs/web/budget", None, 200, 200, NO, 200, GONE, GONE),
    ("PUT", "/labs/web/budget", {"lab_budget": 1000}, 200, NO, NO, NO, NO, NO),
    # reports, alerts, audit, system
    ("GET", "/labs/web/reports", None, 200, 200, 200, 200, GONE, GONE),
    ("POST", "/labs/web/reports", {"kind": "executive"}, 201, 201, NO, 201, GONE, GONE),
    ("GET", "/reports/{report}/download", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/labs/web/iocs", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/labs/web/exports/attack-layer", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/labs/web/exports/sarif", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/labs/web/exports/iocs", None, 200, 200, 200, 200, GONE, GONE),
    ("GET", "/labs/web/alerts", None, 200, 200, 200, NO, GONE, GONE),
    ("POST", "/alerts/{alert}/ack", None, 200, 200, NO, NO, GONE, GONE),
    ("GET", "/labs/web/audit", None, 200, 200, 200, NO, GONE, GONE),
    ("GET", "/audit", None, 200, NO, NO, NO, NO, NO),
    ("GET", "/audit/verify", None, 200, 200, 200, NO, 200, NO),
    ("GET", "/audit/export", None, 200, NO, NO, NO, NO, NO),
    ("GET", "/audit/export?lab_id=web", None, 200, 200, 200, NO, GONE, GONE),
    ("GET", "/stats", None, 200, NO, NO, NO, NO, NO),
    ("DELETE", "/labs/other", None, 204, GONE, GONE, GONE, NO, NO),
]
# Routes the matrix leaves out, and where they are tested instead.
ELSEWHERE = {
    ("POST", "/auth/login"), ("POST", "/auth/refresh"), ("POST", "/auth/logout"), ("GET", "/health"),    # test_basics
    ("POST", "/me/password"), ("DELETE", "/me/sessions/{session_id}"), ("DELETE", "/me/tokens/{token_id}"),
    # agent + ai: owner-scoped, covered in test_agent_api.py
    ("GET", "/agent/tools"), ("GET", "/agent/sessions"), ("POST", "/agent/sessions"), ("GET", "/agent/sessions/*"), ("PATCH", "/agent/sessions/*"),
    ("POST", "/agent/sessions/*/archive"), ("DELETE", "/agent/sessions/*"),
    ("POST", "/agent/sessions/*/messages"), ("POST", "/agent/sessions/*/resume"), ("POST", "/agent/sessions/*/cancel"), ("POST", "/agent/sessions/*/compact"),
    ("GET", "/agent/sessions/*/plan"), ("POST", "/agent/sessions/*/plan/approve"), ("POST", "/agent/sessions/*/plan/reopen"),
    ("POST", "/agent/sessions/*/tasks/*/skip"), ("GET", "/agent/sessions/*/tool-runs"), ("GET", "/agent/sessions/*/flows"),
    ("GET", "/agent/sessions/*/artifacts/*"), ("GET", "/agent/sessions/*/artifacts/*/json"), ("POST", "/agent/sessions/*/attachments"),
    ("GET", "/agent/tool-runs/*"), ("GET", "/agent/flows/*"), ("POST", "/findings/*/explain"), ("POST", "/scans/*/summary"), ("GET", "/llm/available"),
    # /llm admin, covered in test_llm_api.py
    ("GET", "/llm/config"), ("GET", "/llm/catalog"), ("POST", "/llm/catalog/refresh"), ("PUT", "/llm/models/*"), ("DELETE", "/llm/models/*"),
    ("PUT", "/llm/keys/*"), ("DELETE", "/llm/keys/*"), ("PUT", "/llm/defaults"), ("POST", "/llm/test"), ("GET", "/llm/test/*"), ("GET", "/llm/usage"),
    # /skills layered scopes, covered in test_skills_api.py
    ("GET", "/skills"), ("GET", "/skills/*/*"), ("PUT", "/skills/*/*"),
    ("POST", "/skills/*/upload"), ("DELETE", "/skills/*/*"),
    # lab access requests: membership-independent (a non-member reaches them), covered in test_lab_requests.py
    ("GET", "/catalog"), ("POST", "/catalog/*/request"), ("GET", "/requests"),
    ("POST", "/requests/*/*/approve"), ("POST", "/requests/*/*/reject"),
    # live events SSE stream, covered in test_labs_and_events.py
    ("GET", "/events/stream"),
}


@pytest.fixture
def things(world):
    """Work of ana's in the lab "web", and the ids the paths name."""
    finding, seen = found(world, "ana", ("10.0.0.5", 80, 9.8), ("10.0.0.5", 21, 5.0))
    sha = world.core.files.put(b"raw")
    with world.core.db.session() as s:
        from autopwn.db.tables import FindingRow
        s.get(FindingRow, seen).status = "not_observed"
        s.get(ScanRow, "s1-ana").status = "awaiting_approval"
        schedule = ScanSchedule(lab_id="web", owner_id="sam", next_run=9e9, **SCHEDULE)
        approval = Approval(lab_id="web", scan_id="s1-ana", finding_id=finding, technique="x", target="10.0.0.5", requested_by="ana")
        alert = Alert(lab_id="web", kind="regression", severity="high", message="x")
        s.add_all([schedule, approval, alert, EvidenceRow(finding_id=finding, kind="proof", sha256=sha, path="x")])
        s.flush()
        ids = {"schedule": schedule.id, "approval": approval.id, "alert": alert.id}
        asset = s.scalars(select(AssetRow.id)).one()
    report = reports.create(world.core, world.actor("ana"), "web", "technical")
    return {**ids, "finding": finding, "seen": seen, "sha": sha, "asset": asset, "report": report.id}


@pytest.mark.parametrize("row", MATRIX, ids=lambda row: f"{row[0]} {row[1]}")
def test_every_endpoint_for_every_role(things, client, row):
    method, path, body, *expected = row
    path = "/api" + path.format(**things)
    # Those who may not go first, so nothing has changed yet when those who may have their turn.
    turns = sorted(zip(WHO, expected, strict=True), key=lambda turn: turn[1] < 400)
    for who, status in turns:
        if status < 400 and turns_already(turns, who):
            continue
        answer = client(who).request(method, path, json=body)
        assert answer.status_code == status, f"{who}: {answer.status_code} {answer.text[:300]}"
        if status >= 400:
            assert set(answer.json()) == {"code", "message"}


def turns_already(turns, who):
    """Only the first allowed role really makes a change: doing it twice would fail for another reason."""
    return next(name for name, status in turns if status < 400) != who


@pytest.mark.parametrize("who", ["root", "sam", "vic", "ana"])
def test_every_allowed_read_works_for_each_role(things, client, who):
    for method, path, _, *expected in MATRIX:
        if method == "GET":
            answer = client(who).get("/api" + path.format(**things))
            assert answer.status_code == expected[WHO.index(who)], (path, answer.text[:200])


def test_the_matrix_forgets_no_endpoint(app):
    """A new route must say who may use it."""
    covered = {(method, _shape(path)) for method, path, *_ in MATRIX} | {(m, _shape(p)) for m, p in ELSEWHERE}
    served = {(method.upper(), _shape(path.removeprefix("/api"))) for path, item in app.openapi()["paths"].items() for method in item}
    assert served == covered


def _shape(path: str) -> str:
    """/labs/web/members/ben and /labs/{lab_id}/members/{user_id} are the same route."""
    known = {"me", "users", "labs", "assets", "scans", "schedules", "findings", "approvals", "reports", "alerts", "audit", "stats", "auth",
             "health", "login", "refresh", "logout", "password", "sessions", "tokens", "import", "reset-password", "active", "role",
             "authorization", "hosts", "unlock", "overview", "members", "permissions", "slice", "slices", "preview", "apply", "cancel", "evidence", "status",
             "remediation", "defensive", "retest", "signoff", "decide", "download", "ack", "verify", "export",
             "iocs", "exports", "attack-layer", "sarif", "requests", "request", "reject", "mine", "budget", "usage", "archive",
             "agent", "tools", "messages", "resume", "compact", "plan", "approve", "reopen", "tasks", "skip",
             "tool-runs", "flows", "artifacts", "json", "explain", "summary", "available", "llm", "config", "catalog", "models", "keys", "defaults", "test",
             "events", "stream"}
    return "/".join(part if part in known else "*" for part in path.split("?")[0].strip("/").split("/"))


def test_a_classmates_work_does_not_exist(things, client):
    """tests/specs/isolation.json."""
    ben = client("ben")
    for path in ("/findings/{finding}", "/scans/s1-ana", "/reports/{report}/download"):
        assert ben.get("/api" + path.format(**things)).status_code == 404
    assert ben.post("/api/scans/s1-ana/cancel").status_code == 404
    assert ben.post("/api/findings/{finding}/retest".format(**things)).status_code == 404
    assert ben.post("/api/findings/{finding}/defensive".format(**things), json={"outcome": "logged"}).status_code == 404
    for path in ("findings", "scans", "reports", "iocs"):
        assert ben.get(f"/api/labs/web/{path}").json()["items"] == []


def test_tokens_and_sessions_belong_to_one_user(client):
    ana, ben = client("ana"), client("ben")
    made = ana.post("/api/me/tokens", json={"name": "laptop"}).json()
    assert made["value"].startswith("apt_") and "value" not in ana.get("/api/me/tokens").json()[0]
    session = ana.get("/api/me/sessions").json()[0]
    assert session["current"] and ben.get("/api/me/tokens").json() == []
    assert ben.delete(f"/api/me/tokens/{made['id']}").status_code == 404
    assert ben.delete(f"/api/me/sessions/{session['id']}").status_code == 404
    assert ana.delete(f"/api/me/tokens/{made['id']}").status_code == 204
    assert ana.delete(f"/api/me/sessions/{session['id']}").status_code == 204
    assert ana.get("/api/me").status_code == 401


def test_an_mcp_token_does_not_open_the_api(client, anyone):
    value = client("ana").post("/api/me/tokens", json={"name": "laptop"}).json()["value"]
    assert anyone.get("/api/me", headers={"Authorization": f"Bearer {value}"}).status_code == 401


def test_changing_the_password(client, anyone):
    ana = client("ana")
    assert ana.post("/api/me/password", json={"current": PASSWORD, "new": "short"}).json()["code"] == "weak_password"
    assert ana.post("/api/me/password", json={"current": PASSWORD, "new": "a-brand-new-one-9"}).status_code == 204
    assert anyone.post("/api/auth/login", json={"username": "ana", "password": "a-brand-new-one-9"}).status_code == 200
