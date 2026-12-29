"""Lab access requests over the API: discover a lab, request to join, an admin approves or
rejects. A pending requester gains nothing; the catalog never leaks a lab's rules."""
from __future__ import annotations


def test_a_student_requests_through_the_catalog(client):
    zed = client("zed")  # a student, not in the "web" lab
    made = zed.post("/api/catalog/web/request", json={"note": "please"})
    assert made.status_code == 201
    assert made.json()["status"] == "pending" and made.json()["lab_id"] == "web"
    cat = {c["lab_id"]: c for c in zed.get("/api/catalog").json()}
    assert cat["web"]["status"] == "pending" and cat["web"]["name"] == "Web lab"
    assert cat["other"]["status"] == "member"  # zed already belongs to "other"
    # The catalog shows name and supervisor only — never scope, hosts or rules.
    assert set(cat["web"]) == {"lab_id", "name", "supervisor", "status"}


def test_a_pending_requester_still_cannot_see_the_lab(client):
    zed = client("zed")
    zed.post("/api/catalog/web/request", json={})
    assert zed.get("/api/labs/web").status_code == 404           # isolation intact
    assert "web" not in {lab["id"] for lab in zed.get("/api/labs").json()}
    assert zed.get("/api/labs/web/findings").status_code == 404


def test_requesting_a_lab_you_already_belong_to_conflicts(client):
    assert client("ana").post("/api/catalog/web/request", json={}).status_code == 409


def test_only_a_student_may_request(client):
    for who in ("root", "sam", "vic"):  # admin, supervisor, viewer
        assert client(who).post("/api/catalog/web/request", json={}).status_code == 403


def test_an_admin_approves_and_the_student_can_then_work(client):
    client("zed").post("/api/catalog/web/request", json={})
    root = client("root")
    assert ("web", "zed") in {(r["lab_id"], r["user"]) for r in root.get("/api/requests").json()}
    assert root.post("/api/requests/web/zed/approve").json()["status"] == "approved"
    zed = client("zed")
    assert "web" in {lab["id"] for lab in zed.get("/api/labs").json()}  # now a member
    assert zed.get("/api/labs/web").status_code == 200
    # The outcome that matters: the approved student can actually open an agent session here.
    assert zed.post("/api/agent/sessions", json={"lab_id": "web"}).status_code == 201


def test_an_admin_rejects_and_nothing_is_granted(client):
    client("zed").post("/api/catalog/web/request", json={})
    assert client("root").post("/api/requests/web/zed/reject").json()["status"] == "rejected"
    zed = client("zed")
    assert "web" not in {lab["id"] for lab in zed.get("/api/labs").json()}
    assert zed.get("/api/labs/web").status_code == 404


def test_only_an_admin_decides(client):
    client("zed").post("/api/catalog/web/request", json={})
    for who in ("sam", "vic", "ana"):  # supervisor, viewer, student
        assert client(who).post("/api/requests/web/zed/approve").status_code == 403
        assert client(who).post("/api/requests/web/zed/reject").status_code == 403
