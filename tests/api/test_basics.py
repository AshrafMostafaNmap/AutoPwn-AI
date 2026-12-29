"""Signing in over HTTP, the shape of errors, and what every answer carries (03 section 6)."""
from __future__ import annotations

import subprocess
import sys
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from autopwn.db.tables import User
from tests.services.test_findings import found
from tests.world import PASSWORD


def test_signing_in_sets_a_cookie_no_script_can_read(anyone):
    answer = anyone.post("/api/auth/login", json={"username": "ana", "password": PASSWORD})
    cookie = answer.headers["set-cookie"].lower()
    assert all(flag in cookie for flag in ("httponly", "secure", "samesite=strict", "path=/api/auth"))
    assert answer.json()["user"] == {"id": "ana", "username": "ana", "role": "student", "display_name": "", "must_change": False}
    assert "refresh" not in answer.text
    assert anyone.post("/api/auth/refresh").status_code == 200


def test_signing_out_ends_it(client):
    ana = client("ana")
    assert ana.get("/api/labs/web/findings").status_code == 200 and ana.post("/api/auth/logout").status_code == 204
    assert ana.get("/api/labs/web/findings").status_code == 401 and ana.post("/api/auth/refresh").status_code == 401


@pytest.mark.parametrize("method,path,body,status,code", [
    ("POST", "/api/auth/login", {"username": "ana", "password": "wrong-password"}, 401, "bad_credentials"),
    ("POST", "/api/auth/login", {"username": "ana"}, 422, "invalid"), ("POST", "/api/auth/refresh", None, 401, "not_signed_in"),
    ("GET", "/api/labs/web/findings", None, 401, "not_signed_in"), ("GET", "/api/nope", None, 404, "not_found"),
    ("PUT", "/api/auth/login", None, 405, "method_not_allowed")])
def test_every_error_has_a_code_and_a_message(anyone, method, path, body, status, code):
    answer = anyone.request(method, path, json=body)
    assert answer.status_code == status and answer.json()["code"] == code and set(answer.json()) == {"code", "message"}


def test_a_lock_says_how_long_to_wait(anyone):
    for _ in range(6):
        answer = anyone.post("/api/auth/login", json={"username": "ana", "password": "wrong-password"})
    assert answer.status_code == 429 and answer.json()["code"] == "locked" and int(answer.headers["retry-after"]) > 0


def test_a_bug_shows_no_details(app, client, monkeypatch):
    from autopwn.services import findings

    def broken(*args, **kw):
        raise RuntimeError("secret detail")
    monkeypatch.setattr(findings, "listing", broken)
    answer = client("sam").get("/api/labs/web/findings")
    assert answer.status_code == 500 and answer.json()["code"] == "internal" and "secret" not in answer.text


def test_a_body_has_a_limit_even_without_a_length(anyone):
    big = b'{"username": "' + b"x" * 3_000_000
    assert anyone.post("/api/auth/login", content=big).status_code == 413
    assert anyone.post("/api/auth/login", content=iter([big])).json()["code"] == "too_large"


def test_answers_are_not_cached_framed_or_shared_with_other_sites(anyone):
    answer = anyone.get("/api/health", headers={"Origin": "https://evil.example"})
    assert answer.headers["cache-control"] == "no-store" and answer.headers["x-frame-options"] == "DENY"
    assert "access-control-allow-origin" not in answer.headers and answer.headers["x-content-type-options"] == "nosniff"


def test_a_temporary_password_must_be_changed_first(world, client):
    world.change(User, "ana", must_change=True)
    answer = client("ana").get("/api/labs/web/findings")
    assert answer.status_code == 403 and answer.json()["code"] == "password_change_required"


def test_health_is_open_and_honest(world, app, anyone):
    from autopwn import __version__

    assert anyone.get("/api/health").json() == {"status": "ok", "version": __version__, "database": True, "queue": True}
    app.state.core = replace(world.core, redis=None)
    answer = anyone.get("/api/health")
    assert answer.status_code == 503 and answer.json()["queue"] is False


def test_a_scan_from_request_to_list(world, client):
    ana = client("ana")
    answer = ana.post("/api/scans", json={"lab_id": "web", "targets": ["web.lab"], "rate_profile": "quiet"})
    scan = answer.json()
    assert answer.status_code == 202 and scan["status"] == "queued" and world.queue.sent == [("autopwn.scan", scan["id"])]
    assert ana.get(f"/api/scans/{scan['id']}").json()["stages"] == []
    assert [s["id"] for s in ana.get("/api/labs/web/scans").json()["items"]] == [scan["id"]]
    assert ana.post(f"/api/scans/{scan['id']}/cancel").json()["status"] == "cancelled"
    refused = ana.post("/api/scans", json={"lab_id": "web", "targets": ["8.8.8.8"]})
    assert refused.status_code == 403 and refused.json()["code"] == "out_of_scope"
    assert ana.post("/api/scans", json={"lab_id": "web", "targets": ["web.lab"], "flags": "-sS"}).status_code == 422


def test_findings_are_read_page_by_page(world, client):
    found(world, "ana", *[("10.0.0.5", port, 5.0 + port / 100) for port in range(1, 6)])
    ana, seen, after = client("ana"), [], None
    while True:
        page = ana.get("/api/labs/web/findings", params={"limit": 2, **({"after": after} if after else {})}).json()
        seen += [f["port"] for f in page["items"]]
        if not (after := page["next"]):
            break
    assert seen == [5, 4, 3, 2, 1]
    assert ana.get("/api/labs/web/findings", params={"after": "nonsense"}).status_code == 400
    assert ana.get("/api/labs/web/findings", params={"limit": 5000}).status_code == 422


def test_another_lab_does_not_exist(client):
    answer = client("zed").get("/api/labs/web/findings")
    assert answer.status_code == 404 and answer.json() == client("zed").get("/api/labs/nope/findings").json()


def test_the_api_never_loads_a_model_library():
    """A7."""
    code = "import sys, autopwn.api.app; sys.exit('litellm' in sys.modules or 'autopwn.adapters' in sys.modules)"
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


def test_closing_the_app_closes_the_database(app):
    with TestClient(app, base_url="https://testserver") as c:
        assert c.get("/api/health").status_code == 200
