"""API tests for Track 2 Purple Team endpoints: defensive outcomes, IOC feed, ATT&CK, SARIF, IOC exports."""
from __future__ import annotations

import json

from autopwn.domain import sha256_bytes
from tests.services.test_findings import found


def test_defensive_outcome_and_purple_exports_api(world, client):
    [f_ana] = found(world, "ana", ("10.0.0.5", 80, 9.1))
    [f_ben] = found(world, "ben", ("10.0.0.6", 22, 6.4))

    # Viewer and student rejected 403 on defensive outcome mutation
    assert client("vic").post(f"/api/findings/{f_ana}/defensive", json={"outcome": "alerted"}).status_code == 403
    assert client("ana").post(f"/api/findings/{f_ana}/defensive", json={"outcome": "alerted"}).status_code == 403
    assert client("ben").post(f"/api/findings/{f_ana}/defensive", json={"outcome": "alerted"}).status_code == 404

    # Supervisor records baseline + improved outcome
    r1 = client("sam").post(
        f"/api/findings/{f_ana}/defensive",
        json={"outcome": "logged", "detection_latency_s": 60, "detection_rule": "SIEM-101", "attack_techniques": ["T1190"], "new_cycle": True},
    )
    assert r1.status_code == 201
    assert r1.json()["outcome"] == "logged"
    assert r1.json()["cycle"] == 1

    world.clock.now += 45
    r2 = client("sam").post(
        f"/api/findings/{f_ana}/defensive",
        json={"outcome": "alerted", "detection_latency_s": 10, "tuning_notes": "Promoted to SIEM alert", "new_cycle": True},
    )
    assert r2.status_code == 201

    # Viewer and owning student read defensive outcomes + delta
    got = client("vic").get(f"/api/findings/{f_ana}")
    assert got.status_code == 200
    detail = got.json()
    assert len(detail["defensive_outcomes"]) == 2
    assert detail["resilience_delta"]["improved"] is True
    assert detail["resilience_delta"]["first_outcome"] == "logged"
    assert detail["resilience_delta"]["latest_outcome"] == "alerted"
    assert detail["resilience_delta"]["previous_cycle"]["result"] == "improved"

    # Live IOC feed respects student N2 isolation
    feed_vic = client("vic").get("/api/labs/web/iocs")
    assert feed_vic.status_code == 200
    assert {i["finding_id"] for i in feed_vic.json()["items"] if i["finding_id"]} == {f_ana, f_ben}

    feed_ana = client("ana").get("/api/labs/web/iocs")
    assert feed_ana.status_code == 200
    assert {i["finding_id"] for i in feed_ana.json()["items"] if i["finding_id"]} == {f_ana}

    # ATT&CK Layer v4.5 export with X-SHA256
    att = client("vic").get("/api/labs/web/exports/attack-layer")
    assert att.status_code == 200
    assert att.headers["x-sha256"] == sha256_bytes(att.content)
    assert att.json()["versions"]["layer"] == "4.5"

    # SARIF 2.1.0 export with X-SHA256
    sarif = client("sam").get("/api/labs/web/exports/sarif")
    assert sarif.status_code == 200
    assert sarif.headers["x-sha256"] == sha256_bytes(sarif.content)
    assert sarif.json()["version"] == "2.1.0"

    # IOC JSON & CSV exports
    ioc_j = client("ana").get("/api/labs/web/exports/iocs?fmt=json")
    assert ioc_j.status_code == 200
    assert ioc_j.headers["x-sha256"] == sha256_bytes(ioc_j.content)
    assert json.loads(ioc_j.content)["lab_id"] == "web"

    ioc_c = client("vic").get("/api/labs/web/exports/iocs?fmt=csv")
    assert ioc_c.status_code == 200
    assert ioc_c.headers["x-sha256"] == sha256_bytes(ioc_c.content)
    assert "attack_techniques" in ioc_c.text.splitlines()[0]


def test_purple_routes_live_in_dedicated_router():
    from autopwn.api.routes import operations, purple

    purple_paths = {r.path for r in purple.router.routes}
    ops_paths = {r.path for r in operations.router.routes}
    assert {"/labs/{lab_id}/iocs", "/labs/{lab_id}/exports/attack-layer",
            "/labs/{lab_id}/exports/sarif", "/labs/{lab_id}/exports/iocs"} <= purple_paths
    assert not (purple_paths & ops_paths)
