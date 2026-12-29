"""TDD tests for Purple Team IOC feed, ATT&CK Navigator v4.5, SARIF 2.1.0, and IOC bundles (Track 2.3)."""
from __future__ import annotations

import csv
import io
import json

import pytest
from sqlalchemy import select

from autopwn.db.tables import AuditEvent, EvidenceRow, FindingRow, HttpFlow, LabAccess, ObservationRow, ToolRun
from autopwn.domain import sha256_bytes
from autopwn.services import findings, purple
from autopwn.services.errors import Forbidden, Invalid, NotFound
from tests.services.test_findings import found


def _seed_purple_activity(world):
    [f_ana] = found(world, "ana", ("10.0.0.5", 80, 9.8))
    [f_ben] = found(world, "ben", ("10.0.0.6", 6379, 8.6))
    proof_sha = world.core.files.put(b"proof-bytes")

    with world.core.db.session() as s:
        fa = s.get(FindingRow, f_ana)
        fa.title = "SQL Injection in /login"
        fa.category = "sqli"
        fa.cwe = "CWE-89"
        fa.cve = ["CVE-2026-0001"]
        fb = s.get(FindingRow, f_ben)
        fb.title = "Unauthenticated Redis"
        fb.category = "redis-unauthenticated"
        fb.cwe = "CWE-306"
        s.add(EvidenceRow(finding_id=f_ana, scan_id="s1-ana", kind="proof", sha256=proof_sha, size=11, path="p", summary={}))
        s.add(ObservationRow(
            finding_id=f_ben, scan_id="s1-ben", scanner="nuclei", rule_id="redis-default-logins",
            raw_hash="0" * 64, raw={"title": "Unauthenticated Redis", "url": "redis://10.0.0.6:6379"},
        ))
        tr_ana = ToolRun(
            id="tr-ana-1", lab_id="web", owner_id="ana", tool="http_request", klass="touch",
            status="completed", args={"url": "http://10.0.0.5/api?api_key=supersecret999"},
            result_ref=proof_sha, created_at=world.clock.now + 10,
        )
        tr_ben = ToolRun(
            id="tr-ben-1", lab_id="web", owner_id="ben", tool="port_scan", klass="touch",
            status="completed", args={"target": "10.0.0.6"}, created_at=world.clock.now + 15,
        )
        flow_ana = HttpFlow(
            lab_id="web", owner_id="ana", tool_run_id="tr-ana-1", ts=world.clock.now + 20,
            method="GET", url="http://10.0.0.5/api?token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbmEifQ.sig123456",
            host="10.0.0.5", ip="10.0.0.5", status=200, verdict="allowed", resp_body_ref=proof_sha,
        )
        flow_ben = HttpFlow(
            lab_id="web", owner_id="ben", tool_run_id="tr-ben-1", ts=world.clock.now + 25,
            method="POST", url="http://10.0.0.6/=cmd", host="10.0.0.6", ip="10.0.0.6",
            status=403, verdict="denied",
        )
        s.add_all([tr_ana, tr_ben])
        s.flush()
        s.add_all([flow_ana, flow_ben])

    findings.record_defensive_outcome(
        world.core, world.actor("sam"), f_ana, "prevented",
        detection_latency_s=8.0, detection_rule="WAF-SQLI-1", attack_techniques=["T1190", "T1059.004"],
    )
    return f_ana, f_ben, proof_sha


def test_ioc_feed_role_isolation_and_secret_redaction(world):
    f_ana, _, proof_sha = _seed_purple_activity(world)

    # Staff and viewer see full lab feed (both ana and ben)
    staff_feed = purple.ioc_feed(world.core, world.actor("sam"), "web")
    viewer_feed = purple.ioc_feed(world.core, world.actor("vic"), "web")
    assert len(staff_feed) == len(viewer_feed) >= 6
    targets_staff = {item.target for item in staff_feed}
    assert {"10.0.0.5", "10.0.0.6"} <= targets_staff

    # Secrets in URLs and tool args are redacted (never raw JWT or api_key)
    joined = " ".join(f"{i.url} {i.indicator}" for i in staff_feed)
    assert "supersecret999" not in joined
    assert "eyJhbGciOiJIUzI1NiJ9" not in joined
    assert "«secret:" in joined

    # Finding entry includes ATT&CK IDs, evidence SHA-256, and latest defensive outcome
    finding_ioc = next(i for i in staff_feed if i.finding_id == f_ana)
    assert "T1190" in finding_ioc.attack_techniques
    assert "T1059.004" in finding_ioc.attack_techniques
    assert finding_ioc.evidence_sha256 == proof_sha
    assert finding_ioc.defensive_outcome == "prevented"

    # Student N2 isolation: ana only sees 10.0.0.5 / own rows, never ben's 10.0.0.6
    ana_feed = purple.ioc_feed(world.core, world.actor("ana"), "web")
    assert ana_feed and all(item.target == "10.0.0.5" for item in ana_feed)

    # Outsider gets NotFound
    with pytest.raises(NotFound):
        purple.ioc_feed(world.core, world.actor("sue"), "web")


def test_export_attack_layer_v45_sarif_210_and_ioc_bundles(world):
    _seed_purple_activity(world)
    sam = world.actor("sam")
    ana = world.actor("ana")

    # 1. ATT&CK Navigator v4.5 Layer JSON
    layer_bytes, layer_sha, layer_name = purple.export_attack_layer(world.core, sam, "web")
    assert sha256_bytes(layer_bytes) == layer_sha
    assert layer_name.endswith(".json")
    layer = json.loads(layer_bytes.decode())
    assert layer["versions"] == {"attack": "15", "navigator": "5.0.1", "layer": "4.5"}
    assert layer["domain"] == "enterprise-attack"
    assert layer["gradient"] == {
        "colors": ["#B42318", "#E06A1B", "#D9A514", "#16A34A"],
        "minValue": 0,
        "maxValue": 100,
    }
    assert len(layer["legendItems"]) == 4
    by_tid = {t["techniqueID"]: t for t in layer["techniques"]}
    assert "T1190" in by_tid and "T1059.004" in by_tid
    assert by_tid["T1059.004"]["score"] == 100
    assert by_tid["T1059.004"]["color"] == "#16A34A"

    # 2. SARIF 2.1.0
    sarif_bytes, sarif_sha, sarif_name = purple.export_sarif(world.core, sam, "web")
    assert sha256_bytes(sarif_bytes) == sarif_sha
    assert sarif_name.endswith(".sarif.json")
    sarif = json.loads(sarif_bytes.decode())
    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]
    run = sarif["runs"][0]
    assert len(run["results"]) == 2
    sqli_res = next(r for r in run["results"] if r["properties"]["cwe"] == "CWE-89")
    assert sqli_res["level"] == "error"
    assert sqli_res["properties"]["defensive_outcome"] == "prevented"
    assert sqli_res["properties"]["evidence_sha256"]
    assert sqli_res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]

    # Student SARIF export only includes student's own finding (N2)
    ana_sarif = json.loads(purple.export_sarif(world.core, ana, "web")[0].decode())
    assert len(ana_sarif["runs"][0]["results"]) == 1

    # 3. IOC JSON and CSV exports (with CSV formula neutralization)
    ioc_json_bytes, ioc_json_sha, mime_j, _ = purple.export_iocs(world.core, sam, "web", fmt="json")
    assert sha256_bytes(ioc_json_bytes) == ioc_json_sha and "json" in mime_j
    ioc_doc = json.loads(ioc_json_bytes.decode())
    assert ioc_doc["lab_id"] == "web" and ioc_doc["count"] == len(ioc_doc["items"])

    ioc_csv_bytes, ioc_csv_sha, mime_c, _ = purple.export_iocs(world.core, sam, "web", fmt="csv")
    assert sha256_bytes(ioc_csv_bytes) == ioc_csv_sha and "csv" in mime_c
    rows = list(csv.DictReader(io.StringIO(ioc_csv_bytes.decode())))
    assert len(rows) == ioc_doc["count"]

    with pytest.raises(Invalid):
        purple.export_iocs(world.core, sam, "web", fmt="xml")

    # All exports are audited
    with world.core.db.session() as s:
        actions = set(s.scalars(select(AuditEvent.action)).all())
        assert {"export.attack_layer", "export.sarif", "export.iocs"} <= actions


def test_student_without_report_export_permission_cannot_download_exports(world):
    _seed_purple_activity(world)
    with world.core.db.session() as s:
        member = s.get(LabAccess, ("web", "ana"))
        member.permissions = {**member.permissions, "report_export": False}
    ana = world.actor("ana")
    for fn in (
        lambda: purple.export_attack_layer(world.core, ana, "web"),
        lambda: purple.export_sarif(world.core, ana, "web"),
        lambda: purple.export_iocs(world.core, ana, "web", fmt="json"),
    ):
        with pytest.raises(Forbidden):
            fn()


def test_purple_exports_and_iocs_scrub_session_vault_secrets(world):
    """Purple package split must scrub using VaultStore.from_core(core), never an empty Vault()."""
    from autopwn.services import agent_sessions, vault_store

    sid = agent_sessions.create(world.core, world.actor("ana"), "web").id
    secret_val = "Zx9CustomSessionVaultOpaqueValue771"
    store = vault_store.VaultStore.from_core(world.core)
    v = store.load(sid)
    v.tokenize(secret_val, kind="token", origin="http://10.0.0.5")
    store.save(sid, v)

    [f_ana] = found(world, "ana", ("10.0.0.5", 80, 9.0))
    with world.core.db.session() as s:
        s.get(FindingRow, f_ana).title = f"Leaked header {secret_val}"
        s.add(HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, ts=world.clock.now + 5,
            method="GET", url=f"http://10.0.0.5/cb?opaque={secret_val}",
            host="10.0.0.5", ip="10.0.0.5", status=200, verdict="allowed",
        ))
    findings.record_defensive_outcome(
        world.core, world.actor("sam"), f_ana, "detected", attack_techniques=["T1190"],
    )

    feed_text = " ".join(f"{e.url} {e.indicator}" for e in purple.ioc_feed(world.core, world.actor("sam"), "web"))
    assert secret_val not in feed_text and "«secret:" in feed_text

    sarif_text = purple.export_sarif(world.core, world.actor("sam"), "web")[0].decode()
    assert secret_val not in sarif_text

    layer_text = purple.export_attack_layer(world.core, world.actor("sam"), "web")[0].decode()
    assert secret_val not in layer_text

    ioc_json_text = purple.export_iocs(world.core, world.actor("sam"), "web", fmt="json")[0].decode()
    assert secret_val not in ioc_json_text

    ioc_csv_text = purple.export_iocs(world.core, world.actor("sam"), "web", fmt="csv")[0].decode()
    assert secret_val not in ioc_csv_text

    # Re-exported package surface matches legacy module.
    assert hasattr(purple, "ISSUE_ATTACK_MAP") and hasattr(purple, "IocEntry")
    assert purple.__file__.endswith("__init__.py")
