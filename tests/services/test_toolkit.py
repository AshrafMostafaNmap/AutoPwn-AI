"""The agent's toolkit: dispatch routes to services, refusals come back as results, coverage finds gaps."""
from __future__ import annotations

import pytest
from sqlalchemy import select

from autopwn.db.findings import Origin, record_observations, upsert_asset, upsert_service
from autopwn.db.tables import AgentSession, ScanRow, ToolRun
from autopwn.domain import Observation, Service
from autopwn.domain.agent_plan import Mode
from autopwn.pipeline.stages.normalize import normalize
from autopwn.services import agent_plans, assets, toolcatalog
from autopwn.toolkit import dispatch, specs
from tests.services.test_agent import running, session_of


def call(world, sid, name, args=None, who="ana"):
    return dispatch(world.core, world.actor(who), sid, name, args or {})


# ── specs ──

@pytest.mark.parametrize("mode", list(Mode))
def test_specs_are_well_formed_and_capped(mode):
    out = specs(mode, ("nmap", "nuclei"))
    assert len(out) <= toolcatalog.MAX_ACTIVE and all(hasattr(t, "name") and hasattr(t, "parameters") for t in out)


# ── read tools ──

def test_read_tools_go_to_the_services(world):
    sid = session_of(world, "ana")                                  # PLAN mode has list_assets + get_coverage
    with world.core.db.session() as s:
        upsert_service(s, Origin("web", "ana", "agent", tool_run_id="x"), Service("10.0.0.5", 80, name="http"))
    assets_result = call(world, sid, "list_assets")
    assert assets_result.ok and any(a["address"] == "10.0.0.5" for a in assets_result.data["assets"])
    coverage = call(world, sid, "get_coverage")
    assert coverage.ok and isinstance(coverage.data["coverage"], list)


def test_a_tool_outside_the_mode_is_a_result_not_a_crash(world):
    sid = session_of(world, "ana")                                  # plan mode, no task
    out = call(world, sid, "nuclei", {"targets": ["10.0.0.5"]})
    assert not out.ok and "not available in plan" in out.error


def test_bad_arguments_come_back_as_a_result(world):
    sid = running(world, "ana")
    assert not call(world, sid, "list_assets", args="nope").ok


# ── session tools ──

def test_propose_and_update_through_dispatch(world):
    sid = session_of(world, "ana")
    proposal = {"kind": "full", "goal": "find CVEs", "phases": [
        {"title": "Detect", "tasks": [{"title": "CVEs", "klass": "touch", "tools": ["nuclei"], "targets": ["10.0.0.5"], "max_calls": 3}]}]}
    out = call(world, sid, "propose_plan", proposal)
    assert out.ok and out.data["rev"] == 1
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    task_id = agent_plans.state(world.core, world.actor("ana"), sid).plan.current.id
    noted = call(world, sid, "remember", {"note": "web01 runs nginx 1.18", "kind": "inventory"})
    assert noted.ok and noted.data["memory"]["inventory"] == 1
    with world.core.db.session() as s:
        assert s.get(AgentSession, sid).memory["inventory"] == ["web01 runs nginx 1.18"]
    # the touch tool the task names is queued through submit
    queued = call(world, sid, "nuclei", {"targets": ["10.0.0.5"]})
    assert queued.ok and queued.data["status"] == "queued"
    with world.core.db.session() as s:
        assert s.scalar(select(ToolRun.tool)) == "nuclei"
    done = call(world, sid, "update_task", {"task_id": task_id, "status": "skipped"})
    assert done.ok


def test_a_malformed_plan_is_a_result_not_a_crash(world):
    # A weak model emitted phases as bare strings instead of objects: `p.get("tasks")` used to raise
    # AttributeError, which _propose_plan did not catch, so it killed the whole turn (live, 2026-12-17).
    sid = session_of(world, "ana")
    bad_phases = call(world, sid, "propose_plan", {"goal": "x", "phases": ["recon", "exploit"]})
    assert not bad_phases.ok and "malformed" in bad_phases.error
    # And arguments that were not valid JSON at all (litellm hands them over wrapped as _not_json)
    # must come back as a correctable error, not a silently empty plan the agent re-proposes forever.
    not_json = call(world, sid, "propose_plan", {"_not_json": '{"goal": "x"'})
    assert not not_json.ok


def test_ask_user_pauses_the_turn(world):
    sid = session_of(world, "ana")
    out = call(world, sid, "ask_user", {"question": "Which host?", "options": ["web01", "db01"]})
    assert out.ok and out.ask == {"question": "Which host?", "options": ["web01", "db01"]}
    assert not call(world, sid, "ask_user", {"question": "x", "options": ["only-one"]}).ok


def test_a_refused_touch_tool_is_a_result(world):
    sid = running(world, "ana", targets=["10.0.0.5"])
    out = call(world, sid, "nuclei", {"targets": ["10.0.0.6"]})      # not the task's target
    assert not out.ok and out.data["code"] == "not_in_task"


def test_read_artifact_is_scoped_to_the_session(world):
    from autopwn.services import agent_sessions
    sid = session_of(world, "ana")
    other = session_of(world, "ben")
    sha = world.core.files.put(b"X" * 9000)                         # one content-addressed store for every session
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, sha)
    ok = call(world, sid, "read_artifact", {"ref": sha})
    assert ok.ok and ok.data["ref"] == sha and ok.data["text"].startswith("X")
    # non-integer offset/limit fail cleanly instead of crashing with ValueError
    bad_num = call(world, sid, "read_artifact", {"ref": sha, "offset": "abc"})
    assert not bad_num.ok and "integer" in bad_num.error.lower()
    # ben knows the SHA but his session never produced it -> the same error as a missing artifact (no probing)
    denied = call(world, other, "read_artifact", {"ref": sha}, who="ben")
    assert not denied.ok and denied.error == "no such artifact"
    # a malformed ref is refused before any store lookup
    assert call(world, sid, "read_artifact", {"ref": "../etc/passwd"}).error == "no such artifact"


def test_activate_tools_and_registry_has_no_llm_gateway_import(world):
    import ast
    from pathlib import Path

    src = Path("autopwn/toolkit/registry.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    imports = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            imports.append(node.module or "")
        elif isinstance(node, ast.Import):
            imports.extend(a.name for a in node.names)
    assert not any("llm_gateway" in m for m in imports)
    assert "BudgetUsedUp" not in src

    sid = running(world, "ana", targets=["10.0.0.5"])
    activated: list[str] = []
    res = dispatch(
        world.core,
        world.actor("ana"),
        sid,
        "activate_tools",
        {"tools": ["http_headers_audit", "http_request", "nmap", "nonexistent"], "reason": "need web checks"},
        allowed_caps={"tools.web_crawl", "tools.http_craft"},
        on_activate=lambda accepted, _reason: (activated.extend(accepted), {"activated": list(accepted)})[1],
    )
    assert res.ok
    assert res.data["accepted"] == ["http_headers_audit", "http_request"]
    assert set(res.data["rejected"]) >= {"nmap", "nonexistent"}
    assert activated == ["http_headers_audit", "http_request"]

    # Non-read worker/browser tools outside plan.current.tools remain accepted but emit a clear contract warning.
    res_warn = dispatch(
        world.core,
        world.actor("ana"),
        sid,
        "activate_tools",
        {"tools": ["browser_session", "browser_inspect_dom", "list_assets"], "reason": "inspect UI"},
        allowed_caps={"tools.browser_inspect", "tools.browser_interact", "tools.recon"},
    )
    assert res_warn.ok
    assert res_warn.data["accepted"] == ["browser_session", "browser_inspect_dom", "list_assets"]
    assert res_warn.data["not_in_current_task"] == ["browser_session", "browser_inspect_dom"]
    assert "NOT in current task" in res_warn.content


# ── coverage (get_coverage / planning) ──

def test_coverage_reports_each_kind_of_gap(world):
    with world.core.db.session() as s:
        s.add(ScanRow(id="s1", lab_id="web", requested_by="ana", status="completed"))
        s.flush()
        origin = Origin("web", "ana", "agent", tool_run_id="t1")
        from autopwn.db.tables import ToolRun as TR
        s.add(TR(id="t1", lab_id="web", owner_id="ana", tool="nmap", klass="touch"))
        upsert_asset(s, origin, "10.0.0.5")                          # discovered, no services -> ports_unknown
        upsert_service(s, origin, Service("10.0.0.6", 80, name="http"))   # a service, no product -> versions_unknown
        upsert_service(s, origin, Service("10.0.0.7", 22, name="ssh", product="OpenSSH", version="8.3"))
        record_observations(s, Origin("web", "ana", "pipeline", scan_id="s1"), normalize(
            [Observation("nuclei", "x", "t", "10.0.0.7", 22, severity="high")]))      # vuln-scanned
    cov = {c["address"]: c for c in assets.coverage(world.core, world.actor("sam"), "web")}
    assert cov["10.0.0.5"]["ports_unknown"] and "ports_unknown" in cov["10.0.0.5"]["gaps"]
    assert cov["10.0.0.6"]["versions_unknown"] and cov["10.0.0.6"]["not_vuln_scanned"]
    assert not cov["10.0.0.7"]["not_vuln_scanned"] and not cov["10.0.0.7"]["versions_unknown"]


def test_http_headers_audit_and_record_agent_finding(world):
    from autopwn.db.tables import FindingRow, HttpFlow
    from autopwn.domain.agent_plan import Klass

    sid = running(world, "ana", klass=Klass.READ, tool="http_headers_audit", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        s.add(HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, method="GET",
            url="https://10.0.0.5/api/me", host="10.0.0.5", ip="10.0.0.5", status=200,
            resp_headers={
                "server": "Apache/2.4.49",
                "access-control-allow-origin": "*",
                "access-control-allow-credentials": "true",
                "set-cookie": "sid=abc; Path=/",
            },
            verdict="allowed",
        ))
    audit_res = call(world, sid, "http_headers_audit")
    assert audit_res.ok and audit_res.data["flows_checked"] == 1
    checks = {i["check"] for i in audit_res.data["issues"]}
    assert {"missing_csp", "missing_hsts", "permissive_cors", "header_leak_server", "weak_cookie_flags"} <= checks

    sid2 = running(world, "ana", klass=Klass.READ, tool="record_agent_finding", targets=["10.0.0.5"])
    # Out-of-scope target is rejected
    denied = call(world, sid2, "record_agent_finding", {"title": "Bad", "target": "8.8.8.8", "severity": "high"})
    assert not denied.ok and denied.data["code"] == "out_of_scope"

    # In-scope finding persists cleanly as source='agent'
    saved = call(world, sid2, "record_agent_finding", {
        "title": "Permissive CORS on /api/me",
        "target": "10.0.0.5",
        "port": 443,
        "severity": "high",
        "cwe": "CWE-942",
        "evidence": "ACAO: * with ACAC: true",
        "remediation": "Restrict CORS to explicit trusted origins.",
    })
    assert saved.ok and saved.data["address"] == "10.0.0.5" and saved.data["band"] == "high"
    with world.core.db.session() as s:
        row = s.get(FindingRow, saved.data["finding_id"])
        assert row is not None and row.source == "agent" and row.owner_id == "ana" and row.cwe == "CWE-942"


def test_a_student_sees_coverage_of_their_slice_only(world):
    with world.core.db.session() as s:
        origin = Origin("web", "ana", "agent", tool_run_id="t1")
        from autopwn.db.tables import ToolRun as TR
        s.add(TR(id="t1", lab_id="web", owner_id="ana", tool="nmap", klass="touch"))
        for ip in ("10.0.0.5", "10.0.0.9"):
            upsert_asset(s, origin, ip)
    seen = {c["address"] for c in assets.coverage(world.core, world.actor("ana"), "web")}   # ana's slice: .5, .6
    assert "10.0.0.5" in seen and "10.0.0.9" not in seen


def test_browser_extract_js_surface_uses_injected_js_analyzer_and_redacts(world):
    from autopwn.domain.agent_plan import Klass
    from autopwn.services import agent_sessions

    raw_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    js_bundle = "\n".join([
        "const routes = [{ path: '/admin/users', component: AdminView }];",
        "fetch('/rest/user/whoami', { headers: { 'X-API-Key': 'demo' } });",
        "axios.post('/api/v2/orders', data);",
        f"const hdr = 'Authorization: Bearer {raw_jwt}';",
        "const gql = `mutation UpdateRole($id: ID!) { updateRole(id: $id) { ok } }`;",
        "el.innerHTML = location.hash;",
        "//# sourceMappingURL=app.js.map",
    ])
    sid = running(world, "ana", klass=Klass.READ, tool="browser_extract_js_surface", targets=["10.0.0.5"])
    sha = world.core.files.put(js_bundle.encode("utf-8"))
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, sha)

    seen_js: list[str] = []

    def _stub_analyzer(actor, session_id, safe_js):
        seen_js.append(safe_js)
        return {"dynamic_routes": ["/api/v2/orders"], "auth_headers": ["X-API-Key"]}, ""

    res = dispatch(world.core, world.actor("ana"), sid, "browser_extract_js_surface", {"ref": sha}, js_analyzer=_stub_analyzer)
    assert res.ok
    assert "/api/v2/orders" in res.data["endpoints"]
    assert "/rest/user/whoami" in res.data["endpoints"]
    assert "app.js.map" in res.data["source_maps"]
    assert any("UpdateRole" in op for op in res.data["graphql_operations"])
    assert "X-API-Key" in res.data["auth_headers"] or "x-api-key" in [h.lower() for h in res.data["auth_headers"]]
    assert "/admin/users" in res.data["spa_routes"]
    assert res.data["dom_sinks"]
    assert len(seen_js) == 1
    assert raw_jwt not in seen_js[0] and "«secret:" in seen_js[0]
    assert res.data["llm_analysis"]["dynamic_routes"] == ["/api/v2/orders"]

    # Without js_analyzer (e.g. MCP), zero LLM call runs and deterministic extraction still succeeds.
    res_none = dispatch(world.core, world.actor("ana"), sid, "browser_extract_js_surface", {"ref": sha}, js_analyzer=None)
    assert res_none.ok and "/api/v2/orders" in res_none.data["endpoints"]
    assert "llm_analysis" not in res_none.data and "llm_note" not in res_none.data

    # Analyzer note propagates cleanly (e.g. budget exhaustion).
    res_note = dispatch(
        world.core, world.actor("ana"), sid, "browser_extract_js_surface", {"ref": sha},
        js_analyzer=lambda _a, _s, _j: (None, "fast LLM analysis skipped: token budget exhausted"),
    )
    assert res_note.ok and "budget" in res_note.data["llm_note"].lower()


# ── Track 2C: traffic_diff, jwt_audit, upgraded http_headers_audit ──

def test_traffic_diff_compares_two_flows_and_enforces_owner_isolation(world):
    from autopwn.db.tables import HttpFlow
    from autopwn.domain.agent_plan import Klass

    sid = running(world, "ana", klass=Klass.READ, tool="traffic_diff", targets=["10.0.0.5"])
    other_sid = running(world, "ben", klass=Klass.READ, tool="traffic_diff", targets=["10.0.0.5"])
    ref_a = world.core.files.put(b'{"id":1,"role":"user","email":"alice@lab"}')
    ref_b = world.core.files.put(b'{"id":2,"role":"admin","email":"bob@lab","secret_note":"token=abc1234567"}')
    with world.core.db.session() as s:
        fa = HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, method="GET",
            url="http://10.0.0.5/api/users/1", host="10.0.0.5", ip="10.0.0.5", status=200,
            resp_headers={"content-type": "application/json", "x-a": "1", "set-cookie": "sid=secretval999"},
            resp_body_ref=ref_a, verdict="allowed",
        )
        fb = HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, method="GET",
            url="http://10.0.0.5/api/users/2", host="10.0.0.5", ip="10.0.0.5", status=200,
            resp_headers={"content-type": "application/json", "x-b": "2"},
            resp_body_ref=ref_b, verdict="allowed",
        )
        s.add_all([fa, fb])
        s.flush()
        id_a, id_b = fa.id, fb.id

    res = call(world, sid, "traffic_diff", {"flow_a": id_a, "flow_b": id_b})
    assert res.ok
    assert res.data["same_status"] is True
    assert res.data["size_delta"] > 0
    assert "x-b" in res.data["headers_diff"]["added"]
    assert "x-a" in res.data["headers_diff"]["removed"]
    assert "secret_note" in res.data["json_diff"]["only_b"]
    assert "role" in res.data["json_diff"]["changed"]
    assert "abc1234567" not in res.render()
    assert "secretval999" not in res.render()

    # Cross-owner isolation
    denied = call(world, other_sid, "traffic_diff", {"flow_a": id_a, "flow_b": id_b}, who="ben")
    assert not denied.ok and "no such flow" in denied.error.lower()


def test_jwt_audit_inspects_vaulted_tokens_without_leaking_raw_signature(world):
    import base64
    import json as _json

    from autopwn.domain.agent_plan import Klass
    from autopwn.services.vault_store import VaultStore

    def _b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(_json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode()

    unsigned = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': '1', 'role': 'admin'})}.sigNoneSecret"
    weak = f"{_b64({'alg': 'HS256', 'jku': 'https://evil.example/jwks.json'})}.{_b64({'sub': '42', 'password': 'superSecretPassword'})}.rawSigBytesXYZ"

    sid = running(world, "ana", klass=Klass.READ, tool="jwt_audit", targets=["10.0.0.5"])
    other_sid = running(world, "ben", klass=Klass.READ, tool="jwt_audit", targets=["10.0.0.5"])
    store = VaultStore.from_settings(world.core.settings)
    vault = store.load(sid)
    vault.tokenize(unsigned, kind="jwt")
    vault.tokenize(weak, kind="jwt")
    store.save(sid, vault)

    res = call(world, sid, "jwt_audit")
    assert res.ok and res.data["jwt_count"] == 2
    rendered = res.render()
    assert "sigNoneSecret" not in rendered
    assert "rawSigBytesXYZ" not in rendered
    assert "superSecretPassword" not in rendered
    all_issues = {i["check"] for item in res.data["tokens"] for i in item["issues"]}
    assert {"alg_none", "missing_exp", "dangerous_header_params", "sensitive_payload_claims"} <= all_issues

    # Another student's session sees zero of Ana's JWTs
    other = call(world, other_sid, "jwt_audit", who="ben")
    assert other.ok and other.data["jwt_count"] == 0


def test_http_headers_audit_detects_reflected_cors_secure_cache_and_csp_directives(world):
    from autopwn.db.tables import HttpFlow
    from autopwn.domain.agent_plan import Klass

    sid = running(world, "ana", klass=Klass.READ, tool="http_headers_audit", targets=["10.0.0.5"])
    with world.core.db.session() as s:
        s.add(HttpFlow(
            lab_id="web", owner_id="ana", session_id=sid, method="GET",
            url="https://10.0.0.5/api/profile", host="10.0.0.5", ip="10.0.0.5", status=200,
            req_headers={"origin": "https://evil.example", "authorization": "Bearer «secret:auth.1»"},
            resp_headers={
                "content-security-policy": "default-src 'self' 'unsafe-inline' *",
                "access-control-allow-origin": "https://evil.example",
                "access-control-allow-credentials": "true",
                "set-cookie": "sid=abc; HttpOnly; SameSite=Lax",
                "cache-control": "public, max-age=3600",
            },
            verdict="allowed",
        ))
    res = call(world, sid, "http_headers_audit", {"host": "10.0.0.5"})
    assert res.ok and res.data["flows_checked"] == 1
    checks = {i["check"] for i in res.data["issues"]}
    assert {
        "cors_reflected_origin_credentials",
        "cookie_missing_secure_https",
        "missing_referrer_policy",
        "cacheable_authenticated_response",
        "csp_unsafe_directives",
    } <= checks


def test_toolkit_tool_status_read_artifact_and_traffic_diff_large_payloads(world):
    import json

    from autopwn.db.tables import HttpFlow, ToolRun
    from autopwn.domain.agent_plan import Klass
    from autopwn.services import agent_sessions
    from autopwn.toolkit.envelope import PAGE

    # _read_artifact clamps limit cleanly to envelope.PAGE (8000)
    sid = running(world, "ana", klass=Klass.READ, tool="read_artifact", targets=["10.0.0.5"])
    big_sha = world.core.files.put(b"A" * 12_000)
    with world.core.db.session() as s:
        agent_sessions.record_artifact(s, sid, big_sha)
    page_res = call(world, sid, "read_artifact", {"ref": big_sha, "limit": 64_000})
    assert page_res.ok and len(page_res.data["text"]) == PAGE

    # _tool_status parses >2000B JSON artifact cleanly without returning broken half-JSON strings
    sid_status = running(world, "ana", klass=Klass.READ, tool="tool_status", targets=["10.0.0.5"])
    worker_art = json.dumps({"tool": "httpx", "summary": {"count": 40, "results": [{"url": f"http://10.0.0.5/{i}", "title": "x" * 60} for i in range(40)]}}).encode("utf-8")
    assert len(worker_art) > 2000
    art_sha = world.core.files.put(worker_art)
    run_id = "run-large-json"
    with world.core.db.session() as s:
        s.add(ToolRun(
            id=run_id, lab_id="web", owner_id="ana", session_id=sid_status,
            tool="httpx", klass="touch", status="completed", args={"_artifact": art_sha},
        ))
    st = call(world, sid_status, "tool_status", {"run": run_id, "wait": 0})
    assert st.ok and isinstance(st.data["summary"], dict)
    assert st.data["summary"]["tool"] == "httpx"

    # _traffic_diff compares JSON keys beyond 1500 chars
    sid_diff = running(world, "ana", klass=Klass.READ, tool="traffic_diff", targets=["10.0.0.5"])
    pad = "p" * 2000
    ref_a = world.core.files.put(json.dumps({"pad": pad, "role": "user"}).encode("utf-8"))
    ref_b = world.core.files.put(json.dumps({"pad": pad, "role": "admin", "extra": True}).encode("utf-8"))
    with world.core.db.session() as s:
        fa = HttpFlow(lab_id="web", owner_id="ana", session_id=sid_diff, method="GET",
                      url="http://10.0.0.5/api/a", host="10.0.0.5", ip="10.0.0.5", status=200,
                      resp_body_ref=ref_a, verdict="allowed")
        fb = HttpFlow(lab_id="web", owner_id="ana", session_id=sid_diff, method="GET",
                      url="http://10.0.0.5/api/b", host="10.0.0.5", ip="10.0.0.5", status=200,
                      resp_body_ref=ref_b, verdict="allowed")
        s.add_all([fa, fb])
        s.flush()
        id_a, id_b = fa.id, fb.id
    diff = call(world, sid_diff, "traffic_diff", {"flow_a": id_a, "flow_b": id_b})
    assert diff.ok
    assert "role" in diff.data["json_diff"]["changed"]
    assert "extra" in diff.data["json_diff"]["only_b"]


def test_worker_tool_guards_ipv6_replay_mutations_scheme_relative_and_rate_profile(world, monkeypatch):
    from autopwn.db.findings import Origin
    from autopwn.worker.tools import http as w_http
    from autopwn.worker.tools import scanners as w_scan
    from autopwn.worker.tools import validate as w_val

    # IPv6 URL formatting wraps literal address in brackets
    url, host = w_http._resolve_http_url({"url": "http://[::1]:8080/api"}, ["::1"], use_proxy=True)
    assert url == "http://[::1]:8080/api" and host == "::1"

    # http_replay refuses set_headers / remove_headers mutations
    origin = Origin("web", "ana", "agent", tool_run_id="r1", session_id="s1")
    with pytest.raises(RuntimeError, match="intrusive approval"):
        w_http._http_replay(world.core, origin, {"flow_id": 1, "set_headers": {"X-Admin": "1"}}, ["10.0.0.5"])
    with pytest.raises(RuntimeError, match="intrusive approval"):
        w_http._http_replay(world.core, origin, {"flow_id": 1, "remove_headers": ["Authorization"]}, ["10.0.0.5"])

    # _assert_url_hosts_allowed rejects scheme-relative //host bypasses
    with pytest.raises(RuntimeError, match="invalid target host"):
        w_scan._assert_url_hosts_allowed(["//10.0.0.99/admin"], {"targets": ["10.0.0.5"]}, ["10.0.0.5"])

    # _start_pipeline_scan forwards valid rate_profile into ScanRequest
    captured = {}

    def _fake_request(_core, _actor, req):
        captured["rate_profile"] = req.rate_profile
        return type("Scan", (), {"id": "sc1", "status": "queued"})()

    monkeypatch.setattr(w_scan.scans, "request", _fake_request)
    out = w_scan._start_pipeline_scan(world.core, origin, {"targets": ["10.0.0.5"], "profile": "gentle"}, ["10.0.0.5"])
    assert captured["rate_profile"] == "quiet"
    assert out.summary["rate_profile"] == "quiet"

    # _validate_finding rejects blank finding_id cleanly
    with pytest.raises(ValueError, match="requires finding_id"):
        w_val._validate_finding(world.core, origin, {"finding_id": "   "}, ["10.0.0.5"])


def test_envelope_read_artifact_never_nests_and_greps_minified_json(world, monkeypatch):
    import json

    from autopwn.toolkit import envelope

    stored: list[bytes] = []
    real_put = world.core.files.put

    def _spy_put(data: bytes) -> str:
        stored.append(data)
        return real_put(data)

    monkeypatch.setattr(world.core.files, "put", _spy_put)

    framed = envelope.wrap("read_artifact", "x" * 7500, world.core.files)
    assert framed.artifact == ""
    assert stored == []
    assert "x" * 7500 in framed.text

    capped = envelope.wrap("read_artifact", "y" * (envelope.PAGE + 2000), world.core.files)
    assert capped.artifact == ""
    assert stored == []
    inner_lines = capped.text.splitlines()
    assert len(inner_lines[1]) == envelope.PAGE + 1024

    payload = {f"noise_{i}": "v" * 20 for i in range(40)}
    payload["target_key"] = "needle-value"
    minified = json.dumps(payload, separators=(",", ":"))
    assert len(minified) > 1000 and len(minified.splitlines()) == 1
    ref = real_put(minified.encode("utf-8"))

    res = envelope.read_artifact(world.core.files, ref, grep="target_key")
    assert "error" not in res
    assert res["text"].strip() == '"target_key": "needle-value"'
    assert "noise_0" not in res["text"]


def test_remember_ignores_scalar_metadata_keys_and_read_artifact_hints_run_ids(world):
    from autopwn.db.tables import AgentSession, ToolRun
    from autopwn.domain.agent_plan import Klass

    sid = running(world, "ana", klass=Klass.READ, tool="read_artifact", targets=["10.0.0.5"])
    sha = world.core.files.put(b"hello-artifact")
    with world.core.db.session() as s:
        sess = s.get(AgentSession, sid)
        sess.memory = {
            **(sess.memory or {}),
            "title_auto_done": True,
            "turn_gen": 3,
            "compacted_count": 7,
            "compacted_before_id": 42,
            "waiting_on": [],
            "artifacts": [sha],
        }
        s.add(ToolRun(
            id="run-with-result", lab_id="web", owner_id="ana", session_id=sid,
            tool="browser_inspect_dom", args={"url": "http://10.0.0.5/"}, klass="touch",
            status="completed", result_ref=sha, created_at=world.core.clock(),
        ))
        s.add(ToolRun(
            id="run-with-meta", lab_id="web", owner_id="ana", session_id=sid,
            tool="http_request", args={"url": "http://10.0.0.5/", "_artifact": sha}, klass="touch",
            status="completed", result_ref="http:200", created_at=world.core.clock(),
        ))
        s.add(ToolRun(
            id="run-queued", lab_id="web", owner_id="ana", session_id=sid,
            tool="nmap", args={"targets": ["10.0.0.5"]}, klass="touch",
            status="queued", result_ref="", created_at=world.core.clock(),
        ))

    rem = call(world, sid, "remember", {"kind": "inventory", "note": "found login form"})
    assert rem.ok
    assert rem.data["memory"] == {"inventory": 1}

    h1 = call(world, sid, "read_artifact", {"ref": "run-with-result"})
    assert not h1.ok and sha in h1.error and "tool run ID" in h1.error

    h2 = call(world, sid, "read_artifact", {"ref": "run-with-meta"})
    assert not h2.ok and sha in h2.error and "tool run ID" in h2.error

    h3 = call(world, sid, "read_artifact", {"ref": "run-queued"})
    assert not h3.ok and 'tool_status(run="run-queued")' in h3.error

    h4 = call(world, sid, "read_artifact", {"ref": "nonexistent-id"})
    assert not h4.ok and h4.error == "no such artifact"

