"""Tests for MCP Streamable HTTP server over shared toolkit (T13.1, T13.2, T1.5)."""
from __future__ import annotations

import base64
import json
from unittest.mock import patch

import httpx
import pytest

from autopwn.mcp import create_mcp_app
from autopwn.mcp.server import MAX_IMAGE_BYTES, MAX_REQUEST_BODY_BYTES
from autopwn.services import agent_plans, agent_sessions, tokens
from autopwn.services.toolcatalog import CATALOG
from autopwn.toolkit import ToolResult

_PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def _rpc(method: str, params: dict | None = None, req_id: int = 1) -> dict:
    body: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return body


def _headers(pat: str) -> dict[str, str]:
    return {
        "Authorization": f"Bearer {pat}",
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }


def _tool_result(resp: httpx.Response) -> dict:
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert "result" in data, data
    return data["result"]


def _tool_payload(resp: httpx.Response) -> dict:
    result = _tool_result(resp)
    content = result["content"]
    assert content and content[0]["type"] == "text"
    return json.loads(content[0]["text"])


@pytest.mark.asyncio
async def test_mcp_streamable_http_lists_tools_enforces_plan_mode_and_executes_after_approval(world):
    core = world.core
    ana = world.actor("ana")
    pat_ana = tokens.create(core, ana, "ana-cli").value
    app = create_mcp_app(core)

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            # 1. Initialize & list tools over real Streamable HTTP JSON-RPC
            init_r = await client.post("/mcp", headers=_headers(pat_ana), json=_rpc(
                "initialize",
                {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "pytest", "version": "1.0"}},
            ))
            assert init_r.status_code == 200
            assert "AutoPwn" in init_r.text

            list_r = await client.post("/mcp", headers=_headers(pat_ana), json=_rpc("tools/list", {}, req_id=2))
            assert list_r.status_code == 200
            tools_by_name = {t["name"]: t for t in list_r.json()["result"]["tools"]}
            tool_names = set(tools_by_name)
            assert {"mcp_list_labs", "mcp_create_session", "mcp_session_status", "propose_plan", "nmap", "browser_session"} <= tool_names
            assert "approve_plan" not in tool_names  # MCP clients can NEVER approve their own plans!
            # Every catalog tool except ask_user is exposed
            assert (set(CATALOG) - {"ask_user"}).issubset(tool_names)

            # Verbatim JSON Schema from CATALOG (required, enum, nested objects, anyOf legacy args)
            assert "targets" in tools_by_name["http_request"]["inputSchema"]["properties"]
            assert "path" in tools_by_name["http_request"]["inputSchema"]["properties"]
            assert "url" in tools_by_name["browser_session"]["inputSchema"]["properties"]
            assert "profile" in tools_by_name["nmap"]["inputSchema"]["properties"]

            prop_schema = tools_by_name["propose_plan"]["inputSchema"]
            assert "session_id" in prop_schema["required"]
            assert prop_schema["properties"]["kind"]["enum"] == ["recon", "full"]
            phase_items = prop_schema["properties"]["phases"]["items"]
            assert phase_items["properties"]["title"]["enum"] == ["Recon", "Detect", "Validate", "Report"]
            task_items = phase_items["properties"]["tasks"]["items"]
            assert task_items["properties"]["klass"]["enum"] == ["read", "touch", "explore", "intrusive"]
            assert task_items["properties"]["max_calls"]["minimum"] == 0
            assert task_items["properties"]["max_calls"]["maximum"] == 60
            assert set(task_items["required"]) == {"title", "klass", "tools", "targets", "max_calls"}
            assert "nmap" in task_items["properties"]["tools"]["items"]["enum"]
            assert "browser_eval_capture" in task_items["properties"]["tools"]["items"]["enum"]
            assert {"required": ["goal", "kind", "phases"]} in prop_schema["anyOf"]
            assert {"required": ["args"]} in prop_schema["anyOf"]

            # Mutating returned schema must NOT mutate CATALOG
            prop_schema["properties"]["kind"]["enum"].append("hacked")
            assert "hacked" not in CATALOG["propose_plan"].schema["properties"]["kind"]["enum"]

            # Accurate per-tool ToolAnnotations
            assert tools_by_name["list_assets"]["annotations"]["readOnlyHint"] is True
            assert tools_by_name["list_assets"]["annotations"]["openWorldHint"] is False
            assert tools_by_name["traffic_diff"]["annotations"]["readOnlyHint"] is True
            assert tools_by_name["jwt_audit"]["annotations"]["readOnlyHint"] is True
            assert tools_by_name["browser_extract_js_surface"]["annotations"]["readOnlyHint"] is True
            assert tools_by_name["browser_extract_js_surface"]["annotations"]["openWorldHint"] is False
            assert tools_by_name["record_agent_finding"]["annotations"]["readOnlyHint"] is False
            assert tools_by_name["record_agent_finding"]["annotations"]["destructiveHint"] is False
            assert tools_by_name["record_agent_finding"]["annotations"]["openWorldHint"] is False
            for destructive in ("http_replay_mutate", "validate_finding",
                                "browser_eval_capture", "browser_inspect_network",
                                "browser_inspect_storage"):
                ann = tools_by_name[destructive]["annotations"]
                assert ann["destructiveHint"] is True, destructive
                assert ann["openWorldHint"] is True, destructive
            for ro_browser in ("browser_inspect_dom", "browser_inspect_sources"):
                ann = tools_by_name[ro_browser]["annotations"]
                assert ann["readOnlyHint"] is True, ro_browser
                assert ann["destructiveHint"] is False, ro_browser
                assert ann["openWorldHint"] is True, ro_browser

            # 2. Create a session via MCP — and verify mcp_list_labs filters out-of-slice hosts!
            labs_data = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana), json=_rpc("tools/call", {"name": "mcp_list_labs", "arguments": {}}, req_id=3),
            ))
            web_lab = next(item for item in labs_data["labs"] if item["id"] == "web")
            assert web_lab["authorized"] is True
            assert "scope" in web_lab and web_lab["scope"]["slice"] == ["10.0.0.5", "10.0.0.6"]
            assert "web.lab" in web_lab["hosts"]
            assert "router.lab" not in web_lab["hosts"]

            sess_data = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "mcp_create_session", "arguments": {"lab_id": "web", "title": "mcp-run"}}, req_id=4),
            ))
            sid = sess_data["session_id"]

            # 3. Attempting a touch tool in PLAN mode is REFUSED (N1 / R15)
            refused = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "http_request", "arguments": {"session_id": sid, "args": {"targets": ["10.0.0.5"], "path": "/"}}}, req_id=5),
            ))
            assert "error" in refused and "plan mode" in refused["error"].lower()

            # 4. jsonschema rejects malformed propose_plan missing required `kind`
            bad_prop = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {
                    "name": "propose_plan",
                    "arguments": {
                        "session_id": sid,
                        "args": {
                            "goal": "probe web host",
                            "phases": [{"title": "Detect", "tasks": [{
                                "title": "HTTP check", "why": "banner", "klass": "touch",
                                "tools": ["http_request"], "targets": ["10.0.0.5"], "max_calls": 2,
                            }]}],
                        },
                    },
                }, req_id=6),
            ))
            assert bad_prop["isError"] is True
            bad_body = json.loads(bad_prop["content"][0]["text"])
            assert bad_body["code"] == "invalid_args" and "message" in bad_body and "error" in bad_body

            # 5. Valid propose_plan via legacy args dict succeeds in PLAN mode, stays unapproved
            prop = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {
                    "name": "propose_plan",
                    "arguments": {
                        "session_id": sid,
                        "args": {
                            "goal": "probe web host",
                            "kind": "full",
                            "phases": [{"title": "Detect", "tasks": [{
                                "title": "HTTP check", "why": "banner", "klass": "touch",
                                "tools": ["http_request"], "targets": ["10.0.0.5"], "max_calls": 2,
                            }]}],
                        },
                    },
                }, req_id=7),
            ))
            assert prop["rev"] == 1

            # Still refused BEFORE dashboard approval!
            still_refused = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "http_request", "arguments": {"session_id": sid, "args": {"targets": ["10.0.0.5"], "path": "/"}}}, req_id=8),
            ))
            assert "error" in still_refused

            # 6. Human approves plan in dashboard -> now MCP http_request submits a real ToolRun
            agent_plans.approve(core, ana, sid, 1)
            ok_run = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "http_request", "arguments": {"session_id": sid, "targets": ["10.0.0.5"], "path": "/"}}, req_id=9),
            ))
            assert ok_run["status"] == "queued" and ok_run["run"]

            # Out-of-scope target is STILL refused even after approval (N3 / R15)
            oos = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "http_request", "arguments": {"session_id": sid, "args": {"targets": ["10.0.0.7"], "path": "/"}}}, req_id=10),
            ))
            assert "error" in oos


@pytest.mark.asyncio
async def test_mcp_uses_public_low_level_server_and_validates_args(world):
    from mcp.server import Server

    from autopwn.mcp import build_mcp_server

    server = build_mcp_server(world.core)
    assert isinstance(server, Server)

    ana = world.actor("ana")
    sess = agent_sessions.create(world.core, ana, "web", title="schema-val")
    pat_ana = tokens.create(world.core, ana, "ana-val").value
    app = create_mcp_app(world.core)

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            # Missing session_id
            r1 = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "list_assets", "arguments": {}}, req_id=1),
            ))
            assert r1["isError"] is True
            assert json.loads(r1["content"][0]["text"])["code"] == "invalid_args"

            # Wrong enum on record_agent_finding severity
            r2 = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {
                    "name": "record_agent_finding",
                    "arguments": {"session_id": sess.id, "title": "XSS", "target": "10.0.0.5", "severity": "extreme"},
                }, req_id=2),
            ))
            assert r2["isError"] is True
            assert json.loads(r2["content"][0]["text"])["code"] == "invalid_args"

            # Non-dict legacy args wrapper
            r3 = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {
                    "name": "list_assets",
                    "arguments": {"session_id": sess.id, "args": "not-an-object"},
                }, req_id=3),
            ))
            assert r3["isError"] is True
            assert json.loads(r3["content"][0]["text"])["code"] == "invalid_args"

            # ask_user / approve_plan / unknown tool rejected cleanly
            for forbidden_tool in ("ask_user", "approve_plan", "does_not_exist"):
                rx = _tool_result(await client.post(
                    "/mcp", headers=_headers(pat_ana),
                    json=_rpc("tools/call", {"name": forbidden_tool, "arguments": {"session_id": sess.id}}, req_id=4),
                ))
                assert rx["isError"] is True
                assert json.loads(rx["content"][0]["text"])["code"] == "unknown_tool"


@pytest.mark.asyncio
async def test_mcp_returns_image_content_for_screenshot_and_caps_size(world):
    core = world.core
    ana = world.actor("ana")
    sess = agent_sessions.create(core, ana, "web", title="shot-test")
    shot_sha = core.files.put(_PNG_1X1)
    big_sha = core.files.put(b"\x89PNG\r\n\x1a\n" + b"A" * (MAX_IMAGE_BYTES + 16))
    with core.db.session() as s:
        agent_sessions.record_artifact(s, sess.id, shot_sha)
        agent_sessions.record_artifact(s, sess.id, big_sha)

    pat_ana = tokens.create(core, ana, "ana-shot").value
    app = create_mcp_app(core)

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            fake_ok = ToolResult(data={"run": "r1", "status": "done", "screenshot_ref": shot_sha})
            with patch("autopwn.mcp.server.toolkit_dispatch", return_value=fake_ok):
                res = _tool_result(await client.post(
                    "/mcp", headers=_headers(pat_ana),
                    json=_rpc("tools/call", {"name": "tool_status", "arguments": {"session_id": sess.id, "run": "r1"}}, req_id=1),
                ))
            assert len(res["content"]) == 2
            assert res["content"][0]["type"] == "text"
            assert json.loads(res["content"][0]["text"])["screenshot_ref"] == shot_sha
            assert res["content"][1]["type"] == "image"
            assert res["content"][1]["mimeType"] == "image/png"
            assert base64.b64decode(res["content"][1]["data"]) == _PNG_1X1

            # Oversized image artifact must be omitted (not base64-bombed into response)
            fake_big = ToolResult(data={"run": "r2", "status": "done", "screenshot_ref": big_sha})
            with patch("autopwn.mcp.server.toolkit_dispatch", return_value=fake_big):
                res_big = _tool_result(await client.post(
                    "/mcp", headers=_headers(pat_ana),
                    json=_rpc("tools/call", {"name": "tool_status", "arguments": {"session_id": sess.id, "run": "r2"}}, req_id=2),
                ))
            assert len(res_big["content"]) == 1
            assert res_big["content"][0]["type"] == "text"


@pytest.mark.asyncio
async def test_mcp_filters_by_categories_and_modes_env(world, monkeypatch):
    core = world.core
    ana = world.actor("ana")
    pat_ana = tokens.create(core, ana, "ana-filter").value

    monkeypatch.setenv("AUTOPWN_MCP_CATEGORIES", "Recon & Network")
    monkeypatch.setenv("AUTOPWN_MCP_MODES", "plan")
    app = create_mcp_app(core)

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            list_r = await client.post("/mcp", headers=_headers(pat_ana), json=_rpc("tools/list", {}, req_id=1))
            names = {t["name"] for t in list_r.json()["result"]["tools"]}
            # Session helpers stay available; Recon & Network tools only exist in EXECUTE, so omitted under mode=plan
            assert "mcp_list_labs" in names
            assert "nmap" not in names
            assert "http_request" not in names
            assert "browser_session" not in names

    monkeypatch.setenv("AUTOPWN_MCP_CATEGORIES", "Recon & Network")
    monkeypatch.setenv("AUTOPWN_MCP_MODES", "execute")
    app_exec = create_mcp_app(core)
    async with app_exec.app.router.lifespan_context(app_exec.app):
        transport = httpx.ASGITransport(app=app_exec)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            list_r = await client.post("/mcp", headers=_headers(pat_ana), json=_rpc("tools/list", {}, req_id=2))
            names = {t["name"] for t in list_r.json()["result"]["tools"]}
            assert "nmap" in names and "nuclei" in names
            assert "http_request" not in names
            assert "browser_session" not in names

    # Invalid mode fails closed with ValueError
    monkeypatch.setenv("AUTOPWN_MCP_MODES", "supermode")
    with pytest.raises(ValueError, match="mode"):
        create_mcp_app(core)


@pytest.mark.asyncio
async def test_mcp_enforces_request_body_size_cap(world):
    core = world.core
    pat_ana = tokens.create(core, world.actor("ana"), "ana-cap").value
    app = create_mcp_app(core)
    oversized = b'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"pad":"' + b"x" * (MAX_REQUEST_BODY_BYTES + 1024) + b'"}}'

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            r = await client.post("/mcp", headers=_headers(pat_ana), content=oversized)
            assert r.status_code == 413

            async def _stream_chunks():
                chunk = b"x" * 65536
                sent = 0
                while sent <= MAX_REQUEST_BODY_BYTES + 65536:
                    yield chunk
                    sent += len(chunk)

            # Chunked / unknown Content-Length body must also be capped with 413
            hdrs = _headers(pat_ana)
            r_chunked = await client.post("/mcp", headers=hdrs, content=_stream_chunks())
            assert r_chunked.status_code == 413


@pytest.mark.asyncio
async def test_mcp_isolates_students_and_blocks_cross_owner_session_access(world):
    core = world.core
    ana = world.actor("ana")
    sam = world.actor("sam")
    sess_ana = agent_sessions.create(core, ana, "web", title="ana-private")
    pat_sam = tokens.create(core, sam, "sam-mcp").value
    app = create_mcp_app(core)

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            # Sam's PAT cannot inspect Ana's session status or call tools against Ana's session_id (N2)
            st = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_sam),
                json=_rpc("tools/call", {"name": "mcp_session_status", "arguments": {"session_id": sess_ana.id}}, req_id=1),
            ))
            assert "error" in st and "no such session" in st["error"].lower()

            la = _tool_payload(await client.post(
                "/mcp", headers=_headers(pat_sam),
                json=_rpc("tools/call", {"name": "list_assets", "arguments": {"session_id": sess_ana.id, "args": {}}}, req_id=2),
            ))
            assert "error" in la and "no such session" in la["error"].lower()
            assert "message" in la and "code" in la


@pytest.mark.asyncio
async def test_mcp_allowed_hosts_enables_dns_rebinding_protection(world):
    core = world.core
    object.__setattr__(core.settings, "mcp_allowed_hosts", "allowed.local:8444")
    pat_ana = tokens.create(core, world.actor("ana"), "ana-host").value
    app = create_mcp_app(core)
    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://evil.local:8444") as client:
            r = await client.post("/mcp", headers=_headers(pat_ana), json=_rpc("tools/list", {}, req_id=1))
            assert r.status_code == 421


@pytest.mark.asyncio
async def test_mcp_permission_hook_filters_list_and_blocks_call(world):
    core = world.core
    ana = world.actor("ana")
    sess = agent_sessions.create(core, ana, "web", title="perm-test")
    pat_ana = tokens.create(core, ana, "ana-perm").value
    app = create_mcp_app(core, permission_checker=lambda _core, _actor, _lab_id: {"tools.findings_write"})

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            list_r = await client.post("/mcp", headers=_headers(pat_ana), json=_rpc("tools/list", {}, req_id=1))
            names = {t["name"] for t in list_r.json()["result"]["tools"]}
            assert "record_agent_finding" in names
            assert "propose_plan" in names and "mcp_list_labs" in names
            for denied in ("nmap", "http_request", "browser_session", "validate_finding", "browser_eval_capture"):
                assert denied not in names, denied

            blocked = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "nmap", "arguments": {"session_id": sess.id, "targets": ["10.0.0.5"]}}, req_id=2),
            ))
            assert blocked["isError"] is True
            body = json.loads(blocked["content"][0]["text"])
            assert body["code"] == "forbidden" and "message" in body and "error" in body


@pytest.mark.asyncio
async def test_mcp_default_checker_enforces_lab_permissions_and_disables_js_analyzer(world):
    from autopwn.db.tables import LabAccess

    core = world.core
    ana = world.actor("ana")
    sess = agent_sessions.create(core, ana, "web", title="lab-perm")
    pat_ana = tokens.create(core, ana, "ana-lab-perm").value

    with core.db.session() as s:
        row = s.get(LabAccess, ("web", "ana"))
        row.permissions = {**row.permissions, "validation": "off", "web": False}

    app = create_mcp_app(core)
    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            for tool_name, args in (
                ("validate_finding", {"session_id": sess.id, "finding_id": "f1"}),
                ("http_request", {"session_id": sess.id, "targets": ["10.0.0.5"], "path": "/"}),
            ):
                res = _tool_result(await client.post(
                    "/mcp", headers=_headers(pat_ana),
                    json=_rpc("tools/call", {"name": tool_name, "arguments": args}, req_id=1),
                ))
                assert res["isError"] is True
                assert json.loads(res["content"][0]["text"])["code"] == "forbidden"

            # Verify MCP always invokes toolkit_dispatch with js_analyzer=None (no hidden LLM spend)
            with patch("autopwn.mcp.server.toolkit_dispatch", return_value=ToolResult(data={"assets": []})) as mock_disp:
                ok_res = _tool_result(await client.post(
                    "/mcp", headers=_headers(pat_ana),
                    json=_rpc("tools/call", {"name": "list_assets", "arguments": {"session_id": sess.id}}, req_id=2),
                ))
            assert ok_res["isError"] is False
            assert mock_disp.call_count == 1
            assert mock_disp.call_args.kwargs["js_analyzer"] is None
            assert "tools.recon" in mock_disp.call_args.kwargs["allowed_caps"]
            assert "tools.intrusive" not in mock_disp.call_args.kwargs["allowed_caps"]
            assert "tools.http_craft" not in mock_disp.call_args.kwargs["allowed_caps"]


@pytest.mark.asyncio
async def test_mcp_activate_tools_persists_and_enables_non_core_tools(world):
    from autopwn.db.tables import AgentSession
    from autopwn.services import agent_plans
    from tests.services.test_agent import a_plan

    core = world.core
    ana = world.actor("ana")
    sess = agent_sessions.create(core, ana, "web", title="mcp-activate")
    plan = agent_plans.propose(core, ana, sess.id, a_plan(tool="http_request", targets=["10.0.0.5"]))
    agent_plans.approve(core, ana, sess.id, plan.rev)
    pat_ana = tokens.create(core, ana, "ana-act").value
    app = create_mcp_app(core)

    async with app.app.router.lifespan_context(app.app):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8444") as client:
            act_res = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {
                    "name": "activate_tools",
                    "arguments": {"session_id": sess.id, "tools": ["list_assets", "get_coverage"], "reason": "inspect assets"},
                }, req_id=1),
            ))
            assert act_res["isError"] is False
            with core.db.session() as s:
                mem_act = list((s.get(AgentSession, sess.id).memory or {}).get("activated_tools") or [])
            assert "list_assets" in mem_act and "get_coverage" in mem_act

            # Invoking activated non-core read tool in EXECUTE mode succeeds over MCP
            la_res = _tool_result(await client.post(
                "/mcp", headers=_headers(pat_ana),
                json=_rpc("tools/call", {"name": "list_assets", "arguments": {"session_id": sess.id}}, req_id=2),
            ))
            assert la_res["isError"] is False
