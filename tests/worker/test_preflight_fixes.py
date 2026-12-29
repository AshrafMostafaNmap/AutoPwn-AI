"""Pre-flight fixes: worker queue list, agent heartbeat, and http_replay handler."""
from __future__ import annotations

import http.server
import threading
from unittest.mock import patch

from sqlalchemy import select

from autopwn import cli
from autopwn.db.tables import HttpFlow, ToolRun
from autopwn.services import tool_runs
from autopwn.services.toolcatalog import CATALOG
from autopwn.worker import tools
from tests.services.test_agent import NO_DNS, running


def _start_server():
    hits: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            body = f"hit-{len(hits)}:{self.path}".encode()
            self.send_response(200)
            self.send_header("Set-Cookie", "sid=supersecret123456; HttpOnly")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, server.server_address[1], hits


def test_worker_cli_consumes_scans_tools_and_interactive():
    with patch("os.execvp") as execvp:
        cli._worker(None)
    argv = execvp.call_args[0][1]
    queues = set(argv[argv.index("-Q") + 1].split(","))
    assert {"scans", "tools", "interactive"}.issubset(queues)


def test_every_queued_catalog_tool_has_a_worker_handler():
    queued = {
        name for name, spec in CATALOG.items()
        if spec.klass.value in ("touch", "intrusive") and spec.queue != "browser"
    }
    assert queued.issubset(set(tools.HANDLERS))


def test_agent_app_registers_alive_heartbeat(monkeypatch):
    monkeypatch.setenv("AUTOPWN_REDIS_URL", "redis://localhost:6379/0")
    from autopwn.agent import app as agent_app
    assert callable(getattr(agent_app, "_say_alive", None))


def test_http_replay_resends_owner_flow_and_rejects_foreign_flow(world):
    server, port, hits = _start_server()
    try:
        sid_a = running(world, "ana", tool="http_replay", targets=["10.0.0.5"])
        sid_b = running(world, "ben", tool="http_replay", targets=["10.0.0.5"])
        with world.core.db.session() as s:
            orig = HttpFlow(lab_id="web", owner_id="ana", session_id=sid_a, method="GET",
                            url=f"http://10.0.0.5:{port}/profile", host="10.0.0.5", ip="127.0.0.1",
                            status=200, req_headers={"Host": "10.0.0.5"}, resp_headers={}, verdict="allowed")
            s.add(orig)
            s.flush()
            flow_id = orig.id

        # Owner replays their own flow -> succeeds and records a second HttpFlow with scrubbed Set-Cookie
        run_a = tool_runs.submit(world.core, world.actor("ana"), sid_a, "http_replay",
                                 {"targets": ["10.0.0.5"], "flow_id": flow_id}, resolver=NO_DNS)
        with world.core.db.session() as s:
            row = s.get(ToolRun, run_a.id)
            row.args = {**row.args, "_resolved": ["127.0.0.1"]}
        assert tools.run(world.core, run_a.id) == "completed"
        assert hits == ["/profile"]
        with world.core.db.session() as s:
            flows = s.scalars(select(HttpFlow).where(HttpFlow.session_id == sid_a).order_by(HttpFlow.id)).all()
            assert len(flows) == 2
            assert "supersecret123456" not in str(flows[-1].resp_headers)

        # Another student (ben) cannot replay ana's flow_id (owner isolation, N2)
        run_b = tool_runs.submit(world.core, world.actor("ben"), sid_b, "http_replay",
                                 {"targets": ["10.0.0.5"], "flow_id": flow_id}, resolver=NO_DNS)
        assert tools.run(world.core, run_b.id) == "failed"
        with world.core.db.session() as s:
            assert "no such flow" in s.get(ToolRun, run_b.id).error
    finally:
        server.shutdown()
