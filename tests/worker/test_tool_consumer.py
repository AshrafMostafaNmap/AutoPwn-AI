"""The worker's agent-tool consumer (T8.2, T9.6): run a queued tool, record as the agent, link the task."""
from __future__ import annotations

import http.server
import threading

import pytest
from sqlalchemy import func, select

from autopwn.adapters import AdapterResult
from autopwn.db.findings import Origin, record_observations
from autopwn.db.tables import Approval, FindingRow, HttpFlow, ObservationRow, ServiceRow, ToolRun
from autopwn.domain import Asset, Observation, Service
from autopwn.domain.agent_plan import Klass, Phase, Plan, PlanKind, Task, TaskStatus
from autopwn.services import agent_plans, approvals, tool_runs
from autopwn.services.errors import NotFound
from autopwn.worker import tools
from tests.services.test_agent import NO_DNS, running, session_of


@pytest.fixture
def fake_scanners(monkeypatch):
    """get(name) returns a canned adapter, so no real nmap/nuclei runs."""
    canned: dict[str, AdapterResult] = {}

    class Fake:
        def __init__(self, name):
            self.name = name

        def run(self, job, limits=None, *, vault=None, cancelled=None):
            return canned.get(self.name, AdapterResult(self.name))
    monkeypatch.setattr(tools, "get", lambda name: Fake(name))
    from autopwn.domain import Limits, profile_named
    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced"), (("socket", 0.3),)))
    tools.reset_governor()                              # the process governor must pick up this _limits
    return canned


def submit(world, sid, tool, args):
    return tool_runs.submit(world.core, world.actor("ana"), sid, tool, args, resolver=NO_DNS)


def count(world, table):
    with world.core.db.session() as s:
        return s.scalar(select(func.count()).select_from(table))


def test_nmap_updates_assets_and_services_and_links_the_task(world, fake_scanners):
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    fake_scanners["nmap"] = AdapterResult("nmap", assets=[Asset("10.0.0.5")],
                                          services=[Service("10.0.0.5", 80, name="http"), Service("10.0.0.5", 22, name="ssh")])
    run = submit(world, sid, "nmap", {"targets": ["10.0.0.5"], "profile": "top-ports"})
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        assert {r.port for r in s.scalars(select(ServiceRow))} == {80, 22}
        done = s.get(ToolRun, run.id)
        assert done.status == "completed" and done.result_ref == "nmap:top-ports"
    plan = agent_plans.state(world.core, world.actor("ana"), sid).plan     # the task now has its result
    assert plan.task("T1").result_refs == [f"tool_run:{run.id}"]


def test_nuclei_records_an_agent_finding(world, fake_scanners):
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    fake_scanners["nuclei"] = AdapterResult("nuclei", findings=[
        Observation("nuclei", "git-config", "Git Config exposed", "10.0.0.5", 80, severity="medium", url="http://10.0.0.5/.git/config")])
    run = submit(world, sid, "nuclei", {"targets": ["10.0.0.5"], "port": 80})
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        (finding,) = s.scalars(select(FindingRow)).all()
        assert finding.source == "agent" and finding.owner_id == "ana"
        assert s.scalar(select(ObservationRow.tool_run_id)) == run.id


def test_a_failing_scanner_fails_the_run_and_does_not_link_the_task(world, fake_scanners):
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    fake_scanners["nuclei"] = AdapterResult("nuclei", error="nuclei exited 1")
    run = submit(world, sid, "nuclei", {"targets": ["10.0.0.5"]})
    assert tools.run(world.core, run.id) == "failed"
    with world.core.db.session() as s:
        assert "nuclei exited 1" in s.get(ToolRun, run.id).error
    assert agent_plans.state(world.core, world.actor("ana"), sid).plan.task("T1").result_refs == []


def test_the_same_run_twice_runs_once(world, fake_scanners):
    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    fake_scanners["nuclei"] = AdapterResult("nuclei", findings=[Observation("nuclei", "x", "t", "10.0.0.5", 80, severity="high")])
    run = submit(world, sid, "nuclei", {"targets": ["10.0.0.5"]})
    assert tools.run(world.core, run.id) == "completed"
    assert tools.run(world.core, run.id) == "completed"               # already finished: a no-op
    assert count(world, ObservationRow) == 1
    assert tools.run(world.core, "no-such-run") == "missing"


def test_http_request_hits_the_ip_and_does_not_follow_redirects(world, fake_scanners):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/open":
                self.send_response(302)
                self.send_header("Location", "http://evil.example/")
                self.end_headers()
            else:
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"hello from the lab")

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = submit(world, sid, "http_request", {"targets": ["10.0.0.5"], "path": "/open", "port": port})
    # _resolved is 10.0.0.5 but the stand-in server is on 127.0.0.1; point the run at it
    with world.core.db.session() as s:
        row = s.get(ToolRun, run.id)
        row.args = {**row.args, "_resolved": ["127.0.0.1"]}
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        flow = s.scalars(select(HttpFlow)).one()
        assert flow.status == 302 and flow.ip == "127.0.0.1" and flow.host == "10.0.0.5"     # redirect not followed
        assert flow.session_id == sid                                                        # scoped to the session
    server.shutdown()


def test_http_request_scopes_the_flow_and_redacts_cookies(world, fake_scanners):
    from autopwn.toolkit import registry
    secret = "s3cr3tvalue99"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Set-Cookie", "security=low; path=/")      # short value, so the merged line hides the next
            self.send_header("Set-Cookie", f"PHPSESSID={secret}; path=/")
            self.end_headers()
            self.wfile.write(b"hello")

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = submit(world, sid, "http_request", {"targets": ["10.0.0.5"], "port": port})
    with world.core.db.session() as s:
        row = s.get(ToolRun, run.id)
        row.args = {**row.args, "_resolved": ["127.0.0.1"]}
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        flow = s.scalars(select(HttpFlow)).one()
        assert flow.session_id == sid                                   # the bug: flows were unscoped
        assert secret not in str(flow.resp_headers)                     # cookie tokenized before storage
    # the agent reads it back through the toolkit — scoped to its session, still redacted
    result = registry._traffic_inspect(world.core, world.actor("ana"), sid, {"flow_id": flow.id})
    assert result.ok and secret not in result.render()
    with pytest.raises(NotFound):                                       # another student cannot read it
        tool_runs.flow(world.core, world.actor("ben"), sid, flow.id)
    with pytest.raises(NotFound):                                       # a bad id is just 'no such flow'
        tool_runs.flow(world.core, world.actor("ana"), sid, "not-an-int")
    server.shutdown()


def test_http_request_redacts_the_body_before_returning(world, monkeypatch):
    from autopwn.db.findings import Origin
    from autopwn.domain import Limits, profile_named
    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced")))
    tools.reset_governor()
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(f"session token: {jwt}".encode())

        def log_message(self, *a):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    sid = session_of(world, "ana")
    outcome = tools._http_request(world.core, Origin("web", "ana", "agent", session_id=sid),
                                  {"targets": ["10.0.0.5"], "port": port}, ["127.0.0.1"])
    assert jwt not in outcome.summary["body_head"]                     # scrubbed whole, then clipped — no leak at the boundary
    server.shutdown()


def test_nmap_all_ports_requests_every_port(world, monkeypatch):
    captured: dict = {}

    class Spy:
        name = "nmap"

        def run(self, job, limits=None, *, vault=None, cancelled=None):
            captured["options"] = dict(job.options)             # -p- comes from {"ports": "all"}, not a 1-1024 list
            return AdapterResult("nmap")
    monkeypatch.setattr(tools, "get", lambda name: Spy())
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    run = submit(world, sid, "nmap", {"targets": ["10.0.0.5"], "profile": "all-ports"})
    assert tools.run(world.core, run.id) == "completed"
    assert captured["options"] == {"ports": "all"}


def test_start_pipeline_scan_hands_off_to_the_scan_workers(world, fake_scanners):
    sid = running(world, "ana", tool="start_pipeline_scan", targets=["10.0.0.5"])
    run = submit(world, sid, "start_pipeline_scan", {"targets": ["10.0.0.5"]})
    assert run.queue == "tools"
    world.queue.sent.clear()
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        from autopwn.db.tables import ScanRow
        scan = s.scalars(select(ScanRow)).one()
        assert s.get(ToolRun, run.id).result_ref == f"scan:{scan.id}"
    assert world.queue.sent == [("autopwn.scan", scan.id)]


# ── the intrusive path: approval, then the worker runs it ──

def validate_plan():
    task = Task("T1", "Validate it", klass=Klass.INTRUSIVE, tools=["validate_finding"], targets=["10.0.0.5"], max_calls=2)
    return Plan(1, PlanKind.FULL, "validate", [Phase("Validate", [task])])


def test_an_intrusive_tool_waits_for_approval_then_the_worker_runs_it(world, fake_scanners, monkeypatch):
    # a finding of ana's to validate
    with world.core.db.session() as s:
        from autopwn.db.tables import ScanRow
        s.add(ScanRow(id="s1", lab_id="web", requested_by="ana", status="completed"))
        s.flush()
        (rec,) = record_observations(s, Origin("web", "ana", "pipeline", scan_id="s1"), __import__(
            "autopwn.pipeline.stages.normalize", fromlist=["normalize"]).normalize(
            [Observation("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", "10.0.0.5", 21, severity="medium", cvss=5.3)]))
        finding_id = rec.row.id
    sid = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid, validate_plan())
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    world.queue.sent.clear()
    run = submit(world, sid, "validate_finding", {"targets": ["10.0.0.5"], "finding_id": finding_id})
    assert run.status == "awaiting_approval" and world.queue.sent == []          # not queued, waiting
    with world.core.db.session() as s:
        (approval,) = s.scalars(select(Approval).where(Approval.tool_run_id == run.id)).all()
        assert approval.status == "pending"
        from autopwn.db.tables import Alert, EventRow
        alert_rows = s.scalars(select(Alert).where(Alert.lab_id == "web", Alert.kind == "approval_requested")).all()
        assert alert_rows and "validate_finding" in alert_rows[-1].message
        ev_kinds = s.scalars(select(EventRow.kind).where(EventRow.lab_id == "web")).all()
        assert "approvals.changed" in ev_kinds
    assert agent_plans.state(world.core, world.actor("ana"), sid).plan.current.status is TaskStatus.AWAITING_APPROVAL
    # a supervisor approves -> the run is queued and the task runs again
    approvals.decide(world.core, world.actor("sam"), approval.id, True)
    with world.core.db.session() as s:
        assert s.get(ToolRun, run.id).status == "queued"
    assert world.queue.sent == [("autopwn.tool", run.id)]
    assert agent_plans.state(world.core, world.actor("ana"), sid).plan.current.status is TaskStatus.IN_PROGRESS
    # the check itself is covered in the validator tests; here a fast stand-in keeps the focus on the path
    from autopwn.domain import Verdict
    from autopwn.pipeline import validators
    monkeypatch.setattr(validators, "pick", lambda f: validators.Validator(
        "anonymous-ftp", "logs in", lambda x: True, lambda x, c: validators.CheckResult(Verdict.CONFIRMED, "230 accepted"), intrusive=True))
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        assert s.get(ToolRun, run.id).result_ref == "validate:confirmed"
        assert s.get(FindingRow, finding_id).status == "validated"


def test_a_denied_intrusive_tool_does_not_run(world, fake_scanners):
    with world.core.db.session() as s:
        from autopwn.db.tables import ScanRow
        s.add(ScanRow(id="s1", lab_id="web", requested_by="ana", status="completed"))
        s.flush()
        (rec,) = record_observations(s, Origin("web", "ana", "pipeline", scan_id="s1"), __import__(
            "autopwn.pipeline.stages.normalize", fromlist=["normalize"]).normalize(
            [Observation("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", "10.0.0.5", 21, severity="medium", cvss=5.3)]))
        finding_id = rec.row.id
    sid = session_of(world, "ana")
    agent_plans.propose(world.core, world.actor("ana"), sid, validate_plan())
    agent_plans.approve(world.core, world.actor("ana"), sid, 1)
    run = submit(world, sid, "validate_finding", {"targets": ["10.0.0.5"], "finding_id": finding_id})
    (approval,) = world.rows(select(Approval).where(Approval.tool_run_id == run.id))
    world.queue.sent.clear()
    approvals.decide(world.core, world.actor("sam"), approval.id, False)
    with world.core.db.session() as s:
        assert s.get(ToolRun, run.id).status == "denied"
    assert world.queue.sent == []


def test_worker_stores_summary_artifact_and_handles_deleted_run(world, fake_scanners, monkeypatch):
    from autopwn.services import agent_sessions
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    fake_scanners["nmap"] = AdapterResult("nmap", services=[Service("10.0.0.5", 443, name="https")])
    run = submit(world, sid, "nmap", {"targets": ["10.0.0.5"]})
    assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        done = s.get(ToolRun, run.id)
        sha = (done.args or {}).get("_artifact", "")
    assert len(sha) == 64 and agent_sessions.artifact_allowed(world.core, world.actor("ana"), sid, sha)

    # Deleting the ToolRun mid-execution must return "missing" cleanly without AttributeError
    run2 = submit(world, sid, "nmap", {"targets": ["10.0.0.5"]})
    orig_store = tools._store

    def _delete_mid_run(core, origin, outcome):
        orig_store(core, origin, outcome)
        with core.db.session() as s:
            r = s.get(ToolRun, run2.id)
            if r is not None:
                s.delete(r)

    monkeypatch.setattr(tools, "_store", _delete_mid_run)
    assert tools.run(world.core, run2.id) == "missing"


def test_u3_web_and_recon_handlers_use_vaulted_proxy_and_record_findings(world, monkeypatch):
    seen: list[tuple[str, dict, object]] = []

    class _Spy:
        def __init__(self, name: str):
            self.name = name

        def run(self, job, limits=None, *, vault=None, cancelled=None):
            seen.append((self.name, dict(job.options), vault))
            if self.name == "tlsx":
                return AdapterResult("tlsx", rows=[{"host": "10.0.0.5", "tls_version": "tls10"}], findings=[
                    Observation("tlsx", "tlsx:weak-tls-version", "Deprecated TLS protocol negotiated (tls10)", "10.0.0.5", 443, severity="medium", cvss=5.9),
                ])
            if self.name == "nse":
                return AdapterResult("nse", findings=[
                    Observation("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", "10.0.0.5", 21, severity="medium", cvss=5.3),
                ])
            return AdapterResult(self.name, rows=[{"url": "http://10.0.0.5/robots.txt", "status": 200}])

    monkeypatch.setattr(tools, "get", lambda name: _Spy(name))
    from autopwn.domain import Limits, profile_named
    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced")))
    world.set(proxy_url="http://proxy:8080")

    for tool_name in ("httpx", "katana", "ffuf"):
        sid = running(world, "ana", tool=tool_name, targets=["10.0.0.5"])
        run = submit(world, sid, tool_name, {"targets": ["10.0.0.5"]})
        assert tools.run(world.core, run.id) == "completed"
        name, opts, vault = seen[-1]
        assert name == tool_name
        assert opts["proxy"].startswith("«secret:proxy.")
        assert vault is not None and "@" in vault.inject(opts["proxy"])

    # tlsx and nse_safe persist normalized findings with source="agent"
    for tool_name in ("tlsx", "nse_safe"):
        sid = running(world, "ana", tool=tool_name, targets=["10.0.0.5"])
        run = submit(world, sid, tool_name, {"targets": ["10.0.0.5"]})
        assert tools.run(world.core, run.id) == "completed"
    with world.core.db.session() as s:
        titles = {f.title for f in s.scalars(select(FindingRow)).all()}
        assert "Deprecated TLS protocol negotiated (tls10)" in titles
        assert "Anonymous FTP login allowed" in titles

    # Passive tools (subfinder, dnsx, gau) execute cleanly and return structured rows
    for tool_name in ("subfinder", "dnsx", "gau"):
        sid = running(world, "ana", tool=tool_name, targets=["10.0.0.5"])
        run = submit(world, sid, tool_name, {"targets": ["web.lab"]})
        assert tools.run(world.core, run.id) == "completed"


def test_tool_watch_cancels_running_adapter_calls(world, monkeypatch):
    seen_cancelled = []

    class _Spy:
        def __init__(self, name: str):
            self.name = name

        def run(self, job, limits=None, *, vault=None, cancelled=None):
            seen_cancelled.append((self.name, callable(cancelled) and cancelled()))
            return AdapterResult(self.name)

    monkeypatch.setattr(tools, "get", lambda name: _Spy(name))
    from autopwn.domain import Limits, profile_named
    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced")))

    for tool_name, args in (
        ("nmap", {"targets": ["10.0.0.5"]}),
        ("nuclei", {"targets": ["10.0.0.5"]}),
        ("httpx", {"targets": ["10.0.0.5"]}),
        ("katana", {"targets": ["10.0.0.5"]}),
        ("ffuf", {"targets": ["10.0.0.5"]}),
        ("tlsx", {"targets": ["10.0.0.5"]}),
        ("nse_safe", {"targets": ["10.0.0.5"]}),
        ("subfinder", {"targets": ["web.lab"]}),
    ):
        sid = running(world, "ana", tool=tool_name, targets=["10.0.0.5"])
        run = submit(world, sid, tool_name, args)
        with world.core.db.session() as s:
            s.get(ToolRun, run.id).status = "queued"
        assert tools.run(world.core, run.id) == "completed"
        assert seen_cancelled[-1][1] is False

    # When run status flips to cancelled while running, ToolWatch.cancelled() returns True
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    run = submit(world, sid, "nmap", {"targets": ["10.0.0.5"]})
    watch = tools.ToolWatch(world.core, run.id)
    assert watch.cancelled() is False
    with world.core.db.session() as s:
        s.get(ToolRun, run.id).status = "cancelled"
    watch._next = 0.0
    assert watch.cancelled() is True


def test_nuclei_forwards_tags_severity_and_http_verb_and_validate_proof(world, monkeypatch):
    from autopwn.db.tables import EvidenceRow
    from autopwn.pipeline import validators

    captured = []

    class _Spy:
        def run(self, job, limits=None, *, vault=None, cancelled=None):
            captured.append(dict(job.options))
            return AdapterResult("nuclei")

    monkeypatch.setattr(tools, "get", lambda name: _Spy())
    from autopwn.domain import Limits, profile_named
    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced")))

    sid = running(world, "ana", tool="nuclei", targets=["10.0.0.5"])
    run = submit(world, sid, "nuclei", {"targets": ["10.0.0.5"], "tags": "cve,exposure", "severity": "high,critical"})
    assert tools.run(world.core, run.id) == "completed"
    assert captured[-1]["tags"] == "cve,exposure"
    assert captured[-1]["severity"] == "high,critical"

    # Invalid HTTP verb rejected cleanly
    sid_http = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run_http = submit(world, sid_http, "http_request", {"targets": ["10.0.0.5"], "method": "TRACE"})
    assert tools.run(world.core, run_http.id) == "failed"
    with world.core.db.session() as s:
        assert "verb" in s.get(ToolRun, run_http.id).error.lower() or "method" in s.get(ToolRun, run_http.id).error.lower()

    # _validate_finding persists non-empty result.proof as EvidenceRow
    from autopwn.domain import Verdict
    from autopwn.pipeline.stages.normalize import normalize
    with world.core.db.session() as s:
        s.add(ToolRun(id="tr-seed", lab_id="web", owner_id="ana", session_id=sid, tool="nuclei",
                      args={}, klass="touch", queue="tools", status="completed", created_at=world.clock.now))
        s.flush()
        record_observations(s, Origin("web", "ana", "agent", tool_run_id="tr-seed", session_id=sid), normalize([
            Observation("nuclei", "proof-check", "Test proof finding", "10.0.0.5", 80, severity="high", cvss=7.5),
        ]))
        fid = s.scalars(select(FindingRow)).one().id

    class _FakeVal:
        name = "fake-val"

        def check(self, finding, ctx):
            return type("Res", (), {"verdict": Verdict.CONFIRMED, "note": "ok", "proof": b"HTTP/1.1 200 OK\r\n\r\nproof"})()

    monkeypatch.setattr(validators, "pick", lambda finding: _FakeVal())
    origin = Origin("web", "ana", "agent", tool_run_id="tr-val", session_id=sid)
    out = tools._validate_finding(world.core, origin, {"finding_id": fid}, ["10.0.0.5"])
    assert out.summary["verdict"] == "confirmed"
    with world.core.db.session() as s:
        ev = s.scalars(select(EvidenceRow).where(EvidenceRow.finding_id == fid)).all()
        assert len(ev) == 1


# ── Track 2C: _http_request upgrades, _nmap ports, _http_replay_mutate ──

def test_http_request_honors_url_params_json_and_returns_rich_summary(world, monkeypatch):
    from autopwn.db.findings import Origin
    from autopwn.domain import Limits, profile_named
    from autopwn.services.vault_store import VaultStore

    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced")))
    tools.reset_governor()
    received: list[dict] = []
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwicm9sZSI6ImFkbWluIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length).decode("utf-8", errors="replace")
            received.append({"path": self.path, "ct": self.headers.get("Content-Type", ""), "body": body})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Custom", "visible")
            self.send_header("Set-Cookie", "sid=supersecret123; Path=/; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(f'{{"ok":true,"token":"{jwt}"}}'.encode())

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        sid = session_of(world, "ana")
        outcome = tools._http_request(
            world.core,
            Origin("web", "ana", "agent", session_id=sid),
            {
                "targets": ["10.0.0.5"],
                "url": f"http://10.0.0.5:{port}/api/search?a=1",
                "params": {"b": "2"},
                "json": {"q": "test"},
                "method": "POST",
                "follow_redirects": True,  # ignored without proxy (strictly False)
            },
            ["127.0.0.1"],
        )
        assert len(received) == 1
        assert "a=1" in received[0]["path"] and "b=2" in received[0]["path"]
        assert "application/json" in received[0]["ct"]
        assert '"q": "test"' in received[0]["body"] or '"q":"test"' in received[0]["body"]
        s = outcome.summary
        assert s["status"] == 200 and s["bytes"] > 0
        assert isinstance(s["duration_ms"], int) and s["duration_ms"] >= 0
        assert "application/json" in s["content_type"]
        assert len(s["body_sha256"]) == 16
        assert s["headers"]["x-custom"] == "visible"
        assert "supersecret123" not in str(s["headers"])
        assert "supersecret123" not in str(s["cookies_set"])
        assert s["cookies_set"] and s["cookies_set"][0]["httponly"] is True
        assert jwt not in s["body_head"]
        # Newly tokenized JWT persisted to session VaultStore even without ProxyGate
        vault = VaultStore.from_settings(world.core.settings).load(sid)
        assert len(vault) >= 1

        # Out-of-target url host is rejected
        with pytest.raises(RuntimeError, match="outside"):
            tools._http_request(
                world.core,
                Origin("web", "ana", "agent", session_id=sid),
                {"targets": ["10.0.0.5"], "url": "http://evil.example/steal"},
                ["127.0.0.1"],
            )
        # Case-insensitive Host header override is rejected
        with pytest.raises(ValueError, match="overridden"):
            tools._http_request(
                world.core,
                Origin("web", "ana", "agent", session_id=sid),
                {"targets": ["10.0.0.5"], "port": port, "headers": {"host": "evil.example"}},
                ["127.0.0.1"],
            )
    finally:
        server.shutdown()


def test_nmap_forwards_custom_ports_argument(world, monkeypatch):
    captured: list[dict] = []

    class Spy:
        name = "nmap"

        def run(self, job, limits=None, *, vault=None, cancelled=None):
            captured.append(dict(job.options))
            return AdapterResult("nmap")

    monkeypatch.setattr(tools, "get", lambda name: Spy())
    sid = running(world, "ana", tool="nmap", targets=["10.0.0.5"])
    run = submit(world, sid, "nmap", {"targets": ["10.0.0.5"], "profile": "top-ports", "ports": "80,443,3000"})
    assert tools.run(world.core, run.id) == "completed"
    assert captured[-1] == {"ports": "80,443,3000"}


def test_http_replay_mutate_requires_approval_and_returns_baseline_diff(world, monkeypatch):
    from autopwn.domain import Limits, profile_named

    monkeypatch.setattr(tools, "_limits", lambda core: Limits(profile_named("balanced")))
    tools.reset_governor()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            auth_hdr = self.headers.get("Authorization", "")
            if auth_hdr:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Auth-Mode", "bearer")
                self.end_headers()
                self.wfile.write(b'{"user":"alice","role":"user"}')
            else:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"unauthorized"}')

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        base_ref = world.core.files.put(b'{"user":"alice","role":"user"}')
        mutate_plan = Plan(1, PlanKind.FULL, "test mutation", [Phase("Validate", [
            Task("T1", "Tamper header", klass=Klass.INTRUSIVE, tools=["http_replay_mutate"], targets=["10.0.0.5"], max_calls=2),
        ])])
        sid = session_of(world, "ana")
        agent_plans.propose(world.core, world.actor("ana"), sid, mutate_plan)
        agent_plans.approve(world.core, world.actor("ana"), sid, 1)
        with world.core.db.session() as s:
            flow = HttpFlow(
                lab_id="web", owner_id="ana", session_id=sid, method="GET",
                url=f"http://10.0.0.5:{port}/api/me", host="10.0.0.5", ip="127.0.0.1",
                status=200, req_headers={"Host": "10.0.0.5", "Authorization": "Bearer secret-tok"},
                resp_headers={"content-type": "application/json", "x-auth-mode": "bearer"},
                resp_body_ref=base_ref, verdict="allowed",
            )
            s.add(flow)
            s.flush()
            flow_id = flow.id

        world.queue.sent.clear()
        run = submit(world, sid, "http_replay_mutate", {
            "targets": ["10.0.0.5"],
            "flow_id": flow_id,
            "remove_headers": ["authorization"],
        })
        assert run.status == "awaiting_approval" and world.queue.sent == []
        (ap,) = world.rows(select(Approval).where(Approval.tool_run_id == run.id))
        approvals.decide(world.core, world.actor("sam"), ap.id, True)
        with world.core.db.session() as s:
            row = s.get(ToolRun, run.id)
            row.args = {**row.args, "_resolved": ["127.0.0.1"]}
        assert tools.run(world.core, run.id) == "completed"

        # Verify diff directly via handler return payload (using the real approved ToolRun ID for FK)
        origin = Origin("web", "ana", "agent", tool_run_id=run.id, session_id=sid)
        out = tools._http_replay_mutate(
            world.core, origin,
            {"targets": ["10.0.0.5"], "flow_id": flow_id, "remove_headers": ["authorization"]},
            ["127.0.0.1"],
        )
        diff = out.summary["diff"]
        assert diff["status_before"] == 200 and diff["status_after"] == 403
        assert diff["status_changed"] is True
        assert "x-auth-mode" in diff["headers_removed"]

        # Host-injection path rejected
        with pytest.raises(ValueError, match="path"):
            tools._http_replay_mutate(
                world.core, origin,
                {"targets": ["10.0.0.5"], "flow_id": flow_id, "path": "http://evil.com/x"},
                ["127.0.0.1"],
            )
    finally:
        server.shutdown()


def test_tlsx_and_passive_handlers_reject_out_of_target_hosts(world, monkeypatch):
    from pathlib import Path

    from autopwn.db.findings import Origin

    assert not Path("autopwn/worker/tools.py").exists()
    assert Path("autopwn/worker/tools/__init__.py").is_file()

    class _Spy:
        def __init__(self, name):
            self.name = name

        def run(self, job, limits=None, *, vault=None, cancelled=None):
            return AdapterResult(self.name)

    monkeypatch.setattr(tools, "get", lambda name: _Spy(name))
    origin = Origin("web", "ana", "agent", tool_run_id="r-guard", session_id="s-guard")
    with pytest.raises(RuntimeError, match="outside"):
        tools.HANDLERS["tlsx"](world.core, origin, {"targets": ["10.0.0.99:443"], "port": 443}, ["10.0.0.5"])
    with pytest.raises(RuntimeError, match="outside"):
        tools.HANDLERS["subfinder"](world.core, origin, {"targets": ["10.0.0.5"], "domain": "evil.example"}, ["10.0.0.5"])
    # Explicit mismatching host via tlsx userinfo injection rejected
    with pytest.raises(RuntimeError, match="outside|invalid"):
        tools.HANDLERS["tlsx"](world.core, origin, {"targets": ["10.0.0.5@evil.example:443"]}, ["10.0.0.5"])
