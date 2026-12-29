"""OpenVAS (optional), driven over GMP, the Greenbone Management Protocol: XML on gvmd's Unix socket.

This small client speaks only what a scan needs, so no GPL library is imported:

  authenticate, feed status, safe_checks, create_target (the stage 3 hosts and ports), create_task
  ("Full and fast" at the profile's pace), start_task, poll, get_reports, delete.

A scan is refused unless `safe_checks` is on; with it OpenVAS does not launch destructive tests. The scan
configuration's value counts when it has one; Greenbone's feeds since Dec 2026 carry none, and then the
scanner's own setting does. Results below QoD 70 and "Log" results are dropped. A scan that runs out of
time or is cancelled is stopped, and what it found so far is kept.
"""
from __future__ import annotations

import logging
import socket
import time
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape, quoteattr

from ..domain import Limits, Observation
from ..domain.risk import band_of
from ..settings import Settings
from .base import _UNSAFE_TARGET, AdapterJob, AdapterResult, ScannerAdapter, never, register

log = logging.getLogger(__name__)

FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
OPENVAS_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
MIN_QOD = 70
SAFE_ON = ("yes", "1")                 # gvmd ≤ 22 says "yes", gvmd 26 says "1"
PACE = {"quiet": (1, 2), "balanced": (2, 4), "aggressive": (4, 8)}     # max_hosts, max_checks
FINISHED = {"Done", "Stopped", "Interrupted"}


class GmpError(Exception):
    pass


class GmpClient:
    def __init__(self, socket_path: str, *, timeout: float = 60.0):
        self.socket_path, self.timeout = socket_path, timeout
        self._sock: socket.socket | None = None

    def connect(self) -> GmpClient:
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(self.timeout)
        self._sock.connect(self.socket_path)
        return self

    def close(self) -> None:
        if self._sock is not None:
            try:
                self._sock.close()
            finally:
                self._sock = None

    def __enter__(self) -> GmpClient:
        return self.connect()

    def __exit__(self, *exc) -> None:
        self.close()

    def send(self, command: str) -> ET.Element:
        """Send one command; return its response element (status checked)."""
        if self._sock is None:
            raise GmpError("not connected")
        self._sock.sendall(command.encode("utf-8"))
        parser = ET.XMLPullParser(events=("start", "end"))
        depth = 0
        root = None
        while True:
            chunk = self._sock.recv(65536)
            if not chunk:
                raise GmpError("gvmd closed the connection")
            parser.feed(chunk)
            for event, elem in parser.read_events():
                if event == "start":
                    depth += 1
                    root = elem if root is None else root
                else:
                    depth -= 1
                    if depth == 0:
                        status = root.get("status", "")
                        if not status.startswith("2"):
                            raise GmpError(f"{root.tag}: {status} {root.get('status_text', '')}".strip())
                        return root

    def authenticate(self, user: str, password: str) -> None:
        self.send(f"<authenticate><credentials><username>{escape(user)}</username>"
                  f"<password>{escape(password)}</password></credentials></authenticate>")

    def feeds_syncing(self) -> list[str]:
        r = self.send("<get_feeds/>")
        return [f.findtext("type", "") for f in r.iter("feed") if f.find("currently_syncing") is not None]

    def safe_checks(self, config_id: str = FULL_AND_FAST) -> str:
        r = self.send(f"<get_configs config_id={quoteattr(config_id)} preferences=\"1\"/>")
        for p in r.iter("preference"):
            if p.findtext("name") == "safe_checks" or p.findtext("scanner_name") == "safe_checks":
                return (p.findtext("value") or "").strip()
        return ""

    def scanner_param(self, name: str, scanner_id: str = OPENVAS_SCANNER) -> str:
        """A scanner parameter's value as gvmd reports it (OSP scanner details)."""
        r = self.send(f"<get_scanners scanner_id={quoteattr(scanner_id)} details=\"1\"/>")
        for p in r.iter("param"):
            if (p.findtext("id") or p.findtext("name")) == name:
                return (p.findtext("default") or "").strip()
        return ""

    def effective_safe_checks(self, config_id: str = FULL_AND_FAST,
                              scanner_id: str = OPENVAS_SCANNER) -> tuple[str, str]:
        """(value, where): the scan configuration's safe_checks when it sets one,
        otherwise the scanner's own setting."""
        if value := self.safe_checks(config_id):
            return value, "scan configuration"
        return self.scanner_param("safe_checks", scanner_id), "scanner's settings"

    def create_target(self, name: str, hosts: list[str], ports: list[int]) -> str:
        port_range = "T:" + ",".join(str(p) for p in sorted(set(ports))) if ports else "T:1-1000"
        r = self.send(f"<create_target><name>{escape(name)}</name><hosts>{escape(','.join(hosts))}</hosts>"
                      f"<port_range>{port_range}</port_range><alive_tests>Consider Alive</alive_tests>"
                      f"</create_target>")
        return r.get("id", "")

    def create_task(self, name: str, target_id: str, *, max_hosts: int, max_checks: int,
                    config_id: str = FULL_AND_FAST, scanner_id: str = OPENVAS_SCANNER) -> str:
        prefs = "".join(f"<preference><scanner_name>{k}</scanner_name><value>{v}</value></preference>"
                        for k, v in (("max_hosts", max_hosts), ("max_checks", max_checks)))
        r = self.send(f"<create_task><name>{escape(name)}</name><config id={quoteattr(config_id)}/>"
                      f"<target id={quoteattr(target_id)}/><scanner id={quoteattr(scanner_id)}/>"
                      f"<preferences>{prefs}</preferences></create_task>")
        return r.get("id", "")

    def start_task(self, task_id: str) -> str:
        return self.send(f"<start_task task_id={quoteattr(task_id)}/>").findtext("report_id", "")

    def stop_task(self, task_id: str) -> None:
        self.send(f"<stop_task task_id={quoteattr(task_id)}/>")

    def task_status(self, task_id: str) -> tuple[str, int]:
        r = self.send(f"<get_tasks task_id={quoteattr(task_id)}/>")
        task = r.find("task")
        if task is None:
            raise GmpError(f"task {task_id} not found")
        progress = task.findtext("progress", "0") or "0"
        return task.findtext("status", ""), _safe_int(progress, 0)

    def report_results(self, report_id: str, *, levels: str = "hml", min_qod: int = MIN_QOD) -> list[ET.Element]:
        f = f"apply_overrides=0 min_qod={min_qod} rows=-1 levels={levels}"
        r = self.send(f"<get_reports report_id={quoteattr(report_id)} filter={quoteattr(f)} details=\"1\" "
                      f"ignore_pagination=\"1\"/>")
        return list(r.iter("result"))

    def delete(self, task_id: str = "", target_id: str = "") -> None:
        for tag, ident in (("delete_task task_id", task_id), ("delete_target target_id", target_id)):
            if ident:
                try:
                    self.send(f"<{tag}={quoteattr(ident)} ultimate=\"1\"/>")
                except GmpError as e:
                    log.warning("OpenVAS cleanup failed for %s=%s: %s", tag.split()[0], ident, e)


def _safe_float(value: str | None, default: float = 0.0) -> float:
    try:
        return float(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _safe_int(value: str | None, default: int = 0) -> int:
    try:
        return int(float(value)) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def findings_from(results: list[ET.Element]) -> list[Observation]:
    out = []
    for r in results:
        threat = (r.findtext("threat") or "").lower()
        if threat in ("log", "debug", "false positive", ""):
            continue
        nvt = r.find("nvt")
        oid = nvt.get("oid", "") if nvt is not None else ""
        port_txt = r.findtext("port", "")
        port, proto = None, "tcp"
        if "/" in port_txt:
            num, proto = port_txt.split("/", 1)
            port = int(num) if num.isdigit() else None
        raw_score = r.findtext("severity") or (nvt.findtext("cvss_base") if nvt is not None else None)
        score = _safe_float(raw_score, 0.0)
        refs = nvt.find("refs") if nvt is not None else None
        cves = [x.get("id", "") for x in (refs.findall("ref") if refs is not None else []) if x.get("type") == "cve"]
        qod = r.find("qod")
        out.append(Observation(
            scanner="openvas", rule_id=oid, title=(nvt.findtext("name") if nvt is not None else "") or oid,
            address=(r.findtext("host") or "").strip(), port=port, protocol=proto, severity=band_of(score).value,
            cvss=score, cve=cves, description=(r.findtext("description") or "")[:1500],
            remediation=(nvt.findtext("solution") if nvt is not None else "") or "",
            confidence=min(1.0, max(0.0, _safe_int(qod.findtext("value"), 70) / 100)) if qod is not None else 0.7,
            data={"qod": qod.findtext("value") if qod is not None else "", "threat": threat}))
    return out


@register
class OpenVasAdapter(ScannerAdapter):
    """options: ports (list[int])."""
    name, binary, timeout_key = "openvas", "", "openvas"
    poll_seconds = 15.0

    def build_argv(self, job, limits):                       # not a subprocess
        return []

    def parse(self, res, job):
        return AdapterResult(self.name)

    def run(self, job, limits=None, *, vault=None, cancelled=never):
        if not job.targets:
            return AdapterResult(self.name, error="at least one target is required")
        if bad := [t for t in job.targets if _UNSAFE_TARGET.search(t)]:
            return AdapterResult(self.name, error=f"refused target {bad[0]!r}")
        settings = Settings.from_env()
        if not settings.gmp_socket:
            return AdapterResult(self.name, skipped="not configured")
        try:
            with GmpClient(settings.gmp_socket) as client:
                client.authenticate(settings.gmp_user, settings.gmp_password)
                if reason := _not_ready(client):
                    return AdapterResult(self.name, error=reason)
                return self._scan(client, job, limits or Limits(), cancelled)
        except (OSError, GmpError) as e:
            return AdapterResult(self.name, error=f"OpenVAS: {e}"[:400])

    def _scan(self, client: GmpClient, job: AdapterJob, limits: Limits, cancelled) -> AdapterResult:
        name = "autopwn-" + time.strftime("%Y%m%d-%H%M%S")
        max_hosts, max_checks = PACE[limits.profile.name]
        task = ""
        target = client.create_target(name, job.targets, job.options.get("ports") or [])
        try:
            task = client.create_task(name, target, max_hosts=max_hosts, max_checks=max_checks)
            report = client.start_task(task)
            stopped = self._wait(client, task, limits.timeout(self.timeout_key), cancelled)
            results = client.report_results(report)
            # A host that was really scanned always has log-level results. None at all means no test ran, for
            # example after a reboot that lost the VTs. That must not pass for "nothing found".
            if not stopped and not results and not client.report_results(report, levels="hmlg", min_qod=0):
                return AdapterResult(self.name, error="OpenVAS ran no tests: its scanner has no VTs loaded. "
                                                      "Restart ospd-openvas and scan again")
            return AdapterResult(self.name, findings=findings_from(results),
                                 partial=f"{stopped}, the results so far are kept" if stopped else "")
        finally:
            client.delete(task, target)

    def _wait(self, client: GmpClient, task: str, budget: float, cancelled) -> str:
        """Wait for the scan. Returns why it ended early, or ""."""
        deadline = time.monotonic() + budget
        while True:
            status, _ = client.task_status(task)
            if status in FINISHED:
                return "" if status == "Done" else f"the scan ended as {status}"
            why = "cancelled" if cancelled() else f"timed out after {budget:g} s" if time.monotonic() >= deadline else ""
            if why:
                client.stop_task(task)
                return why
            time.sleep(self.poll_seconds)


def _not_ready(client: GmpClient) -> str:
    if syncing := client.feeds_syncing():
        return f"Greenbone feeds are still syncing ({', '.join(syncing)}), a scan would miss checks: try again later"
    safe, where = client.effective_safe_checks()
    if safe.lower() not in SAFE_ON:
        return f"refused: OpenVAS does not have safe_checks on (it is {safe or 'unset'!r} in the {where})"
    return ""
