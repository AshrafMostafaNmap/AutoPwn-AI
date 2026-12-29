"""nuclei: signature templates against known services.

Services are scanned in two runs, so no template is sent to a port that cannot speak its
protocol: web (URLs, the HTTP templates) and network (host:port, the TCP, TLS and JavaScript
ones). Templates whose tags say they could harm or overload a target never run.
"""
from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ..domain import Observation
from ..domain.risk import SEVERITY_CVSS
from ..domain.scope import InvalidTarget, target_host
from .base import AdapterJob, AdapterResult, ScannerAdapter, jsonl, register

# default-login templates guess passwords, which can lock accounts.
EXCLUDED_TAGS = ("dos,intrusive,fuzz,fuzzing,bruteforce,brute-force,default-login,default-logins,rce,lfi,file-upload,"
                 "takeover,headless")
WEB = {"protocols": "http", "tags": "exposure,misconfig,kev", "severity": "low,medium,high,critical"}
NETWORK = {"protocols": "tcp,ssl,javascript", "tags": "network,cve"}
ANY_PROTOCOL = "http,tcp,ssl,javascript"            # re-running known templates (validation)
REQUEST_TIMEOUT = "5"                               # seconds per request; the whole run has its own timeout
MAX_HOST_ERRORS = "5"
STATS_INTERVAL = "60"
# Requests one host costs (nuclei-templates v10.5 on the cyber range). Sizes the run's timeout.
REQUESTS_PER_HOST = {WEB["tags"]: 3500, NETWORK["tags"]: 700}
REQUESTS_UNKNOWN_TAGS = 4000
REQUESTS_PER_TEMPLATE = 20
MAX_FINDINGS = 500


BUNDLED_TEMPLATES_DIR = Path("/opt/autopwn/nuclei-templates")


def templates_dir() -> Path:
    """Where nuclei keeps its templates: env override, baked container dir, nuclei config, else ~/nuclei-templates."""
    if env := os.environ.get("AUTOPWN_NUCLEI_TEMPLATES", "").strip():
        return Path(env)
    if BUNDLED_TEMPLATES_DIR.is_dir():
        return BUNDLED_TEMPLATES_DIR
    try:
        config = json.loads((Path.home() / ".config/nuclei/.templates-config.json").read_text(encoding="utf-8"))
        return Path(config["nuclei-templates-directory"])
    except (OSError, ValueError, KeyError, TypeError):
        return Path.home() / "nuclei-templates"


def has_templates() -> bool:
    return next(templates_dir().rglob("*.yaml"), None) is not None


def port_of(row: dict[str, Any], matched: str) -> int | None:
    """The port a result is about: its own field, else the matched location."""
    if (raw := str(row.get("port") or "")).isdigit():
        return int(raw)
    try:
        url = urlsplit(matched if "://" in matched else f"//{matched}")
        return url.port or {"http": 80, "https": 443}.get(url.scheme)
    except ValueError:
        return None


def address_of(row: dict[str, Any], matched: str) -> str:
    try:
        return target_host(matched)
    except InvalidTarget:
        return str(row.get("ip") or "")


def last_stats(stderr: str) -> dict[str, Any]:
    """The last `-stats -sj` record: percent, requests, total, errors."""
    return next((row for row in reversed(jsonl(stderr)) if "percent" in row), {})


_CSV_TOKEN_RX = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]*(,[a-zA-Z0-9][a-zA-Z0-9._-]*)*$")


def _csv(value: str | Iterable[str], *, field: str = "option") -> str:
    text = value.strip() if isinstance(value, str) else ",".join(str(v).strip() for v in value)
    if not text or not _CSV_TOKEN_RX.match(text):
        raise ValueError(f"invalid {field} value: '{text[:80]}'")
    return text


def _words(value: Any) -> list[str]:
    """nuclei writes some fields as a string or as a list."""
    return [str(v) for v in value] if isinstance(value, list) else [str(value)] if value else []


def _observation(row: dict[str, Any], matchers: list[str]) -> Observation:
    info = row.get("info") or {}
    known = info.get("classification") or {}
    matched = str(row.get("matched-at") or row.get("host") or "")
    severity = str(info.get("severity") or "unknown").lower()
    score = known.get("cvss-score")
    template = str(row.get("template-id") or "")
    return Observation(
        scanner="nuclei", rule_id=template, title=str(info.get("name") or template),
        address=address_of(row, matched), port=port_of(row, matched), url=matched if "://" in matched else "",
        severity=severity, cvss=float(score) if score else SEVERITY_CVSS.get(severity, 0.0),
        cvss_vector=str(known.get("cvss-metrics") or ""), cve=[c.upper() for c in _words(known.get("cve-id"))],
        cwe=next(iter(_words(known.get("cwe-id"))), "").upper(), description=str(info.get("description") or "")[:1000],
        remediation=str(info.get("remediation") or "")[:1000], references=_words(info.get("reference"))[:5], confidence=0.85,
        data={"matchers": matchers, "extracted": _words(row.get("extracted-results"))[:5],
              "request": str(row.get("request") or "")[:2000], "response": str(row.get("response") or "")[:2000]})


@register
class NucleiAdapter(ScannerAdapter):
    """options: protocols and tags (WEB or NETWORK), severity, or ids to run exactly those templates.

    Works host by host at the profile's rate, gives up on a host after a few connection errors, and
    prints statistics, so a run stopped by its timeout says how far it got. It never follows a
    redirect to another host, and never uses an external callback server."""
    name, binary, timeout_key = "nuclei", "nuclei", "nuclei"

    def preflight(self):
        return "" if has_templates() else "nuclei has no templates, run: nuclei -update-templates"

    def build_argv(self, job, limits):
        o = job.options
        protocols = _csv(o.get("protocols", WEB["protocols"]), field="protocols")
        argv = ["-jsonl", "-silent", "-nc", "-duc", "-ni", "-fhr", *limits.scanner_flags("nuclei", hosts=len(job.targets)),
                "-ss", "host-spray", "-mhe", MAX_HOST_ERRORS, "-retries", "1", "-timeout", REQUEST_TIMEOUT,
                "-stats", "-sj", "-si", STATS_INTERVAL, "-pt", protocols, "-etags", EXCLUDED_TAGS]
        if o.get("proxy"):
            argv += ["-proxy", str(o["proxy"])]
        if o.get("ids"):
            return [*argv, "-id", _csv(o["ids"], field="ids")]
        argv += ["-tags", _csv(o.get("tags", WEB["tags"]), field="tags")]
        return [*argv, "-severity", _csv(o["severity"], field="severity")] if o.get("severity") else argv

    def stdin(self, job):
        return "\n".join(job.targets) + "\n"

    def timeout(self, job, limits):
        o = job.options
        requests = REQUESTS_PER_TEMPLATE * len(_csv(o["ids"]).split(",")) if o.get("ids") else \
            REQUESTS_PER_HOST.get(_csv(o.get("tags", WEB["tags"])), REQUESTS_UNKNOWN_TAGS)
        return limits.sized_timeout("nuclei", hosts=len(job.targets), requests_per_host=requests)

    def progress(self, res):
        if not (stats := last_stats(res.stderr)):
            return ""
        return (f"{stats.get('percent', '?')}% done ({stats.get('requests', '?')} of {stats.get('total', '?')} requests, "
                f"{stats.get('errors', '?')} errors)")

    def parse(self, res, job):
        """One observation per template and place; the matchers that fired there are merged."""
        rows = jsonl(res.stdout)
        places: dict[tuple[str, str], tuple[dict, list[str]]] = {}
        for row in rows:
            key = (str(row.get("template-id") or ""), str(row.get("matched-at") or row.get("host") or ""))
            matchers = places.setdefault(key, (row, []))[1]
            if (name := row.get("matcher-name")) and name not in matchers:
                matchers.append(name)
        found = [_observation(row, matchers) for row, matchers in places.values()]
        return AdapterResult(self.name, rows=rows, findings=found[:MAX_FINDINGS])


def jobs(urls: Iterable[str], host_ports: Iterable[str]) -> dict[str, AdapterJob]:
    """The two runs, leaving out one that has no targets."""
    runs = {"nuclei[web]": (urls, WEB), "nuclei[network]": (host_ports, NETWORK)}
    return {name: AdapterJob(targets, dict(options)) for name, (given, options) in runs.items()
            if (targets := list(dict.fromkeys(given)))}
