"""Stage 4: compare the services with detection rules, web probes, and vulnerability data.

When `web` is enabled, HTTP services go through httpx -> katana -> tlsx (on TLS ports) -> proxied
nuclei[web] before network checks. When `vuln_scan` is enabled, nuclei runs signature templates,
NSE curated safe scripts, the CVE matcher compares versions with the offline NVD copy, and OpenVAS
scans the same ports when configured.
"""
from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

from ...adapters import AdapterJob, get, nuclei
from ...domain import Observation, Service
from ...domain.redaction import Redactor
from ...domain.vault import Vault
from ...vulndb import CveMatcher
from ..base import Stage, StageContext, StageOutput, run_adapter
from .enumeration import batches, label

HTTP_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000})
HTTP_NAMES = frozenset({"upnp"})                 # names starting with "http" count too
TLS_PORTS = frozenset({443, 8443})
MAX_WEB_ARTIFACT_ROWS = 200


def host_port(s: Service) -> str:
    return f"[{s.address}]:{s.port}" if ":" in s.address else f"{s.address}:{s.port}"


def is_tls_service(s: Service) -> bool:
    return s.protocol == "tcp" and (s.name.startswith(("https", "ssl/")) or (s.port in TLS_PORTS and s.name != "http"))


def http_url(s: Service) -> str:
    """The URL of a web service, "" for anything else."""
    web = s.name.startswith(("http", "ssl/http")) or s.name in HTTP_NAMES or (not s.name and s.port in HTTP_PORTS)
    if s.protocol != "tcp" or not web:
        return ""
    scheme, default = ("https", 443) if is_tls_service(s) else ("http", 80)
    return f"{scheme}://" + (host_port(s).removesuffix(f":{default}") if s.port == default else host_port(s))


def _url_origin(raw: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            return None
        port = parts.port or (443 if scheme == "https" else 80)
        return (scheme, parts.hostname.lower(), port)
    except ValueError:
        return None


def _confirmed_urls(originals: list[str], rows: list[dict[str, Any]]) -> list[str]:
    """Keep only original scope-checked URLs whose origin responded in httpx (never follow redirects out of scope)."""
    seen = {origin for row in rows if (origin := _url_origin(str(row.get("url") or "")))}
    return [url for url in originals if _url_origin(url) in seen]


class VulnScanStage(Stage):
    """In: Services. Out: Observations, each in its scanner's own terms."""
    name = "vulnscan"
    technique = "vuln_scan"
    techniques = ("vuln_scan", "web")

    def __init__(self, matcher: CveMatcher | None = None, scanners: tuple[str, ...] = ("nuclei", "nse", "openvas")):
        self.matcher, self.scanners = matcher, scanners

    def execute(self, inputs, ctx):
        services = [s for s in inputs if isinstance(s, Service)]
        allowed = set(ctx.in_scope(s.address for s in services))
        tcp_services = [s for s in services if s.address in allowed and s.protocol == "tcp"]
        scoped_services = [s for s in services if s.address in allowed]
        run_web = "web" in ctx.scan.techniques and ctx.roe.allows("web")
        run_vuln = "vuln_scan" in ctx.scan.techniques and ctx.roe.allows("vuln_scan")
        found: list[Observation] = []
        statuses: dict[str, str] = {}
        if run_web:
            self._run_web(tcp_services, ctx, found, statuses)
        if run_vuln:
            for scanner, name, job in self._jobs(tcp_services, include_web=not run_web):
                result, statuses[name] = run_adapter(get(scanner), job, ctx)
                found += result.findings
            if self.matcher and scoped_services:
                statuses[self.matcher.name] = self._match(scoped_services, found, ctx)
        return StageOutput(found, statuses, note=f"{len(found)} report(s) on {len(scoped_services)} service(s)")

    def _run_web(self, services: list[Service], ctx: StageContext, found: list[Observation],
                 statuses: dict[str, str]) -> None:
        urls = list(dict.fromkeys(url for s in services if (url := http_url(s))))
        if not urls:
            return
        proxy_opts = {"proxy": ctx.proxy_url} if ctx.proxy_url else {}
        probe, statuses["httpx"] = run_adapter(get("httpx"), AdapterJob(urls, dict(proxy_opts)), ctx)
        self._keep_rows(probe.rows, kind="web_probe", source="httpx", ctx=ctx)
        # Fall back to original scope-checked URLs only when httpx failed/skipped or returned no rows.
        live_urls = list(urls) if (probe.error or probe.skipped or not probe.rows) else _confirmed_urls(urls, probe.rows)
        if live_urls:
            crawl, statuses["katana"] = run_adapter(get("katana"), AdapterJob(live_urls, dict(proxy_opts)), ctx)
            self._keep_rows(crawl.rows, kind="web_crawl", source="katana", ctx=ctx)
        else:
            statuses["katana"] = "skipped: no in-scope live web origins"
        tls_targets = list(dict.fromkeys(host_port(s) for s in services if http_url(s) and is_tls_service(s)))
        if tls_targets:
            tls_res, statuses["tlsx"] = run_adapter(get("tlsx"), AdapterJob(tls_targets), ctx)
            found += tls_res.findings
        if "nuclei" in self.scanners:
            if live_urls:
                web_job = AdapterJob(live_urls, {**nuclei.WEB, **proxy_opts})
                nuc_res, statuses["nuclei[web]"] = run_adapter(get("nuclei"), web_job, ctx)
                found += nuc_res.findings
            else:
                statuses["nuclei[web]"] = "skipped: no in-scope live web origins"

    @staticmethod
    def _keep_rows(rows: list[dict[str, Any]], *, kind: str, source: str, ctx: StageContext) -> None:
        if not rows:
            return
        scrubbed = Redactor(ctx.proxy_vault or Vault()).scrub(json.dumps(rows[:MAX_WEB_ARTIFACT_ROWS]))
        ctx.keep(scrubbed, kind=kind, source=source, summary={"count": len(rows)})

    def _jobs(self, services: list[Service], *, include_web: bool = True) -> list[tuple[str, str, AdapterJob]]:
        jobs = []
        if "nuclei" in self.scanners:
            urls = [url for s in services if (url := http_url(s))] if include_web else []
            jobs += [("nuclei", name, job) for name, job in
                     nuclei.jobs(urls, [host_port(s) for s in services if not http_url(s)]).items()]
        groups = batches(list(dict.fromkeys(s.address for s in services)))
        for scanner in (s for s in self.scanners if s != "nuclei"):
            for i, hosts in enumerate(groups):
                ports = sorted({s.port for s in services if s.address in hosts})
                jobs.append((scanner, label(scanner, i, len(groups)), AdapterJob(hosts, {"ports": ports})))
        return jobs

    def _match(self, services: list[Service], found: list[Observation], ctx: StageContext) -> str:
        if ctx.cancelled():
            return "skipped: cancelled"
        try:
            found += self.matcher.match(services)
            return "completed"
        except Exception as e:
            return f"failed: {e}"[:300]
