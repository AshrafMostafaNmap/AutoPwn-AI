"""Names from public sources: subfinder, dnsx, gau. They work on domain names and need internet access,
so no pipeline stage uses them; scans run on addresses."""
from __future__ import annotations

import ipaddress
import re

from ..domain.scope import target_host
from ._web import MAX_ROWS, WebScannerAdapter, require_target
from .base import AdapterResult, jsonl, register

GAU_SKIP = "png,jpg,jpeg,gif,svg,css,woff,woff2,ttf,ico,mp4"
_DOMAIN_RX = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")


def _require_domain(job, tool: str) -> str:
    target = require_target(job)
    if target.startswith("-") or not _DOMAIN_RX.match(target):
        raise ValueError(f"invalid {tool} target: '{target[:80]}'")
    try:
        ipaddress.ip_address(target)
    except ValueError:
        return target
    raise ValueError(f"invalid {tool} domain target: '{target[:80]}'")


@register
class SubfinderAdapter(WebScannerAdapter):
    """Public sources only: sends nothing to the target."""
    name, binary, timeout_key = "subfinder", "subfinder", "subfinder"

    def build_argv(self, job, limits):
        target = _require_domain(job, self.name)
        return ["-d", target, "-silent", "-oJ", "-timeout", "30", "-max-time", "3", "-disable-update-check"]

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout)[:MAX_ROWS])


@register
class DnsxAdapter(WebScannerAdapter):
    name, binary, timeout_key = "dnsx", "dnsx", "dnsx"

    def build_argv(self, job, limits):
        require_target(job)
        return ["-silent", "-json", "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt", "-resp", "-retry", "2",
                "-disable-update-check"]

    def stdin(self, job):
        return "\n".join(target_host(h) for h in job.targets) + "\n"

    def parse(self, res, job):
        return AdapterResult(self.name, rows=jsonl(res.stdout)[:MAX_ROWS])


@register
class GauAdapter(WebScannerAdapter):
    """Archived URLs from public sources (Wayback, Common Crawl, OTX)."""
    name, binary, timeout_key = "gau", "gau", "gau"

    def build_argv(self, job, limits):
        target = _require_domain(job, self.name)
        return ["--threads", "2", "--timeout", "30", "--blacklist", GAU_SKIP, "--", target]

    def parse(self, res, job):
        urls = dict.fromkeys(u.strip() for u in (res.stdout or "").splitlines() if u.strip().startswith("http"))
        return AdapterResult(self.name, rows=[{"url": u} for u in list(urls)[:MAX_ROWS]])
