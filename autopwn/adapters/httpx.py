"""httpx: HTTP probing, title/server/tech fingerprinting routed through ProxyGate."""
from __future__ import annotations

from ._web import MAX_ROWS, WebScannerAdapter, proxy_flags, require_target, web_rate_limit
from .base import AdapterResult, jsonl, register


@register
class HttpxAdapter(WebScannerAdapter):
    """Probe web endpoints for status, title, webserver, content length, and technology stack."""

    name, binary, timeout_key = "httpx", "httpx", "httpx"

    def build_argv(self, job, limits):
        require_target(job)
        o = job.options
        rl = web_rate_limit(o, limits, 25)
        argv = [
            "-silent", "-json", "-title", "-status-code", "-tech-detect", "-server",
            "-content-length", "-timeout", "8", "-rl", str(rl), "-nfs", "-disable-update-check",
        ]
        if pflags := proxy_flags("-http-proxy", o):
            argv += [*pflags, "-follow-redirects", "-max-redirects", "5"]
        return argv

    def stdin(self, job):
        return "\n".join(job.targets) + "\n"

    def parse(self, res, job):
        rows = []
        for raw in jsonl(res.stdout)[:MAX_ROWS]:
            rows.append({
                "url": str(raw.get("url") or raw.get("input") or ""),
                "status_code": int(raw.get("status_code") or raw.get("status-code") or 0),
                "title": str(raw.get("title") or "")[:160],
                "webserver": str(raw.get("webserver") or "")[:120],
                "tech": [str(t) for t in (raw.get("tech") or [])][:20],
                "content_length": int(raw.get("content_length") or raw.get("content-length") or 0),
                "location": str(raw.get("location") or "")[:240],
                "host": str(raw.get("host") or ""),
                "port": str(raw.get("port") or ""),
            })
        return AdapterResult(self.name, rows=rows)
