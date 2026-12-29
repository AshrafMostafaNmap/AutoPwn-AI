"""katana: bounded web crawler & JS endpoint discovery routed through ProxyGate."""
from __future__ import annotations

from ._web import MAX_ROWS, WebScannerAdapter, proxy_flags, require_target, web_rate_limit
from .base import AdapterResult, jsonl, register


@register
class KatanaAdapter(WebScannerAdapter):
    """Crawl authorized web origins with JS parsing enabled and strict depth/time caps."""

    name, binary, timeout_key = "katana", "katana", "katana"

    def build_argv(self, job, limits):
        require_target(job)
        o = job.options
        depth = max(1, min(3, int(o.get("depth") or 2)))
        conc = max(1, min(5, int(o.get("concurrency") or limits.profile.concurrency)))
        rl = web_rate_limit(o, limits, 20)
        crawl_time = max(1, min(45, int(limits.timeout(self.timeout_key))))
        argv = [
            "-silent", "-jsonl", "-d", str(depth), "-c", str(conc), "-rl", str(rl),
            "-timeout", "8", "-jc", "-kf", "all", "-ct", f"{crawl_time}s", "-disable-update-check",
        ]
        argv += proxy_flags("-proxy", o)
        return argv

    def stdin(self, job):
        return "\n".join(job.targets) + "\n"

    def parse(self, res, job):
        seen: set[tuple[str, str]] = set()
        rows = []
        for raw in jsonl(res.stdout):
            req = raw.get("request") if isinstance(raw.get("request"), dict) else {}
            resp = raw.get("response") if isinstance(raw.get("response"), dict) else {}
            endpoint = str(req.get("endpoint") or raw.get("endpoint") or "").strip()
            if not endpoint:
                continue
            method = str(req.get("method") or "GET").upper()
            key = (method, endpoint)
            if key in seen:
                continue
            seen.add(key)
            rows.append({
                "method": method,
                "endpoint": endpoint[:400],
                "source": str(req.get("source") or raw.get("source") or "")[:240],
                "tag": str(req.get("tag") or "")[:40],
                "status_code": int(resp.get("status_code") or 0),
            })
            if len(rows) >= MAX_ROWS:
                break
        return AdapterResult(self.name, rows=rows)
