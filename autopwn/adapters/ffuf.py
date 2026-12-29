"""ffuf: rate-limited web content discovery with allow-listed bundled wordlists only."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ._web import MAX_ROWS, WebScannerAdapter, proxy_flags, require_target, web_rate_limit
from .base import AdapterResult, jsonl, register

MAX_HEADERS = 8
_UNSAFE_URL = re.compile(r"[\s\x00-\x1f\x7f]")
_MATCH_CODES_RX = re.compile(r"^\d{3}(,\d{3})*$")
_EXTENSIONS_RX = re.compile(r"^\.[a-zA-Z0-9]{1,8}(,\.[a-zA-Z0-9]{1,8}){0,4}$")
_HEADER_KEY_RX = re.compile(r"^[A-Za-z0-9-]+$")
_FORBIDDEN_HEADERS = frozenset({"host", "proxy-authorization", "proxy-connection"})
ALLOWED_WORDLISTS: dict[str, str] = {
    "web-common": "web-common.txt",
    "api-common": "api-common.txt",
    "params-common": "params-common.txt",
}
_WORDLIST_DIRS = (
    Path("/opt/autopwn/wordlists"),
    Path(__file__).resolve().parents[2] / "deploy" / "server" / "wordlists",
)


def resolve_wordlist(name: str = "web-common") -> Path:
    """Resolve an allow-listed bundled wordlist name; rejects arbitrary filesystem paths."""
    key = str(name or "web-common").strip().lower()
    filename = ALLOWED_WORDLISTS.get(key)
    if not filename:
        allowed = ", ".join(sorted(ALLOWED_WORDLISTS))
        raise ValueError(f"wordlist '{name}' is not allow-listed (choose: {allowed})")
    for base in _WORDLIST_DIRS:
        candidate = base / filename
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"bundled wordlist '{filename}' not found")


def _fuzz_url(target: str, *, mode: str = "path") -> str:
    url = target.strip()
    parsed = urlsplit(url)
    if _UNSAFE_URL.search(url) or parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError(f"ffuf target must be an http:// or https:// URL: '{url[:80]}'")
    if "FUZZ" in url:
        return url
    if mode == "param":
        sep = "&" if "?" in url else "?"
        return f"{url}{sep}FUZZ=1"
    return url.rstrip("/") + "/FUZZ"


def _header_flags(raw_headers: Any) -> list[str]:
    if not raw_headers:
        return []
    if not isinstance(raw_headers, dict) or len(raw_headers) > MAX_HEADERS:
        raise ValueError(f"headers must be an object with at most {MAX_HEADERS} entries")
    flags: list[str] = []
    for k, v in raw_headers.items():
        key, val = str(k).strip(), str(v)
        if (not key or not _HEADER_KEY_RX.match(key) or key.lower() in _FORBIDDEN_HEADERS
                or "\r" in val or "\n" in val):
            raise ValueError(f"invalid header entry: '{key[:40]}'")
        flags += ["-H", f"{key}: {val}"]
    return flags


def _extract_results(stdout: str) -> list[dict[str, Any]]:
    text = (stdout or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and isinstance(parsed.get("results"), list):
            return [r for r in parsed["results"] if isinstance(r, dict)]
    except json.JSONDecodeError:
        pass
    out: list[dict[str, Any]] = []
    for row in jsonl(text):
        if isinstance(row.get("results"), list):
            out.extend(r for r in row["results"] if isinstance(r, dict))
        elif "url" in row:
            out.append(row)
    return out


@register
class FfufAdapter(WebScannerAdapter):
    """Discover common web paths or parameters using bundled allow-listed wordlists through ProxyGate."""

    name, binary, timeout_key = "ffuf", "ffuf", "ffuf"

    def build_argv(self, job, limits):
        target = require_target(job)
        o = job.options
        wl = resolve_wordlist(str(o.get("wordlist") or "web-common"))
        mode = str(o.get("mode") or "path").strip().lower()
        if mode not in ("path", "param"):
            raise ValueError(f"invalid mode: '{mode}' (choose: path, param)")
        rl = web_rate_limit(o, limits, 25)
        threads = max(1, min(8, int(o.get("concurrency") or limits.profile.concurrency)))
        maxtime = max(1, min(45, int(limits.timeout(self.timeout_key))))
        url = _fuzz_url(target, mode=mode)
        match_codes = str(o.get("match_codes") or "200,204,301,302,307,401,403,405").strip()
        if not _MATCH_CODES_RX.match(match_codes):
            raise ValueError(f"invalid match_codes: '{match_codes}'")
        argv = [
            "-s", "-json", "-w", str(wl), "-u", url,
            "-rate", str(rl), "-t", str(threads), "-maxtime", str(maxtime),
            "-mc", match_codes,
        ]
        if extensions := str(o.get("extensions") or "").strip():
            if not _EXTENSIONS_RX.match(extensions):
                raise ValueError(f"invalid extensions: '{extensions}'")
            argv += ["-e", extensions]
        argv += _header_flags(o.get("headers"))
        if o.get("auto_calibrate") is not False:
            argv.append("-ac")
        argv += proxy_flags("-x", o)
        return argv

    def parse(self, res, job):
        rows = []
        for raw in _extract_results(res.stdout)[:MAX_ROWS]:
            inp = raw.get("input") if isinstance(raw.get("input"), dict) else {}
            rows.append({
                "url": str(raw.get("url") or "")[:400],
                "path": str(inp.get("FUZZ") or "")[:160],
                "status": int(raw.get("status") or 0),
                "length": int(raw.get("length") or 0),
                "words": int(raw.get("words") or 0),
                "lines": int(raw.get("lines") or 0),
                "redirectlocation": str(raw.get("redirectlocation") or "")[:240],
            })
        return AdapterResult(self.name, rows=rows)
