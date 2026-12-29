"""Pure JavaScript attack-surface extractor (stdlib only, secrets strictly redacted)."""
from __future__ import annotations

import re
from typing import Any

_JS_ENDPOINT = re.compile(r"""["'`](/(?:api|v\d|graphql|rest|admin|internal|auth|oauth|ftp)[A-Za-z0-9_\-/.{}:?=&%]*)["'`]""")
_JS_FETCH = re.compile(r"""(?:fetch|axios\.(?:get|post|put|patch|delete))\s*\(\s*["'`](/?[A-Za-z0-9_\-/.{}:?=&%]+)["'`]""")
_JS_GRAPHQL = re.compile(r"\b(query|mutation|subscription)\s+([A-Z][A-Za-z0-9_]{1,64})\s*[({]")
_JS_SPA_ROUTE = re.compile(r"""path\s*:\s*["'`](/[A-Za-z0-9_\-/:.*]*)["'`]""")
_JS_AUTH_HEADER = re.compile(r"""(?i)\b(authorization|x-api-key|x-auth-token|x-csrf-token|x-xsrf-token|x-access-token)\b""")
_JS_DOM_SINK = re.compile(
    r"\b(innerHTML|outerHTML|dangerouslySetInnerHTML|document\.write|bypassSecurityTrustHtml|location\.hash|eval\s*\()"
)
_JS_SOURCEMAP = re.compile(r"//[#@] sourceMappingURL=(\S+)")
_FORM_ACTION = re.compile(r"""<form\b[^>]*\baction\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_FIELD_ATTR = re.compile(r"""<(?:input|select|textarea)\b[^>]*\bname\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
_FORM_DATA_APPEND = re.compile(r"""\bformData\.append\(\s*["'`]([A-Za-z0-9_\-.[\]]+)["'`]""", re.IGNORECASE)

VULNERABLE_LIBS: tuple[tuple[str, re.Pattern[str], tuple[int, ...], str], ...] = (
    ("jQuery", re.compile(r"jQuery (?:JavaScript Library )?v?(\d+\.\d+\.\d+)"), (3, 5, 0),
     "CVE-2020-11022 / CVE-2020-11023 (XSS in htmlPrefilter)"),
    ("jQuery UI", re.compile(r"jQuery UI - v?(\d+\.\d+\.\d+)"), (1, 13, 2), "CVE-2021-41184 (XSS)"),
    ("AngularJS", re.compile(r"AngularJS v?(1\.\d+\.\d+)"), (1, 8, 3), "end-of-life; multiple XSS/ReDoS"),
    ("Bootstrap", re.compile(r"Bootstrap v?(\d+\.\d+\.\d+)"), (3, 4, 1), "CVE-2019-8331 (XSS in tooltip)"),
    ("Lodash", re.compile(r"lodash(?:\.js)? v?(\d+\.\d+\.\d+)|@license Lodash (\d+\.\d+\.\d+)"), (4, 17, 21),
     "CVE-2021-23337 (command injection in template)"),
    ("Moment.js", re.compile(r"moment\.js v?(\d+\.\d+\.\d+)|//! version : (\d+\.\d+\.\d+)"), (2, 29, 4),
     "CVE-2022-31129 (ReDoS)"),
    ("Handlebars", re.compile(r"handlebars v?(\d+\.\d+\.\d+)"), (4, 7, 7), "CVE-2021-23369 (RCE in compile)"),
    ("DOMPurify", re.compile(r"DOMPurify (\d+\.\d+\.\d+)"), (3, 1, 3), "CVE-2024-45801 (mXSS)"),
)

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
)


def _version_tuple(raw: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", raw)[:3])


def _extract_endpoints(text: str) -> list[str]:
    endpoints = {m.group(1).split("?")[0] for m in _JS_ENDPOINT.finditer(text)}
    for m in _JS_FETCH.finditer(text):
        val = m.group(1).split("?")[0]
        if val.startswith("/") or val.startswith("api/"):
            endpoints.add(val if val.startswith("/") else "/" + val)
    return sorted(endpoints)[:200]


def _extract_dom_sinks(text: str) -> dict[str, Any]:
    sink_counts: dict[str, int] = {}
    sink_samples: list[str] = []
    for line in text.splitlines():
        found = _JS_DOM_SINK.findall(line)
        if not found:
            continue
        for hit in found:
            key = hit.rstrip("( ")
            sink_counts[key] = sink_counts.get(key, 0) + 1
        if len(sink_samples) < 10:
            sink_samples.append(line.strip()[:160])
    return {"counts": sink_counts, "samples": sink_samples} if sink_counts else {}


def _extract_libs(text: str, *, url: str) -> list[dict[str, Any]]:
    head = text[:200_000]
    found: list[dict[str, Any]] = []
    for name, rx, fixed, advisory in VULNERABLE_LIBS:
        match = rx.search(head)
        if not match:
            continue
        version = next(g for g in match.groups() if g)
        if _version_tuple(version) < fixed:
            found.append({
                "lib": name,
                "version": version,
                "fixed_in": ".".join(map(str, fixed)),
                "advisory": advisory,
                "match": match.group(0),
                "url": url,
            })
    return found[:50]


def _extract_secrets(text: str, *, url: str) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for label, rx in SECRET_PATTERNS:
        match = rx.search(text)
        if not match:
            continue
        secret = match.group(0)
        found.append({
            "kind": label,
            "preview": f"{secret[:4]}… ({len(secret)} chars)",
            "url": url,
        })
    return found[:50]


def extract(js_text: str, *, url: str = "") -> dict[str, Any]:
    """Extract client-side routes, APIs, auth headers, forms, DOM sinks, libraries, and redacted secrets."""
    text = js_text or ""
    actions = sorted({m.group(1) for m in _FORM_ACTION.finditer(text)})[:50]
    fields = sorted(
        {m.group(1) for m in _FORM_FIELD_ATTR.finditer(text)}
        | {m.group(1) for m in _FORM_DATA_APPEND.finditer(text)}
    )[:80]
    return {
        "url": url,
        "bytes": len(text),
        "endpoints": _extract_endpoints(text),
        "source_maps": sorted({m.group(1) for m in _JS_SOURCEMAP.finditer(text) if not m.group(1).startswith("data:")})[:50],
        "graphql_operations": sorted({f"{m.group(1)} {m.group(2)}" for m in _JS_GRAPHQL.finditer(text)})[:80],
        "spa_routes": sorted({m.group(1) for m in _JS_SPA_ROUTE.finditer(text)})[:100],
        "auth_headers": sorted({m.group(1) for m in _JS_AUTH_HEADER.finditer(text)})[:20],
        "forms": {"actions": actions, "fields": fields},
        "dom_sinks": _extract_dom_sinks(text),
        "vulnerable_libs": _extract_libs(text, url=url),
        "secrets": _extract_secrets(text, url=url),
    }
