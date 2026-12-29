"""Passive client-side DevTools checks over captured browser data (ported from v2-legacy, T12.2).

Pure functions: they inspect captured headers, cookies, storage, scripts, console output, and
subresources and return structured Issue objects — nothing is sent over the network.
Header, CORS, and cookie checks delegate directly to ``autopwn.toolkit.analyzers.headers``
so browser and proxy traffic audits never diverge.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..toolkit.analyzers import headers as header_analyzer

SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "strict-transport-security": "Strict-Transport-Security",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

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
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Stripe secret key", re.compile(r"\bsk_live_[0-9A-Za-z]{20,}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("OpenAI-style key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b")),
)

JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
SENSITIVE_KEY = re.compile(r"token|jwt|auth|session|secret|password|passwd|api[_-]?key|credential|bearer|csrf", re.I)
ENDPOINT = re.compile(r"""["'`](/(?:api|v\d|graphql|rest|admin|internal|auth|oauth)[A-Za-z0-9_\-/.{}:?=&%]*)["'`]""")
STACK_TRACE = re.compile(r"(\bat [\w$.<>]+ \(|/[\w./-]+\.(?:js|ts|py|php|java|rb):\d+|Traceback \(most recent call last\))")

_MISSING_HEADER_MAP = {
    "missing_csp": "Content-Security-Policy",
    "missing_hsts": "Strict-Transport-Security",
    "missing_clickjacking_defense": "X-Frame-Options",
    "missing_nosniff": "X-Content-Type-Options",
    "missing_referrer_policy": "Referrer-Policy",
}
_CORS_CHECKS = frozenset({
    "permissive_cors",
    "cors_null_origin_credentials",
    "cors_reflected_origin_credentials",
})
_PROXY_ERROR_BODY_MARKERS = (
    "proxy authentication required",
    "unknown or inactive run",
    "invalid tunnel port",
    "did not resolve to any address",
    "target is outside scope",
    "is out of scope",
    "is not in the lab's scope",
    "is not in your part of the lab",
    "x-autopwn-proxy-error",
)


def is_proxy_error_response(status: int | None, headers: dict[str, str], body: str = "") -> bool:
    """Return True when a captured response is a proxy-synthesized 403/407 error page."""
    if status not in (403, 407):
        return False
    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    if "x-autopwn-proxy-error" in h or "proxy-authenticate" in h or "mitmproxy" in h.get("server", ""):
        return True
    if status == 403 and "content-type" not in h and "server" not in h and "date" not in h:
        return True
    if body:
        low_body = body[:1024].lower()
        return any(marker in low_body for marker in _PROXY_ERROR_BODY_MARKERS)
    return False


@dataclass
class Issue:
    class_id: str
    url: str
    note: str
    evidence: str = ""
    param: str = ""
    confidence: float = 0.9
    extra: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "class_id": self.class_id,
            "url": self.url,
            "note": self.note,
            "evidence": self.evidence,
            "param": self.param,
            "confidence": self.confidence,
        }


def _version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3])


def header_issues(
    url: str,
    headers: dict[str, str],
    *,
    req_origin: str = "",
    status: int | None = None,
    body: str = "",
) -> list[Issue]:
    """Audit response headers via shared ``autopwn.toolkit.analyzers.headers.audit_flow_headers``."""
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if is_proxy_error_response(status, h, body):
        return []
    is_https = url.lower().startswith("https://")
    findings = header_analyzer.audit_flow_headers(
        h, is_https=is_https, req_origin=req_origin, url=url,
    )
    missing: list[str] = []
    out: list[Issue] = []
    for item in findings:
        check = str(item.get("check") or "")
        if check in _MISSING_HEADER_MAP:
            missing.append(_MISSING_HEADER_MAP[check])
        elif check == "csp_unsafe_directives":
            out.append(Issue(
                "weak_csp", url, str(item.get("detail") or ""),
                evidence=f"Content-Security-Policy: {h.get('content-security-policy', '')}",
            ))
        elif check in _CORS_CHECKS:
            acao = h.get("access-control-allow-origin", "")
            acac = h.get("access-control-allow-credentials", "")
            out.append(Issue(
                "cors_misconfig", url, str(item.get("detail") or ""),
                evidence=f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                confidence=0.85,
            ))
    if "permissions-policy" not in h:
        missing.append("Permissions-Policy")
    if missing:
        out.insert(0, Issue(
            "security_misconfig", url, f"missing security headers: {', '.join(missing)}",
            evidence="\n".join(f"{k}: {v}" for k, v in list(h.items())[:20]),
        ))
    return out


def cookie_issues(url: str, cookies: list[dict]) -> list[Issue]:
    """Audit sensitive cookies via shared ``autopwn.toolkit.analyzers.headers.audit_cookies``."""
    is_https = url.lower().startswith("https://")
    raw_findings = header_analyzer.audit_cookies(cookies, is_https=is_https, url=url)
    by_name: dict[str, dict] = {str(c.get("name", "")): c for c in cookies}
    lacks_by_name: dict[str, list[str]] = {}
    for item in raw_findings:
        name = str(item.get("name") or "")
        if not name or not SENSITIVE_KEY.search(name):
            continue
        flags = lacks_by_name.setdefault(name, [])
        if item.get("check") == "cookie_missing_secure_https":
            if "Secure" not in flags:
                flags.append("Secure")
        else:
            detail = str(item.get("detail") or "")
            for flag in ("HttpOnly", "SameSite"):
                if flag in detail and flag not in flags:
                    flags.append(flag)
    out: list[Issue] = []
    for name, lacks in lacks_by_name.items():
        c = by_name.get(name, {})
        out.append(Issue(
            "cookie_flags", url, f"cookie '{name}' lacks {', '.join(lacks)}", param=name,
            evidence=f"Set-Cookie: {name}=…; domain={c.get('domain', '')}; path={c.get('path', '/')}",
        ))
    return out


def storage_issues(url: str, storage: dict[str, dict[str, str]]) -> list[Issue]:
    """storage = {"localStorage": {k: v}, "sessionStorage": {k: v}} (inspected locally, redacted in output)."""
    out: list[Issue] = []
    for area, items in storage.items():
        for key, value in (items or {}).items():
            v = str(value)
            if JWT.search(v) or (SENSITIVE_KEY.search(key) and len(v) >= 16):
                kind = "a JWT" if JWT.search(v) else "a credential-like value"
                out.append(Issue("sensitive_client_storage", url, f"{area}['{key}'] holds {kind}", param=key,
                                 evidence=f"{area}.getItem('{key}') → redacted ({len(v)} chars)"))
    return out


def script_issues(url: str, script_url: str, body: str) -> list[Issue]:
    out: list[Issue] = []
    for name, rx, fixed, advisory in VULNERABLE_LIBS:
        m = rx.search(body[:200_000])
        if not m:
            continue
        version = next(g for g in m.groups() if g)
        if _version(version) < fixed:
            out.append(Issue("vulnerable_js_library", url, f"{name} {version} (< {'.'.join(map(str, fixed))}): "
                             f"{advisory}", evidence=f"{script_url}: {m.group(0)}", param=name))
    for label, rx in SECRET_PATTERNS:
        m = rx.search(body)
        if m:
            secret = m.group(0)
            out.append(Issue("secret_in_client_code", url, f"{label} in {script_url}",
                             evidence=f"{script_url}: {secret[:4]}… ({len(secret)} chars)",
                             param=label, confidence=0.8))
    return out


def endpoints_in(body: str) -> list[str]:
    return sorted({m.group(1).split("?")[0] for m in ENDPOINT.finditer(body)})


def source_map_ref(body: str) -> str:
    m = re.search(r"//[#@] sourceMappingURL=(\S+)", body[-2000:])
    return m.group(1) if m and not m.group(1).startswith("data:") else ""


def console_issues(url: str, messages: list[dict]) -> list[Issue]:
    leaks = [m for m in messages if m.get("type") in ("error", "warning", "pageerror")
             and STACK_TRACE.search(m.get("text", ""))]
    if not leaks:
        return []
    return [Issue("info_leak_console", url, f"{len(leaks)} console message(s) expose stack traces or "
                  "internal paths", evidence=leaks[0].get("text", "")[:400], confidence=0.85)]


def mixed_content_issues(url: str, requests: list[dict]) -> list[Issue]:
    if not url.startswith("https://"):
        return []
    insecure = sorted({r["url"] for r in requests if r.get("url", "").startswith("http://")})
    if not insecure:
        return []
    return [Issue("mixed_content", url, f"{len(insecure)} subresource(s) loaded over http",
                  evidence="\n".join(insecure[:10]))]
