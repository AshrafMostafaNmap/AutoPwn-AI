"""Pure HTTP security header, CORS, and cookie auditors (stdlib only)."""
from __future__ import annotations

import re
from typing import Any

_SET_COOKIE_SPLIT_RX = re.compile(r",\s*(?=[^;=,\s]+=)")
_CSP_UNSAFE_WILDCARD_RX = re.compile(r"(?:^|[\s;])\*($|[\s;])")
_CSP_UNSAFE_SCHEME_RX = re.compile(r"(?:^|[\s;])(?:data|http):($|[\s;])", re.IGNORECASE)


def _issue(check: str, severity: str, detail: str, *, url: str = "", name: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {"check": check, "severity": severity, "detail": detail}
    if url:
        out["url"] = url
    if name:
        out["name"] = name
    return out


def _parse_set_cookie(raw: str) -> list[dict[str, Any]]:
    cookies: list[dict[str, Any]] = []
    for part in _SET_COOKIE_SPLIT_RX.split(raw):
        chunk = part.strip()
        if not chunk:
            continue
        segments = [seg.strip() for seg in chunk.split(";") if seg.strip()]
        name = segments[0].split("=", 1)[0].strip() if segments else ""
        attrs: dict[str, str] = {}
        for attr in segments[1:]:
            k, _, v = attr.partition("=")
            attrs[k.strip().lower()] = v.strip()
        cookies.append({
            "name": name,
            "httpOnly": "httponly" in attrs,
            "secure": "secure" in attrs,
            "sameSite": attrs.get("samesite", ""),
        })
    return cookies


def audit_cookies(
    cookies: list[dict[str, Any]],
    *,
    is_https: bool = False,
    url: str = "",
) -> list[dict[str, Any]]:
    """Audit structured cookie dicts for missing HttpOnly, SameSite, and HTTPS Secure flags."""
    issues: list[dict[str, Any]] = []
    for cookie in cookies:
        name = str(cookie.get("name") or "")
        http_only = bool(cookie.get("httpOnly", cookie.get("httponly", False)))
        secure = bool(cookie.get("secure", False))
        same_site = str(cookie.get("sameSite", cookie.get("samesite", "")) or "").strip()
        lacks: list[str] = []
        if not http_only:
            lacks.append("HttpOnly")
        if not same_site or same_site.lower() == "none":
            lacks.append("SameSite")
        if lacks:
            label = f"Cookie '{name}'" if name else "Set-Cookie"
            issues.append(_issue(
                "weak_cookie_flags",
                "low",
                f"{label} missing {', '.join(lacks)} attribute(s)",
                url=url,
                name=name,
            ))
        if is_https and not secure:
            label = f"HTTPS cookie '{name}'" if name else "HTTPS Set-Cookie"
            issues.append(_issue(
                "cookie_missing_secure_https",
                "medium",
                f"{label} missing Secure flag",
                url=url,
                name=name,
            ))
    return issues


def _check_csp(csp: str, *, url: str) -> list[dict[str, Any]]:
    if not csp:
        return [_issue("missing_csp", "low", "Missing Content-Security-Policy header", url=url)]
    low = csp.lower()
    reasons: list[str] = []
    if "'unsafe-inline'" in low:
        reasons.append("unsafe-inline")
    if "'unsafe-eval'" in low:
        reasons.append("unsafe-eval")
    if _CSP_UNSAFE_WILDCARD_RX.search(csp):
        reasons.append("wildcard *")
    if _CSP_UNSAFE_SCHEME_RX.search(csp):
        reasons.append("data:/http: source")
    if "script-src" not in low and "default-src" not in low:
        reasons.append("no script-src/default-src")
    if not reasons:
        return []
    return [_issue("csp_unsafe_directives", "low", f"CSP allows {', '.join(reasons)}", url=url)]


def _check_cors(hdrs: dict[str, str], *, req_origin: str, url: str) -> list[dict[str, Any]]:
    acao = hdrs.get("access-control-allow-origin", "").strip()
    acac = hdrs.get("access-control-allow-credentials", "").strip().lower()
    if acac != "true" or not acao:
        return []
    if acao == "*":
        return [_issue(
            "permissive_cors",
            "high",
            "Wildcard CORS (ACAO: *) combined with Access-Control-Allow-Credentials: true",
            url=url,
        )]
    if acao.lower() == "null":
        return [_issue(
            "cors_null_origin_credentials",
            "high",
            "Null Origin CORS (ACAO: null) combined with Access-Control-Allow-Credentials: true",
            url=url,
        )]
    origin = req_origin.strip()
    if origin and acao.lower() == origin.lower():
        return [_issue(
            "cors_reflected_origin_credentials",
            "high",
            "Reflected Origin combined with Access-Control-Allow-Credentials: true",
            url=url,
        )]
    return []


def _check_baseline_headers(hdrs: dict[str, str], *, csp: str, is_https: bool, url: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if "x-content-type-options" not in hdrs:
        out.append(_issue("missing_nosniff", "info", "Missing X-Content-Type-Options: nosniff", url=url))
    if "x-frame-options" not in hdrs and "frame-ancestors" not in csp.lower():
        out.append(_issue(
            "missing_clickjacking_defense",
            "low",
            "Missing X-Frame-Options or CSP frame-ancestors",
            url=url,
        ))
    if "referrer-policy" not in hdrs:
        out.append(_issue("missing_referrer_policy", "info", "Missing Referrer-Policy header", url=url))
    if is_https and "strict-transport-security" not in hdrs:
        out.append(_issue("missing_hsts", "low", "HTTPS response missing Strict-Transport-Security", url=url))
    for leak in ("server", "x-powered-by"):
        if val := hdrs.get(leak, "").strip():
            out.append(_issue(f"header_leak_{leak}", "info", f"{leak}: {val[:120]}", url=url))
    return out


def audit_flow_headers(
    headers: dict[str, str],
    *,
    is_https: bool = False,
    req_origin: str = "",
    url: str = "",
    has_auth: bool = False,
    status: int = 0,
) -> list[dict[str, Any]]:
    """Audit HTTP response headers for CSP, CORS, header-leak, cache, and Set-Cookie issues.

    Distinguishes dangerous credentialed CORS (wildcard ``*``, ``null``, or reflected
    ``req_origin`` with ``ACAC: true``) from benign static allowlisted origins.
    """
    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    csp = hdrs.get("content-security-policy", "")
    issues = _check_csp(csp, url=url)
    issues.extend(_check_baseline_headers(hdrs, csp=csp, is_https=is_https, url=url))
    issues.extend(_check_cors(hdrs, req_origin=req_origin, url=url))
    if cookie_hdr := hdrs.get("set-cookie", ""):
        issues.extend(audit_cookies(_parse_set_cookie(cookie_hdr), is_https=is_https, url=url))
    cache_ctrl = hdrs.get("cache-control", "").lower()
    if status == 200 and has_auth and "no-store" not in cache_ctrl and "private" not in cache_ctrl:
        issues.append(_issue(
            "cacheable_authenticated_response",
            "low",
            "Authenticated 200 response missing Cache-Control: no-store/private",
            url=url,
        ))
    return issues
