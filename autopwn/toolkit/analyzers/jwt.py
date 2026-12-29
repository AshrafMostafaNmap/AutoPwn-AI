"""Pure JWT decoder and passive security inspector (stdlib only, never exposes raw secrets)."""
from __future__ import annotations

import base64
import json
import re
from typing import Any

DANGEROUS_HEADERS = frozenset({"jku", "jwk", "x5u", "x5c", "kid"})
SENSITIVE_CLAIMS = frozenset({
    "password", "passwd", "pwd", "secret", "api_key", "apikey", "private_key", "ssn", "token",
})
EMBEDDED_JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")


def decode_segment(seg: str) -> dict[str, Any] | None:
    """Base64url-decode a single JWT JSON segment, returning ``None`` if invalid."""
    if not isinstance(seg, str) or not seg:
        return None
    try:
        pad = "=" * (-len(seg) % 4)
        raw = base64.urlsafe_b64decode((seg + pad).encode("ascii")).decode("utf-8")
        obj = json.loads(raw)
        return obj if isinstance(obj, dict) else None
    except (ValueError, UnicodeError, TypeError):
        return None


def inspect_jwt(token: str, *, now: float = 0.0) -> dict[str, Any] | None:
    """Inspect a JWT header and payload metadata without returning raw signatures or claim values."""
    parts = (token or "").split(".")
    if len(parts) != 3:
        return None
    header = decode_segment(parts[0])
    payload = decode_segment(parts[1])
    if header is None or payload is None:
        return None

    alg = str(header.get("alg") or "")[:32]
    issues: list[dict[str, str]] = []
    if alg.lower() == "none" or not alg:
        issues.append({"check": "alg_none", "severity": "critical", "detail": f"Unsigned or empty JWT algorithm: '{alg}'"})
    exp_val = payload.get("exp")
    if "exp" not in payload:
        issues.append({"check": "missing_exp", "severity": "medium", "detail": "JWT payload missing 'exp' expiration claim"})
    elif isinstance(exp_val, (int, float)) and not isinstance(exp_val, bool) and now and exp_val < now:
        issues.append({"check": "expired_token", "severity": "info", "detail": "JWT 'exp' claim is in the past"})
    danger_hdrs = sorted(str(k) for k in header if str(k).lower() in DANGEROUS_HEADERS)
    if danger_hdrs:
        issues.append({"check": "dangerous_header_params", "severity": "medium", "detail": f"Review header params: {', '.join(danger_hdrs)}"})
    sens_claims = sorted(str(k) for k in payload if str(k).lower() in SENSITIVE_CLAIMS)
    if sens_claims:
        issues.append({"check": "sensitive_payload_claims", "severity": "high", "detail": f"Sensitive claim names present: {', '.join(sens_claims)}"})
    return {
        "alg": alg,
        "header_keys": sorted(str(k) for k in header)[:20],
        "claim_keys": sorted(str(k) for k in payload)[:30],
        "has_exp": "exp" in payload,
        "has_signature": bool(parts[2]),
        "issues": issues,
    }


def find_embedded_jwts(text: str) -> list[str]:
    """Return unique JWT-shaped substrings found in ``text`` preserving first-seen order."""
    if not text:
        return []
    return list(dict.fromkeys(EMBEDDED_JWT_RX.findall(text)))
