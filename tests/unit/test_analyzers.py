"""Unit tests for pure stdlib toolkit analyzers and lazy toolkit package imports (T1.1)."""
from __future__ import annotations

import base64
import json
import subprocess
import sys

from autopwn.toolkit import analyzers


def _b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode()).rstrip(b"=").decode("ascii")


# ── lazy imports & stdlib purity ──

def test_importing_js_surface_does_not_load_services_or_llm():
    code = (
        "import sys; "
        "import autopwn.toolkit.analyzers.js_surface as js; "
        "assert 'autopwn.services' not in sys.modules; "
        "assert 'autopwn.llm' not in sys.modules; "
        "assert 'autopwn.db' not in sys.modules; "
        "assert hasattr(js, 'extract')"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"stderr={proc.stderr}\nstdout={proc.stdout}"


def test_analyzers_package_exposes_modules_and_lazy_toolkit_all():
    import autopwn.toolkit as tk

    assert set(tk.__all__) == {
        "Framed",
        "LoopGuard",
        "ToolResult",
        "dispatch",
        "plan_from_args",
        "read_artifact",
        "specs",
        "wrap",
    }
    assert all(hasattr(analyzers, name) for name in ("headers", "jwt", "traffic_diff", "js_surface"))


# ── headers analyzer ──

def test_audit_cookies_flags_missing_attributes_and_https_secure():
    cookies = [
        {"name": "sid", "httpOnly": False, "secure": False, "sameSite": ""},
        {"name": "prefs", "httpOnly": True, "secure": False, "sameSite": "Lax"},
        {"name": "cross", "httpOnly": True, "secure": True, "sameSite": "None"},
        {"name": "ok", "httpOnly": True, "secure": True, "sameSite": "Strict"},
    ]
    issues = analyzers.headers.audit_cookies(cookies, is_https=True)
    by_name: dict[str, set[str]] = {}
    for item in issues:
        by_name.setdefault(item["name"], set()).add(item["check"])
    assert by_name["sid"] == {"weak_cookie_flags", "cookie_missing_secure_https"}
    assert by_name["prefs"] == {"cookie_missing_secure_https"}
    assert by_name["cross"] == {"weak_cookie_flags"}
    assert "ok" not in by_name


def test_audit_flow_headers_distinguishes_reflected_and_wildcard_cors_from_static():
    base = {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "strict-transport-security": "max-age=31536000",
    }
    # Benign static CORS with credentials must NOT be flagged
    static_cors = {
        **base,
        "access-control-allow-origin": "https://portal.lab.local",
        "access-control-allow-credentials": "true",
    }
    assert not any("cors" in i["check"] for i in analyzers.headers.audit_flow_headers(
        static_cors, is_https=True, req_origin="https://evil.example",
    ))
    assert not any("cors" in i["check"] for i in analyzers.headers.audit_flow_headers(
        static_cors, is_https=True, req_origin="",
    ))

    # Wildcard + ACAC: true -> permissive_cors (high)
    wild = {**base, "access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
    wild_issues = {i["check"]: i["severity"] for i in analyzers.headers.audit_flow_headers(wild, is_https=True)}
    assert wild_issues["permissive_cors"] == "high"

    # Reflected Origin + ACAC: true -> cors_reflected_origin_credentials (high)
    refl = {**base, "access-control-allow-origin": "https://evil.example", "access-control-allow-credentials": "true"}
    refl_issues = {i["check"]: i["severity"] for i in analyzers.headers.audit_flow_headers(
        refl, is_https=True, req_origin="https://evil.example",
    )}
    assert refl_issues["cors_reflected_origin_credentials"] == "high"

    # Null origin + ACAC: true -> cors_null_origin_credentials (high)
    null_origin = {**base, "access-control-allow-origin": "null", "access-control-allow-credentials": "true"}
    null_issues = {i["check"]: i["severity"] for i in analyzers.headers.audit_flow_headers(null_origin, is_https=True)}
    assert null_issues["cors_null_origin_credentials"] == "high"


def test_audit_flow_headers_checks_csp_leaks_and_set_cookie():
    headers = {
        "Content-Security-Policy": "default-src 'self' 'unsafe-inline' *",
        "Server": "Apache/2.4.49",
        "X-Powered-By": "Express",
        "Set-Cookie": "sid=abc; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/, prefs=1; HttpOnly; SameSite=Lax",
    }
    checks = {i["check"] for i in analyzers.headers.audit_flow_headers(headers, is_https=True, req_origin="")}
    assert {
        "csp_unsafe_directives",
        "missing_nosniff",
        "missing_clickjacking_defense",
        "missing_referrer_policy",
        "missing_hsts",
        "header_leak_server",
        "header_leak_x-powered-by",
        "weak_cookie_flags",
        "cookie_missing_secure_https",
    } <= checks


def test_audit_flow_headers_checks_cacheable_authenticated_response():
    issues = analyzers.headers.audit_flow_headers(
        {"cache-control": "public, max-age=3600"},
        is_https=True,
        has_auth=True,
        status=200,
    )
    assert any(i["check"] == "cacheable_authenticated_response" for i in issues)


# ── jwt analyzer ──

def test_jwt_decode_inspect_and_find_embedded_without_leaking_secrets():
    unsigned = f"{_b64url({'alg': 'none', 'typ': 'JWT'})}.{_b64url({'sub': '1', 'role': 'admin'})}."
    weak = (
        f"{_b64url({'alg': 'HS256', 'jku': 'https://evil.example/jwks.json'})}"
        f".{_b64url({'sub': '42', 'exp': 1000, 'password': 'superSecretPassword'})}"
        f".rawSigBytesXYZ123"
    )
    assert analyzers.jwt.decode_segment("not-valid-base64!!!") is None
    assert analyzers.jwt.decode_segment(_b64url({"alg": "HS256"})) == {"alg": "HS256"}
    assert analyzers.jwt.inspect_jwt("not.a.jwt") is None

    rep_unsigned = analyzers.jwt.inspect_jwt(unsigned)
    assert rep_unsigned is not None
    assert rep_unsigned["alg"] == "none"
    assert rep_unsigned["has_signature"] is False
    assert {i["check"] for i in rep_unsigned["issues"]} >= {"alg_none", "missing_exp"}

    rep_weak = analyzers.jwt.inspect_jwt(weak, now=2000.0)
    assert rep_weak is not None
    rendered = json.dumps(rep_weak)
    assert "rawSigBytesXYZ123" not in rendered
    assert "superSecretPassword" not in rendered
    assert {i["check"] for i in rep_weak["issues"]} >= {
        "expired_token",
        "dangerous_header_params",
        "sensitive_payload_claims",
    }

    blob = f"prefix Bearer {weak} middle {weak} suffix"
    assert analyzers.jwt.find_embedded_jwts(blob) == [weak]


# ── traffic_diff analyzer ──

def test_traffic_diff_headers_and_bodies_json_and_text():
    hdiff = analyzers.traffic_diff.diff_headers(
        {"Content-Type": "application/json", "X-A": "1", "X-Same": "ok", "X-Mod": "old"},
        {"content-type": "application/json", "X-B": "2", "X-Same": "ok", "X-Mod": "new"},
    )
    assert hdiff["added"] == ["x-b"]
    assert hdiff["removed"] == ["x-a"]
    assert hdiff["changed"] == {"x-mod": {"a": "old", "b": "new"}}

    bdiff = analyzers.traffic_diff.diff_bodies(
        '{"id": 1, "role": "user", "only_left": true}',
        '{"id": 2, "role": "admin", "only_right": 1}',
        max_lines=10,
    )
    assert bdiff["json_diff"] == {"only_a": ["only_left"], "only_b": ["only_right"], "changed": ["id", "role"]}
    assert bdiff["same_body"] is False
    assert bdiff["diff"] and len(bdiff["diff"].splitlines()) <= 10

    plain = analyzers.traffic_diff.diff_bodies("line1\nline2\n", "line1\nline3\n", max_lines=2)
    assert plain["json_diff"] == {}
    assert plain["truncated"] is True
    assert len(plain["diff"].splitlines()) == 2


# ── js_surface analyzer ──

def test_js_surface_extracts_routes_auth_forms_sinks_libs_and_redacts_secrets():
    fake_aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    js = "\n".join([
        "/*! jQuery JavaScript Library v3.4.1 */",
        "const routes = [{ path: '/admin/users', component: AdminView }];",
        "fetch('/rest/user/whoami?debug=1', { headers: { 'X-API-Key': 'demo' } });",
        "axios.post('/api/v2/orders', data);",
        "const gql = `mutation UpdateRole($id: ID!) { updateRole(id: $id) { ok } }`;",
        "<form action='/api/login'><input name='username'></form>",
        "formData.append('csrf_token', tok);",
        "el.innerHTML = location.hash;",
        f"const key = '{fake_aws}';",
        "//# sourceMappingURL=app.js.map",
    ])
    out = analyzers.js_surface.extract(js, url="http://172.30.66.10/app.js")
    assert out["url"] == "http://172.30.66.10/app.js"
    assert "/api/v2/orders" in out["endpoints"]
    assert "/rest/user/whoami" in out["endpoints"]
    assert "/admin/users" in out["spa_routes"]
    assert any("UpdateRole" in op for op in out["graphql_operations"])
    assert any(h.lower() == "x-api-key" for h in out["auth_headers"])
    assert "/api/login" in out["forms"]["actions"]
    assert "csrf_token" in out["forms"]["fields"]
    assert "innerHTML" in out["dom_sinks"]["counts"]
    assert "app.js.map" in out["source_maps"]
    assert any(lib["lib"] == "jQuery" and lib["version"] == "3.4.1" for lib in out["vulnerable_libs"])
    assert len(out["secrets"]) == 1 and out["secrets"][0]["kind"] == "AWS access key"
    assert fake_aws not in json.dumps(out)
