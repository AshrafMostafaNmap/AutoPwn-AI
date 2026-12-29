"""Ported passive client-side DevTools checks (from v2-legacy, T12.2)."""
from __future__ import annotations

from autopwn.browser import checks


def test_passive_header_cookie_storage_script_and_console_checks():
    hs = checks.header_issues(
        "https://a.lab/",
        {
            "Access-Control-Allow-Origin": "https://evil.example",
            "Access-Control-Allow-Credentials": "true",
            "Content-Security-Policy": "script-src * 'unsafe-inline'",
        },
        req_origin="https://evil.example",
    )
    assert {i.class_id for i in hs} == {"security_misconfig", "weak_csp", "cors_misconfig"}

    # Wildcard and null origins with credentials are flagged; benign static origin without reflection is not
    wildcard_hs = checks.header_issues(
        "https://a.lab/",
        {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
    )
    assert any(i.class_id == "cors_misconfig" for i in wildcard_hs)
    null_hs = checks.header_issues(
        "https://a.lab/",
        {"Access-Control-Allow-Origin": "null", "Access-Control-Allow-Credentials": "true"},
    )
    assert any(i.class_id == "cors_misconfig" for i in null_hs)
    static_hs = checks.header_issues(
        "https://a.lab/",
        {"Access-Control-Allow-Origin": "https://partner.example", "Access-Control-Allow-Credentials": "true"},
        req_origin="https://evil.example",
    )
    assert not any(i.class_id == "cors_misconfig" for i in static_hs)

    # HTTP URL does not complain about missing HSTS
    http_hs = checks.header_issues("http://a.lab/", {})
    assert "Strict-Transport-Security" not in http_hs[0].note

    # Cookie flags: non-sensitive cookie ignored; sensitive cookie missing HttpOnly/SameSite flagged
    assert not checks.cookie_issues("https://a.lab/", [{"name": "theme", "httpOnly": False}])
    c_issues = checks.cookie_issues(
        "https://a.lab/",
        [{"name": "session_id", "httpOnly": False, "secure": False, "sameSite": "None", "domain": "a.lab", "path": "/"}],
    )
    assert len(c_issues) == 1
    assert "HttpOnly" in c_issues[0].note and "Secure" in c_issues[0].note and "SameSite" in c_issues[0].note

    # Storage: sensitive key or JWT flagged
    s_issues = checks.storage_issues("https://a.lab/", {"localStorage": {"theme": "dark", "accessToken": "x" * 40}})
    assert [i.param for i in s_issues] == ["accessToken"]

    # Vulnerable JS library & secret in client code
    libs = checks.script_issues("https://a.lab/", "s.js", "/*! jQuery v3.7.1 */ /*! Bootstrap v3.3.7 */")
    assert [i.param for i in libs] == ["Bootstrap"]

    aws_fake = "AKIA" + "1234567890ABCDEF"
    secrets = checks.script_issues("https://a.lab/", "bundle.js", f'const key = "{aws_fake}";')
    assert [i.class_id for i in secrets] == ["secret_in_client_code"]
    assert aws_fake not in secrets[0].evidence

    assert checks.source_map_ref("x\n//# sourceMappingURL=app.js.map") == "app.js.map"
    assert checks.source_map_ref("x\n//# sourceMappingURL=data:application/json;base64,abc") == ""
    assert checks.endpoints_in('fetch("/api/v1/users?id=1"); x="/graphql"') == ["/api/v1/users", "/graphql"]

    # Console stack traces & mixed content
    c_leaks = checks.console_issues("https://a.lab/", [{"type": "error", "text": "TypeError at render (/app/src/main.js:42)"}])
    assert len(c_leaks) == 1 and c_leaks[0].class_id == "info_leak_console"
    assert checks.mixed_content_issues("https://a.lab/", [{"url": "http://cdn.lab/x.js"}])
    assert not checks.mixed_content_issues("http://a.lab/", [{"url": "http://cdn.lab/x.js"}])
