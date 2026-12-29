"""Ported from v2 tests/govern/test_vault.py, plus the shapes v2 missed (JSON, private keys)."""
from __future__ import annotations

import pytest

from autopwn.domain.redaction import Redactor
from autopwn.domain.vault import PLACEHOLDER, Vault


def test_tokenize_is_idempotent_and_reversible():
    v = Vault()
    p = v.tokenize("supersecret", kind="cookie", hint="sess")
    assert p == v.tokenize("supersecret") and p.startswith("«secret:cookie.") and PLACEHOLDER.fullmatch(p)
    assert v.inject(p) == "supersecret" and v.tokenize("") == ""
    assert v.inject("«secret:nope.9»") == "«secret:nope.9»"


def test_tokenize_is_deterministic_domain_separated_and_collision_free():
    key = Vault().key
    v1 = Vault(key=key)
    v2 = Vault(key=key)
    # Domain-separated subkey (never reuses raw Fernet key for HMAC token IDs).
    assert hasattr(v1, "_tok_key") and v1._tok_key != key and len(v1._tok_key) == 32
    # Independent processes with the same session key get distinct IDs for different cookies,
    # and identical IDs for the same cookie.
    p_a = v1.tokenize("cookie-alpha", kind="cookie", hint="a")
    p_b = v2.tokenize("cookie-beta", kind="cookie", hint="b")
    assert p_a != p_b
    assert v2.tokenize("cookie-alpha", kind="cookie", hint="a") == p_a
    # Merging preserves both without overwriting or renumbering.
    v1.merge_from(v2)
    assert v1.inject(p_a) == "cookie-alpha"
    assert v1.inject(p_b) == "cookie-beta"
    # Legacy sequential IDs from older persisted vaults remain readable via from_dump.
    legacy = Vault(key=key)
    blob = legacy._fernet.encrypt(b"legacy-secret").decode("ascii")
    restored = Vault.from_dump(key, [{"id": "cookie.1", "kind": "cookie", "hint": "old", "blob": blob}])
    assert restored.inject("«secret:cookie.1»") == "legacy-secret"


def test_redact_and_inject_round_trip():
    v = Vault()
    ph = v.tokenize("TOPSECRET-TOKEN")
    text = "the token is TOPSECRET-TOKEN"
    assert v.redact(text) == f"the token is {ph}" and v.inject(v.redact(text)) == text


def test_inject_reaches_nested_arguments():
    v = Vault()
    ph = v.tokenize("cookieval")
    assert v.inject_args({"h": {"Cookie": f"s={ph}"}, "l": [ph, 1]}) == {"h": {"Cookie": "s=cookieval"}, "l": ["cookieval", 1]}


def test_values_are_encrypted_and_never_printed():
    v = Vault()
    v.tokenize("secret-value-123")
    assert all(b"secret-value-123" not in e.blob for e in v._entries.values())
    assert "secret-value-123" not in repr(v) and "secret-value-123" not in str(v.manifest())


@pytest.mark.parametrize(("text", "secret"), [
    ("Authorization: Bearer abc.DEF-123456", "abc.DEF-123456"),
    ('{"Authorization": "Basic dXNlcjpwYXNz"}', "dXNlcjpwYXNz"),
    ("Set-Cookie: session=abcdef123456; Path=/", "abcdef123456"),
    ("Cookie: a=1; session=REALVALUE", "REALVALUE"),
    ('{"cookie": "session=REALVALUE"}', "REALVALUE"),
    ("api_key=SECRETKEY123456&x=1", "SECRETKEY123456"),
    ('{"password": "hunter2hunter2", "user": "bob"}', "hunter2hunter2"),
    ("token eyJhbGciOi.AAAAAAAA.BBBBBBBB end", "eyJhbGciOi.AAAAAAAA.BBBBBBBB"),
    ("id AKIAABCDEFGHIJKLMNOP", "AKIAABCDEFGHIJKLMNOP"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
])
def test_secrets_are_found_by_shape(text, secret):
    v = Vault()
    clean = Redactor(v).scrub(text)
    assert secret not in clean and v.inject(clean) == text


def test_scrubbing_twice_changes_nothing():
    v = Vault()
    r = Redactor(v)
    once = r.scrub("Cookie: session=abcdef123456; b=2\napi_key=SECRETKEY123456")
    assert r.scrub(once) == once and "abcdef123456" in v.inject(once)


def test_ordinary_text_is_untouched():
    text = "22/tcp open ssh OpenSSH 9.2; the token bucket; password policy is weak"
    assert Redactor(Vault()).scrub(text) == text
    assert Redactor(Vault()).scrub_obj({"a": [text, 5, None]}) == {"a": [text, 5, None]}


def test_vault_origin_isolation_and_max_entries():
    from autopwn.domain.vault import MAX_ENTRIES

    v = Vault()
    ph = v.tokenize("tok-origin-123", kind="cookie", origin="http://10.0.0.5:80")
    assert v.inject(ph, origin="http://10.0.0.5:80") == "tok-origin-123"
    assert v.inject(ph) == "tok-origin-123"
    # Cross-origin injection must refuse and keep the placeholder intact
    assert v.inject(ph, origin="http://10.0.0.9:3000") == ph

    # Dump/from_dump preserves origin
    restored = Vault.from_dump(v.key, v.dump())
    assert restored.inject(ph, origin="http://10.0.0.9:3000") == ph
    assert restored.inject(ph, origin="http://10.0.0.5:80") == "tok-origin-123"

    # MAX_ENTRIES caps memory growth
    big = Vault()
    for i in range(MAX_ENTRIES + 25):
        big.tokenize(f"val-{i}", kind="secret")
    assert len(big) <= MAX_ENTRIES


def test_redactor_scrubs_short_cookies_custom_auth_and_url_query_secrets():
    v = Vault()
    r = Redactor(v)
    c1 = r.scrub("Set-Cookie: sid=abc; Path=/")
    assert "abc" not in c1
    c2 = r.scrub("Authorization: ApiKey mysecret123")
    assert "mysecret123" not in c2
    c3 = r.scrub("http://web.lab/cb?token=supersecret99&ok=1")
    assert "supersecret99" not in c3 and "ok=1" in c3


def test_canonical_origin_rfc6454():
    from autopwn.domain.vault import canonical_origin

    assert canonical_origin("HTTP://EXAMPLE.COM:80/path") == "http://example.com"
    assert canonical_origin("https://example.com:443/path") == "https://example.com"
    assert canonical_origin("ws://example.com:80/ws") == "ws://example.com"
    assert canonical_origin("wss://example.com:443/ws") == "wss://example.com"
    assert canonical_origin("https://Bücher.EXAMPLE/a") == "https://xn--bcher-kva.example"
    assert canonical_origin("http://[2001:DB8::1]:80/a") == "http://[2001:db8::1]"
    assert canonical_origin("http://[2001:DB8::1]:8080/a") == "http://[2001:db8::1]:8080"
    assert canonical_origin("http://example.com/a", "example.com:8080") == "http://example.com:8080"
    assert canonical_origin("https://example.com:8443/a", "example.com:443") == "https://example.com:8443"
    assert canonical_origin("/rel", "10.0.0.5:3000") == "http://10.0.0.5:3000"
    assert canonical_origin("http://10.0.0.5/a", "[::1]:9000") == "http://[::1]:9000"

    for bad_url, bad_host in (
        ("http://user:pass@example.com/", ""),
        ("http://user@example.com/", ""),
        ("http://example.com\\@evil.com/", ""),
        ("http://example.com/", "evil.com\\bad"),
        ("http://example.com/", "user@evil.com"),
    ):
        with pytest.raises(ValueError):
            canonical_origin(bad_url, bad_host)


def test_vault_exact_origin_evict_cleanup_and_merge_eviction():
    from autopwn.domain.vault import MAX_ENTRIES, _Entry

    v = Vault()
    ph = v.tokenize("tok-exact-123", kind="cookie", origin="http://10.0.0.5:80")
    assert v.inject(ph, origin="http://10.0.0.5") == "tok-exact-123"
    assert v.inject(ph, origin="http://10.0.0.5:80") == "tok-exact-123"
    assert v.inject(ph, origin="http://10.0.0.5:8080") == ph
    assert v.inject(ph, origin="https://10.0.0.5") == ph
    assert v.inject(ph, origin="") == ph
    assert v.inject(ph, origin="http://user@10.0.0.5") == ph

    # _evict_if_full removes stale _ids entry even if oldest blob fails to decrypt
    full = Vault()
    first_tok = full.tokenize("oldest-val-0", kind="secret").removeprefix("«secret:").removesuffix("»")
    for i in range(1, MAX_ENTRIES):
        full.tokenize(f"val-{i}", kind="secret")
    full._entries[first_tok] = _Entry("secret", "", b"corrupt-fernet-blob", "")
    full.tokenize("new-val-overflow", kind="secret")
    assert first_tok not in full._entries
    assert "oldest-val-0" not in full._ids
    assert len(full) == MAX_ENTRIES

    # merge_from evicts oldest entries at MAX_ENTRIES rather than dropping incoming secrets
    other = Vault(key=full.key)
    ph_new = other.tokenize("incoming-after-full", kind="token")
    full.merge_from(other)
    assert len(full) == MAX_ENTRIES
    assert full.inject(ph_new) == "incoming-after-full"


def test_redactor_scrub_all_origins_containers_and_encodings():
    import base64
    import html
    from urllib.parse import quote

    v = Vault()
    secret = "s3cr/et<val>&'\"+ok"
    ph = v.tokenize(secret, kind="token", origin="http://origin-a.lab")
    r = Redactor(v)

    # Scrubs across different origins
    assert secret not in r.scrub(f"leaked {secret}", origin="http://origin-b.lab")

    # Scrubs dict keys, tuples, sets, lists
    payload = {secret: (f"x={secret}", {f"y={secret}"})}
    cleaned = r.scrub(payload, origin="http://origin-b.lab")
    assert secret not in repr(cleaned)
    assert isinstance(cleaned, dict)
    key = next(iter(cleaned))
    assert key == ph and isinstance(cleaned[key], tuple) and isinstance(cleaned[key][1], set)

    # 1x and 2x URL-encode (upper & lower hex)
    u1 = quote(secret, safe="")
    u2 = quote(u1, safe="")
    assert u1 not in r.scrub(f"q={u1}")
    assert u1.lower() not in r.scrub(f"q={u1.lower()}")
    assert u2 not in r.scrub(f"q={u2}")

    # Shifted std and URL-safe base64 at byte offsets 0, 1, 2
    for prefix in (b"", b"a", b"ab"):
        std = base64.b64encode(prefix + secret.encode("utf-8") + b"ZZ").decode("ascii")
        url_safe = base64.urlsafe_b64encode(prefix + secret.encode("utf-8") + b"ZZ").decode("ascii")
        out_std = r.scrub(f"blob={std}")
        out_url = r.scrub(f"blob={url_safe}")
        assert ph in out_std, f"missed std b64 offset {len(prefix)}"
        assert ph in out_url, f"missed urlsafe b64 offset {len(prefix)}"

    # JSON escapes (\/ and \u00XX)
    json_slash = secret.replace("/", r"\/")
    json_uni = secret.replace("<", r"\u003c").replace(">", r"\u003e")
    json_uni_up = secret.replace("<", r"\u003C").replace(">", r"\u003E")
    assert r"\/" not in r.scrub(json_slash) or ph in r.scrub(json_slash)
    assert ph in r.scrub(json_slash)
    assert ph in r.scrub(json_uni)
    assert ph in r.scrub(json_uni_up)

    # HTML entities
    assert ph in r.scrub(html.escape(secret, quote=True))
    assert ph in r.scrub(html.escape(secret, quote=True).replace("&#x27;", "&#39;"))

    # Short secret threshold avoids false positives inside unrelated base64/text
    short_v = Vault()
    short_ph = short_v.tokenize("abc", kind="cookie")
    b64_short = base64.b64encode(b"abc").decode("ascii")
    assert short_ph not in Redactor(short_v).scrub(f"unrelated={b64_short}")


def test_redactor_skips_exact_replacement_for_short_cookie_values():
    v = Vault()
    v.tokenize("en", kind="cookie", hint="language")
    v.tokenize("xyz", kind="cookie", hint="sid")
    ph_4 = v.tokenize("abcd", kind="cookie", hint="tok4")
    ph_non_cookie = v.tokenize("zz", kind="secret", hint="pin")
    r = Redactor(v)

    # Short (<4) cookie values must not corrupt ordinary substrings like "vendor.js".
    assert r.scrub("vendor.js") == "vendor.js"
    assert r.scrub("x-xyz-value") == "x-xyz-value"
    # Header-pattern matching still scrubs Set-Cookie values of length >= 3.
    hdr = r.scrub("Set-Cookie: sid=xyz; Path=/")
    assert "xyz" not in hdr and "«secret:cookie." in hdr
    # Cookie values of length >= 4 and non-cookie tokens are still replaced.
    assert r.scrub("val=abcd") == f"val={ph_4}"
    assert r.scrub("pin=zz") == f"pin={ph_non_cookie}"
