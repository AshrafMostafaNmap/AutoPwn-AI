"""Cross-process encrypted session vault tests (T12.4, N5)."""
from __future__ import annotations

import base64
import os
import stat
from pathlib import Path

import pytest

from autopwn.domain.vault import PLACEHOLDER, Vault
from autopwn.proxy.addon import AutoPwnAddon
from autopwn.proxy.gate import ProxyGate
from autopwn.services import proxy as proxy_svc
from autopwn.services import tool_runs
from autopwn.services.vault_store import VaultStore
from autopwn.settings import Settings
from tests.services.test_agent import NO_DNS, running

SECRET = "s" * 48


def test_vault_store_roundtrip_across_processes(tmp_path: Path):
    store_browser = VaultStore(tmp_path, SECRET)
    vault = store_browser.load("sess-alpha")
    placeholder = vault.tokenize("eyJhbGciOiJIUzI1NiJ9.payload.sig", kind="cookie", hint="session")
    assert placeholder.startswith("«secret:cookie.") and PLACEHOLDER.fullmatch(placeholder)
    assert placeholder != "«secret:cookie.1»"
    store_browser.save("sess-alpha", vault)

    # Raw secret must never appear in plaintext on disk.
    enc_file = tmp_path / "vaults" / "sess-alpha.enc"
    assert enc_file.is_file()
    raw_disk = enc_file.read_bytes()
    assert b"eyJhbGciOiJIUzI1NiJ9" not in raw_disk
    assert b"session" not in raw_disk
    if os.name == "posix":
        assert stat.S_IMODE(enc_file.stat().st_mode) == 0o600

    # Fresh VaultStore instance (simulating proxy container) injects the exact real value.
    store_proxy = VaultStore(tmp_path, SECRET)
    loaded = store_proxy.load("sess-alpha")
    assert loaded.inject(f"Cookie: sid={placeholder}") == "Cookie: sid=eyJhbGciOiJIUzI1NiJ9.payload.sig"
    # Re-tokenizing the same secret yields the same placeholder (no duplicate or nesting).
    assert loaded.tokenize("eyJhbGciOiJIUzI1NiJ9.payload.sig", kind="cookie") == placeholder


def test_vault_store_isolates_sessions_and_rejects_traversal(tmp_path: Path):
    store = VaultStore(tmp_path, SECRET)
    v_a = store.load("sess-a")
    ph = v_a.tokenize("super-secret-value-a", kind="token")
    store.save("sess-a", v_a)

    # Session B cannot decrypt or inject session A's secret.
    v_b = store.load("sess-b")
    assert v_b.inject(ph) == ph
    assert len(v_b) == 0

    # Different server secret cannot decrypt existing file.
    wrong_store = VaultStore(tmp_path, "x" * 48)
    with pytest.raises(ValueError, match="decrypt"):
        wrong_store.load("sess-a")

    # Path traversal and invalid session IDs are rejected before touching disk.
    for bad in ("", "../etc/passwd", "a/b", "a\\b", "sess..1", "bad session", "\x00abc"):
        with pytest.raises(ValueError, match="session"):
            store.load(bad)


def test_vault_store_merges_concurrent_additions(tmp_path: Path):
    store1 = VaultStore(tmp_path, SECRET)
    store2 = VaultStore(tmp_path, SECRET)

    v1 = store1.load("sess-merge")
    v2 = store2.load("sess-merge")

    # Both processes independently tokenize the SAME kind ("cookie") for different secrets.
    p1 = v1.tokenize("cookie-from-browser", kind="cookie", hint="browser_sid")
    p2 = v2.tokenize("cookie-from-proxy", kind="cookie", hint="proxy_sid")
    assert p1 != p2

    store1.save("sess-merge", v1)
    store2.save("sess-merge", v2)
    # Repeated save must not self-deadlock on file locks.
    store1.save("sess-merge", v1)

    merged = VaultStore(tmp_path, SECRET).load("sess-merge")
    assert merged.inject(p1) == "cookie-from-browser"
    assert merged.inject(p2) == "cookie-from-proxy"


def test_vault_store_concurrent_processes_preserve_all_secrets(tmp_path: Path):
    import threading

    import fakeredis

    shared_redis = fakeredis.FakeRedis()
    placeholders: list[tuple[int, str]] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        try:
            store = VaultStore(tmp_path, SECRET, redis=shared_redis)
            v = store.load("sess-mp")
            ph = v.tokenize(f"mp-secret-value-{idx}", kind="cookie", hint=f"c{idx}")
            saved = store.save("sess-mp", v)
            assert saved.inject(ph) == f"mp-secret-value-{idx}"
            with lock:
                placeholders.append((idx, ph))
        except BaseException as exc:
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(12)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len({ph for _, ph in placeholders}) == 12
    merged = VaultStore(tmp_path, SECRET, redis=shared_redis).load("sess-mp")
    for idx, ph in placeholders:
        assert merged.inject(ph) == f"mp-secret-value-{idx}"


def test_vault_store_no_fcntl_from_core_delete_and_returns_merged(world):
    import inspect

    import fakeredis

    from autopwn.services import locks, vault_store
    from autopwn.services.errors import Conflict

    assert "fcntl" not in inspect.getsource(vault_store)
    r = fakeredis.FakeRedis()
    core = type("_Core", (), {"settings": world.core.settings, "redis": r})()
    store = VaultStore.from_core(core)

    v1 = store.load("sess-del")
    p1 = v1.tokenize("secret-one-1234", kind="cookie")
    ret1 = store.save("sess-del", v1)
    assert ret1.inject(p1) == "secret-one-1234"

    # Concurrent store with another secret; save() returns merged Vault containing both
    v2 = Vault(key=ret1.key)
    p2 = v2.tokenize("secret-two-5678", kind="token")
    merged = store.save("sess-del", v2)
    assert merged.inject(p1) == "secret-one-1234"
    assert merged.inject(p2) == "secret-two-5678"

    # Unchanged save skips redundant write (preserves mtime_ns)
    path = store.path_for("sess-del")
    before = path.stat().st_mtime_ns
    store.save("sess-del", merged)
    assert path.stat().st_mtime_ns == before

    store.delete("sess-del")
    assert not path.exists()

    # distributed_lock Lua compare-and-delete does not release another owner's lock
    r.set("autopwn:lock:test", "other-owner", px=10_000)
    with pytest.raises(Conflict) as exc:
        with locks.distributed_lock(r, "autopwn:lock:test", ttl_ms=1000, wait_s=0.08):
            pass
    assert exc.value.code == "lock_timeout"
    assert r.get("autopwn:lock:test") == b"other-owner"


def test_proxy_addon_uses_vault_store_across_processes(world):
    """Cookie vaulted by browser process is injected by AutoPwnAddon on egress, and Set-Cookie
    captured by proxy is persisted back to VaultStore for browser/agent."""
    core = world.core
    sess_id = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    run = tool_runs.submit(core, world.actor("ana"), sess_id, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)

    # Simulate browser process storing a cookie secret in the shared VaultStore.
    browser_store = VaultStore(core.settings.data_dir, core.settings.signing_secret())
    bv = browser_store.load(sess_id)
    ph = bv.tokenize("BROWSER_JWT_SECRET_999999", kind="cookie", hint="auth")
    browser_store.save(sess_id, bv)

    gate = ProxyGate(core, resolver=lambda _h: ["10.0.0.5"])
    addon = AutoPwnAddon(gate)

    user, mac = proxy_svc.credentials(core.settings.signing_secret(), run.id)
    auth = "Basic " + base64.b64encode(f"{user}:{mac}".encode()).decode()

    decision, egress_headers, _ = gate.check_request(
        auth, "GET", "http://10.0.0.5/profile", "10.0.0.5",
        [("Host", "10.0.0.5"), ("Cookie", f"auth={ph}")], b"",
    )
    assert decision.allowed
    assert ("Cookie", "auth=BROWSER_JWT_SECRET_999999") in egress_headers

    # Proxy records response containing a fresh Set-Cookie and persists it to VaultStore.
    gate.record_response(
        decision,
        method="GET", url="http://10.0.0.5/profile", host="10.0.0.5", status=200,
        req_headers=[("Host", "10.0.0.5")],
        resp_headers=[("Set-Cookie", "refresh_tok=PROXY_CAPTURED_REFRESH_8888; HttpOnly")],
        req_body=b"", resp_body=b"ok",
    )
    addon.persist_session_vault(sess_id)

    # Fresh VaultStore (simulating next browser run) sees the cookie captured by proxy.
    reloaded = VaultStore(core.settings.data_dir, core.settings.signing_secret()).load(sess_id)
    assert any(m["placeholder"] in reloaded.redact("PROXY_CAPTURED_REFRESH_8888") for m in reloaded.manifest())


def test_settings_browser_defaults():
    cfg = Settings.from_env({"AUTOPWN_BROWSER_WS_URL": "ws://browser:3000", "AUTOPWN_BROWSER_MAX_CONCURRENT": "3"})
    assert cfg.browser_ws_url == "ws://browser:3000"
    assert cfg.browser_max_concurrent == 3
    default_cfg = Settings.from_env({})
    assert default_cfg.browser_ws_url == ""
    assert default_cfg.browser_max_concurrent == 2


def test_vault_store_key_separation_and_no_silent_overwrite(tmp_path: Path):
    cfg = Settings.from_env({"AUTOPWN_SECRET": "a" * 40, "AUTOPWN_VAULT_KEY": "b" * 40})
    assert cfg.vault_secret() == "b" * 40
    fallback = Settings.from_env({"AUTOPWN_SECRET": "a" * 40})
    assert fallback.vault_secret() == "a" * 40

    # Corrupt encrypted file must NOT be silently overwritten on save()
    store = VaultStore(tmp_path, SECRET)
    enc = store.path_for("sess-corrupt")
    enc.parent.mkdir(parents=True, exist_ok=True)
    corrupt_bytes = b"not-a-valid-fernet-token"
    enc.write_bytes(corrupt_bytes)
    v = store.load("sess-other")
    v.tokenize("new-secret-123", kind="cookie")
    with pytest.raises(ValueError, match="decrypt"):
        store.save("sess-corrupt", v)
    assert enc.read_bytes() == corrupt_bytes


def test_flow_detail_and_record_flow_scrub_url_and_use_session_vault(world):
    from autopwn.db.tables import HttpFlow

    sid = running(world, "ana", tool="http_request", targets=["10.0.0.5"])
    vs = VaultStore(world.core.settings.data_dir, world.core.settings.signing_secret())
    v = vs.load(sid)
    v.tokenize("OPAQUE_FLOW_BODY_SECRET_42", kind="cookie", hint="sid")
    vs.save(sid, v)

    run = tool_runs.submit(world.core, world.actor("ana"), sid, "http_request",
                           {"targets": ["10.0.0.5"], "path": "/"}, resolver=NO_DNS)
    ctx = proxy_svc.lookup_run(world.core, run.id)
    assert ctx is not None
    fid = proxy_svc.record_flow(
        world.core, ctx, method="GET", url="http://10.0.0.5/cb?token=QUERYSECRET999&p=1",
        host="10.0.0.5", ip="10.0.0.5", status=200,
        req_headers=[], resp_headers=[], resp_body=b"data=OPAQUE_FLOW_BODY_SECRET_42",
        verdict="allowed", vault=Vault(),
    )
    with world.core.db.session() as s:
        assert "QUERYSECRET999" not in s.get(HttpFlow, fid).url
    _, _, preview = tool_runs.flow_detail(world.core, world.actor("ana"), fid)
    assert "OPAQUE_FLOW_BODY_SECRET_42" not in preview
