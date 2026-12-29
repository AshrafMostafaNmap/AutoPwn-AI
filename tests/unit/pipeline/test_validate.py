"""Stage 6 against real local servers: detected is not validated (B4), intrusive needs approval (R14)."""
from __future__ import annotations

import http.server
import socket
import ssl
import struct
import threading
from datetime import UTC, datetime, timedelta

import pytest

from autopwn.domain import Observation, RunStatus, Verdict
from autopwn.pipeline import run_stage
from autopwn.pipeline.stages.normalize import normalize
from autopwn.pipeline.stages.validate import ValidateStage
from autopwn.pipeline.validators import VALIDATORS, pick

YES, NO, UNSURE = Verdict.CONFIRMED, Verdict.NOT_CONFIRMED, Verdict.INCONCLUSIVE


def serve(handler):
    """A one-thread TCP server on 127.0.0.1; returns its port."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(8)

    def loop():
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            with c:
                try:
                    handler(c)
                except OSError:
                    pass
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1]


def ftp(anonymous_ok):
    def h(c):
        c.sendall(b"220 lab ftp\r\n")
        c.recv(64)
        c.sendall(b"331 Please specify the password.\r\n")
        c.recv(64)
        c.sendall(b"230 Login successful.\r\n" if anonymous_ok else b"530 Login incorrect.\r\n")
        c.recv(64)
    return serve(h)


def redis(auth):
    def h(c):
        c.recv(64)
        c.sendall(b"-NOAUTH Authentication required.\r\n" if auth else b"+PONG\r\n")
    return serve(h)


def ssh(kex, ciphers):
    names = [kex, ["ssh-ed25519"], ciphers, ciphers, ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"], [], []]
    lists = b"".join(struct.pack(">I", len(",".join(n))) + ",".join(n).encode() for n in names)

    def h(c):
        c.sendall(b"SSH-2.0-OpenSSH_8.3\r\n")
        c.recv(64)
        payload = bytes([20]) + b"\x00" * 16 + lists + b"\x00" * 5
        padding = 8 - ((len(payload) + 5) % 8) or 8
        c.sendall(struct.pack(">IB", len(payload) + padding + 1, padding) + payload + b"\x00" * padding)
    return serve(h)


def finding(scanner, rule, title, port, **kw):
    (found,) = normalize([Observation(scanner, rule, title, "127.0.0.1", port, severity="medium", cvss=5.3, **kw)])
    return found


def anonymous_ftp(port):
    return finding("nse", "nse:ftp-anon:x", "Anonymous FTP login allowed", port)


def open_redis(port):
    return finding("nse", "nse:redis-info:x", "Redis without authentication", port)


def weak_ssh(port):
    return finding("nse", "nse:ssh2-enum-algos:x", "Weak SSH algorithms offered", port)


@pytest.fixture
def ctx(make_ctx):
    return make_ctx(["127.0.0.1"], [], overrides=(("socket", 2.0),), approve=lambda finding, check: True)


def verdicts(ctx, *findings):
    run, _ = run_stage(ValidateStage(), list(findings), ctx)
    assert run.status is RunStatus.COMPLETED, run.error
    return [f.verdict for f in findings]


def test_anonymous_ftp(ctx):
    allowed, refused = anonymous_ftp(ftp(True)), anonymous_ftp(ftp(False))
    assert verdicts(ctx, allowed, refused) == [YES, NO]
    assert allowed.verdict_note.startswith("anonymous-ftp: ") and b"230 Login" in ctx.files[allowed.proof[0]]
    assert ctx.sink.evidence[0].kind == "validation" and ctx.sink.evidence[0].fingerprint == allowed.fingerprint


def test_redis(ctx):
    assert verdicts(ctx, open_redis(redis(False)), open_redis(redis(True)), open_redis(ftp(True))) == [YES, NO, UNSURE]


def test_the_ssh_offer_is_read_without_logging_in(ctx):
    weak = weak_ssh(ssh(["curve25519-sha256", "diffie-hellman-group1-sha1"], ["aes128-ctr", "aes128-cbc"]))
    assert verdicts(ctx, weak, weak_ssh(ssh(["curve25519-sha256"], ["aes128-ctr"]))) == [YES, NO]
    assert "diffie-hellman-group1-sha1" in weak.verdict_note and "aes128-cbc" in weak.verdict_note


@pytest.mark.parametrize("packet", [
    struct.pack(">IB", 12, 4) + bytes([20]) + b"\xff" * 11,             # cut short
    struct.pack(">IB", 40, 4) + bytes([20]) + b"\xff" * 39,             # lengths that point nowhere
    struct.pack(">IB", 0xFFFFFFFF, 0) + b"x" * 100,                     # claims four gigabytes
    b"",
])
def test_a_server_that_talks_nonsense_is_inconclusive(ctx, packet):
    assert verdicts(ctx, weak_ssh(serve(lambda c: c.sendall(b"SSH-2.0-x\r\n" + packet)))) == [UNSURE]


def test_git_folder(ctx):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            found = self.path == "/.git/config"
            self.send_response(200 if found else 404)
            self.end_headers()
            self.wfile.write(b"[core]\n" if found else b"no")

        def log_message(self, *args):
            pass
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]

    def git(path):
        return finding("nuclei", "git-config", "Git Config", port, url=f"http://127.0.0.1:{port}{path}")
    assert verdicts(ctx, git("/.git/config"), git("/gone/.git/config")) == [YES, NO]
    server.shutdown()


def test_certificate(ctx, tmp_path):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "lab")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=2)).not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256()))
    pem = tmp_path / "c.pem"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(pem)
    port = serve(lambda c: tls.wrap_socket(c, server_side=True).close())
    assert verdicts(ctx, finding("nse", "nse:ssl-cert:a", "Self-signed TLS certificate", port),
                    finding("nse", "nse:ssl-cert:b", "Expired TLS certificate", port)) == [YES, NO]


def test_unreachable_and_unknown_are_inconclusive_and_say_why(ctx):
    with socket.socket() as closed:
        closed.bind(("127.0.0.1", 0))
        port = closed.getsockname()[1]
    gone, odd = anonymous_ftp(port), finding("openvas", "1.2.3", "Something unusual", 1234)
    cve = finding("cve-matcher", "CVE-2020-0001", "MySQL 5.5.62: CVE-2020-0001", 3306, cve=["CVE-2020-0001"])
    assert verdicts(ctx, gone, odd, cve) == [UNSURE] * 3
    assert "could not check" in gone.verdict_note and "no safe automatic check" in odd.verdict_note
    assert "backport" in cve.verdict_note and cve.proof == []


@pytest.mark.parametrize("cve,again,verdict", [([], True, YES), ([], False, NO), (["CVE-2020-0001"], True, UNSURE)])
def test_running_the_same_rule_again(ctx, monkeypatch, cve, again, verdict):
    """A rule that names a CVE often only reads the version, so repeating it is no proof."""
    from autopwn.adapters import AdapterResult, get
    found = finding("nuclei", "some-panel", "Exposed panel", 8080, cve=cve)
    result = AdapterResult("nuclei", findings=list(found.observations) if again else [])
    monkeypatch.setattr(type(get("nuclei")), "run", lambda self, job, limits=None, **kw: result)
    assert verdicts(ctx, found) == [verdict]


def test_an_intrusive_check_waits_for_its_approval_and_the_safe_ones_do_not(make_ctx):
    asked = []
    ctx = make_ctx(["127.0.0.1"], [], approve=lambda finding, check: asked.append(check))
    login, safe = anonymous_ftp(ftp(True)), open_redis(redis(False))
    run, _ = run_stage(ValidateStage(), [login, safe], ctx)
    assert run.status is RunStatus.AWAITING_APPROVAL and asked == ["anonymous-ftp"]
    assert login.verdict is None and safe.verdict is YES and "1 waiting for approval" in run.note
    ctx.approve = lambda finding, check: False
    run, _ = run_stage(ValidateStage(), [login, safe], ctx)
    assert run.status is RunStatus.COMPLETED and login.verdict is UNSURE and "was not run" in login.verdict_note


def test_every_check_can_need_approval_except_those_that_send_nothing(make_ctx):
    ctx = make_ctx(["127.0.0.1"], [], approve_every_check=True)
    safe, cve = open_redis(1), finding("cve-matcher", "CVE-2020-0001", "x", 1, cve=["CVE-2020-0001"])
    run, _ = run_stage(ValidateStage(), [safe, cve], ctx)
    assert run.status is RunStatus.AWAITING_APPROVAL and safe.verdict is None and cve.verdict is UNSURE


def test_what_is_out_of_scope_or_has_a_verdict_is_left_alone(make_ctx):
    done, outside = anonymous_ftp(1), anonymous_ftp(2)
    done.verdict = YES
    run_stage(ValidateStage(), [done], make_ctx(["127.0.0.1"], []))
    run, _ = run_stage(ValidateStage(), [outside], make_ctx())
    assert done.verdict is YES and outside.verdict is None and run.status is RunStatus.COMPLETED


def test_only_the_check_that_logs_in_is_intrusive():
    assert [v.name for v in VALIDATORS if v.intrusive] == ["anonymous-ftp"]
    assert all(v.does for v in VALIDATORS) and pick(anonymous_ftp(21)).name == "anonymous-ftp"


@pytest.mark.parametrize("bad_url,needle", [
    ("http://169.254.169.254/latest/meta-data/", "link-local"),
    ("http://user:pass@127.0.0.1:80/.git/config", "credentials"),
    ("file:///etc/passwd", "http/https"),
    ("ftp://127.0.0.1/.git/config", "http/https"),
])
def test_git_validator_blocks_ssrf_creds_and_non_http(make_ctx, bad_url, needle):
    wide_ctx = make_ctx(["127.0.0.1", "169.254.169.254"], [], overrides=(("socket", 2.0),), approve=lambda f, c: True)
    item = finding("nuclei", "git-config", "Git Config", 80, url=bad_url)
    assert verdicts(wide_ctx, item) == [UNSURE]
    assert "refused:" in item.verdict_note.lower() and needle in item.verdict_note.lower()


def test_git_validator_pins_ip_and_does_not_follow_redirects(ctx, monkeypatch):
    hits = []

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((self.path, self.headers.get("Host")))
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), RedirectHandler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        real_getaddrinfo = socket.getaddrinfo

        def fake_getaddrinfo(host, p, *args, **kwargs):
            if host == "git.lab":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))]
            return real_getaddrinfo(host, p, *args, **kwargs)

        monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
        item = finding("nuclei", "git-config", "Git Config", port, url=f"http://git.lab:{port}/.git/config")
        assert verdicts(ctx, item) == [UNSURE]
        assert hits == [("/.git/config", f"git.lab:{port}")]
        assert "redirect not followed" in item.verdict_note.lower()
    finally:
        server.shutdown()


@pytest.mark.parametrize("packet", [
    struct.pack(">IB", 4, 4) + bytes([20]) + b"\x00" * 3,
    struct.pack(">IB", 0, 0),
])
def test_read_kex_offer_rejects_length_smaller_than_padding_plus_one(packet):
    from autopwn.pipeline.validators import _read_kex_offer

    class FakeSock:
        def __init__(self, data: bytes):
            self.buf = data

        def recv(self, n: int) -> bytes:
            chunk, self.buf = self.buf[:n], self.buf[n:]
            return chunk

    with pytest.raises(ValueError, match="invalid key-exchange packet length"):
        _read_kex_offer(FakeSock(b"SSH-2.0-x\r\n" + packet))


def test_nse_validator_strips_sub_rule_and_handles_empty_rule(ctx, monkeypatch):
    from autopwn.adapters import AdapterResult, get
    from autopwn.pipeline.validators import _rules

    captured = []

    def fake_run(self, job, limits=None, **kw):
        captured.append(job.options)
        return AdapterResult("nse", findings=[])

    monkeypatch.setattr(type(get("nse")), "run", fake_run)
    item = finding("nse", "nse:ssl-cert:expired-tls-certificate", "Weird cert issue", 443)
    item.title = "Custom nse issue"
    assert verdicts(ctx, item) == [NO]
    assert captured == [{"ports": [443], "scripts": ["ssl-cert"]}]
    empty = finding("nse", "nse:", "Empty", 443)
    assert _rules(empty, "nse") == []
