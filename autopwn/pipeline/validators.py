"""The safe checks of stage 6: one read-only check per kind of issue.

Nothing here writes or sends a payload: a protocol greeting, a GET, a TLS handshake, the SSH
key-exchange offer, or the same safe NSE script or nuclei template run again on its own. The
one that logs in (anonymous FTP) is marked intrusive and needs an approval.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import struct
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from urllib.parse import urlsplit, urlunsplit

import httpx
from cryptography import x509

from ..adapters import AdapterJob, get
from ..adapters.nse import WEAK_SSH
from ..adapters.nuclei import ANY_PROTOCOL
from ..domain import Finding, Verdict
from ..domain.fingerprint import rule_key, rule_of
from ..domain.scope import network
from .base import StageContext

MAX_KEX = 64 * 1024
_UNSAFE_URL = re.compile(r"[\s\x00-\x1f\x7f]")
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})


@dataclass
class CheckResult:
    verdict: Verdict
    note: str
    proof: str = ""


def _result(confirmed: bool, yes: str, no: str, proof: str = "") -> CheckResult:
    return CheckResult(Verdict.CONFIRMED, yes, proof) if confirmed else CheckResult(Verdict.NOT_CONFIRMED, no, proof)


@dataclass(frozen=True)
class Validator:
    name: str
    does: str                                   # what it sends, in words a person approves
    applies: Callable[[Finding], bool]
    run: Callable[[Finding, StageContext], CheckResult]
    intrusive: bool = False
    touches: bool = True                        # False: it sends nothing

    def check(self, finding: Finding, ctx: StageContext) -> CheckResult:
        """A check that cannot reach its target proves nothing either way."""
        try:
            return self.run(finding, ctx)
        except (OSError, httpx.HTTPError, ValueError, struct.error, IndexError) as e:
            return CheckResult(Verdict.INCONCLUSIVE, f"could not check: {type(e).__name__}: {e}"[:300])


def _connect(f: Finding, ctx: StageContext) -> socket.socket:
    ctx.governor.wait(f.address, kind="port")
    return socket.create_connection((f.address, f.port), timeout=ctx.governor.timeout("socket"))


def _ask(f: Finding, ctx: StageContext, send: bytes) -> str:
    with _connect(f, ctx) as s:
        s.sendall(send)
        return s.recv(512).decode("latin-1")


def _anonymous_ftp(f, ctx):
    with _connect(f, ctx) as s:
        said = [s.recv(512)]
        for line in (b"USER anonymous\r\n", b"PASS guest@example.invalid\r\n"):
            s.sendall(line)
            said.append(s.recv(512))
        s.sendall(b"QUIT\r\n")
    code = said[-1][:3].decode("latin-1")
    return _result(code == "230", "the server accepted an anonymous login (230)", f"anonymous login refused ({code})",
                   b"".join(said).decode("latin-1"))


def _redis(f, ctx):
    said = _ask(f, ctx, b"PING\r\n")
    if not said.startswith(("+PONG", "-")):
        return CheckResult(Verdict.INCONCLUSIVE, "the answer is not Redis", said)
    return _result(said.startswith("+PONG"), "PING answered without a password", "the server asks for a password", said)


def _memcached(f, ctx):
    said = _ask(f, ctx, b"version\r\n")
    return _result(said.startswith("VERSION"), "'version' answered without a password", "no answer without a password", said)


def _resolve_ips(host: str, port: int) -> list[str]:
    try:
        return [str(ipaddress.ip_address(host))]
    except ValueError:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        return list(dict.fromkeys(info[4][0] for info in infos if info[4]))


def _pin_http_target(url: str, ctx: StageContext) -> tuple[str, str, str] | str:
    """Validate URL for SSRF/creds/scheme, enforce scope on resolved IPs, and return (pinned_url, host_hdr, sni)."""
    if not url or _UNSAFE_URL.search(url):
        return "refused: invalid URL"
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return "refused: only http/https URLs are allowed"
    if parsed.username is not None or parsed.password is not None:
        return "refused: credentials in URL are not allowed"
    port = parsed.port or (443 if scheme == "https" else 80)
    ips = _resolve_ips(parsed.hostname, port)
    if not ips:
        return "refused: host resolved to no addresses"
    for ip in ips:
        net = network(ip)
        addr = net.network_address if net is not None else ipaddress.ip_address(ip)
        if addr.is_link_local:
            return f"refused: link-local address {ip} is blocked"
        if addr.is_unspecified or addr.is_multicast:
            return f"refused: non-routable address {ip} is blocked"
        decision = ctx.scope.check([str(addr)])
        if not decision.allowed:
            return f"refused: {decision.reason}"
    pinned = ips[0]
    host_part = f"[{pinned}]" if ":" in pinned else pinned
    netloc = f"{host_part}:{parsed.port}" if parsed.port else host_part
    pinned_url = urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))
    sni = parsed.hostname if scheme == "https" else ""
    return pinned_url, parsed.netloc, sni


def _git(f, ctx):
    target = _pin_http_target(f.url, ctx)
    if isinstance(target, str):
        return CheckResult(Verdict.INCONCLUSIVE, target)
    pinned_url, host_header, sni = target
    extensions = {"sni_hostname": sni} if sni else None
    with ctx.governor.client(verify=False, follow_redirects=False) as client:
        with client.stream("GET", pinned_url, headers={"Host": host_header}, extensions=extensions) as response:
            body = next(response.iter_bytes(2000), b"").decode("utf-8", "replace")
    proof = f"GET {f.url}\n\nHTTP {response.status_code}\n{body}"
    if response.status_code == 200 and "[core]" in body:
        return CheckResult(Verdict.CONFIRMED, "the .git folder is served", proof)
    if response.status_code in _REDIRECT_CODES:
        return CheckResult(Verdict.INCONCLUSIVE, f"HTTP {response.status_code} (redirect not followed)", proof)
    gone = response.status_code in (403, 404, 410)
    return CheckResult(Verdict.NOT_CONFIRMED if gone else Verdict.INCONCLUSIVE, f"HTTP {response.status_code}", proof)


def _certificate(f, ctx):
    tls = ssl.create_default_context()
    tls.check_hostname, tls.verify_mode = False, ssl.CERT_NONE          # the certificate is what is being looked at
    with _connect(f, ctx) as raw, tls.wrap_socket(raw) as s:
        cert = x509.load_der_x509_certificate(s.getpeercert(binary_form=True))
    algorithm = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else ""
    bits = getattr(cert.public_key(), "key_size", 0)
    problems = {"expired": cert.not_valid_after_utc < datetime.now(UTC), "self-signed": cert.issuer == cert.subject,
                "key": 0 < bits < 2048, "signature": algorithm in ("md5", "sha1")}
    title = f.title.lower()
    problem = next((p for p in problems if p in title), None)
    if problem is None:
        return CheckResult(Verdict.INCONCLUSIVE, "no check for this certificate issue")
    facts = (f"subject: {cert.subject.rfc4514_string()}\nissuer: {cert.issuer.rfc4514_string()}\n"
             f"expires: {cert.not_valid_after_utc.isoformat()}\nsignature: {algorithm}\nkey: {bits} bits")
    return _result(problems[problem], "the certificate still has this problem", "the certificate no longer has this problem", facts)


def _name_lists(payload: bytes) -> list[list[str]]:
    """Algorithm lists from an SSH_MSG_KEXINIT payload (after msg byte + cookie)."""
    pos, out = 17, []
    for _ in range(10):
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        out.append(payload[pos + 4:pos + 4 + n].decode("ascii", "replace").split(","))
        pos += 4 + n
    return out


def _read_kex_offer(s: socket.socket) -> tuple[str, bytes]:
    """(banner, SSH_MSG_KEXINIT payload), read without logging in."""
    data = b""

    def more() -> bytes:
        chunk = s.recv(4096)
        if not chunk or len(data) > MAX_KEX:
            raise ValueError("no key-exchange offer")
        return data + chunk
    while b"\n" not in data:
        data = more()
    banner, _, data = data.partition(b"\n")
    while len(data) < 5:
        data = more()
    length, padding = struct.unpack(">IB", data[:5])
    if length < padding + 1 or length > MAX_KEX:
        raise ValueError("invalid key-exchange packet length")
    while len(data) < 4 + length:
        data = more()
    payload = data[5:4 + length - padding]
    if payload[:1] != bytes([20]):
        raise ValueError("no key-exchange offer")
    return banner.decode("latin-1").strip(), payload


def _ssh(f, ctx):
    with _connect(f, ctx) as s:
        s.sendall(b"SSH-2.0-check\r\n")
        banner, payload = _read_kex_offer(s)
    lists = _name_lists(payload)
    offered = {"kex_algorithms": lists[0], "server_host_key_algorithms": lists[1],
               "encryption_algorithms": lists[2] + lists[3], "mac_algorithms": lists[4] + lists[5]}
    weak = sorted({a for kind, needles in WEAK_SSH.items() for a in offered[kind] if any(n in a for n in needles)})
    return _result(bool(weak), "the server offers " + ", ".join(weak), "no weak algorithms offered",
                   banner + "\n" + "\n".join(f"{kind}: {','.join(names)}" for kind, names in offered.items()))


def _rules(f: Finding, scanner: str) -> list[str]:
    out: set[str] = set()
    for o in f.observations:
        if o.scanner != scanner or not o.rule_id:
            continue
        key = rule_of(o)
        if ":" not in key:
            continue
        rule = key.split(":", 1)[1]
        if scanner == "nse":
            rule = rule.split(":", 1)[0]
        if rule:
            out.add(rule)
    return sorted(out)


def _rerun(f: Finding, ctx: StageContext, scanner: str, job: AdapterJob) -> CheckResult:
    result = get(scanner).run(job, ctx.governor.limits, cancelled=ctx.cancelled, vault=ctx.proxy_vault)
    if not result.ok or result.partial:
        return CheckResult(Verdict.INCONCLUSIVE, result.error or result.skipped or result.partial)
    seen = {(o.scanner, o.rule_id) for o in f.observations}
    hit = any((o.scanner, o.rule_id) in seen for o in result.findings)
    rules, output = ", ".join(_rules(f, scanner)), result.command.stdout if result.command else ""
    if hit and f.cve:                           # such a rule often only reads the version: saying it twice proves nothing
        return CheckResult(Verdict.INCONCLUSIVE, f"{rules} reported it again, but may rely on the version alone", output)
    return _result(hit, f"{rules} reported it again", f"{rules} did not report it again", output)


def _nse(f, ctx):
    return _rerun(f, ctx, "nse", AdapterJob([f.address], {"ports": [f.port] if f.port else [], "scripts": _rules(f, "nse")}))


def _nuclei(f, ctx):
    if f.url:
        pinned = _pin_http_target(f.url, ctx)
        if isinstance(pinned, str):
            return CheckResult(Verdict.INCONCLUSIVE, pinned)
        target = f.url
    else:
        host = f"[{f.address}]" if ":" in f.address else f.address
        target = f"{host}:{f.port}" if f.port else host
    options: dict[str, object] = {"ids": _rules(f, "nuclei"), "protocols": ANY_PROTOCOL}
    if ctx.proxy_url:
        options["proxy"] = ctx.proxy_url
    return _rerun(f, ctx, "nuclei", AdapterJob([target], options))


def _version_only(f, ctx):
    return CheckResult(Verdict.INCONCLUSIVE, "matched on the reported version only, and distributions backport fixes: "
                                             "check the installed package's changelog")


def _is(issue: str) -> Callable[[Finding], bool]:
    return lambda f: bool(f.port) and any(rule_key(o) == issue for o in f.observations)


# The first one that applies is used: the most direct check comes first.
VALIDATORS = (
    Validator("anonymous-ftp", "logs in as 'anonymous', lists nothing, disconnects", _is("anonymous-ftp"), _anonymous_ftp,
              intrusive=True),
    Validator("redis-ping", "sends PING without a password and reads the reply", _is("redis-unauthenticated"), _redis),
    Validator("memcached-version", "sends 'version' and reads the reply",
              lambda f: "memcached" in f.title.lower() and bool(f.port), _memcached),
    Validator("git-folder", "one GET of the exposed file", lambda f: _is("git-exposure")(f) and bool(f.url), _git),
    Validator("tls-certificate", "a TLS handshake that reads the certificate",
              lambda f: "certificate" in f.title.lower() and bool(f.port), _certificate),
    Validator("ssh-algorithms", "reads the server's key-exchange offer and disconnects before login",
              _is("weak-ssh-algorithms"), _ssh),
    Validator("nse-again", "runs the same safe nmap script again", lambda f: bool(_rules(f, "nse")), _nse),
    Validator("nuclei-again", "runs the same nuclei template again", lambda f: bool(_rules(f, "nuclei")), _nuclei),
    Validator("version-only", "sends nothing: a version match cannot be proven safely",
              lambda f: f.sources == ["cve-matcher"], _version_only, touches=False),
)


def pick(finding: Finding) -> Validator | None:
    return next((v for v in VALIDATORS if v.applies(finding)), None)
