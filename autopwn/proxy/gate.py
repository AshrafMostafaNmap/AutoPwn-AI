"""Pure request/response scope gate for the HTTP proxy (T11.1, 04 §6).

Separates scope enforcement, HMAC attribution, vault egress injection, and flow recording from the
mitmproxy runtime so every security invariant (A2, A4, G27, N3, N5) runs under fast unit/service tests.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..domain.scope import InvalidTarget, network
from ..domain.vault import Vault, canonical_origin
from ..services import policy
from ..services import proxy as proxy_svc
from ..services.core import Core

_HOP_BY_HOP = frozenset({"proxy-authorization", "proxy-connection"})
_BLOCKED_NETWORKS_V4 = (
    ipaddress.ip_network("169.254.0.0/16"),  # link-local & cloud IMDS (169.254.169.254)
    ipaddress.ip_network("127.0.0.0/8"),     # IPv4 loopback
    ipaddress.ip_network("0.0.0.0/8"),       # IPv4 unspecified
)
_BLOCKED_NETWORKS_V6 = (
    ipaddress.ip_network("::1/128"),         # IPv6 loopback
    ipaddress.ip_network("::/128"),          # IPv6 unspecified
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
)
_BLOCKED_HOSTNAMES = frozenset({"metadata.google.internal", "metadata.goog"})
VaultLookup = Callable[[str | None], Vault | None]


def _is_blocked_metadata_or_loopback(ip: str) -> str:
    """Block metadata, link-local, loopback, and unspecified addresses unconditionally (ADR G98)."""
    net = network(ip)
    if net is None:
        return ""
    blocked = _BLOCKED_NETWORKS_V4 if net.version == 4 else _BLOCKED_NETWORKS_V6
    for prefix in blocked:
        if net.overlaps(prefix):
            return f"{net.network_address} is blocked (metadata, link-local, loopback, or unspecified address)"
    return ""


def _blocked_hostname(host: str) -> str:
    try:
        clean = (urlsplit(f"//{host.strip()}").hostname or "").rstrip(".").lower()
    except ValueError:
        return ""
    if clean in _BLOCKED_HOSTNAMES or any(clean.endswith(f".{name}") for name in _BLOCKED_HOSTNAMES):
        return f"{clean} is blocked (cloud metadata hostname)"
    return ""


def _safe_origin(url: str, host: str) -> str:
    try:
        return canonical_origin(url, host)
    except ValueError:
        return ""


@dataclass(frozen=True)
class ProxyDecision:
    allowed: bool
    status_code: int
    reason: str = ""
    ip: str = ""
    ctx: proxy_svc.ProxyRunContext | None = None


class ProxyGate:
    """Enforces HMAC run attribution, resolved-IP scope checks, vault injection, and flow recording."""

    def __init__(self, core: Core, *, resolver: policy.Resolver = policy.dns, vault_for: VaultLookup | None = None):
        self.core = core
        self.resolver = resolver
        self.vault_for = vault_for or (lambda _sid: None)

    def _vault(self, ctx: proxy_svc.ProxyRunContext) -> Vault | None:
        return self.vault_for(ctx.session_id)

    def check_request(
        self,
        proxy_auth: str,
        method: str,
        url: str,
        host: str,
        req_headers: Iterable[tuple[str, str]],
        req_body: bytes,
    ) -> tuple[ProxyDecision, list[tuple[str, str]], bytes]:
        """Authenticate, resolve once, check every resolved IP against effective scope, and inject vault on egress."""
        raw_headers = list(req_headers)
        run_id = proxy_svc.authenticate(self.core.settings.signing_secret(), proxy_auth)
        if not run_id:
            return ProxyDecision(False, 407, "proxy authentication required"), [], b""
        ctx = proxy_svc.lookup_run(self.core, run_id)
        if ctx is None:
            return ProxyDecision(False, 403, "unknown or inactive run"), [], b""
        return self.check_context_request(ctx, method, url, host, raw_headers, req_body)

    def check_context_request(
        self,
        ctx: proxy_svc.ProxyRunContext,
        method: str,
        url: str,
        host: str,
        req_headers: Iterable[tuple[str, str]],
        req_body: bytes,
    ) -> tuple[ProxyDecision, list[tuple[str, str]], bytes]:
        """Enforce scope on an already-authenticated context (explicit request or HTTPS CONNECT tunnel)."""
        raw_headers = list(req_headers)
        try:
            origin = canonical_origin(url, host)
        except ValueError as exc:
            return ProxyDecision(False, 400, f"invalid origin: {exc}", ctx=ctx), [], b""
        ips, deny_reason = self._resolve_and_check(ctx, host)
        if deny_reason:
            ip_seen = ips[0] if ips else ""
            proxy_svc.record_flow(
                self.core, ctx, method=method, url=url, host=host, ip=ip_seen, status=403,
                req_headers=raw_headers, resp_headers=[], req_body=req_body, resp_body=b"",
                verdict="denied", reason=deny_reason, vault=self._vault(ctx), origin=origin,
            )
            return ProxyDecision(False, 403, deny_reason, ip=ip_seen, ctx=ctx), [], b""

        egress_headers, egress_body = self._inject_egress(ctx, raw_headers, req_body, origin=origin)
        return ProxyDecision(True, 200, ip=ips[0], ctx=ctx), egress_headers, egress_body

    def _resolve_and_check(self, ctx: proxy_svc.ProxyRunContext, host: str) -> tuple[list[str], str]:
        if blocked_host := _blocked_hostname(host):
            return [], blocked_host
        try:
            resolved = policy.resolve([host], ctx.hosts, self.resolver)
        except InvalidTarget as e:
            return [], str(e)
        ips = [ip for addrs in resolved.values() for ip in addrs]
        if not ips:
            return [], f"{host} did not resolve to any address"
        for ip in ips:
            if blocked_reason := _is_blocked_metadata_or_loopback(ip):
                return ips, blocked_reason
        # Every resolved IP must pass effective scope (lab ∩ slice, exclusions always win — A2).
        decision = ctx.scope.check(ips)
        if not decision.allowed:
            return ips, decision.reason or "target is outside scope"
        return ips, ""

    def _inject_egress(
        self,
        ctx: proxy_svc.ProxyRunContext,
        headers: list[tuple[str, str]],
        body: bytes,
        *,
        origin: str = "",
    ) -> tuple[list[tuple[str, str]], bytes]:
        vault = self._vault(ctx)
        out_headers: list[tuple[str, str]] = []
        for k, v in headers:
            if k.lower() in _HOP_BY_HOP:
                continue
            out_headers.append((k, vault.inject(v, origin=origin) if vault is not None else v))
        if vault is None or not body:
            return out_headers, body
        try:
            return out_headers, vault.inject(body.decode("utf-8"), origin=origin).encode("utf-8")
        except UnicodeDecodeError:
            return out_headers, body

    def record_response(
        self,
        decision: ProxyDecision,
        *,
        method: str,
        url: str,
        host: str,
        status: int | None,
        req_headers: Iterable[tuple[str, str]],
        resp_headers: Iterable[tuple[str, str]],
        req_body: bytes,
        resp_body: bytes,
        duration_ms: int | None = None,
        meta: dict[str, Any] | None = None,
    ) -> int:
        """Record an allowed proxied round-trip with scrubbed headers and size-capped bodies."""
        if decision.ctx is None:
            raise ValueError("cannot record response without run context")
        return proxy_svc.record_flow(
            self.core, decision.ctx, method=method, url=url, host=host, ip=decision.ip,
            status=status, req_headers=req_headers, resp_headers=resp_headers,
            req_body=req_body, resp_body=resp_body, duration_ms=duration_ms,
            verdict="allowed", meta=meta, vault=self._vault(decision.ctx),
            origin=_safe_origin(url, host),
        )
