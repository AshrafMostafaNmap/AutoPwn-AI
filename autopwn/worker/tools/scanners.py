"""External CLI scanner handlers with unified proxy options and strict target host assertions (T0.12)."""
from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

from ...adapters import AdapterJob
from ...db.findings import Origin
from ...domain.vault import Vault
from ...pipeline.stages.normalize import normalize
from ...services import proxy as proxy_svc
from ...services import scans
from ...services.core import Core
from ...services.scans import ScanRequest
from .runner import Outcome, _cancel_check, _owner, _pkg, _resolve_limits, _scrub_urls

NMAP_TOP = {"discover": 0, "top-ports": 1000, "service": 1000}
_CTRL_OR_WS = re.compile(r"[\x00-\x20\x7f]")


def _adapter(name: str) -> Any:
    return _pkg().get(name)


def _proxy_option(core: Core, origin: Origin) -> tuple[dict[str, Any], Vault | None]:
    """Build a Vault-tokenized ProxyGate URL option so raw HMAC credentials never enter argv/logs."""
    if not (core.settings.proxy_url and origin.tool_run_id):
        return {}, None
    vault = Vault()
    raw_proxy = proxy_svc.proxy_url_for(core.settings.proxy_url, core.settings.signing_secret(), origin.tool_run_id)
    return {"proxy": vault.tokenize(raw_proxy, kind="proxy")}, vault


def _extract_host(raw: Any) -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        return (urlsplit(text).hostname or "").strip().lower()
    return text.lower()


def _allowed_hosts(args: dict, ips: list[str]) -> set[str]:
    explicit: list[str] = [h for h in (_extract_host(t) for t in (args.get("targets") or [])) if h]
    if args.get("target"):
        host = _extract_host(args["target"])
        if host:
            explicit.append(host)
    allowed: set[str] = set(explicit)
    # Only fall back to url/urls when no explicit targets/target were provided (e.g., ffuf/katana/httpx).
    if not explicit:
        url_vals = [args["url"]] if args.get("url") else []
        if isinstance(args.get("urls"), list):
            url_vals.extend(args["urls"])
        for raw in url_vals:
            host = _extract_host(raw)
            if host:
                allowed.add(host)
    allowed.update(ip.lower() for ip in ips if ip)
    return allowed


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _assert_host_entry(raw: str, allowed: set[str], allowed_ips: set[str], *, strict_ips: bool = False) -> None:
    if "@" in raw or "\\" in raw or _CTRL_OR_WS.search(raw) or raw.startswith("//"):
        raise RuntimeError(f"invalid target host: {raw[:80]}")
    if "://" in raw:
        parts = urlsplit(raw)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            raise RuntimeError(f"invalid target URL scheme: {raw[:80]}")
        hostname = parts.hostname.lower()
    else:
        parts = urlsplit(f"//{raw}")
        if parts.username is not None or parts.password is not None or not parts.hostname:
            raise RuntimeError(f"invalid target host: {raw[:80]}")
        hostname = parts.hostname.lower()
    if strict_ips and _is_ip(hostname) and allowed_ips and hostname not in allowed_ips:
        raise RuntimeError(f"target host '{hostname}' is outside validated run targets")
    if allowed and hostname not in allowed:
        raise RuntimeError(f"url host '{hostname}' is outside validated run targets")


def _assert_url_hosts_allowed(urls: list[str], args: dict, ips: list[str]) -> list[str]:
    allowed = _allowed_hosts(args, ips)
    allowed_ips = {ip.lower() for ip in ips if ip}
    for raw in urls:
        if "://" not in raw and not raw.strip().startswith("//"):
            continue
        _assert_host_entry(raw.strip(), allowed, allowed_ips, strict_ips=False)
    return urls


def _assert_targets_allowed(targets: list[str], args: dict, ips: list[str]) -> list[str]:
    allowed = _allowed_hosts(args, ips)
    allowed_ips = {ip.lower() for ip in ips if ip}
    for raw in targets:
        _assert_host_entry(str(raw).strip(), allowed, allowed_ips, strict_ips=True)
    return targets


def _nmap(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    profile = args.get("profile", "top-ports")
    adapter = _adapter("nmap-discovery" if profile == "discover" else "nmap")
    options: dict[str, Any] = {} if profile == "discover" else {"top": NMAP_TOP.get(profile, 1000)}
    if profile == "all-ports":
        options = {"ports": "all"}
    elif profile != "discover" and args.get("ports"):
        options = {"ports": args["ports"]}
    result = adapter.run(AdapterJob(ips, options), _resolve_limits(core), cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(result.error)
    return Outcome({"profile": profile, "hosts": len(result.assets), "services": len(result.services)},
                   result_ref=f"nmap:{profile}", services=list(result.services))


def _nuclei(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    from ...adapters import nuclei
    raw_targets = list(args.get("urls") or [f"{ip}:{args['port']}" if args.get("port") else ip for ip in ips])
    is_web = bool(args.get("web") or args.get("urls") or any("://" in str(t) for t in raw_targets))
    kind = nuclei.WEB if is_web else nuclei.NETWORK
    targets = _assert_url_hosts_allowed(raw_targets, args, ips)
    options = dict(kind)
    if args.get("tags"):
        options["tags"] = args["tags"]
    if args.get("severity"):
        options["severity"] = args["severity"]
    proxy_opts, vault = _proxy_option(core, origin) if is_web else ({}, None)
    options.update(proxy_opts)
    result = _adapter("nuclei").run(AdapterJob(targets, options), _resolve_limits(core), vault=vault, cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(_scrub_urls(result.error))
    findings = normalize(result.findings)
    return Outcome({"reports": len(result.findings), "findings": len(findings)}, result_ref=f"nuclei:{len(findings)}",
                   findings=findings)


def _web_targets(args: dict, ips: list[str]) -> list[str]:
    if args.get("urls"):
        return _assert_url_hosts_allowed([str(u) for u in args["urls"] if str(u).strip()], args, ips)
    if args.get("url"):
        return _assert_url_hosts_allowed([str(args["url"]).strip()], args, ips)
    raw_hosts = [str(h) for h in (args.get("targets") or []) if str(h).strip()]
    hosts = _assert_targets_allowed(raw_hosts, args, ips) if raw_hosts else list(ips)
    port = args.get("port")
    scheme = "https" if args.get("tls") or str(port) in ("443", "8443") else "http"
    out: list[str] = []
    for h in hosts:
        if "://" in h:
            out.append(h)
        elif port:
            out.append(f"{scheme}://{h}:{port}")
        else:
            out.append(f"{scheme}://{h}")
    return out


def _httpx(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    targets = _web_targets(args, ips)
    if not targets:
        raise RuntimeError("no in-scope target")
    opts, vault = _proxy_option(core, origin)
    result = _adapter("httpx").run(AdapterJob(targets, opts), _resolve_limits(core), vault=vault, cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(_scrub_urls(result.error))
    return Outcome({"count": len(result.rows), "results": result.rows[:40], "skipped": result.skipped},
                   result_ref=f"httpx:{len(result.rows)}")


def _katana(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    targets = _web_targets(args, ips)
    if not targets:
        raise RuntimeError("no in-scope target")
    opts, vault = _proxy_option(core, origin)
    if args.get("depth") is not None:
        opts["depth"] = args["depth"]
    result = _adapter("katana").run(AdapterJob(targets, opts), _resolve_limits(core), vault=vault, cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(_scrub_urls(result.error))
    return Outcome({"count": len(result.rows), "endpoints": result.rows[:50], "skipped": result.skipped},
                   result_ref=f"katana:{len(result.rows)}")


def _ffuf(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    targets = _web_targets(args, ips)
    if not targets:
        raise RuntimeError("no in-scope target")
    opts, vault = _proxy_option(core, origin)
    opts["wordlist"] = str(args.get("wordlist") or "web-common")
    for key in ("mode", "extensions", "match_codes"):
        if args.get(key):
            opts[key] = str(args[key])
    if args.get("headers"):
        opts["headers"] = dict(args["headers"])
    result = _adapter("ffuf").run(AdapterJob(targets[:1], opts), _resolve_limits(core), vault=vault, cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(_scrub_urls(result.error))
    return Outcome({"count": len(result.rows), "hits": result.rows[:50], "skipped": result.skipped},
                   result_ref=f"ffuf:{len(result.rows)}")


def _tlsx(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    port = args.get("port") or 443
    raw_targets = args.get("targets") or ips
    candidates = [str(t).strip() for t in raw_targets if str(t).strip()]
    _assert_targets_allowed(candidates, args, ips)
    targets = [t if ":" in t else f"{t}:{port}" for t in candidates]
    if not targets:
        raise RuntimeError("no in-scope target")
    result = _adapter("tlsx").run(AdapterJob(targets, {}), _resolve_limits(core), cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(_scrub_urls(result.error))
    findings = normalize(result.findings)
    return Outcome({"count": len(result.rows), "findings": len(findings), "certs": result.rows[:25],
                    "skipped": result.skipped}, result_ref=f"tlsx:{len(result.rows)}", findings=findings)


def _nse_safe(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    if not ips:
        raise RuntimeError("no in-scope target")
    opts: dict[str, Any] = {}
    if args.get("ports"):
        opts["ports"] = args["ports"]
    if args.get("scripts"):
        opts["scripts"] = args["scripts"]
    result = _adapter("nse").run(AdapterJob(ips, opts), _resolve_limits(core), cancelled=_cancel_check(core, origin))
    if result.error:
        raise RuntimeError(_scrub_urls(result.error))
    findings = normalize(result.findings)
    return Outcome({"findings": len(findings), "skipped": result.skipped},
                   result_ref=f"nse:{len(findings)}", findings=findings)


def _passive_handler(tool_name: str):
    def _run(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
        if args.get("domain"):
            _assert_targets_allowed([str(args["domain"]).strip()], args, ips)
        raw = args.get("targets") or ([args["domain"]] if args.get("domain") else ips)
        targets = _assert_targets_allowed([str(t).strip() for t in raw if str(t).strip()], args, ips)
        if not targets:
            raise RuntimeError("no in-scope domain or target")
        result = _adapter(tool_name).run(AdapterJob(targets, {}), _resolve_limits(core), cancelled=_cancel_check(core, origin))
        if result.error:
            raise RuntimeError(_scrub_urls(result.error))
        summary: dict[str, Any] = {"count": len(result.rows), "rows": result.rows[:50], "skipped": result.skipped}
        if not result.rows and not result.skipped:
            summary["note"] = "no records returned (passive OSINT tools require external DNS/internet egress)"
        return Outcome(summary, result_ref=f"{tool_name}:{len(result.rows)}")
    return _run


_RATE_PROFILE_MAP = {"quiet": "quiet", "gentle": "quiet", "balanced": "balanced", "aggressive": "aggressive"}


def _start_pipeline_scan(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    """Hand the whole pipeline to the scan workers; the agent follows the scan with read tools."""
    targets = args.get("targets") or ([args["target"]] if args.get("target") else ips)
    raw_profile = str(args.get("profile") or "").strip().lower()
    rate_profile = _RATE_PROFILE_MAP.get(raw_profile, "balanced")
    scan = scans.request(core, _owner(core, origin), ScanRequest(origin.lab_id, list(targets), rate_profile=rate_profile))
    return Outcome({"scan": scan.id, "status": scan.status, "rate_profile": rate_profile}, result_ref=f"scan:{scan.id}")
