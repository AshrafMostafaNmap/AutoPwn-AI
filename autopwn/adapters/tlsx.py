"""tlsx: TLS/SSL certificate, cipher, SAN, and protocol hygiene inspection."""
from __future__ import annotations

import math
from typing import Any

from ..domain import Observation
from ..domain.risk import band_of
from ._web import MAX_ROWS, WebScannerAdapter, require_target, web_rate_limit
from .base import AdapterResult, jsonl, register

_WEAK_TLS = frozenset({"ssl30", "tls10", "tls11", "ssl3.0", "tls1.0", "tls1.1"})


def _tls_findings(row: dict[str, Any]) -> list[Observation]:
    host = str(row.get("ip") or row.get("host") or "")
    port_raw = row.get("port")
    port = int(port_raw) if str(port_raw or "").isdigit() else 443
    ver = str(row.get("tls_version") or "").lower()
    cipher = str(row.get("cipher") or "")
    out: list[Observation] = []

    def add(rule: str, title: str, cvss: float, cwe: str, desc: str, rem: str) -> None:
        out.append(Observation(
            scanner="tlsx", rule_id=f"tlsx:{rule}", title=title, address=host, port=port,
            severity=band_of(cvss).value, cvss=cvss, cwe=cwe, description=desc,
            remediation=rem, confidence=0.9, data={"tls_version": ver, "cipher": cipher, "cn": row.get("subject_cn", "")},
        ))

    if row.get("expired"):
        add("expired-cert", "Expired TLS certificate", 5.3, "CWE-298",
            f"TLS certificate expired at {row.get('not_after', 'unknown')}.",
            "Renew the TLS certificate and enable automated renewal.")
    if row.get("self_signed"):
        add("self-signed-cert", "Self-signed TLS certificate", 3.1, "CWE-295",
            f"TLS certificate for {row.get('subject_cn') or host} is self-signed.",
            "Issue the certificate from a trusted internal or public CA.")
    if row.get("mismatched"):
        add("mismatched-cert", "Mismatched TLS certificate hostname", 5.3, "CWE-297",
            f"Certificate CN/SAN does not match host {row.get('host') or host}.",
            "Reissue the certificate with matching DNS Subject Alternative Names.")
    if ver in _WEAK_TLS:
        add("weak-tls-version", f"Deprecated TLS protocol negotiated ({ver})", 5.9, "CWE-327",
            f"Server negotiated weak protocol {ver} with cipher {cipher}.",
            "Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2+ with AEAD ciphers.")
    return out


@register
class TlsxAdapter(WebScannerAdapter):
    """Inspect TLS certificates, SANs, versions, and ciphers on target endpoints."""

    name, binary, timeout_key = "tlsx", "tlsx", "tlsx"

    def build_argv(self, job, limits):
        require_target(job)
        o = job.options
        conc = max(1, min(10, int(o.get("concurrency") or limits.profile.concurrency)))
        rl = web_rate_limit(o, limits, 25)
        delay_ms = max(1, math.ceil(1000 * conc / rl))
        # NB: tlsx refuses `-san`/`-cn` alongside other probes ("san or cn flag cannot be used with other probes").
        # `-json` already carries subject_cn/subject_an, so the cert hygiene probes below run without them.
        return [
            "-silent", "-json", "-so", "-tv", "-cipher",
            "-expired", "-self-signed", "-mismatched",
            "-c", str(conc), "-delay", f"{delay_ms}ms",
            "-timeout", "8", "-disable-update-check",
        ]

    def stdin(self, job):
        return "\n".join(job.targets) + "\n"

    def parse(self, res, job):
        rows = []
        findings: list[Observation] = []
        for raw in jsonl(res.stdout)[:MAX_ROWS]:
            rows.append({
                "host": str(raw.get("host") or ""),
                "ip": str(raw.get("ip") or ""),
                "port": str(raw.get("port") or ""),
                "tls_version": str(raw.get("tls_version") or ""),
                "cipher": str(raw.get("cipher") or ""),
                "subject_cn": str(raw.get("subject_cn") or ""),
                "subject_an": [str(x) for x in (raw.get("subject_an") or [])][:30],
                "not_after": str(raw.get("not_after") or ""),
                "expired": bool(raw.get("expired", False)),
                "self_signed": bool(raw.get("self_signed", False)),
                "mismatched": bool(raw.get("mismatched", False)),
            })
            findings.extend(_tls_findings(raw))
        return AdapterResult(self.name, rows=rows, findings=findings[:MAX_ROWS])
