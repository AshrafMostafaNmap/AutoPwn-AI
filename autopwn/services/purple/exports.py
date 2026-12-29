"""ATT&CK Navigator v4.5, SARIF 2.1.0, and IOC JSON/CSV exports with full-vault scrubbing."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import asdict
from typing import Any

from sqlalchemy.orm import Session

from ... import __version__
from ...domain import sha256_bytes
from .. import audit
from ..access import Access, authorize
from ..core import Actor, Core
from ..errors import Forbidden, Invalid
from .attack_map import (
    _SARIF_LEVEL,
    _bundle_score,
    _finding_url,
    _FindingBundle,
    _load_bundles,
    _primary_evidence_sha,
    _score_color,
)
from .iocs import _collect_ioc_entries, load_lab_redactor

_CSV_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")


def _authorize_export(s: Session, actor: Actor, lab_id: str) -> Access:
    access = authorize(s, actor, "reports.read", lab_id)
    if access.permissions and not access.permissions.report_export:
        raise Forbidden("your permissions in this lab do not include reports", "not_permitted")
    return access


def export_attack_layer(core: Core, actor: Actor, lab_id: str) -> tuple[bytes, str, str]:
    """Export MITRE ATT&CK Navigator v4.5 Layer JSON reflecting offensive & defensive posture."""
    with core.db.session() as s:
        access = _authorize_export(s, actor, lab_id)
        owner = access.owner_filter(actor)
        red = load_lab_redactor(core, s, lab_id, owner)
        bundles = _load_bundles(s, lab_id, owner)

        buckets: dict[tuple[str, str], list[_FindingBundle]] = {}
        for b in bundles:
            for pair in b.techniques:
                buckets.setdefault(pair, []).append(b)

        techniques: list[dict[str, Any]] = []
        for (tid, tactic), items in sorted(buckets.items()):
            avg_score = round(sum(_bundle_score(b) for b in items) / len(items))
            outcomes = sorted({b.defensive or "unassessed" for b in items})
            targets = sorted({red.scrub(b.view.address) for b in items if b.view.address})
            comment = red.scrub(
                f"{len(items)} finding(s); defensive: {', '.join(outcomes)}; "
                f"targets: {', '.join(targets[:5]) or '-'}"
            )
            techniques.append({
                "techniqueID": tid,
                "tactic": tactic,
                "score": avg_score,
                "color": _score_color(avg_score),
                "comment": comment,
                "enabled": True,
                "metadata": [
                    {"name": "findings", "value": str(len(items))},
                    {"name": "defensive_outcomes", "value": ", ".join(outcomes)},
                ],
            })

        lab_name = red.scrub(access.lab.name)
        layer = {
            "name": f"AutoPwn-AI — {lab_name}",
            "versions": {"attack": "15", "navigator": "5.0.1", "layer": "4.5"},
            "domain": "enterprise-attack",
            "description": f"Purple Team offensive/defensive coverage for lab {lab_name}",
            "filters": {"platforms": ["Linux", "Windows", "Network", "PRE"]},
            "sorting": 3,
            "layout": {"layout": "side", "aggregateFunction": "average", "showID": True, "showName": True},
            "hideDisabled": False,
            "techniques": techniques,
            "gradient": {
                "colors": ["#B42318", "#E06A1B", "#D9A514", "#16A34A"],
                "minValue": 0,
                "maxValue": 100,
            },
            "legendItems": [
                {"label": "Missed / Unassessed (0)", "color": "#B42318"},
                {"label": "Logged (25)", "color": "#E06A1B"},
                {"label": "Alerted / Detected (50-65)", "color": "#D9A514"},
                {"label": "Responded / Prevented (85-100)", "color": "#16A34A"},
            ],
            "showTacticRowBackground": True,
            "tacticRowBackground": "#161B22",
        }
        raw = (json.dumps(layer, indent=2, sort_keys=True) + "\n").encode()
        sha = sha256_bytes(raw)
        audit.record(core, s, actor, "export.attack_layer", lab_id, sha256=sha, techniques=len(techniques))
        return raw, sha, f"attack-layer-{lab_id}-{sha[:8]}.json"


def _sarif_rule_id(bundle: _FindingBundle) -> str:
    if bundle.observations:
        o = bundle.observations[0]
        return f"{o.scanner}:{o.rule_id}"
    row = bundle.view.row
    return row.cwe or row.category or f"autopwn:{row.fingerprint[:12]}"


def export_sarif(core: Core, actor: Actor, lab_id: str) -> tuple[bytes, str, str]:
    """Export findings as valid SARIF 2.1.0 with CWE, ATT&CK, defensive outcomes, and full-vault redaction."""
    with core.db.session() as s:
        access = _authorize_export(s, actor, lab_id)
        owner = access.owner_filter(actor)
        bundles = _load_bundles(s, lab_id, owner)
        red = load_lab_redactor(core, s, lab_id, owner)

        rules_by_id: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for b in bundles:
            row = b.view.row
            safe_title = red.scrub(row.title)
            rule_id = red.scrub(_sarif_rule_id(b))
            tids = [t for t, _ in b.techniques]
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": red.scrub(row.category or rule_id),
                    "shortDescription": {"text": safe_title},
                    "properties": {
                        "cwe": row.cwe,
                        "tags": ["security", *([row.cwe] if row.cwe else []), *tids],
                    },
                }
            uri = _finding_url(b, red) or f"lab://{lab_id}/{row.id}"
            results.append({
                "ruleId": rule_id,
                "level": _SARIF_LEVEL.get(row.band, "warning"),
                "message": {"text": f"{safe_title} ({row.band}, CVSS {row.cvss}, status={row.status})"},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                "fingerprints": {"autopwn/v1": row.fingerprint},
                "properties": {
                    "finding_id": row.id,
                    "status": row.status,
                    "band": row.band,
                    "cvss": row.cvss,
                    "risk_score": row.risk_score,
                    "cwe": row.cwe,
                    "cve": list(row.cve or []),
                    "attack_techniques": tids,
                    "evidence_sha256": _primary_evidence_sha(b.evidence),
                    "defensive_outcome": b.defensive,
                    "resilience_delta": asdict(b.delta) if b.delta else None,
                },
            })

        doc = {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{
                "tool": {
                    "driver": {
                        "name": "AutoPwn-AI",
                        "version": __version__,
                        "informationUri": "https://github.com/AutoPwn-AI",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }],
        }
        raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
        sha = sha256_bytes(raw)
        audit.record(core, s, actor, "export.sarif", lab_id, sha256=sha, results=len(results))
        return raw, sha, f"findings-{lab_id}-{sha[:8]}.sarif.json"


def _csv_safe(value: object) -> str:
    text = "" if value is None else str(value)
    return f"'{text}" if text.startswith(_CSV_DANGEROUS) else text


def export_iocs(core: Core, actor: Actor, lab_id: str, *, fmt: str = "json", limit: int = 500) -> tuple[bytes, str, str, str]:
    """Export full-vault-redacted IOC bundle as JSON or CSV, audited with SHA-256."""
    if fmt not in ("json", "csv"):
        raise Invalid("format must be json or csv", "invalid_format")
    with core.db.session() as s:
        access = _authorize_export(s, actor, lab_id)
        items = _collect_ioc_entries(core, s, lab_id, access.owner_filter(actor), limit)
        if fmt == "json":
            doc = {
                "lab_id": lab_id,
                "generated_at": core.clock(),
                "count": len(items),
                "items": [asdict(item) for item in items],
            }
            raw = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()
            media = "application/json; charset=utf-8"
            ext = "json"
        else:
            buf = io.StringIO()
            writer = csv.writer(buf, lineterminator="\n")
            writer.writerow([
                "ts", "kind", "target", "hostname", "port", "url", "indicator",
                "attack_techniques", "scan_id", "tool_run_id", "finding_id",
                "evidence_sha256", "defensive_outcome",
            ])
            for item in items:
                writer.writerow([
                    item.ts,
                    _csv_safe(item.kind),
                    _csv_safe(item.target),
                    _csv_safe(item.hostname),
                    "" if item.port is None else item.port,
                    _csv_safe(item.url),
                    _csv_safe(item.indicator),
                    _csv_safe(";".join(item.attack_techniques)),
                    _csv_safe(item.scan_id),
                    _csv_safe(item.tool_run_id),
                    _csv_safe(item.finding_id),
                    _csv_safe(item.evidence_sha256),
                    _csv_safe(item.defensive_outcome),
                ])
            raw = buf.getvalue().encode()
            media = "text/csv; charset=utf-8"
            ext = "csv"
        sha = sha256_bytes(raw)
        audit.record(core, s, actor, "export.iocs", lab_id, format=fmt, count=len(items), sha256=sha)
        return raw, sha, media, f"iocs-{lab_id}-{sha[:8]}.{ext}"
