"""Live IOC feed with full-vault session secret scrubbing (`VaultStore.from_core`)."""
from __future__ import annotations

import logging
from dataclasses import dataclass
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db.tables import AgentSession, HttpFlow, ToolRun
from ...domain.redaction import Redactor
from ...domain.vault import Vault
from ..access import authorize
from ..core import Actor, Core
from ..vault_store import VaultStore
from .attack_map import _finding_url, _load_bundles, _primary_evidence_sha, _techniques_for_tool

log = logging.getLogger(__name__)
MAX_IOCS = 500


@dataclass(frozen=True)
class IocEntry:
    """One redacted Purple Team indicator of compromise / exercise activity item."""
    ts: float
    kind: str
    target: str
    hostname: str
    port: int | None
    url: str
    indicator: str
    attack_techniques: list[str]
    scan_id: str | None
    tool_run_id: str | None
    finding_id: str | None
    evidence_sha256: str
    defensive_outcome: str | None


def load_lab_redactor(core: Core, s: Session, lab_id: str, owner: str | None = None) -> Redactor:
    """Load and merge encrypted session vaults scoped to `lab_id` (and `owner` for students)."""
    store = VaultStore.from_core(core)
    merged = Vault()
    query = select(AgentSession.id).where(AgentSession.lab_id == lab_id)
    if owner is not None:
        query = query.where(AgentSession.owner_id == owner)
    for sid in s.scalars(query):
        try:
            merged.merge_from(store.load(sid))
        except Exception:
            log.warning("failed loading session vault %s for purple redaction", sid, exc_info=True)
    return Redactor(merged)


def _host_and_port(url_val: str) -> tuple[str, int | None]:
    parts = urlsplit(url_val)
    try:
        port = parts.port
    except ValueError:
        port = None
    return parts.hostname or "", port


def _collect_ioc_entries(
    core: Core,
    s: Session,
    lab_id: str,
    owner: str | None,
    limit: int,
    *,
    redactor: Redactor | None = None,
) -> list[IocEntry]:
    cap = max(1, min(limit, MAX_IOCS))
    red = redactor or load_lab_redactor(core, s, lab_id, owner)
    entries: list[IocEntry] = []

    for b in _load_bundles(s, lab_id, owner):
        row = b.view.row
        entries.append(IocEntry(
            ts=float(row.updated_at or row.created_at),
            kind="finding",
            target=b.view.address,
            hostname=b.view.hostname,
            port=b.view.port,
            url=_finding_url(b, red),
            indicator=red.scrub(f"[{row.band}] {row.title} ({row.status})"),
            attack_techniques=[t for t, _ in b.techniques],
            scan_id=row.last_seen_scan or row.first_seen_scan,
            tool_run_id=next((o.tool_run_id for o in b.observations if o.tool_run_id), None),
            finding_id=row.id,
            evidence_sha256=_primary_evidence_sha(b.evidence),
            defensive_outcome=b.defensive,
        ))

    flow_q = select(HttpFlow).where(HttpFlow.lab_id == lab_id)
    if owner is not None:
        flow_q = flow_q.where(HttpFlow.owner_id == owner)
    for fl in s.scalars(flow_q.order_by(HttpFlow.ts.desc(), HttpFlow.id.desc()).limit(cap)):
        clean_url = red.scrub(fl.url)
        entries.append(IocEntry(
            ts=float(fl.ts),
            kind="http_flow",
            target=fl.ip or fl.host,
            hostname=fl.host,
            port=None,
            url=clean_url,
            indicator=red.scrub(f"{fl.method} {clean_url} -> {fl.status or '-'} ({fl.verdict})"),
            attack_techniques=["T1595.002"],
            scan_id=None,
            tool_run_id=fl.tool_run_id,
            finding_id=None,
            evidence_sha256=fl.resp_body_ref or fl.req_body_ref,
            defensive_outcome=None,
        ))

    run_q = select(ToolRun).where(ToolRun.lab_id == lab_id)
    if owner is not None:
        run_q = run_q.where(ToolRun.owner_id == owner)
    for tr in s.scalars(run_q.order_by(ToolRun.created_at.desc(), ToolRun.id.desc()).limit(cap)):
        args = tr.args if isinstance(tr.args, dict) else {}
        targets_list = args.get("targets") if isinstance(args.get("targets"), list) else []
        first_target = str(targets_list[0]) if targets_list else ""
        raw_target = str(args.get("target") or args.get("host") or args.get("url") or first_target or "")
        clean_target = red.scrub(raw_target)
        url_val = clean_target if clean_target.startswith(("http://", "https://")) else ""
        host_val, port_val = _host_and_port(url_val) if url_val else (clean_target, None)
        entries.append(IocEntry(
            ts=float(tr.finished_at or tr.started_at or tr.created_at),
            kind="tool_run",
            target=host_val,
            hostname="",
            port=port_val,
            url=url_val,
            indicator=red.scrub(f"{tr.tool} ({tr.status}) {clean_target}".strip()),
            attack_techniques=_techniques_for_tool(tr.tool),
            scan_id=None,
            tool_run_id=tr.id,
            finding_id=None,
            evidence_sha256=tr.result_ref if len(tr.result_ref) == 64 else "",
            defensive_outcome=None,
        ))

    entries.sort(key=lambda e: e.ts, reverse=True)
    return entries[:cap]


def ioc_feed(core: Core, actor: Actor, lab_id: str, *, limit: int = 100) -> list[IocEntry]:
    """Role-scoped, full-vault-redacted Purple Team IOC & Activity timeline."""
    with core.db.session() as s:
        access = authorize(s, actor, "results.read", lab_id)
        return _collect_ioc_entries(core, s, lab_id, access.owner_filter(actor), limit)
