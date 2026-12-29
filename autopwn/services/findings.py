"""Reading and deciding on findings."""
from __future__ import annotations

import json
import logging
import math
import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..db.files import Tampered
from ..db.findings import Origin, move, record_observations
from ..db.paging import Page
from ..db.repositories import FindingFilter, findings_page
from ..db.tables import (
    AssetRow,
    EvidenceRow,
    FindingEvent,
    FindingRow,
    ObservationRow,
    ScanRow,
    ServiceRow,
    ToolRun,
    new_id,
)
from ..domain import Band, Finding, FindingStatus, Observation, sha256_text
from ..domain.finding_state import Event, InvalidTransition
from ..domain.redaction import Redactor
from ..domain.risk import SEVERITY_CVSS, band_of
from ..domain.scope import Scope
from ..domain.vault import Vault
from . import audit, policy, scans
from .access import Access, access_to, authorize
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound
from .scans import ScanRequest

MAX_OBSERVATIONS = 50
OPEN = (FindingStatus.DETECTED.value, FindingStatus.VALIDATED.value)
DECISIONS = {FindingStatus.FALSE_POSITIVE.value: Event.MARK_FALSE_POSITIVE, FindingStatus.RISK_ACCEPTED.value: Event.ACCEPT_RISK}
# Parts of a scanner's report that hold what the target answered: not for students (G19).
RAW_FIELDS = frozenset({"data"})
DEFENSIVE_OUTCOMES = ("missed", "logged", "alerted", "detected", "responded", "prevented")
_OUTCOME_RANK = {name: idx for idx, name in enumerate(DEFENSIVE_OUTCOMES)}
_ATTACK_RX = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@dataclass(frozen=True)
class FindingView:
    """A finding with where it is."""
    row: FindingRow
    address: str
    hostname: str
    port: int | None


def views(s: Session, rows: list[FindingRow]) -> list[FindingView]:
    if not rows:
        return []
    asset_ids = {r.asset_id for r in rows if r.asset_id is not None}
    service_ids = {r.service_id for r in rows if r.service_id is not None}
    assets = {a.id: a for a in s.scalars(select(AssetRow).where(AssetRow.id.in_(asset_ids)))} if asset_ids else {}
    ports = dict(s.execute(select(ServiceRow.id, ServiceRow.port).where(ServiceRow.id.in_(service_ids))).all()) if service_ids else {}

    def view(row: FindingRow) -> FindingView:
        asset = assets.get(row.asset_id)
        return FindingView(row, asset.address if asset else "", asset.hostname if asset else "", ports.get(row.service_id))
    return [view(r) for r in rows]


def listing(core: Core, actor: Actor, lab_id: str, *, status: str | None = None, band: str | None = None,
            address: str | None = None, owner_id: str | None = None, limit: int = 50, after: str | None = None) -> Page[FindingView]:
    """Highest risk first. A student gets their own, whatever `owner_id` says."""
    with core.db.session() as s:
        access = authorize(s, actor, "results.read", lab_id)
        wanted = FindingFilter(lab_id, access.owner_filter(actor) or owner_id, status, band, address)
        found = findings_page(s, wanted, limit=limit, after=after)
        return Page(views(s, found.items), found.next)


@dataclass(frozen=True)
class DefensiveOutcome:
    """One Blue Team defensive validation assessment recorded against a finding."""
    sha256: str
    outcome: str
    recorded_by: str
    recorded_at: float
    scan_id: str | None
    detection_latency_s: float | None
    detection_rule: str
    tuning_notes: str
    attack_techniques: list[str]
    cycle: int | None = None
    revision: int | None = None
    revises: str | None = None


@dataclass(frozen=True)
class AssessmentComparison:
    """Changes in defensive maturity and detection latency between two cycles."""
    first_outcome: str
    latest_outcome: str
    improved: bool
    latency_delta_s: float | None
    result: str


@dataclass(frozen=True)
class ResilienceDelta(AssessmentComparison):
    assessments: int
    previous_cycle: AssessmentComparison


@dataclass(frozen=True)
class Detail:
    """Everything about one finding. Observations and evidence are newest first, the history oldest first."""
    view: FindingView
    observations: list[dict[str, Any]]
    history: list[FindingEvent]
    evidence: list[EvidenceRow]
    raw_allowed: bool
    defensive_outcomes: list[DefensiveOutcome] = field(default_factory=list)
    resilience_delta: ResilienceDelta | None = None


def _visible(s: Session, actor: Actor, finding_id: str, action: str = "results.read", *, lock: bool = False) -> tuple[FindingRow, Access]:
    """The finding, when this user may do `action` with it. A student's reach is their own."""
    query = select(FindingRow).where(FindingRow.id == finding_id)
    row = s.scalar(query.with_for_update() if lock else query)
    if row is None:
        raise NotFound("no such finding")
    try:
        access = access_to(s, actor, row.lab_id)
    except NotFound:
        raise NotFound("no such finding") from None
    if access.is_student and row.owner_id != actor.id:
        raise NotFound("no such finding")
    from . import permissions

    eff = permissions.effective_permissions(s, actor, access.lab)
    if not eff.allows(action):
        raise Forbidden(f"your role does not allow this ({action})")
    return row, access


def get(core: Core, actor: Actor, finding_id: str) -> Detail:
    from . import permissions

    with core.db.session() as s:
        row, access = _visible(s, actor, finding_id)
        raw = permissions.effective_permissions(s, actor, access.lab).allows("evidence.raw")
        seen = s.scalars(select(ObservationRow).where(ObservationRow.finding_id == row.id)
                         .order_by(ObservationRow.seen_at.desc(), ObservationRow.id.desc()).limit(MAX_OBSERVATIONS)).all()
        observations = [{**{k: v for k, v in o.raw.items() if raw or k not in RAW_FIELDS}, "scan_id": o.scan_id,
                         "tool_run_id": o.tool_run_id} for o in seen]
        history = s.scalars(select(FindingEvent).where(FindingEvent.finding_id == row.id).order_by(FindingEvent.id)).all()
        evidence = s.scalars(select(EvidenceRow).where(EvidenceRow.finding_id == row.id).order_by(EvidenceRow.created_at.desc())).all()
        defensive, delta = parse_defensive_evidence(list(evidence))
        return Detail(views(s, [row])[0], observations, list(history), list(evidence), raw, defensive, delta)


def _clean_techniques(values: list[str] | None) -> list[str]:
    if not values:
        return []
    if len(values) > 20:
        raise Invalid("at most 20 ATT&CK techniques per assessment", "invalid_technique")
    out: list[str] = []
    seen: set[str] = set()
    for raw in values:
        tid = str(raw).strip().upper()
        if not _ATTACK_RX.match(tid):
            raise Invalid(f"invalid ATT&CK technique id '{raw}'", "invalid_technique")
        if tid not in seen:
            seen.add(tid)
            out.append(tid)
    return out


def _as_defensive(row: EvidenceRow) -> DefensiveOutcome | None:
    if row.kind != "defensive_outcome" or not isinstance(row.summary, dict):
        return None
    outcome = str(row.summary.get("outcome", ""))
    if outcome not in _OUTCOME_RANK:
        return None
    raw_lat = row.summary.get("detection_latency_s")
    latency = float(raw_lat) if isinstance(raw_lat, (int, float)) and not isinstance(raw_lat, bool) else None
    raw_at = row.summary.get("recorded_at")
    recorded_at = float(raw_at) if isinstance(raw_at, (int, float)) and not isinstance(raw_at, bool) else float(row.created_at)
    techs = [str(t) for t in row.summary.get("attack_techniques", []) if isinstance(t, str)]
    return DefensiveOutcome(
        sha256=row.sha256,
        outcome=outcome,
        recorded_by=str(row.summary.get("recorded_by", "")),
        recorded_at=recorded_at,
        scan_id=row.summary.get("scan_id") if isinstance(row.summary.get("scan_id"), str) else row.scan_id,
        detection_latency_s=latency,
        detection_rule=str(row.summary.get("detection_rule", "")),
        tuning_notes=str(row.summary.get("tuning_notes", "")),
        attack_techniques=techs,
        cycle=row.summary.get("cycle"),
        revision=row.summary.get("revision"),
        revises=row.summary.get("revises"),
    )


def _compare(first: DefensiveOutcome, latest: DefensiveOutcome) -> AssessmentComparison:
    maturity = _OUTCOME_RANK[latest.outcome] - _OUTCOME_RANK[first.outcome]
    latency = None
    if first.detection_latency_s is not None and latest.detection_latency_s is not None:
        latency = round(latest.detection_latency_s - first.detection_latency_s, 3)
    better = maturity > 0 or (latency is not None and latency < 0)
    worse = maturity < 0 or (latency is not None and latency > 0)
    if better and worse:
        result = "mixed"
    elif better:
        result = "improved"
    elif worse:
        result = "regressed"
    else:
        result = "insufficient_data" if latency is None else "unchanged"
    return AssessmentComparison(first.outcome, latest.outcome, result == "improved", latency, result)


def _cycles(outcomes: list[DefensiveOutcome]) -> dict[int, DefensiveOutcome]:
    cycles: dict[int, DefensiveOutcome] = {}
    for item in sorted(outcomes, key=lambda item: item.revision or 0):
        if item.cycle is not None:
            cycles[item.cycle] = item
    return cycles


def latest_defensive(outcomes: list[DefensiveOutcome]) -> DefensiveOutcome | None:
    """The effective assessment of the latest cycle, or the most recent legacy entry."""
    cycles = _cycles(outcomes)
    return cycles[max(cycles)] if cycles else next(iter(outcomes), None)


def parse_defensive_evidence(evidence: list[EvidenceRow]) -> tuple[list[DefensiveOutcome], ResilienceDelta | None]:
    """Keep history for display and compare only the effective revisions of explicit cycles."""
    pairs = [(item, row.id) for row in evidence if (item := _as_defensive(row)) is not None]
    outcomes = [item for item, _ in sorted(pairs, key=lambda p: (p[0].recorded_at, p[1]), reverse=True)]
    cycles = _cycles(outcomes)
    if len(cycles) < 2:
        return outcomes, None
    ordered = [cycles[key] for key in sorted(cycles)]
    baseline, previous, latest = ordered[0], ordered[-2], ordered[-1]
    comparison = _compare(baseline, latest)
    return outcomes, ResilienceDelta(comparison.first_outcome, comparison.latest_outcome, comparison.improved,
                                     comparison.latency_delta_s, comparison.result, len(cycles), _compare(previous, latest))


def _cycle_metadata(s: Session, row: FindingRow, new_cycle: bool, revises: str | None) -> tuple[int | None, int | None, str | None]:
    if not new_cycle and revises is None:
        return None, None, row.last_seen_scan
    if new_cycle and revises is not None:
        raise Invalid("choose a new cycle or a correction", "invalid_assessment")
    evidence = list(s.scalars(select(EvidenceRow).where(
        EvidenceRow.finding_id == row.id, EvidenceRow.kind == "defensive_outcome")))
    cycles = _cycles([item for entry in evidence if (item := _as_defensive(entry)) is not None])
    if new_cycle:
        return max(cycles, default=0) + 1, 1, row.last_seen_scan
    current = next((item for item in cycles.values() if item.sha256 == revises), None)
    if current is None:
        raise Conflict("the selected assessment is no longer current or has no cycle", "invalid_revision")
    return current.cycle, (current.revision or 1) + 1, current.scan_id


def record_defensive_outcome(
    core: Core,
    actor: Actor,
    finding_id: str,
    outcome: str,
    *,
    detection_latency_s: float | None = None,
    detection_rule: str = "",
    tuning_notes: str = "",
    attack_techniques: list[str] | None = None,
    new_cycle: bool = False,
    revises: str | None = None,
) -> DefensiveOutcome:
    """Record a Blue Team defensive outcome against a finding (zero-migration, EvidenceRow + FileStore)."""
    if outcome not in _OUTCOME_RANK:
        raise Invalid(f"outcome must be one of {', '.join(DEFENSIVE_OUTCOMES)}", "invalid_outcome")
    if detection_latency_s is not None and (
        isinstance(detection_latency_s, bool) or not math.isfinite(detection_latency_s) or detection_latency_s < 0
    ):
        raise Invalid("detection_latency_s must be a non-negative number", "invalid_latency")
    techniques = _clean_techniques(attack_techniques)
    rule_clean = detection_rule.strip()[:300]
    notes_clean = tuning_notes.strip()[:2000]
    with core.db.session() as s:
        row, _ = _visible(s, actor, finding_id, "findings.defensive", lock=True)
        cycle, revision, scan_id = _cycle_metadata(s, row, new_cycle, revises)
        now = core.clock()
        payload: dict[str, Any] = {
            "outcome": outcome,
            "recorded_by": actor.username,
            "recorded_at": now,
            "scan_id": scan_id,
            "detection_latency_s": float(detection_latency_s) if detection_latency_s is not None else None,
            "detection_rule": rule_clean,
            "tuning_notes": notes_clean,
            "attack_techniques": techniques,
            "cycle": cycle,
            "revision": revision,
            "revises": revises,
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        sha = core.files.put(raw)
        rel = str(core.files.path(sha).relative_to(core.files.root))
        s.add(EvidenceRow(
            finding_id=row.id,
            scan_id=scan_id,
            kind="defensive_outcome",
            sha256=sha,
            size=len(raw),
            path=rel,
            summary=payload,
            created_at=now,
        ))
        audit.record(
            core, s, actor, "finding.defensive_outcome", row.lab_id,
            finding=row.id, title=row.title, outcome=outcome, sha256=sha,
            cycle=cycle, revision=revision, revises=revises,
            **({"detection_latency_s": payload["detection_latency_s"]} if detection_latency_s is not None else {}),
            **({"attack_techniques": techniques} if techniques else {}),
        )
        return DefensiveOutcome(sha256=sha, **payload)


def raw_evidence(core: Core, actor: Actor, finding_id: str, sha256: str) -> bytes:
    """The stored bytes, after checking them against their hash."""
    with core.db.session() as s:
        row, _ = _visible(s, actor, finding_id, "evidence.raw")
        if s.scalar(select(EvidenceRow.id).where(EvidenceRow.finding_id == row.id, EvidenceRow.sha256 == sha256).limit(1)) is None:
            raise NotFound("no such evidence")
    try:
        return core.files.read(sha256)
    except FileNotFoundError:
        raise NotFound("the evidence file is gone", "evidence_missing") from None
    except Tampered:
        raise Conflict("the evidence file was changed after it was stored", "evidence_changed") from None


def decide(core: Core, actor: Actor, finding_id: str, status: str, reason: str, until: float | None = None) -> FindingRow:
    """False positive, or an accepted risk with an end date. Both need a reason."""
    if status not in DECISIONS:
        raise Invalid(f"a person sets only {' or '.join(DECISIONS)}", "invalid_status")
    now = core.clock()
    if until is not None and (not math.isfinite(until) or until <= now):
        raise Invalid("the end date is in the past", "invalid_date")
    with core.db.session() as s:
        row, _ = _visible(s, actor, finding_id, "findings.set_status", lock=True)
        _move(core, s, actor, row, DECISIONS[status], reason, until, at=now)
        return row


def sign_off(core: Core, actor: Actor, finding_id: str, reason: str = "") -> FindingRow:
    """Fixed: only after a scan looked again and did not see it."""
    with core.db.session() as s:
        row, _ = _visible(s, actor, finding_id, "findings.sign_off", lock=True)
        if row.status == FindingStatus.VALIDATED.value:
            raise Conflict("the last scan still saw it: retest after the fix", "still_seen")
        _move(core, s, actor, row, Event.SIGN_OFF, reason)
        return row


def _move(core: Core, s: Session, actor: Actor, row: FindingRow, event: Event, reason: str, until: float | None = None,
          *, at: float | None = None) -> None:
    before = row.status
    try:
        move(s, row, event, actor=actor.username, reason=reason.strip()[:1000], until=until,
             at=core.clock() if at is None else at)
    except InvalidTransition as e:
        raise Conflict(str(e), "invalid_transition") from None
    audit.record(core, s, actor, f"finding.{event.value}", row.lab_id, finding=row.id, title=row.title, before=before, after=row.status,
                 reason=reason, **({"until": until} if until else {}))


def set_remediation(core: Core, actor: Actor, finding_id: str, note: str) -> FindingRow:
    with core.db.session() as s:
        row, _ = _visible(s, actor, finding_id, "findings.remediation", lock=True)
        before, row.remediation_note, row.updated_at = row.remediation_note, note.strip()[:4000], core.clock()
        audit.record(core, s, actor, "finding.remediation", row.lab_id, finding=row.id, before=before, after=row.remediation_note)
        return row


def retest(core: Core, actor: Actor, finding_id: str) -> ScanRow:
    """A full scan of the host (G17). The results go to the finding's owner, also when a supervisor asks."""
    with core.db.session() as s:
        row, _ = _visible(s, actor, finding_id, "findings.retest")
        asset = s.get(AssetRow, row.asset_id) if row.asset_id else None
        if asset is None:
            raise Invalid("this finding has no associated asset to retest", "missing_asset")
        address, lab_id, owner_id = asset.address, row.lab_id, row.owner_id
    return scans.request(core, actor, ScanRequest(lab_id, [address]), owner_id=owner_id)


def expire_accepted(core: Core) -> int:
    """Accepted risks whose time is over are open again. Called by beat."""
    system = Actor("", "system", "", kind="system")
    with core.db.session() as s:
        now = core.clock()
        due = s.scalars(select(FindingRow).where(FindingRow.status == FindingStatus.RISK_ACCEPTED.value,
                                                 FindingRow.accepted_until <= now).with_for_update()).all()
        for row in due:
            move(s, row, Event.ACCEPTANCE_EXPIRED, actor="system", reason="the accepted period is over", at=now)
            audit.record(core, s, system, "finding.acceptance_expired", row.lab_id, finding=row.id)
        return len(due)


def summary(s: Session, lab_id: str, owner_id: str | None = None) -> dict[str, int]:
    """Open findings per band."""
    query = select(FindingRow.band, func.count()).where(FindingRow.lab_id == lab_id, FindingRow.status.in_(OPEN)).group_by(FindingRow.band)
    counts = dict(s.execute(query if owner_id is None else query.where(FindingRow.owner_id == owner_id)).all())
    return {band.value: counts.get(band.value, 0) for band in Band}


def observed_cvss():
    """Group-level severity from the observations of one run."""
    raw = ObservationRow.raw
    return func.coalesce(
        func.max(raw["cvss"].as_float()),
        func.max(case(SEVERITY_CVSS, value=func.lower(raw["severity"].as_string()), else_=0.0)),
    )


def _load_session_vault(core: Core, session_id: str) -> Vault:
    if not session_id:
        return Vault()
    try:
        from .vault_store import VaultStore
        return VaultStore.from_core(core).load(session_id)
    except Exception:
        logging.getLogger(__name__).warning("failed loading session vault %s; redaction falls back to patterns only", session_id, exc_info=True)
        return Vault()


def _check_agent_task_target(s: Session, session_id: str, ips: list[str], hosts: dict, resolver: policy.Resolver) -> None:
    if not session_id:
        return
    from ..db.tables import AgentSession
    from ..domain.agent_plan import from_dict_plan
    session = s.get(AgentSession, session_id)
    if session is None:
        return
    plan = from_dict_plan(session.plan)
    task = plan.current if plan else None
    if task is None or not task.targets:
        return
    allowed_map = policy.resolve(list(task.targets), hosts, resolver)
    allowed_entries = list(dict.fromkeys(ip for found in allowed_map.values() for ip in found))
    if not allowed_entries or not Scope(allowed_entries).check(ips).allowed:
        raise Forbidden("target is outside the current task", "not_in_task")


def _authorize_agent_finding_lab(s: Session, actor: Actor, lab_id: str, session_id: str) -> Access:
    from . import agent_sessions, permissions

    try:
        access = authorize(s, actor, "agent.chat", lab_id)
    except NotFound:
        if session_id:
            agent_sessions.require_writable_session(s, actor, session_id)
        raise
    if access.permissions and not access.permissions.ai:
        raise Forbidden("your permissions in this lab do not include the agent", "not_permitted")
    if "tools.findings_write" not in permissions.permitted_capabilities(s, actor, lab_id):
        raise Forbidden("your permissions do not include tools.findings_write", "forbidden")
    return access


def record_agent_finding(
    core: Core,
    actor: Actor,
    lab_id: str,
    session_id: str,
    *,
    title: str,
    target: str,
    severity: str = "medium",
    port: int | None = None,
    url: str = "",
    cwe: str = "",
    description: str = "",
    remediation: str = "",
    evidence: str = "",
    resolver: policy.Resolver = policy.dns,
) -> dict[str, Any]:
    """Persist a manually verified agent finding (`source='agent'`) strictly within resolved lab scope."""
    from ..domain.fingerprint import fingerprint_of
    from . import agent_sessions
    clean_title = title.strip()[:240]
    clean_target = target.strip()
    if not clean_title or not clean_target:
        raise Invalid("title and target are required")
    sev = str(severity or "medium").strip().lower()
    if sev not in SEVERITY_CVSS:
        raise Invalid(f"severity must be one of: {', '.join(SEVERITY_CVSS)}")
    now = core.clock()
    with core.db.session() as s:
        access = _authorize_agent_finding_lab(s, actor, lab_id, session_id)
        decision = policy.check(s, actor, lab_id, (), [clean_target], action="agent.chat", resolver=resolver, now=now)
        if not decision.allowed:
            raise decision.error()
        if session_id:
            agent_sessions.require_writable_session(s, actor, session_id)
        ips = list(decision.addresses)
        if not ips:
            raise Forbidden(f"target '{clean_target}' is outside lab scope", "out_of_scope")
        _check_agent_task_target(s, session_id, ips, access.lab.hosts, resolver)
        ev_refs: list[str] = []
        ev_size = 0
        if evidence.strip():
            vault = _load_session_vault(core, session_id)
            scrubbed = Redactor(vault).scrub(evidence.strip()[:16_000]).encode("utf-8")
            ev_size = len(scrubbed)
            ev_refs.append(core.files.put(scrubbed))
        ip = ips[0]
        cvss = float(SEVERITY_CVSS[sev])
        rule_id = f"agent:{sha256_text(clean_title.lower())[:12]}"
        obs = Observation(
            scanner="agent", rule_id=rule_id, title=clean_title, address=ip, port=port,
            url=url.strip()[:500], severity=sev, cvss=cvss, cwe=cwe.strip().upper()[:24],
            description=description.strip()[:2000], remediation=remediation.strip()[:2000],
            confidence=0.85, evidence=ev_refs, seen_at=now,
        )
        fp = fingerprint_of(obs)
        finding = Finding(
            fingerprint=fp, title=clean_title, address=ip, port=port, url=url.strip()[:500],
            category="agent", cwe=cwe.strip().upper()[:24], cvss=cvss, band=band_of(cvss),
            risk_score=cvss, description=description.strip()[:2000], remediation=remediation.strip()[:2000],
            confidence=0.85, observations=[obs], proof=ev_refs,
        )
        tr = ToolRun(
            id=new_id(), lab_id=lab_id, owner_id=actor.id, session_id=session_id,
            tool="record_agent_finding", args={"target": clean_target, "title": clean_title[:120]},
            klass="session", queue="inline", status="completed", created_at=now, started_at=now, finished_at=now,
        )
        s.add(tr)
        s.flush()
        (rec,) = record_observations(s, Origin(lab_id, actor.id, "agent", tool_run_id=tr.id, session_id=session_id), [finding])
        if ev_refs:
            sha = ev_refs[0]
            s.add(EvidenceRow(
                finding_id=rec.row.id,
                kind="agent",
                sha256=sha,
                size=ev_size,
                path=f"{sha[:2]}/{sha}",
                summary={"source": "agent", "title": clean_title[:160], "target": ip},
                created_at=now,
            ))
        audit.record(core, s, actor, "finding.recorded", lab_id, finding=rec.row.id, address=ip, title=clean_title, band=finding.band.value)
        return {"finding_id": rec.row.id, "fingerprint": fp, "address": ip, "band": finding.band.value, "status": rec.row.status}
