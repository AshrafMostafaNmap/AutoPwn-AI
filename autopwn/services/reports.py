"""Markdown reports (G20): an executive one without technical detail, and a technical one.

The file is stored under its SHA-256 like evidence, so a report that was changed later shows.
Everything that came from a target is escaped: it is text in the report, never markup.
"""
from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.files import Tampered
from ..db.paging import Page, page
from ..db.tables import FindingEvent, FindingRow, Lab, ObservationRow, Report, ScanRow, User
from ..domain import Band, FindingStatus
from . import audit, findings
from .access import authorize, rule
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound
from .findings import OPEN, FindingView

KINDS = ("executive", "technical")
MAX_FINDINGS = 1000
MAX_PRIORITIES = 10
MAX_OBSERVATIONS = 20
MODEL_NOTE = ("Severity is the CVSS band. The risk score is CVSS x asset criticality x lab exposure, this project's own model "
              "for ranking inside one lab, not an official CVSS formula.")


def text(value: object) -> str:
    """One line of plain text, safe inside Markdown."""
    flat = " ".join(str(value).split())
    return re.sub(r"([\\`*_{}\[\]<>#|~!])", r"\\\1", flat)


def when(at: float | None) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%d %H:%M UTC") if at else "-"


def table(head: Iterable[str], rows: Iterable[Iterable[object]]) -> str:
    head = list(head)
    lines = [head, ["---"] * len(head), *([text(c) for c in row] for row in rows)]
    return "\n".join("| " + " | ".join(map(str, line)) + " |" for line in lines)


def create(core: Core, actor: Actor, lab_id: str, kind: str) -> Report:
    """Staff report on the whole lab, a student on their own findings (G25)."""
    if kind not in KINDS:
        raise Invalid(f"a report is {' or '.join(KINDS)}")
    with core.db.session() as s:
        access = authorize(s, actor, "reports.create", lab_id)
        if access.permissions and not access.permissions.report_export:
            raise Forbidden("your permissions in this lab do not include reports", "not_permitted")
        owner = access.owner_filter(actor)
        body = _write(core, s, access.lab, kind, owner, actor).encode()
        sha = core.files.put(body)
        row = Report(lab_id=lab_id, owner_id=actor.id, kind=kind, path=str(core.files.path(sha).relative_to(core.files.root)), sha256=sha,
                     created_by=actor.username, created_at=core.clock())
        s.add(row)
        s.flush()
        audit.record(core, s, actor, "report.created", lab_id, report=row.id, kind=kind, sha256=sha)
        return row


def listing(core: Core, actor: Actor, lab_id: str, *, limit: int = 50, after: str | None = None) -> Page[Report]:
    with core.db.session() as s:
        access = authorize(s, actor, "reports.read", lab_id)
        query = select(Report).where(Report.lab_id == lab_id)
        if owner := access.owner_filter(actor):
            query = query.where(Report.owner_id == owner)
        return page(s, query, (Report.created_at, Report.id), limit=limit, after=after)


def read(core: Core, actor: Actor, report_id: str) -> tuple[Report, str]:
    with core.db.session() as s:
        row = s.get(Report, report_id)
        if row is None:
            raise NotFound("no such report")
        try:
            access = authorize(s, actor, "reports.read", row.lab_id)
        except NotFound:
            raise NotFound("no such report") from None
        if access.is_student and row.owner_id != actor.id:
            raise NotFound("no such report")
        assert rule(access.role, "reports.read") != "none"
    try:
        return row, core.files.read(row.sha256).decode()
    except (Tampered, FileNotFoundError):
        raise Conflict("the report file was changed or removed after it was made", "report_changed") from None


def _write(core: Core, s: Session, lab: Lab, kind: str, owner: str | None, actor: Actor) -> str:
    scope = [FindingRow.lab_id == lab.id]
    if owner:
        scope.append(FindingRow.owner_id == owner)
    counts = s.execute(select(FindingRow.band, FindingRow.status, func.count())
                       .where(*scope).group_by(FindingRow.band, FindingRow.status)).all()
    query = select(FindingRow).where(*scope).order_by(FindingRow.risk_score.desc(), FindingRow.cvss.desc(), FindingRow.id)
    parts = [f"# {'Executive summary' if kind == 'executive' else 'Technical report'}: {text(lab.name)}",
             _facts(core, s, lab, owner, actor), _totals(counts)]
    if kind == "executive":
        rows = s.scalars(query.where(FindingRow.status.in_(OPEN), FindingRow.band.in_((Band.CRITICAL.value, Band.HIGH.value)))
                         .limit(MAX_PRIORITIES)).all()
        parts += _executive(findings.views(s, list(rows)))
    else:
        views = findings.views(s, list(s.scalars(query.limit(MAX_FINDINGS))))
        parts += _technical(s, views, sum(count for _, _, count in counts))
    return "\n\n".join([*parts, "## About the scores", MODEL_NOTE]) + "\n"


def _facts(core: Core, s: Session, lab: Lab, owner: str | None, actor: Actor) -> str:
    scans = select(func.count(), func.max(ScanRow.finished_at)).where(ScanRow.lab_id == lab.id, ScanRow.finished_at.is_not(None))
    count, last = s.execute(scans.where(ScanRow.requested_by == owner) if owner else scans).one()
    allowed = lab.authorization or {}
    facts = [("Prepared by", text(actor.display_name or actor.username)), ("Date", when(core.clock())),
             ("Scope", text(", ".join(lab.scope.get("in_scope", [])))), ("Excluded", text(", ".join(lab.scope.get("out_of_scope", [])) or "nothing")),
             ("Authorized by", f"{text(allowed.get('authorized_by', '-'))} ({text(allowed.get('ref', '-'))})"),
             ("Scans", f"{count}, the last one ended {when(last)}")]
    if owner:
        facts.append(("Covers", "the findings of " + text(s.get(User, owner).username) + " only"))
    return "\n".join(f"- **{name}:** {value}" for name, value in facts)


def _totals(counts: Iterable[tuple[str, str, int]]) -> str:
    open_: Counter[str] = Counter()
    proven: Counter[str] = Counter()
    other: Counter[str] = Counter()
    for band, status, n in counts:
        if status in OPEN:
            open_[band] += n
            if status == FindingStatus.VALIDATED.value:
                proven[band] += n
        else:
            other[status] += n
    rows = [(b.value.capitalize(), open_[b.value], proven[b.value]) for b in Band]
    closed = ", ".join(f"{n} {status.replace('_', ' ')}" for status, n in sorted(other.items())) or "none"
    return "\n\n".join(["## Findings by severity", table(("Severity", "Open", "Of these, proven by a safe check"), rows),
                        f"Closed or set aside: {closed}."])


def _executive(worst: list[FindingView]) -> list[str]:
    """What is wrong, where, and what to do. No requests, responses or tool output (S10)."""
    if not worst:
        return ["## Priorities", "There are no open critical or high findings."]
    rows = [(n, v.row.title, v.hostname or v.address, v.row.band, f"{v.row.risk_score:.1f}", v.row.status.replace("_", " "))
            for n, v in enumerate(worst, 1)]
    count = len(worst)
    return ["## Priorities", f"Showing the {'highest-risk open finding' if count == 1 else f'{count} highest-risk open findings'}.",
            table(("", "Finding", "Where", "Severity", "Risk", "State"), rows)]


def _technical(s: Session, views: list[FindingView], total: int) -> list[str]:
    parts = ["## Findings"]
    if not views:
        return [*parts, "None."]
    if len(views) < total:
        parts.append(f"Showing details for {len(views):,} of {total:,} findings, ranked by risk. The totals above cover all findings.")
    parts.append(table(("", "Finding", "Address", "Port", "CVSS", "Risk", "State"),
                       ((n, v.row.title, v.address, v.port or "-", v.row.cvss, v.row.risk_score, v.row.status.replace("_", " "))
                        for n, v in enumerate(views, 1))))
    finding_ids = [v.row.id for v in views]
    sources, obs_by_finding = _technical_observations(s, finding_ids)
    hist_by_finding: dict[str, list[FindingEvent]] = {}
    for ev in s.scalars(
        select(FindingEvent)
        .where(FindingEvent.finding_id.in_(finding_ids), FindingEvent.from_status != FindingEvent.to_status)
        .order_by(FindingEvent.id)
    ):
        hist_by_finding.setdefault(ev.finding_id, []).append(ev)
    for n, v in enumerate(views, 1):
        fid = v.row.id
        parts += _finding(n, v, obs_by_finding.get(fid, []), sources.get(fid, []), hist_by_finding.get(fid, []))
    return parts


def _technical_observations(s: Session, finding_ids: list[str]) -> tuple[dict[str, list[str]], dict[str, list[ObservationRow]]]:
    scoped = ObservationRow.finding_id.in_(finding_ids)
    sources: dict[str, list[str]] = {}
    for finding_id, scanner, rule_id in s.execute(
        select(ObservationRow.finding_id, ObservationRow.scanner, ObservationRow.rule_id)
        .where(scoped).distinct().order_by(ObservationRow.scanner, ObservationRow.rule_id)
    ):
        sources.setdefault(finding_id, []).append(f"{scanner}:{rule_id}")
    ranked = select(ObservationRow.id, func.row_number().over(
        partition_by=ObservationRow.finding_id,
        order_by=(ObservationRow.seen_at.desc(), ObservationRow.id.desc()),
    ).label("position")).where(scoped).subquery()
    recent: dict[str, list[ObservationRow]] = {}
    for obs in s.scalars(select(ObservationRow).join(ranked, ObservationRow.id == ranked.c.id)
                         .where(ranked.c.position <= MAX_OBSERVATIONS).order_by(ranked.c.position)):
        recent.setdefault(obs.finding_id, []).append(obs)
    return sources, recent


def _finding(n: int, v: FindingView, seen: list[ObservationRow], sources: list[str], history: list[FindingEvent]) -> list[str]:
    row = v.row
    latest: dict[str, ObservationRow] = {}
    for o in seen:
        latest.setdefault(f"{o.scanner}:{o.rule_id}", o)
    said = [o.raw for o in latest.values()]
    facts = [("Severity", f"{row.band} (CVSS {row.cvss}), risk {row.risk_score}"), ("State", row.status.replace("_", " ")),
             ("CVE", text(", ".join(row.cve) or "-")), ("Weakness", text(row.cwe or "-")),
             ("Reported by", text(", ".join(sources) or "-")), ("First and last seen", f"{when(row.created_at)}, {when(seen[0].seen_at if seen else None)}")]
    out = [f"### {n}. {text(row.title)}", f"`{v.address}{f':{v.port}' if v.port else ''}`" + (f" ({text(v.hostname)})" if v.hostname else ""),
           "\n".join(f"- **{name}:** {value}" for name, value in facts)]
    if description := next((r["description"] for r in said if r.get("description")), ""):
        out.append(text(description)[:2000])
    fix = row.remediation_note or next((r["remediation"] for r in said if r.get("remediation")), "")
    out.append("**Fix:** " + (text(fix)[:2000] if fix else "none recorded yet."))
    if history:
        out.append(table(("When", "Change", "By", "Why"),
                         ((when(e.at), f"{e.from_status} to {e.to_status}".replace("_", " "), e.actor, e.reason) for e in history)))
    return out
