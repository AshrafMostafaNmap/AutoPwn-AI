"""MITRE ATT&CK mapping tables and finding bundle loaders for Purple Team workflows."""
from __future__ import annotations

import json
from dataclasses import dataclass
from functools import cache
from importlib.resources import files

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...db.tables import EvidenceRow, FindingRow, ObservationRow
from ...domain import FindingStatus
from ...domain.redaction import Redactor
from .. import findings
from ..findings import DefensiveOutcome, FindingView, ResilienceDelta, latest_defensive, parse_defensive_evidence

MAX_FINDINGS = 1000

ISSUE_ATTACK_MAP: dict[str, tuple[str, str]] = {
    "anonymous-ftp": ("T1078", "initial-access"),
    "redis-unauthenticated": ("T1190", "initial-access"),
    "smb-signing-not-required": ("T1557.001", "credential-access"),
    "git-exposure": ("T1213", "collection"),
    "weak-ssh-algorithms": ("T1040", "credential-access"),
    "vnc-unauthenticated": ("T1190", "initial-access"),
    "mongodb-unauthenticated": ("T1190", "initial-access"),
}

CWE_ATTACK_MAP: dict[str, tuple[str, str]] = {
    "CWE-22": ("T1190", "initial-access"),
    "CWE-78": ("T1059", "execution"),
    "CWE-79": ("T1189", "initial-access"),
    "CWE-89": ("T1190", "initial-access"),
    "CWE-94": ("T1059", "execution"),
    "CWE-200": ("T1082", "discovery"),
    "CWE-209": ("T1082", "discovery"),
    "CWE-284": ("T1068", "privilege-escalation"),
    "CWE-287": ("T1078", "initial-access"),
    "CWE-306": ("T1190", "initial-access"),
    "CWE-319": ("T1040", "credential-access"),
    "CWE-326": ("T1040", "credential-access"),
    "CWE-327": ("T1040", "credential-access"),
    "CWE-352": ("T1539", "credential-access"),
    "CWE-434": ("T1190", "initial-access"),
    "CWE-502": ("T1190", "initial-access"),
    "CWE-521": ("T1110", "credential-access"),
    "CWE-532": ("T1552.001", "credential-access"),
    "CWE-611": ("T1190", "initial-access"),
    "CWE-639": ("T1068", "privilege-escalation"),
    "CWE-798": ("T1078", "initial-access"),
    "CWE-862": ("T1068", "privilege-escalation"),
    "CWE-863": ("T1068", "privilege-escalation"),
    "CWE-918": ("T1190", "initial-access"),
}

CATEGORY_ATTACK_MAP: dict[str, tuple[str, str]] = {
    "sqli": ("T1190", "initial-access"),
    "xss": ("T1189", "initial-access"),
    "ssrf": ("T1190", "initial-access"),
    "rce": ("T1059", "execution"),
    "lfi": ("T1190", "initial-access"),
    "xxe": ("T1190", "initial-access"),
    "idor": ("T1068", "privilege-escalation"),
    "auth": ("T1078", "initial-access"),
    "credential": ("T1110", "credential-access"),
    "bruteforce": ("T1110", "credential-access"),
    "exposure": ("T1082", "discovery"),
    "misconfig": ("T1190", "initial-access"),
    "discovery": ("T1046", "discovery"),
    "recon": ("T1595.002", "reconnaissance"),
    "web": ("T1595.002", "reconnaissance"),
}

TOOL_ATTACK_MAP: dict[str, tuple[str, str]] = {
    "nmap": ("T1046", "discovery"),
    "nse_safe": ("T1046", "discovery"),
    "nuclei": ("T1595.002", "reconnaissance"),
    "httpx": ("T1595.002", "reconnaissance"),
    "katana": ("T1595.002", "reconnaissance"),
    "ffuf": ("T1595.002", "reconnaissance"),
    "tlsx": ("T1595.002", "reconnaissance"),
    "subfinder": ("T1595.002", "reconnaissance"),
    "dnsx": ("T1595.002", "reconnaissance"),
    "gau": ("T1595.002", "reconnaissance"),
    "start_pipeline_scan": ("T1046", "discovery"),
    "http_request": ("T1595.002", "reconnaissance"),
    "http_replay": ("T1595.002", "reconnaissance"),
    "http_replay_mutate": ("T1190", "initial-access"),
    "validate_finding": ("T1190", "initial-access"),
    "browser_session": ("T1595.002", "reconnaissance"),
    "browser_act": ("T1595.002", "reconnaissance"),
    "browser_inspect_dom": ("T1595.002", "reconnaissance"),
    "browser_inspect_network": ("T1595.002", "reconnaissance"),
    "browser_inspect_storage": ("T1539", "credential-access"),
    "browser_inspect_sources": ("T1595.002", "reconnaissance"),
    "browser_eval_capture": ("T1595.002", "reconnaissance"),
    # Legacy aliases preserved for historical tool runs
    "port_scan": ("T1046", "discovery"),
    "host_discover": ("T1018", "discovery"),
    "service_fingerprint": ("T1046", "discovery"),
    "web_probe": ("T1595.002", "reconnaissance"),
    "nuclei_scan": ("T1595.002", "reconnaissance"),
    "validate_sqli": ("T1190", "initial-access"),
    "validate_xss": ("T1189", "initial-access"),
    "validate_auth": ("T1078", "initial-access"),
    "validate_idor": ("T1068", "privilege-escalation"),
}

TECHNIQUE_TACTIC: dict[str, str] = {
    "T1018": "discovery",
    "T1040": "credential-access",
    "T1046": "discovery",
    "T1059": "execution",
    "T1059.004": "execution",
    "T1068": "privilege-escalation",
    "T1078": "initial-access",
    "T1082": "discovery",
    "T1110": "credential-access",
    "T1189": "initial-access",
    "T1190": "initial-access",
    "T1213": "collection",
    "T1539": "credential-access",
    "T1552.001": "credential-access",
    "T1557.001": "credential-access",
    "T1595.002": "reconnaissance",
}

_DEFENSIVE_SCORE: dict[str, int] = {
    "missed": 0,
    "logged": 25,
    "alerted": 50,
    "detected": 65,
    "responded": 85,
    "prevented": 100,
}

_SARIF_LEVEL: dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


@cache
def _correlation_rule_to_issue() -> dict[str, str]:
    raw = json.loads(files("autopwn.domain").joinpath("correlation.json").read_text(encoding="utf-8"))
    mapping: dict[str, str] = {}
    for issue, rules in raw.items():
        if issue.startswith("_") or not isinstance(rules, list):
            continue
        for rule_id in rules:
            mapping[str(rule_id).lower()] = issue
    return mapping


@dataclass(frozen=True)
class _FindingBundle:
    view: FindingView
    observations: list[ObservationRow]
    evidence: list[EvidenceRow]
    defensive: str | None
    delta: ResilienceDelta | None
    techniques: list[tuple[str, str]]


def _tactic_for(tid: str) -> str:
    if tid in TECHNIQUE_TACTIC:
        return TECHNIQUE_TACTIC[tid]
    return TECHNIQUE_TACTIC.get(tid.split(".", 1)[0], "initial-access")


def _techniques_for_finding(
    view: FindingView,
    observations: list[ObservationRow],
    defensive: list[DefensiveOutcome],
) -> list[tuple[str, str]]:
    found_map: dict[str, str] = {}
    row = view.row
    corr = _correlation_rule_to_issue()

    def _add(pair: tuple[str, str] | None) -> None:
        if pair is not None:
            found_map.setdefault(pair[0], pair[1])

    cat = (row.category or "").strip().lower()
    _add(ISSUE_ATTACK_MAP.get(cat))
    _add(CATEGORY_ATTACK_MAP.get(cat))
    _add(CWE_ATTACK_MAP.get((row.cwe or "").strip().upper()))
    for obs in observations:
        issue = corr.get(f"{obs.scanner}:{obs.rule_id}".lower())
        if issue:
            _add(ISSUE_ATTACK_MAP.get(issue))
    for assessment in defensive:
        for tid in assessment.attack_techniques:
            found_map.setdefault(tid, _tactic_for(tid))
    if not found_map:
        default = ("T1595.002", "reconnaissance") if view.port in (80, 443, 8080, 8443) else ("T1046", "discovery")
        found_map[default[0]] = default[1]
    return sorted(found_map.items())


def _techniques_for_tool(tool_name: str) -> list[str]:
    if tool_name in TOOL_ATTACK_MAP:
        return [TOOL_ATTACK_MAP[tool_name][0]]
    return ["T1595.002"] if tool_name.startswith("browser_") else ["T1046"]


def _load_bundles(s: Session, lab_id: str, owner: str | None) -> list[_FindingBundle]:
    query = select(FindingRow).where(FindingRow.lab_id == lab_id)
    if owner is not None:
        query = query.where(FindingRow.owner_id == owner)
    rows = list(s.scalars(
        query.order_by(FindingRow.risk_score.desc(), FindingRow.cvss.desc(), FindingRow.id).limit(MAX_FINDINGS)
    ).all())
    if not rows:
        return []
    views = findings.views(s, rows)
    finding_ids = [r.id for r in rows]

    obs_map: dict[str, list[ObservationRow]] = {}
    for obs in s.scalars(
        select(ObservationRow).where(ObservationRow.finding_id.in_(finding_ids)).order_by(ObservationRow.seen_at.desc())
    ):
        bucket = obs_map.setdefault(obs.finding_id, [])
        if len(bucket) < 20:
            bucket.append(obs)

    ev_map: dict[str, list[EvidenceRow]] = {}
    for ev in s.scalars(
        select(EvidenceRow).where(EvidenceRow.finding_id.in_(finding_ids)).order_by(EvidenceRow.created_at.desc())
    ):
        if ev.finding_id:
            ev_map.setdefault(ev.finding_id, []).append(ev)

    bundles: list[_FindingBundle] = []
    for view in views:
        obs_list = obs_map.get(view.row.id, [])
        ev_list = ev_map.get(view.row.id, [])
        defensive, delta = parse_defensive_evidence(ev_list)
        latest = latest_defensive(defensive)
        techs = _techniques_for_finding(view, obs_list, defensive)
        bundles.append(_FindingBundle(view, obs_list, ev_list, latest.outcome if latest else None, delta, techs))
    return bundles


def _finding_url(bundle: _FindingBundle, redactor: Redactor) -> str:
    for obs in bundle.observations:
        raw_url = obs.raw.get("url") if isinstance(obs.raw, dict) else ""
        if isinstance(raw_url, str) and raw_url.strip():
            return redactor.scrub(raw_url.strip())
    v = bundle.view
    if v.address and v.port in (80, 443, 8080, 8443):
        scheme = "https" if v.port in (443, 8443) else "http"
        return f"{scheme}://{v.address}:{v.port}/"
    if v.address and v.port:
        return f"host://{v.address}:{v.port}"
    return f"host://{v.address}" if v.address else ""


def _primary_evidence_sha(evidence: list[EvidenceRow]) -> str:
    for ev in evidence:
        if ev.kind != "defensive_outcome" and ev.sha256:
            return ev.sha256
    return evidence[0].sha256 if evidence else ""


def _score_color(score: int) -> str:
    if score >= 85:
        return "#16A34A"
    if score >= 50:
        return "#D9A514"
    if score >= 25:
        return "#E06A1B"
    return "#B42318"


def _bundle_score(bundle: _FindingBundle) -> int:
    if bundle.defensive:
        return _DEFENSIVE_SCORE[bundle.defensive]
    return 50 if bundle.view.row.status == FindingStatus.FIXED.value else 0
