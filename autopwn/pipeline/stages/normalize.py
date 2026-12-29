"""Stage 5: reports from every scanner become findings, one per issue.

Reports with the same fingerprint (address, port, protocol and issue) are the same finding and
all stay attached to it as its observations.
"""
from __future__ import annotations

from collections.abc import Callable

from ...domain import Finding, Observation
from ...domain.fingerprint import cves_of, fingerprint_of, port_of, rule_key
from ...domain.risk import SEVERITY_CVSS, band_of
from ..base import Stage, StageOutput

# Whose title reads best when reports merge.
TITLE_RANK = {"openvas": 0, "nuclei": 1, "nse": 2, "tlsx": 3, "cve-matcher": 4}
INFORMATIONAL = frozenset({"", "info", "log", "unknown"})


def worth_keeping(o: Observation) -> bool:
    return bool(o.severity.lower() not in INFORMATIONAL or cves_of(o) or o.cvss)


def _score(group: list[Observation], lead: Observation) -> float:
    given = [o.cvss for o in group if o.cvss is not None]
    return max(given) if given else SEVERITY_CVSS.get(lead.severity.lower(), 0.0)


def merge(fingerprint: str, group: list[Observation]) -> Finding:
    lead = min(group, key=lambda o: (TITLE_RANK.get(o.scanner, 9), -o.confidence))
    ordered = [lead, *(o for o in group if o is not lead)]
    cvss = _score(group, lead)

    def first(read: Callable[[Observation], str]) -> str:
        return next((value for o in ordered if (value := read(o))), "")
    return Finding(
        fingerprint, lead.title, lead.address, port_of(lead), lead.protocol, url=first(lambda o: o.url),
        param=first(lambda o: o.param), category=rule_key(lead), cve=sorted({c for o in group for c in cves_of(o)}),
        cwe=first(lambda o: o.cwe), cpe=first(lambda o: o.cpe), cvss=cvss,
        cvss_vector=first(lambda o: o.cvss_vector if o.cvss == cvss else ""), band=band_of(cvss), risk_score=cvss,
        description=first(lambda o: o.description), remediation=first(lambda o: o.remediation),
        confidence=max(o.confidence for o in group), observations=group)


def normalize(observations: list[Observation]) -> list[Finding]:
    groups: dict[str, list[Observation]] = {}
    for o in filter(worth_keeping, observations):
        groups.setdefault(fingerprint_of(o), []).append(o)
    return [merge(fingerprint, group) for fingerprint, group in groups.items()]


class NormalizeStage(Stage):
    """In: Observations. Out: Findings, all detected."""
    name = "normalize"

    def execute(self, inputs, ctx):
        reports = [o for o in inputs if isinstance(o, Observation)]
        findings = normalize(reports)
        kept = sum(len(f.observations) for f in findings)
        return StageOutput(findings, note=f"{len(reports)} report(s), {len(reports) - kept} informational, {len(findings)} finding(s)")
