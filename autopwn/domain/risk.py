"""Stage 7: how findings are banded and ranked (docs/architecture/02-data.md section 6).

The band comes from the raw CVSS score. `risk_score` = CVSS x criticality x exposure ranks
findings inside a lab; a factor nobody set counts as 1.0, so it never lowers the score.
This is the project's own prioritization model, not an official CVSS formula.
"""
from __future__ import annotations

from .assets import Criticality, Exposure
from .findings import Band, Finding

# Used when a scanner gives a word instead of a score.
SEVERITY_CVSS = {"critical": 9.5, "high": 7.5, "medium": 5.3, "low": 3.1, "info": 0.0}


def band_of(cvss: float) -> Band:
    if cvss >= 9.0:
        return Band.CRITICAL
    if cvss >= 7.0:
        return Band.HIGH
    if cvss >= 4.0:
        return Band.MEDIUM
    return Band.LOW if cvss > 0 else Band.INFO


def risk_score(cvss: float, criticality: Criticality | None, exposure: Exposure | None) -> float:
    score = cvss * (criticality.weight if criticality else 1.0) * (exposure.weight if exposure else 1.0)
    return round(score, 2)


def assess(finding: Finding, criticality: Criticality | None, exposure: Exposure | None) -> None:
    finding.band = band_of(finding.cvss)
    finding.risk_score = risk_score(finding.cvss, criticality, exposure)


def rank(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.risk_score, -f.cvss, f.fingerprint))
