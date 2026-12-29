"""Stage 7: score and rank the findings (domain/risk.py holds the formula)."""
from __future__ import annotations

from collections import Counter

from ...domain import Band, Finding
from ...domain.risk import assess, rank
from ..base import Stage, StageOutput


class RiskStage(Stage):
    """In: Findings. Out: the same with band and risk score, highest first."""
    name = "risk"

    def execute(self, inputs, ctx):
        findings = [f for f in inputs if isinstance(f, Finding)]
        for finding in findings:
            assess(finding, ctx.criticality.get(finding.address), ctx.exposure)
        bands = Counter(f.band for f in findings)
        return StageOutput(rank(findings), note=", ".join(f"{bands[b]} {b.value}" for b in Band if bands[b]))
