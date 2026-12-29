"""Stage 6: prove a finding with one safe, read-only check. Detected is not validated (R10).

Safe checks run by themselves. A check marked `intrusive` needs an approval: the stage asks for
it, goes on with the others, and ends as waiting, so the worker is free (R3). The scan continues
from here once the answer is in; findings that already have a verdict are not checked again.
"""
from __future__ import annotations

from ...domain import Finding, Verdict
from ..base import Stage, StageContext, StageOutput
from ..validators import pick

WAITING = "waiting for approval"


def check(finding: Finding, ctx: StageContext) -> None:
    """Give the finding a verdict, or leave it without one while an approval is pending."""
    validator = pick(finding)
    if validator is None:
        finding.verdict, finding.verdict_note = Verdict.INCONCLUSIVE, "no safe automatic check for this issue"
        return
    if validator.intrusive or (ctx.approve_every_check and validator.touches):
        approved = ctx.approve(finding, validator.name)
        if approved is None:
            finding.verdict_note = WAITING
            return
        if not approved:
            finding.verdict, finding.verdict_note = Verdict.INCONCLUSIVE, f"{validator.name} was not run: no approval, or already decided"
            return
    result = validator.check(finding, ctx)
    finding.verdict, finding.verdict_note = result.verdict, f"{validator.name}: {result.note}"
    if result.proof:
        finding.proof.append(ctx.keep(result.proof, kind="validation", source=validator.name, address=finding.address,
                                      fingerprint=finding.fingerprint,
                                      summary={"check": validator.name, "does": validator.does, "verdict": result.verdict.value}))


class ValidateStage(Stage):
    """In: Findings. Out: the same, with a verdict."""
    name, technique = "validate", "validation"

    def execute(self, inputs, ctx):
        findings = [f for f in inputs if isinstance(f, Finding)]
        allowed = set(ctx.in_scope(f.address for f in findings))
        for finding in findings:
            if ctx.cancelled():
                break
            if finding.verdict is None and finding.address in allowed:
                check(finding, ctx)
        counts = {v.value: sum(f.verdict is v for f in findings) for v in Verdict}
        waiting = sum(f.verdict is None and f.verdict_note == WAITING for f in findings)
        note = ", ".join(f"{n} {name.replace('_', ' ')}" for name, n in [*counts.items(), (WAITING, waiting)] if n)
        return StageOutput(findings, note=note, waiting=waiting > 0)
