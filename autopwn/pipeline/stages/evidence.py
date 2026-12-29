"""Stage 8: every finding gets the part of the scanner's output that shows it, stored under its SHA-256.

Whole scanner outputs are already stored, as they arrived.
"""
from __future__ import annotations

from ...domain import Finding, Observation
from ..base import Stage, StageOutput


def proof_of(o: Observation) -> str:
    """What was sent and what came back, or the script's output."""
    return "\n\n".join(str(text) for key in ("request", "response", "output") if (text := o.data.get(key))) or o.description


def summary_of(o: Observation) -> dict[str, object]:
    """What a student may see (G19): where and which rule, never the raw response."""
    facts = {"scanner": o.scanner, "rule": o.rule_id, "title": o.title, "address": o.address, "port": o.port, "url": o.url,
             "seen_at": o.seen_at}
    return {k: v for k, v in facts.items() if v not in (None, "")}


class EvidenceStage(Stage):
    """In: Findings. Out: the same, each linked to its evidence."""
    name = "evidence"

    def execute(self, inputs, ctx):
        findings = [f for f in inputs if isinstance(f, Finding)]
        for finding in findings:
            for o in finding.observations:
                if proof := proof_of(o):
                    sha = ctx.keep(proof, kind="proof", source=o.scanner, address=o.address, fingerprint=finding.fingerprint,
                                   summary=summary_of(o))
                    if sha not in o.evidence:
                        o.evidence.append(sha)
        missing = [f.title for f in findings if not f.evidence]
        note = f"{len(ctx.collected)} record(s) stored" + (f", {len(missing)} finding(s) without evidence" if missing else "")
        return StageOutput(findings, note=note)
