"""Stage 1: every requested target is checked against the lab's scope before anything touches the network."""
from __future__ import annotations

from ..base import Stage, StageOutput


class ScopeStage(Stage):
    """In: addresses and ranges. Out: the same, without what is out of scope; ranges are split
    around excluded hosts."""
    name = "scope"

    def execute(self, inputs, ctx):
        if problems := ctx.scope.problems():
            return StageOutput(error="the lab's scope is not valid: " + "; ".join(problems))
        approved, refused = [], []
        for target in dict.fromkeys(inputs):
            pieces = ctx.scope.around_exclusions(target)
            decision = ctx.scope.check(pieces or [target])
            if decision.allowed:
                approved += pieces
            else:
                refused.append(decision.reason)
                ctx.emit("scope.refused", target=target, reason=decision.reason)
        if not approved:
            return StageOutput(error="; ".join(refused) or "the scan has no targets")
        return StageOutput(list(dict.fromkeys(approved)), note="; ".join(refused))
