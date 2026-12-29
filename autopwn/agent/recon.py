"""When the deep-scan loop stops — decided by code, not the model (docs/architecture 4.1, planning.json).

The agent fills a gap, records the result, and asks here whether to go again. It stops on any of:
no gaps left, a full round that found nothing new, or the round limit. `get_coverage`
(services.assets.coverage) gives the gaps; this only counts rounds.
"""
from __future__ import annotations

from dataclasses import dataclass

MAX_ROUNDS = 3


@dataclass(frozen=True)
class Round:
    gaps: int                           # gaps still open after this round
    new: int                            # facts this round added (new hosts, ports, versions, findings)


def should_stop(rounds: list[Round], *, max_rounds: int = MAX_ROUNDS) -> tuple[bool, str]:
    """(stop?, why). Called after each round; why is '' while it should go on."""
    if not rounds:
        return False, ""
    last = rounds[-1]
    if last.gaps == 0:
        return True, "no_gaps"
    if len(rounds) >= 2 and last.new == 0:
        return True, "nothing_new"
    if len(rounds) >= max_rounds:
        return True, "max_rounds"
    return False, ""
