"""Score recorded results against supplied ground truth (T9.15, G85)."""
from __future__ import annotations

from dataclasses import asdict, dataclass

from sqlalchemy import func, select

from ..db.tables import AssetRow, FindingEvent, FindingRow, LlmUsage, ObservationRow, ScanRow
from ..domain.scope import network
from .access import authorize
from .core import Actor, Core
from .errors import Conflict, NotFound


@dataclass(frozen=True)
class Metrics:
    expected: int                       # issues in the ground truth
    found: int                          # of them, present as a finding
    confirmed: int                      # of them, confirmed by a safe check
    reported: int                       # findings in the evaluated scope
    recall: float                       # confirmed / expected
    precision: float | None             # confirmed / reported (None when nothing was reported)
    tokens: int | None
    tokens_per_confirmed: float | None
    refusals: int | None
    requests: int | None
    refusal_rate: float | None
    scope: str = "supplied"
    scan_id: str | None = None

    def as_dict(self) -> dict:
        return asdict(self)


def score(expected: set[str], present: set[str], confirmed: set[str], *, reported: int, tokens: int | None,
          refusals: int | None, requests: int | None, scope: str = "supplied", scan_id: str | None = None) -> Metrics:
    """`expected`/`present`/`confirmed` are sets of issue keys (address:category). Division is guarded."""
    n_present = len(expected & present)
    n_confirmed = len(expected & confirmed)
    return Metrics(
        expected=len(expected), found=n_present, confirmed=n_confirmed, reported=reported,
        recall=round(n_confirmed / len(expected), 3) if expected else 0.0,
        precision=round(n_confirmed / reported, 3) if reported else None,
        tokens=tokens, tokens_per_confirmed=round(tokens / n_confirmed, 1) if n_confirmed and tokens is not None else None,
        refusals=refusals, requests=requests,
        refusal_rate=round(refusals / requests, 3) if requests and refusals is not None else None,
        scope=scope, scan_id=scan_id)


def collect(core: Core, actor: Actor, lab_id: str, ground_truth: dict, *, scan_id: str | None = None) -> Metrics:
    """Measure a finished scan or the lab's current accumulated inventory."""
    with core.db.session() as s:
        authorize(s, actor, "alerts.read", lab_id)
        targets = None
        tokens = None
        confirmed_in_scope = FindingRow.status == "validated"
        query = select(AssetRow.address, FindingRow.category).select_from(FindingRow).outerjoin(AssetRow).where(FindingRow.lab_id == lab_id)
        if scan_id is None:
            tokens = s.scalar(select(func.sum(LlmUsage.tokens_in + LlmUsage.tokens_out)).where(LlmUsage.lab_id == lab_id))
        else:
            scan = s.get(ScanRow, scan_id)
            if scan is None or scan.lab_id != lab_id:
                raise NotFound("no such scan")
            if scan.status not in ("completed", "partial"):
                raise Conflict("evaluation requires a completed or partial scan", "scan_unavailable")
            targets = [net for addresses in scan.targets_resolved.values() for address in addresses
                       if (net := network(address)) is not None] or None
            observed = select(ObservationRow.id).where(ObservationRow.finding_id == FindingRow.id, ObservationRow.scan_id == scan.id)
            query = query.where(observed.exists())
            confirmed_in_scope = select(FindingEvent.id).where(
                FindingEvent.finding_id == FindingRow.id, FindingEvent.scan_id == scan.id,
                FindingEvent.reason.startswith("confirmed:"),
            ).exists()
        rows = s.execute(query.add_columns(confirmed_in_scope)).all()
    hosts = ground_truth["hosts"].items()
    expected = {f"{addr}:{issue}" for addr, host in hosts
                if targets is None or ((host_net := network(addr)) is not None
                                       and any(host_net.version == net.version and host_net.subnet_of(net) for net in targets))
                for issue in host.get("confirmed", [])}
    present = {f"{addr}:{kind}" for addr, kind, _ in rows if addr}
    confirmed = {f"{addr}:{kind}" for addr, kind, proven in rows if addr and proven}
    return score(expected, present, confirmed, reported=len(rows), tokens=tokens, refusals=None, requests=None,
                 scope="scan" if scan_id is not None else "lab_inventory", scan_id=scan_id)
