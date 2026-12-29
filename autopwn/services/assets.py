"""The hosts of a lab and what runs on them."""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import func, select

from ..db.findings import rescore
from ..db.paging import Page, page
from ..db.tables import AssetRow, FindingRow, ObservationRow, ServiceRow
from ..domain import Criticality
from ..domain.scope import Scope
from . import audit
from .access import authorize
from .core import Actor, Core
from .errors import Invalid, NotFound
from .findings import OPEN


@dataclass(frozen=True)
class AssetView:
    row: AssetRow
    services: list[ServiceRow]
    findings: int                       # open ones the user may see


def listing(core: Core, actor: Actor, lab_id: str, *, limit: int = 50, after: str | None = None) -> Page[AssetView]:
    """A student sees the hosts in their slice (G36)."""
    with core.db.session() as s:
        access = authorize(s, actor, "results.read", lab_id)
        query = select(AssetRow).where(AssetRow.lab_id == lab_id)
        if access.is_student:
            inside = Scope(access.slice or [])
            known = s.scalars(select(AssetRow.address).where(AssetRow.lab_id == lab_id)).all()
            query = query.where(AssetRow.address.in_([a for a in known if inside.check([a]).allowed]))
        found = page(s, query, (AssetRow.address, AssetRow.id), limit=limit, after=after, descending=False)
        ids = {a.id for a in found.items}
        services: dict[str, list[ServiceRow]] = {}
        for row in s.scalars(select(ServiceRow).where(ServiceRow.asset_id.in_(ids)).order_by(ServiceRow.port)):
            services.setdefault(row.asset_id, []).append(row)
        counted = select(FindingRow.asset_id, func.count()).where(FindingRow.asset_id.in_(ids), FindingRow.status.in_(OPEN))
        if access.is_student:
            counted = counted.where(FindingRow.owner_id == actor.id)
        counts = dict(s.execute(counted.group_by(FindingRow.asset_id)).all())
        return found.map(lambda a: AssetView(a, services.get(a.id, []), counts.get(a.id, 0)))


def set_criticality(core: Core, actor: Actor, asset_id: str, criticality: str | None) -> AssetRow:
    """Ranks the asset's findings again. None: not set, which never lowers a score."""
    if criticality is not None and criticality not in list(Criticality):
        raise Invalid(f"criticality is one of {', '.join(Criticality)}")
    with core.db.session() as s:
        asset = s.get(AssetRow, asset_id)
        if asset is None:
            raise NotFound("no such asset")
        try:
            access = authorize(s, actor, "assets.criticality", asset.lab_id)
        except NotFound:
            raise NotFound("no such asset") from None
        before, asset.criticality = asset.criticality, criticality
        rescore(s, access.lab, asset)
        audit.record(core, s, actor, "asset.criticality", asset.lab_id, address=asset.address, before=before, after=criticality)
        return asset


STALE_AFTER = 24 * 3600                  # an asset not seen for a day is worth looking at again (planning.json)
VULN_SCANNERS = ("nuclei", "openvas", "nse", "cve-matcher")


def coverage(core: Core, actor: Actor, lab_id: str) -> list[dict]:
    """Per host: what has been looked at and what is still missing (G73/G78 recon loop, planning.json).

    Gaps: ports_unknown, versions_unknown, not_vuln_scanned, stale. A student sees their own slice
    and their own findings. `get_coverage` for the agent is this, read from the tables, no model.
    """
    with core.db.session() as s:
        access = authorize(s, actor, "results.read", lab_id)
        assets = list(s.scalars(select(AssetRow).where(AssetRow.lab_id == lab_id).order_by(AssetRow.address)))
        if access.is_student:
            inside = Scope(access.slice or [])
            assets = [a for a in assets if inside.check([a.address]).allowed]
        owner = access.owner_filter(actor)
        services: dict[str, list[ServiceRow]] = {}
        for row in s.scalars(select(ServiceRow).where(ServiceRow.asset_id.in_([a.id for a in assets]))):
            services.setdefault(row.asset_id, []).append(row)
        scanned = _vuln_scanned_assets(s, lab_id, owner)
        return [_gaps(a, services.get(a.id, []), a.id in scanned, core.clock()) for a in assets]


def _vuln_scanned_assets(s, lab_id: str, owner: str | None) -> set[str]:
    q = (select(FindingRow.asset_id).join(ObservationRow, ObservationRow.finding_id == FindingRow.id)
         .where(FindingRow.lab_id == lab_id, ObservationRow.scanner.in_(VULN_SCANNERS)).distinct())
    if owner:
        q = q.where(FindingRow.owner_id == owner)
    return set(s.scalars(q))


def _gaps(asset: AssetRow, services: list[ServiceRow], vuln_scanned: bool, now: float) -> dict:
    flags = {
        "ports_unknown": not services,
        "versions_unknown": bool(services) and any(not (sv.product or sv.version) for sv in services),
        "not_vuln_scanned": bool(services) and not vuln_scanned,
        "stale": (asset.last_seen_at or 0) < now - STALE_AFTER,
    }
    return {"address": asset.address, "hostname": asset.hostname, "services": len(services), **flags,
            "gaps": [name for name, bad in flags.items() if bad]}
