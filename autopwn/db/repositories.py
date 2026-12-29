"""Queries shared by more than one service."""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from .paging import Page, page
from .tables import AssetRow, FindingRow


@dataclass(frozen=True)
class FindingFilter:
    lab_id: str
    owner_id: str | None = None         # set for a student: only their own
    status: str | None = None
    band: str | None = None
    address: str | None = None
    scan_id: str | None = None


def findings_page(s: Session, f: FindingFilter, *, limit: int = 50, after: str | None = None) -> Page[FindingRow]:
    """Highest risk first."""
    query = select(FindingRow).where(FindingRow.lab_id == f.lab_id)
    for column, value in ((FindingRow.owner_id, f.owner_id), (FindingRow.status, f.status), (FindingRow.band, f.band),
                          (FindingRow.last_seen_scan, f.scan_id)):
        if value is not None:
            query = query.where(column == value)
    if f.address is not None:
        query = query.join(AssetRow, FindingRow.asset_id == AssetRow.id).where(AssetRow.address == f.address)
    return page(s, query, (FindingRow.risk_score, FindingRow.id), limit=limit, after=after)
