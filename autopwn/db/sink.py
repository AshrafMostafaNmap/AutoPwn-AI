"""Where the pipeline's stages are stored (it implements pipeline.StageSink without importing it).

Each stage's run, output, findings and evidence are written in one transaction, so a worker that
dies leaves either all of a stage or none of it.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..domain import Evidence, Finding, RunStatus, Scan, StageRun, to_dict
from . import audit
from .database import Database
from .findings import (
    Coverage,
    Origin,
    Recorded,
    completed_scanners,
    mark_not_observed,
    record_observations,
    record_verdict,
    upsert_asset,
    upsert_service,
)
from .tables import EvidenceRow, FindingEvent, FindingRow, Lab, ScanRow, StageOutput, StageRunRow
from .values import storable


def load_scan(s: Session, scan_id: str) -> Scan | None:
    """The stored scan with the stages it already ran."""
    row = s.get(ScanRow, scan_id)
    if row is None:
        return None
    targets = list(dict.fromkeys(a for addresses in row.targets_resolved.values() for a in addresses))
    stages = [StageRun(r.stage, RunStatus(r.status), r.started_at, r.finished_at, r.counts.get("items", 0),
                       r.counts.get("adapters", {}), r.error, r.counts.get("note", ""))
              for r in s.scalars(select(StageRunRow).where(StageRunRow.scan_id == scan_id))]
    return Scan(row.id, row.lab_id, targets, list(row.techniques), row.rate_profile, RunStatus(row.status), stages)


class DbSink:
    def __init__(self, db: Database, origin: Origin):
        self.db, self.origin = db, origin
        self.recorded: list[Recorded] = []          # what stage 5 did, for the alerts

    def started(self, scan: Scan, run: StageRun) -> None:
        with self.db.session() as s:
            self._save_run(s, scan, run)

    def load(self, scan: Scan, stage: str) -> list[Any] | None:
        with self.db.session() as s:
            row = s.get(StageOutput, (scan.id, stage))
            return None if row is None else row.items

    def finished(self, scan: Scan, run: StageRun, items: list[Any] | None, evidence: list[Evidence]) -> None:
        with self.db.session() as s:
            self._save_run(s, scan, run)
            if items is not None:
                s.merge(StageOutput(scan_id=scan.id, stage=run.stage, items=storable(to_dict(items))))
                self._save_items(s, run.stage, items)
            if evidence:
                self._save_evidence(s, run.stage, evidence)
            if run.stage == "evidence" and items:
                self._link_evidence(s, items)

    def close(self, scan: Scan) -> None:
        """After the last stage: findings this scan should have seen again and did not."""
        with self.db.session() as s:
            outputs = {o.stage: o.items for o in s.scalars(select(StageOutput).where(
                StageOutput.scan_id == scan.id, StageOutput.stage.in_(("discovery", "enumeration"))))}
            runs = {r.stage: r for r in scan.stages}
            listened = runs.get("enumeration")
            if listened is None or listened.status is not RunStatus.COMPLETED or "discovery" not in outputs:
                return                      # the ports were not all looked at, so nothing can be concluded
            scanned = runs.get("vulnscan")
            mark_not_observed(s, self.origin, Coverage(
                live={a["address"] for a in outputs["discovery"]},
                open={(x["address"], x["port"], x["protocol"]) for x in outputs.get("enumeration", [])},
                scanners=completed_scanners(scanned.adapters) if scanned else set()))

    def _save_run(self, s: Session, scan: Scan, run: StageRun) -> None:
        counts = storable({"items": run.items, "note": run.note, "adapters": run.adapters})
        s.merge(StageRunRow(scan_id=scan.id, stage=run.stage, status=run.status.value, started_at=run.started_at,
                            finished_at=run.finished_at, error=storable(run.error), counts=counts))

    def _save_items(self, s: Session, stage: str, items: list[Any]) -> None:
        if stage == "discovery":
            hosts = s.scalars(select(Lab.hosts).where(Lab.id == self.origin.lab_id)).one()
            names = {address: name for name, address in hosts.items()}
            for asset in items:
                upsert_asset(s, self.origin, asset.address, names.get(asset.address) or next(iter(asset.hostnames), ""))
        elif stage == "enumeration":
            for service in items:
                upsert_service(s, self.origin, service)
        elif stage == "normalize":
            self.recorded = record_observations(s, self.origin, items)
        elif stage == "validate":
            rows = self._rows(s, items)
            s.execute(delete(FindingEvent).where(FindingEvent.scan_id == self.origin.scan_id,       # a check waiting for its
                                                 FindingEvent.from_status == FindingEvent.to_status))  # approval reports twice
            for finding in items:
                record_verdict(s, rows[finding.fingerprint], finding, scan_id=self.origin.scan_id)

    def _rows(self, s: Session, findings: list[Finding]) -> dict[str, FindingRow]:
        found = s.scalars(select(FindingRow).where(
            FindingRow.lab_id == self.origin.lab_id, FindingRow.owner_id == self.origin.owner_id,
            FindingRow.fingerprint.in_({f.fingerprint for f in findings})))
        return {row.fingerprint: row for row in found}

    def _save_evidence(self, s: Session, stage: str, evidence: list[Evidence]) -> None:
        prints = {e.fingerprint for e in evidence if e.fingerprint}
        ids = dict(s.execute(select(FindingRow.fingerprint, FindingRow.id).where(
            FindingRow.lab_id == self.origin.lab_id, FindingRow.owner_id == self.origin.owner_id,
            FindingRow.fingerprint.in_(prints))).all()) if prints else {}
        for e in evidence:
            self._add(s, e.sha256, e.size, e.kind, ids.get(e.fingerprint),
                      {"source": e.source, "address": e.address, "command": e.command, **e.summary})
        audit.append(s, "evidence.stored", actor=self.origin.actor, actor_type="system", lab_id=self.origin.lab_id,
                     data={"scan": self.origin.scan_id, "stage": stage, "sha256": sorted({e.sha256 for e in evidence})})

    def _link_evidence(self, s: Session, findings: list[Finding]) -> None:
        """A whole scanner output proves many findings: each gets its own row for it."""
        rows = self._rows(s, findings)
        stored = {r.sha256: r for r in s.scalars(select(EvidenceRow).where(
            EvidenceRow.scan_id == self.origin.scan_id, EvidenceRow.finding_id.is_(None)))}
        for finding in findings:
            for sha in finding.evidence:
                if original := stored.get(sha):
                    self._add(s, sha, original.size, original.kind, rows[finding.fingerprint].id, original.summary)

    def _add(self, s: Session, sha: str, size: int, kind: str, finding_id: str | None, summary: dict[str, Any]) -> None:
        same = select(EvidenceRow.id).where(EvidenceRow.scan_id == self.origin.scan_id, EvidenceRow.sha256 == sha,
                                            EvidenceRow.finding_id.is_not_distinct_from(finding_id))
        if s.scalar(same.limit(1)) is None:
            s.add(EvidenceRow(finding_id=finding_id, scan_id=self.origin.scan_id, kind=kind, sha256=sha, size=size,
                              path=f"{sha[:2]}/{sha}", summary=storable({k: v for k, v in summary.items() if v != ""})))
            s.flush()
