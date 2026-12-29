"""Safe finding validation handler (Klass.INTRUSIVE, already approved) reusing singleton Governor (T0.12)."""
from __future__ import annotations

from sqlalchemy import select

from ...db.findings import Origin, record_verdict
from ...db.tables import AssetRow, EvidenceRow, FindingRow, ObservationRow, ServiceRow
from ...domain import Finding, Observation, from_dict
from ...domain.redaction import Redactor
from ...domain.vault import Vault
from ...services import proxy as proxy_svc
from ...services.access import access_to
from ...services.core import Core
from .runner import Outcome, _load_vault, _owner, get_governor


def _finding_from_row(s, row: FindingRow) -> Finding:
    asset = s.get(AssetRow, row.asset_id)
    service = s.get(ServiceRow, row.service_id) if row.service_id else None
    observations = [from_dict(Observation, o.raw) for o in
                    s.scalars(select(ObservationRow).where(ObservationRow.finding_id == row.id))]
    return Finding(row.fingerprint, row.title, asset.address if asset else "", service.port if service else None,
                   service.protocol if service else "tcp", category=row.category, cve=list(row.cve), cwe=row.cwe,
                   cvss=row.cvss, observations=observations)


def _validate_finding(core: Core, origin: Origin, args: dict, ips: list[str]) -> Outcome:
    """Run the one safe check for a finding and record its verdict."""
    from ...pipeline.base import StageContext
    from ...pipeline.validators import pick
    fid = str(args.get("finding_id") or "").strip()
    if not fid:
        raise ValueError("validate_finding requires finding_id")
    with core.db.session() as s:
        row = s.get(FindingRow, fid)
        if row is None or row.owner_id != origin.owner_id or row.lab_id != origin.lab_id:
            raise RuntimeError("no such finding")
        finding = _finding_from_row(s, row)
        scope = access_to(s, _owner(core, origin), origin.lab_id).scope
    validator = pick(finding)
    if validator is None:
        return Outcome({"verdict": "inconclusive", "why": "no safe check for this issue"}, result_ref="validate:none")
    proxy_url, proxy_vault = "", None
    if core.settings.proxy_url and origin.tool_run_id:
        proxy_vault = Vault()
        raw_proxy = proxy_svc.proxy_url_for(core.settings.proxy_url, core.settings.signing_secret(), origin.tool_run_id)
        proxy_url = proxy_vault.tokenize(raw_proxy, kind="proxy")
    ctx = StageContext(
        scan=None, scope=scope, files=core.files, governor=get_governor(core),
        proxy_url=proxy_url, proxy_vault=proxy_vault,
    )
    result = validator.check(finding, ctx)
    finding.verdict, finding.verdict_note = result.verdict, f"{validator.name}: {result.note}"
    proof = getattr(result, "proof", None)
    proof_text = proof.decode("utf-8", errors="replace") if isinstance(proof, (bytes, bytearray)) else (str(proof) if proof else "")
    proof_bytes = Redactor(_load_vault(core, origin.session_id)).scrub(proof_text).encode("utf-8") if proof_text else b""
    proof_sha = core.files.put(proof_bytes) if proof_bytes else ""
    with core.db.session() as s:
        fresh = s.get(FindingRow, row.id)
        record_verdict(s, fresh, finding, actor="agent")
        if proof_sha:
            s.add(EvidenceRow(
                finding_id=row.id,
                kind="validation",
                sha256=proof_sha,
                size=len(proof_bytes),
                path=f"{proof_sha[:2]}/{proof_sha}",
                summary={"check": validator.name, "verdict": result.verdict.value, "note": result.note[:240]},
                created_at=core.clock(),
            ))
    return Outcome({"check": validator.name, "verdict": result.verdict.value, "note": result.note},
                   result_ref=f"validate:{result.verdict.value}")
