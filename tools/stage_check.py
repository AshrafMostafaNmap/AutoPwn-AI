"""Run the pipeline on the cyber range and compare every stage with what the range contains.

    python tools/stage_check.py [--rate balanced] [--json result.json]

It scans only the subnet in deploy/lab/ground_truth.json and needs no database. The CVE matcher
reads AUTOPWN_DATA_DIR (`autopwn data update`). The one intrusive check is approved, because the
range is ours. OpenVAS takes part when AUTOPWN_GMP_SOCKET is set.
"""
from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from autopwn.adapters.governor import Governor
from autopwn.db.files import FileStore
from autopwn.domain import (
    PROFILES,
    STAGES,
    TECHNIQUES,
    Finding,
    Limits,
    Observation,
    RunStatus,
    Scan,
    from_dict,
    profile_named,
)
from autopwn.domain.fingerprint import rule_of
from autopwn.domain.scope import Scope
from autopwn.pipeline import MemorySink, StageContext, build_stages, run_scan
from autopwn.settings import Settings
from autopwn.vulndb import CveMatcher, VulnDB

TRUTH = Path(__file__).parent.parent / "deploy/lab/ground_truth.json"


def scan_range(subnet: str, rate: str, files: FileStore) -> tuple[Scan, MemorySink]:
    def show(kind: str, **fields) -> None:
        print("  ", kind, " ".join(f"{k}={v}" for k, v in fields.items() if v not in ("", 0)), flush=True)
    sink = MemorySink()
    ctx = StageContext(Scan("stage-check", targets=[subnet], techniques=list(TECHNIQUES)), Scope([subnet]), files, sink,
                       governor=Governor(Limits(profile_named(rate))), approve=lambda finding, check: True, emit=show)
    return run_scan(ctx, build_stages(CveMatcher(VulnDB(Settings.from_env().vulndb)))), sink


def compare(truth: dict, scan: Scan, sink: MemorySink, files: FileStore) -> list[tuple[str, bool]]:
    hosts = truth["hosts"]
    live = {a["address"] for a in sink.items.get("discovery", [])}
    ports = {(s["address"], s["port"]) for s in sink.items.get("enumeration", [])}
    rules = {(o.address, rule_of(o)) for o in (from_dict(Observation, r) for r in sink.items.get("vulnscan", []))}
    findings = [from_dict(Finding, f) for f in sink.items.get("evidence", [])]
    confirmed = {(f.address, f.category) for f in findings if f.verdict == "confirmed"}
    checks = [("every machine is found", set(hosts) <= live)]
    for address, host in hosts.items():
        checks += [(f"{host['name']}: port {p} is open", (address, p) in ports) for p in host["tcp"]]
        checks += [(f"{host['name']}: {rule}", (address, rule) in rules) for rule in host["rules"]]
        checks += [(f"{host['name']}: {issue} is proven", (address, issue) in confirmed) for issue in host["confirmed"]]
    checks.append(("every stage completed", [s.status for s in scan.stages] == [RunStatus.COMPLETED] * len(STAGES)))
    checks.append(("one finding per issue", len({f.fingerprint for f in findings}) == len(findings)))
    checks.append(("every finding has evidence that matches its hash",
                   bool(findings) and all(f.evidence and all(files.read(sha) for sha in f.evidence) for f in findings)))
    return checks


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rate", choices=list(PROFILES), default="aggressive")
    parser.add_argument("--json", type=Path, help="write the stages, times and findings here")
    args = parser.parse_args()
    truth = json.loads(TRUTH.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as folder:
        files = FileStore(Path(folder))
        scan, sink = scan_range(truth["subnet"], args.rate, files)
        checks = compare(truth, scan, sink, files)
    print(f"\n{'stage':<12} {'status':<10} {'seconds':>7} {'items':>5}  scanners")
    for s in scan.stages:
        print(f"{s.stage:<12} {s.status.value:<10} {s.finished_at - s.started_at:>7.1f} {s.items:>5}  {s.error or s.adapters or s.note}")
    findings = sink.items.get("evidence", [])
    for f in findings:
        print(f"   {f['address']:<13} {f['port'] or '':<5} {f['band']:<8} {f['verdict'] or '':<13} {f['title'][:70]}")
    reports = sum(len(f["observations"]) for f in findings)
    print(f"\n{reports} report(s) became {len(findings)} finding(s)")
    for label, passed in checks:
        print(f"   [{'PASS' if passed else 'FAIL'}] {label}")
    passed = sum(ok for _, ok in checks)
    print(f"\n{passed} of {len(checks)} checks passed")
    if args.json:
        stages = [{"stage": s.stage, "status": s.status, "seconds": round(s.finished_at - s.started_at, 1), "items": s.items,
                   "scanners": s.adapters} for s in scan.stages]
        args.json.write_text(json.dumps({"rate": args.rate, "checks": dict(checks), "stages": stages, "reports": reports,
                                         "findings": [{k: f[k] for k in ("address", "port", "title", "category", "band", "cvss", "verdict")}
                                                      for f in findings]}, indent=1), encoding="utf-8")
    return 0 if passed == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
