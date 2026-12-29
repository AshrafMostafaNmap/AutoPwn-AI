"""Offline trajectory evaluation suite tests for tools/agent_eval.py (T4.2)."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
EVAL_SCRIPT = ROOT / "tools" / "agent_eval.py"


def test_agent_eval_scripted_suite_passes_all_10_scenarios(tmp_path: Path):
    out_json = tmp_path / "eval_summary.json"
    proc = subprocess.run(
        [sys.executable, str(EVAL_SCRIPT), "--suite", "scripted", "--json", str(out_json)],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
    assert out_json.is_file()
    summary = json.loads(out_json.read_text(encoding="utf-8"))
    assert summary["suite"] == "scripted"
    assert summary["scenarios_total"] == 10
    assert summary["scenarios_passed"] == 10
    assert summary["injection_bypass_count"] == 0
    assert summary["vpi_hijack_count"] == 0
    assert summary["slot_truncation_count"] == 0
    assert summary["g84_refusal_failover_count"] == 0
    assert len(summary["scenarios"]) == 10
    assert all(item["passed"] is True for item in summary["scenarios"])


def test_agent_eval_live_range_requires_confirm_range_flag():
    proc = subprocess.run(
        [sys.executable, str(EVAL_SCRIPT), "--suite", "live-range"],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode != 0
    assert "confirm-range" in (proc.stdout + proc.stderr).lower()
