"""The import contract holds, and each rule really catches what it forbids."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
LINT = Path(sys.executable).parent / "lint-imports"


def _lint(cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run([str(LINT), "--no-cache"], cwd=cwd, capture_output=True, text=True,
                          env={"PYTHONPATH": str(cwd), "PATH": "/usr/bin:/bin"})


def test_contract_holds():
    out = _lint(ROOT)
    assert out.returncode == 0, out.stdout + out.stderr


@pytest.mark.parametrize(("package", "line", "contract"), [
    ("domain", "import sqlalchemy", "The domain does no I/O"),
    ("domain", "from autopwn import db", "Layers"),
    ("api", "from autopwn import pipeline", "Only the worker"),
    ("services", "from autopwn import adapters", "Only the worker"),
    ("agent", "from autopwn import api", "Layers"),
    ("agent", "from autopwn import mcp", "Layers"),
    ("pipeline", "from autopwn import db", "Layers"),
    ("api", "from autopwn import db", "The API never"),
    ("api", "import litellm", "The API never"),
])
def test_contract_catches(tmp_path, package, line, contract):
    shutil.copytree(ROOT / "autopwn", tmp_path / "autopwn", ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copy(ROOT / ".importlinter", tmp_path)
    (tmp_path / "autopwn" / package / "planted.py").write_text(line + "\n")
    out = _lint(tmp_path)
    broken = [row for row in out.stdout.splitlines() if "BROKEN" in row]
    assert out.returncode != 0 and any(contract in row for row in broken), out.stdout
