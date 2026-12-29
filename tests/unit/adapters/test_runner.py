"""Running one scanner: killed on cancel (A8), bounded, isolated, no secrets in what is logged."""
from __future__ import annotations

import os
import time

import pytest

from autopwn.adapters import runner
from autopwn.domain.vault import Vault


@pytest.fixture(autouse=True)
def _allow(monkeypatch):
    monkeypatch.setattr(runner, "ALLOWED_BINARIES", runner.ALLOWED_BINARIES | {"sh", "sleep", "echo", "cat"})


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    with open(f"/proc/{pid}/stat") as fh:
        return fh.read().rsplit(")", 1)[1].split()[0] != "Z"


def _cancel_after(seconds: float):
    end = time.monotonic() + seconds
    return lambda: time.monotonic() > end


def test_cancelling_kills_a_running_scanner_within_five_seconds():
    started = time.monotonic()
    res = runner.run("sleep", ["60"], cancelled=_cancel_after(0.3))
    assert res.cancelled and not res.ok and time.monotonic() - started < 5


def test_cancelling_kills_what_the_scanner_started_too(tmp_path):
    pid_file = tmp_path / "pid"
    runner.run("sh", ["-c", f"sleep 60 & echo $! > {pid_file}; wait"], cancelled=_cancel_after(0.5))
    assert not _alive(int(pid_file.read_text()))


def test_a_scanner_that_ignores_the_polite_signal_is_killed(monkeypatch):
    monkeypatch.setattr(runner, "KILL_AFTER", 0.5)
    started = time.monotonic()
    res = runner.run("sh", ["-c", "trap '' TERM; while :; do sleep 0.1; done"], cancelled=_cancel_after(0.3))
    assert res.cancelled and time.monotonic() - started < 4


def test_a_timeout_keeps_what_was_printed():
    res = runner.run("sh", ["-c", "echo first-match; sleep 30"], timeout=0.5)
    assert res.timed_out and not res.ok and "first-match" in res.stdout and res.error == "timed out after 0.5 s"


def test_a_leftover_background_child_does_not_hang_the_run():
    started = time.monotonic()
    res = runner.run("sh", ["-c", "echo done; sleep 30 &"], timeout=20)
    assert res.ok and res.stdout == "done\n" and time.monotonic() - started < 10


def test_output_is_bounded_and_marked(monkeypatch):
    monkeypatch.setattr(runner, "MAX_OUTPUT", 1000)
    res = runner.run("sh", ["-c", "head -c 5000000 /dev/zero | tr '\\0' x"])
    assert res.ok and len(res.stdout) == 1000 and res.truncated


def test_input_and_failure():
    assert runner.run("cat", [], input_text="10.0.0.5\n").stdout == "10.0.0.5\n"
    res = runner.run("sh", ["-c", "echo boom >&2; exit 3"])
    assert not res.ok and res.returncode == 3 and res.stderr == "boom\n"


def test_only_known_binaries_run():
    res = runner.run("rm", ["-rf", "/nope"])
    assert not res.ok and "allowlist" in res.error


def test_a_missing_binary_is_reported(monkeypatch):
    monkeypatch.setattr(runner, "which", lambda b: None)
    res = runner.run("nmap", ["-V"])
    assert res.missing and "not installed" in res.error


def test_secrets_reach_the_scanner_but_not_the_log(tmp_path):
    vault = Vault()
    placeholder = vault.tokenize("hunter2-token")
    out_file = tmp_path / "seen.txt"
    res = runner.run(
        "sh",
        ["-c", 'printf "%s" "$1" > "$2"; echo "$1"; echo "$1" >&2', "--", placeholder, str(out_file)],
        vault=vault,
    )
    assert out_file.read_text(encoding="utf-8") == "hunter2-token"
    assert res.stdout == f"{placeholder}\n" and res.stderr == f"{placeholder}\n"
    assert "hunter2-token" not in " ".join(res.argv) and placeholder in res.argv


def test_a_scanner_gets_its_own_folder_and_none_of_our_settings(monkeypatch):
    monkeypatch.setenv("AUTOPWN_SECRET", "do-not-leak")
    res = runner.run("sh", ["-c", "pwd; echo $TMPDIR; env"])
    cwd, tmp = res.stdout.splitlines()[:2]
    assert cwd == tmp != os.getcwd() and not os.path.exists(cwd) and "do-not-leak" not in res.stdout
