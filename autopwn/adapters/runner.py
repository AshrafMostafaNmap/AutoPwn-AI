"""Run one scanner: an argument list (never a shell), bounded time and output, killable.

Each run is its own process group, so cancelling (R4) also ends what the scanner started, and
gets a private temporary folder, so nothing it writes lands elsewhere. Vault placeholders are
replaced just before starting; the logged command keeps the placeholders.
"""
from __future__ import annotations

import os
import shutil
import signal
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import IO

from ..domain.vault import Vault

ALLOWED_BINARIES = frozenset({"nmap", "nuclei", "subfinder", "dnsx", "gau", "httpx", "katana", "ffuf", "tlsx"})
MAX_OUTPUT = 10_000_000                 # bytes kept per stream; the rest is read and dropped
KILL_AFTER = 5.0                        # seconds between SIGTERM and SIGKILL
POLL = 0.1


@dataclass
class CommandResult:
    ok: bool
    binary: str
    argv: list[str] = field(default_factory=list)       # safe to store: secrets are placeholders
    returncode: int | None = None
    stdout: str = ""
    stderr: str = ""
    seconds: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False
    missing: bool = False
    error: str = ""

    @property
    def incomplete(self) -> bool:
        return self.timed_out or self.cancelled or self.truncated


def which(binary: str) -> str | None:
    return shutil.which(binary)


class _Reader(threading.Thread):
    """Drains one pipe, so a chatty scanner never blocks, and keeps the first MAX_OUTPUT bytes."""

    def __init__(self, pipe: IO[bytes]):
        super().__init__(daemon=True)
        self.pipe, self.data, self.truncated = pipe, bytearray(), False
        self.start()

    def run(self) -> None:
        while chunk := os.read(self.pipe.fileno(), 65536):
            room = MAX_OUTPUT - len(self.data)
            self.data += chunk[:room]
            self.truncated |= len(chunk) > room

    def text(self) -> str:
        return self.data.decode("utf-8", "replace")


def _feed(pipe: IO[bytes], text: str) -> None:
    def write() -> None:
        try:
            with pipe:
                pipe.write(text.encode())
        except OSError:                 # it stopped reading, its exit code says why
            pass
    threading.Thread(target=write, daemon=True).start()


def _signal_group(process: subprocess.Popen, sig: signal.Signals) -> None:
    try:
        os.killpg(process.pid, sig)     # the leader's pid is the group's id
    except ProcessLookupError:
        pass


def _stop(process: subprocess.Popen) -> None:
    _signal_group(process, signal.SIGTERM)
    try:
        process.wait(KILL_AFTER)
    except subprocess.TimeoutExpired:
        pass
    _signal_group(process, signal.SIGKILL)
    process.wait()


def _wait(process: subprocess.Popen, deadline: float, cancelled: Callable[[], bool]) -> str:
    """Wait for the end. Returns why it was stopped early: "", "timeout" or "cancelled"."""
    while True:
        try:
            process.wait(POLL)
            return ""
        except subprocess.TimeoutExpired:
            pass
        why = "cancelled" if cancelled() else "timeout" if time.monotonic() >= deadline else ""
        if why:
            _stop(process)
            return why


def run(binary: str, args: list[str], *, timeout: float = 120.0, input_text: str | None = None, vault: Vault | None = None,
        cancelled: Callable[[], bool] = lambda: False) -> CommandResult:
    argv = [binary, *args]
    if binary not in ALLOWED_BINARIES:
        return CommandResult(False, binary, argv, error=f"'{binary}' is not in the allowlist")
    path = which(binary)
    if path is None:
        return CommandResult(False, binary, argv, missing=True, error=f"{binary} is not installed")
    real = vault.inject_args(args) if vault else args
    started = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="autopwn-", ignore_cleanup_errors=True) as folder:
        env = {k: v for k, v in os.environ.items() if not k.startswith("AUTOPWN_")}
        env |= {"TMPDIR": folder}
        try:
            process = subprocess.Popen([path, *real], cwd=folder, env=env, start_new_session=True, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE,
                                       stdin=subprocess.DEVNULL if input_text is None else subprocess.PIPE)
        except (OSError, ValueError) as e:
            err_msg = vault.redact(str(e)) if vault else str(e)
            return CommandResult(False, binary, argv, error=f"could not start: {err_msg}")
        with process:
            out, err = _Reader(process.stdout), _Reader(process.stderr)
            if input_text is not None:
                _feed(process.stdin, input_text)
            why = _wait(process, started + timeout, cancelled)
            out.join(1.0)
            if out.is_alive():          # a child it left behind still holds the pipe
                _signal_group(process, signal.SIGKILL)
            out.join()
            err.join()
    stdout_text = vault.redact(out.text()) if vault else out.text()
    stderr_text = vault.redact(err.text()) if vault else err.text()
    return CommandResult(
        not why and process.returncode == 0, binary, argv, process.returncode, stdout_text, stderr_text,
        round(time.monotonic() - started, 2), timed_out=why == "timeout", cancelled=why == "cancelled",
        truncated=out.truncated, error={"timeout": f"timed out after {timeout:g} s", "cancelled": "cancelled"}.get(why, ""))
