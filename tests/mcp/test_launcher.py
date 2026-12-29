"""Tests for the agent+MCP launcher composition root and CLI commands (T13.1)."""
from __future__ import annotations

from unittest.mock import MagicMock, patch

from autopwn import cli
from autopwn.launcher import agent_runtime
from autopwn.settings import Settings


class _FakeProc:
    def __init__(self, poll_seq: list[int | None]):
        self._seq = list(poll_seq)
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False

    def poll(self) -> int | None:
        if self._seq:
            val = self._seq.pop(0)
            if val is not None:
                self.returncode = val
            return val
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        if self.returncode is None:
            self.returncode = -15

    def wait(self, timeout: float | None = None) -> int:
        return self.returncode if self.returncode is not None else 0

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def test_cli_registers_mcp_subcommand():
    args = cli._parser().parse_args(["mcp"])
    assert args.run is cli._mcp


def test_launcher_terminates_sibling_when_either_child_exits():
    # First child (celery agent) stays alive; second child (mcp) crashes with code 1 -> sibling MUST be terminated!
    p_celery = _FakeProc([None, None, None])
    p_mcp = _FakeProc([None, 1])
    spawned: list[list[str]] = []

    def _fake_popen(argv, **_kw):
        spawned.append(list(argv))
        return p_celery if len(spawned) == 1 else p_mcp

    with patch("subprocess.Popen", side_effect=_fake_popen), patch("time.sleep", return_value=None):
        code = agent_runtime.run_agent_and_mcp(Settings(mcp_enabled=True))

    assert code == 1
    assert len(spawned) == 2
    assert "autopwn.agent.app" in spawned[0]
    assert "mcp" in spawned[1]
    assert p_celery.terminated is True


def test_launcher_runs_only_celery_when_mcp_disabled():
    with patch("os.execvp") as execvp:
        agent_runtime.run_agent_and_mcp(Settings(mcp_enabled=False))
    argv = execvp.call_args[0][1]
    assert "autopwn.agent.app" in argv


def test_serve_mcp_uses_tls_and_configured_port(tmp_path):
    cfg = Settings(data_dir=tmp_path, host="0.0.0.0", mcp_port=9444, secret="s" * 48)
    fake_core = MagicMock()
    with (
        patch("autopwn.launcher.agent_runtime.Core.open", return_value=fake_core),
        patch("autopwn.launcher.agent_runtime.tls.ensure_cert", return_value=("/tmp/c.crt", "/tmp/c.key")),
        patch("autopwn.launcher.agent_runtime._start_heartbeat", return_value=MagicMock()),
        patch("uvicorn.run") as run_uv,
    ):
        rc = agent_runtime.serve_mcp(cfg)
    assert rc == 0
    _, kw = run_uv.call_args
    assert kw["host"] == "0.0.0.0" and kw["port"] == 9444
    assert kw["ssl_certfile"] == "/tmp/c.crt" and kw["ssl_keyfile"] == "/tmp/c.key"


def test_launcher_cleans_up_first_child_if_second_spawn_fails():
    import pytest

    p_celery = _FakeProc([None])
    calls = 0

    def _fail_second(argv, **_kw):
        nonlocal calls
        calls += 1
        if calls == 1:
            return p_celery
        raise OSError("mcp binary missing")

    with patch("subprocess.Popen", side_effect=_fail_second):
        with pytest.raises(OSError, match="mcp binary missing"):
            agent_runtime.run_agent_and_mcp(Settings(mcp_enabled=True))
    assert p_celery.terminated is True


def test_terminate_all_waits_5s_then_kills_stuck_child():
    import subprocess

    waits: list[float | None] = []

    class _StuckProc(_FakeProc):
        def terminate(self) -> None:
            self.terminated = True  # stays alive (returncode remains None)

        def wait(self, timeout: float | None = None) -> int:
            waits.append(timeout)
            raise subprocess.TimeoutExpired(cmd="stuck", timeout=timeout or 5)

    p = _StuckProc([None])
    agent_runtime._terminate_all([p])
    assert p.terminated is True
    assert waits == [5]
    assert p.killed is True
