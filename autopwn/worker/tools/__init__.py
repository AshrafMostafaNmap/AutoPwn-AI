"""Agent tool execution package replacing monolithic `autopwn/worker/tools.py` (T0.12).

Re-exports `run`, `HANDLERS`, `reset_governor`, and compatibility helpers expected by worker/tests.
"""
from __future__ import annotations

from ...adapters import get
from .http import _http_replay, _http_replay_mutate, _http_request, _http_request_full
from .runner import Outcome, ToolWatch, _limits, _store, get_governor, reset_governor, run
from .scanners import (
    _ffuf,
    _httpx,
    _katana,
    _nmap,
    _nse_safe,
    _nuclei,
    _passive_handler,
    _proxy_option,
    _start_pipeline_scan,
    _tlsx,
)
from .validate import _validate_finding

HANDLERS = {
    "nmap": _nmap,
    "nuclei": _nuclei,
    "http_request": _http_request,
    "http_replay": _http_replay,
    "http_replay_mutate": _http_replay_mutate,
    "start_pipeline_scan": _start_pipeline_scan,
    "validate_finding": _validate_finding,
    "httpx": _httpx,
    "katana": _katana,
    "ffuf": _ffuf,
    "tlsx": _tlsx,
    "nse_safe": _nse_safe,
    "subfinder": _passive_handler("subfinder"),
    "dnsx": _passive_handler("dnsx"),
    "gau": _passive_handler("gau"),
}

__all__ = [
    "HANDLERS",
    "Outcome",
    "ToolWatch",
    "_http_replay",
    "_http_replay_mutate",
    "_http_request",
    "_http_request_full",
    "_limits",
    "_proxy_option",
    "_store",
    "_validate_finding",
    "get",
    "get_governor",
    "reset_governor",
    "run",
]
