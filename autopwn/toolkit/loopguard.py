"""Stop the agent repeating the same call for nothing (ported from legacy agent/loopguard.py).

Within one turn every executed call is fingerprinted by canonicalized (tool, arguments, result).
Volatile polling keys, internal ``_``-prefixed keys, and ``<<<TOOL_OUTPUT ...>>>`` nonce headers
are stripped before SHA-256 so wrapper churn never hides a loop. Repeated ``(tool, error_code)``
failures also warn even when arguments drift.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from typing import Any

from ..domain import sha256_text

WARN_AT = 3
STOP_AT = 5

_VOLATILE_ARG_KEYS = frozenset({"wait", "timeout_ms"})
_VOLATILE_RESULT_KEYS = frozenset({
    "duration_ms", "elapsed_ms", "ts", "timestamp", "at", "nonce", "request_id", "run", "wait_ms",
})
_FRAME_LINE_RX = re.compile(r"^<<<(?:END_)?TOOL_OUTPUT\b[^>]*>>>[ \t]*$", re.MULTILINE)


def _strip_volatile(value: Any, *, volatile_keys: frozenset[str], drop_underscore: bool) -> Any:
    if isinstance(value, dict):
        return {
            k: _strip_volatile(v, volatile_keys=volatile_keys, drop_underscore=drop_underscore)
            for k, v in value.items()
            if not (isinstance(k, str) and (k in volatile_keys or (drop_underscore and k.startswith("_"))))
        }
    if isinstance(value, list):
        return [_strip_volatile(item, volatile_keys=volatile_keys, drop_underscore=drop_underscore) for item in value]
    return value


def _canonical_args(args: dict | None) -> str:
    cleaned = _strip_volatile(args or {}, volatile_keys=_VOLATILE_ARG_KEYS, drop_underscore=True)
    return json.dumps(cleaned, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def _canonical_result(result: str) -> tuple[str, str, bool]:
    """Return ``(canonical_text, error_code, waiting_poll)`` for one tool result."""
    raw = _FRAME_LINE_RX.sub("", result or "").strip()
    error_code = ""
    waiting = False
    if raw.startswith(("{", "[")):
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = None
        if parsed is not None:
            if isinstance(parsed, dict):
                code = parsed.get("code") or parsed.get("error_code")
                if isinstance(code, str) and code.strip():
                    error_code = code.strip()
                waiting = parsed.get("status") in ("running", "queued")
            cleaned = _strip_volatile(parsed, volatile_keys=_VOLATILE_RESULT_KEYS, drop_underscore=False)
            return json.dumps(cleaned, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str), error_code, waiting
    waiting = any(tok in raw for tok in ('"status": "running"', '"status": "queued"', '"status":"running"', '"status":"queued"'))
    return raw, error_code, waiting


class LoopGuard:
    def __init__(self, warn_at: int = WARN_AT, stop_at: int = STOP_AT):
        if not 1 < warn_at < stop_at:
            raise ValueError("need 1 < warn_at < stop_at")
        self.warn_at, self.stop_at = warn_at, stop_at
        self._seen: Counter[str] = Counter()
        self._errors: Counter[tuple[str, str]] = Counter()

    def reset(self) -> None:
        self._seen.clear()
        self._errors.clear()

    def record(self, tool: str, args: dict | None, result: str) -> tuple[str, int]:
        """Count one executed call. Returns (verdict, times) where verdict is ok | warn | stop."""
        canon_args = _canonical_args(args)
        canon_result, error_code, waiting = _canonical_result(result)
        key = sha256_text(f"{tool}\0{canon_args}\0{canon_result}")
        self._seen[key] += 1
        n = self._seen[key]

        err_n = 0
        if error_code:
            self._errors[(tool, error_code)] += 1
            err_n = self._errors[(tool, error_code)]

        waiting_poll = tool == "tool_status" and waiting
        warn_at = max(self.warn_at, 5) if waiting_poll else self.warn_at
        stop_at = max(self.stop_at, 8) if waiting_poll else self.stop_at
        if n >= stop_at:
            return "stop", n
        if n >= warn_at:
            return "warn", n
        if err_n >= self.warn_at:
            return "warn", err_n
        return "ok", n

    @staticmethod
    def note(tool: str, n: int) -> str:
        return (f"\n[runtime note] `{tool}` was called {n} times this turn with the same arguments and the same "
                "result. Repeating it will not help: change the arguments, use a different tool, or explain the blocker.")

    @staticmethod
    def stopped(tool: str, n: int) -> str:
        return f"stopped: `{tool}` was called {n} times with the same arguments and result. Give the agent more direction."
