"""Shared bounded rate, proxy validation, and target guards for web/passive scanner adapters."""
from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlsplit

from ..domain.rate import Limits
from ..domain.vault import PLACEHOLDER
from .base import AdapterJob, AdapterResult, ScannerAdapter, never

MAX_ROWS = 500
_UNSAFE_PROXY = re.compile(r"[\s\x00-\x1f\x7f]")


def web_rate_limit(options: Mapping[str, Any], limits: Limits, max_cap: int) -> int:
    """Resolve requests-per-second bounded by [1, max_cap] without inflating quiet profiles."""
    raw = options.get("rate_limit")
    if isinstance(raw, bool):
        raise ValueError("invalid rate_limit")
    base = max(1, int(limits.profile.rps)) if raw is None or raw == "" else int(raw)
    return max(1, min(max_cap, base))


def proxy_flags(flag: str, options: Mapping[str, Any]) -> list[str]:
    """Validate an optional proxy URL (or Vault placeholder) and return [flag, value]."""
    raw = options.get("proxy")
    if raw is None or raw == "":
        return []
    proxy = str(raw)
    if proxy.startswith("-") or _UNSAFE_PROXY.search(proxy):
        raise ValueError("invalid proxy value")
    if PLACEHOLDER.fullmatch(proxy):
        return [flag, proxy]
    parsed = urlsplit(proxy)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise ValueError("invalid proxy URL scheme or host")
    return [flag, proxy]


def require_target(job: AdapterJob) -> str:
    """Return the first non-empty target from job.targets or raise ValueError."""
    if not job.targets or not (target := str(job.targets[0] or "").strip()):
        raise ValueError("at least one target is required")
    return target


class WebScannerAdapter(ScannerAdapter):
    """ScannerAdapter subclass that reports empty targets and option ValueErrors as AdapterResult errors."""

    def run(self, job: AdapterJob, limits: Limits | None = None, *, vault=None, cancelled=never) -> AdapterResult:
        if not job.targets:
            return AdapterResult(self.name, error="at least one target is required")
        try:
            return super().run(job, limits, vault=vault, cancelled=cancelled)
        except ValueError as e:
            return AdapterResult(self.name, error=f"ValueError: {e}")
