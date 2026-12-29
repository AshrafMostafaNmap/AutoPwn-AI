"""AutoPwn scope-enforcing HTTP proxy (Tier B, 04 §6)."""
from __future__ import annotations

from .gate import ProxyDecision, ProxyGate

__all__ = ["ProxyDecision", "ProxyGate"]
