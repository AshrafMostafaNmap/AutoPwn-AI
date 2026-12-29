"""Authenticated Model Context Protocol (MCP) server over AutoPwn's shared toolkit (P13, Tier D)."""
from __future__ import annotations

from .auth import PatAuthMiddleware, current_actor, require_actor
from .server import build_mcp_server, create_mcp_app

__all__ = ["PatAuthMiddleware", "build_mcp_server", "create_mcp_app", "current_actor", "require_actor"]
