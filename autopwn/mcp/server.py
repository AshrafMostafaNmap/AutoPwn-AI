"""Authenticated MCP Streamable HTTP server over AutoPwn's shared `toolkit` (T13.1, T13.2, T1.5).

Exposes the exact same `autopwn.toolkit.dispatch` pipeline, modes, R15 plan contract, Policy.check,
and owner isolation as the built-in AI agent through the public low-level `mcp.server.Server` API.
External MCP clients authenticate with a Personal Access Token (`Authorization: Bearer apt_...`),
receive verbatim JSON schemas + accurate `ToolAnnotations`, and remain bounded by role/lab
capabilities, request body limits, and owner-scoped session isolation.
"""
from __future__ import annotations

import asyncio
import base64
import copy
import json
import logging
import os
import re
from collections.abc import Callable, Collection
from typing import Any

import jsonschema
from mcp import types
from mcp.server import Server
from mcp.server.lowlevel.server import ServerRequestContext
from mcp.server.streamable_http_manager import RequestBodyLimitMiddleware
from mcp.server.transport_security import TransportSecuritySettings

from ..domain.agent_plan import Klass, Mode
from ..services import agent_plans, agent_sessions, labs, permissions
from ..services.core import Actor, Core
from ..services.errors import ServiceError
from ..services.toolcatalog import CATALOG, ToolSpec, is_permitted, public_catalog
from ..toolkit import ToolResult
from ..toolkit import dispatch as toolkit_dispatch
from .auth import PatAuthMiddleware, require_actor

log = logging.getLogger(__name__)

MAX_IMAGE_BYTES = 1024 * 1024                  # matches browser/session.py MAX_SCREENSHOT_BYTES
MAX_REQUEST_BODY_BYTES = 1024 * 1024           # CVE-2026-109527 defense-in-depth cap on /mcp

PermissionChecker = Callable[[Core, Actor, str | None], Collection[str] | None]

_INSTRUCTIONS = (
    "AutoPwn MCP server. Start by calling mcp_list_labs and mcp_create_session. "
    "Sessions begin in PLAN mode: inspect read tools, call propose_plan, and ask the operator "
    "to approve the plan in the AutoPwn dashboard before running any touch or intrusive tool."
)

_READ_ANNOTATIONS = types.ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=False,
)
_READ_WORLD_ANNOTATIONS = types.ToolAnnotations(
    read_only_hint=True, destructive_hint=False, idempotent_hint=True, open_world_hint=True,
)
_WRITE_LOCAL_ANNOTATIONS = types.ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=False,
)
_TOUCH_ANNOTATIONS = types.ToolAnnotations(
    read_only_hint=False, destructive_hint=False, idempotent_hint=False, open_world_hint=True,
)
_DESTRUCTIVE_ANNOTATIONS = types.ToolAnnotations(
    read_only_hint=False, destructive_hint=True, idempotent_hint=False, open_world_hint=True,
)

# Explicit per-tool annotation overrides for browser & active/destructive operations.
_DESTRUCTIVE_TOOLS = frozenset({
    "http_replay_mutate",
    "validate_finding",
    "browser_eval_capture",
    "browser_inspect_network",
    "browser_inspect_storage",
})
_PASSIVE_READ_TOOLS = frozenset({"browser_extract_js_surface"})
_BROWSER_READ_TOOLS = frozenset({
    "browser_inspect_dom",
    "browser_inspect_sources",
})
_LOCAL_WRITE_TOOLS = frozenset({"record_agent_finding", "activate_tools"})

_HELPER_SPECS: dict[str, tuple[str, dict[str, Any], types.ToolAnnotations]] = {
    "mcp_list_labs": (
        "List authorized labs for the PAT owner.",
        {"type": "object", "properties": {}},
        _READ_ANNOTATIONS,
    ),
    "mcp_create_session": (
        "Create a new session in PLAN mode.",
        {
            "type": "object",
            "properties": {
                "lab_id": {"type": "string"},
                "title": {"type": "string", "default": "MCP session"},
            },
            "required": ["lab_id"],
        },
        _WRITE_LOCAL_ANNOTATIONS,
    ),
    "mcp_list_sessions": (
        "List your sessions in a lab.",
        {
            "type": "object",
            "properties": {"lab_id": {"type": "string"}},
            "required": ["lab_id"],
        },
        _READ_ANNOTATIONS,
    ),
    "mcp_session_status": (
        "Inspect mode, plan, and approval status of your session.",
        {
            "type": "object",
            "properties": {"session_id": {"type": "string"}},
            "required": ["session_id"],
        },
        _READ_ANNOTATIONS,
    ),
}

_EXCLUDED_TOOLS = frozenset({"ask_user"})
_CAT_NORM_RX = re.compile(r"[^a-z0-9]+")


def _dump(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


def _error_result(code: str, message: str) -> types.CallToolResult:
    body = {"code": code, "message": message, "error": message}
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=_dump(body))],
        is_error=True,
    )


def _text_result(payload: dict[str, Any], *, is_error: bool = False) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=_dump(payload))],
        is_error=is_error,
    )


def _service_error_result(err: ServiceError) -> types.CallToolResult:
    return _error_result(err.code, str(err))


def _annotations_for(spec: ToolSpec) -> types.ToolAnnotations:
    if spec.name in _LOCAL_WRITE_TOOLS or spec.klass is Klass.SESSION:
        return _WRITE_LOCAL_ANNOTATIONS
    if spec.name in _DESTRUCTIVE_TOOLS or spec.klass is Klass.INTRUSIVE:
        return _DESTRUCTIVE_ANNOTATIONS
    if spec.name in _PASSIVE_READ_TOOLS or spec.klass is Klass.READ:
        return _READ_ANNOTATIONS
    if spec.name in _BROWSER_READ_TOOLS:
        return _READ_WORLD_ANNOTATIONS
    return _TOUCH_ANNOTATIONS


def _build_input_schema(spec: ToolSpec) -> dict[str, Any]:
    """Deep-copy `spec.schema` verbatim, adding `session_id` and legacy `args` wrapper compatibility."""
    base = copy.deepcopy(spec.schema) if spec.schema else {"type": "object", "properties": {}}
    props = dict(base.get("properties") or {})
    raw_required = [r for r in (base.get("required") or []) if r != "session_id"]

    out_props: dict[str, Any] = {
        "session_id": {"type": "string", "description": "Owned agent session ID."},
        **props,
    }
    if "args" not in props:
        out_props["args"] = {
            "type": "object",
            "description": "Legacy nested argument object (merged before top-level fields).",
        }

    schema: dict[str, Any] = {
        "type": "object",
        "properties": out_props,
        "required": ["session_id"],
    }
    if raw_required and "args" not in props:
        schema["anyOf"] = [{"required": raw_required}, {"required": ["args"]}]
    elif raw_required:
        schema["required"] = ["session_id", *raw_required]
    return schema


def _norm_category(value: str) -> str:
    return _CAT_NORM_RX.sub("_", value.strip().lower()).strip("_")


def _parse_csv(raw: str) -> tuple[str, ...]:
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _resolve_categories(core: Core, categories: Collection[str] | None) -> frozenset[str] | None:
    if categories is not None:
        items = [_norm_category(c) for c in categories if c.strip()]
        return frozenset(items) if items else None
    setting_val = getattr(core.settings, "mcp_categories", "")
    raw = (setting_val if isinstance(setting_val, str) and setting_val.strip() else os.environ.get("AUTOPWN_MCP_CATEGORIES", "")).strip()
    if not raw:
        return None
    return frozenset(_norm_category(c) for c in _parse_csv(raw))


def _resolve_modes(core: Core, modes: Collection[Mode] | None) -> frozenset[Mode] | None:
    if modes is not None:
        return frozenset(modes) if modes else None
    setting_val = getattr(core.settings, "mcp_modes", "")
    raw = (setting_val if isinstance(setting_val, str) and setting_val.strip() else os.environ.get("AUTOPWN_MCP_MODES", "")).strip()
    if not raw:
        return None
    parsed: set[Mode] = set()
    for token in _parse_csv(raw):
        try:
            parsed.add(Mode(token.lower()))
        except ValueError:
            raise ValueError(f"AUTOPWN_MCP_MODES contains unknown mode '{token}'") from None
    return frozenset(parsed)


def _category_map() -> dict[str, str]:
    return {str(item["name"]): str(item["category"]) for item in public_catalog()}


def _spec_enabled(
    spec: ToolSpec,
    categories: frozenset[str] | None,
    modes: frozenset[Mode] | None,
    cat_map: dict[str, str],
) -> bool:
    if spec.name in _EXCLUDED_TOOLS:
        return False
    if modes is not None and not any(m in spec.modes for m in modes):
        return False
    if categories is not None:
        spec_cat = _norm_category(cat_map.get(spec.name, "Lab Analysis"))
        spec_cap = _norm_category(spec.capability)
        if spec_cat not in categories and (not spec_cap or spec_cap not in categories):
            return False
    return True


def _default_allowed_capabilities(core: Core, actor: Actor, lab_id: str | None = None) -> set[str] | None:
    """Derive permitted `tools.*` capabilities strictly from `services.permissions.effective_permissions`."""
    with core.db.session() as s:
        try:
            return permissions.permitted_capabilities(s, actor, lab_id)
        except ServiceError:
            return set()


def _capability_allowed(spec: ToolSpec, allowed_caps: Collection[str] | None) -> bool:
    if allowed_caps is None:
        return True
    cap_set = allowed_caps if isinstance(allowed_caps, (set, frozenset)) else set(allowed_caps)
    return is_permitted(spec, cap_set)


def _validate_schema(schema: dict[str, Any], value: dict[str, Any]) -> str | None:
    try:
        jsonschema.validate(instance=value, schema=schema)
    except jsonschema.ValidationError as exc:
        path = ".".join(str(p) for p in exc.absolute_path)
        detail = f"{path}: {exc.message}" if path else exc.message
        return f"invalid arguments ({detail[:360]})"
    return None


def _unpack_toolkit_args(spec: ToolSpec, raw_args: dict[str, Any]) -> tuple[str, dict[str, Any]] | str:
    session_id = raw_args.get("session_id")
    if not isinstance(session_id, str) or not session_id.strip():
        return "invalid arguments (session_id is required)"
    raw_props = dict((spec.schema or {}).get("properties") or {})
    legacy: dict[str, Any] = {}
    if "args" in raw_args and "args" not in raw_props:
        candidate = raw_args["args"]
        if candidate is not None and not isinstance(candidate, dict):
            return "invalid arguments (args must be an object)"
        legacy = dict(candidate or {})
    top_level = {
        k: v for k, v in raw_args.items()
        if k != "session_id" and not (k == "args" and "args" not in raw_props)
    }
    return session_id.strip(), {**legacy, **top_level}


def _visible_hosts(v: labs.LabView) -> dict[str, str]:
    """Filter lab hosts through the actor's effective scope (lab ∩ student slice, N2)."""
    return {host: ip for host, ip in (v.lab.hosts or {}).items() if v.access.scope.check([ip]).allowed}


async def _call_helper(core: Core, actor: Actor, name: str, args: dict[str, Any]) -> types.CallToolResult:
    try:
        if name == "mcp_list_labs":
            items = await asyncio.to_thread(labs.listing, core, actor)
            return _text_result({
                "labs": [
                    {
                        "id": v.lab.id,
                        "name": v.lab.name,
                        "locked": bool(v.lab.locked),
                        "authorized": bool(v.lab.authorization),
                        "hosts": _visible_hosts(v),
                        "scope": {
                            "in_scope": list(v.access.scope.in_scope),
                            "out_of_scope": list(v.access.scope.out_of_scope),
                            "slice": list(v.access.scope.slice) if v.access.scope.slice is not None else None,
                        },
                    }
                    for v in items
                ]
            })
        if name == "mcp_create_session":
            title = str(args.get("title") or "MCP session")
            row = await asyncio.to_thread(agent_sessions.create, core, actor, args["lab_id"], title=title)
            return _text_result({"session_id": row.id, "lab_id": row.lab_id, "mode": row.mode, "status": row.status})
        if name == "mcp_list_sessions":
            page = await asyncio.to_thread(agent_sessions.listing, core, actor, args["lab_id"], limit=50)
            return _text_result({
                "sessions": [
                    {
                        "session_id": s.id, "title": s.title, "mode": s.mode, "status": s.status,
                        "plan_rev": s.plan_rev, "approved_rev": s.approved_rev,
                    }
                    for s in page.items
                ]
            })
        if name == "mcp_session_status":
            session_id = args["session_id"]
            st = await asyncio.to_thread(agent_plans.state, core, actor, session_id)
            cur = st.plan.current if st.plan else None
            return _text_result({
                "session_id": session_id,
                "mode": st.mode.value,
                "plan_rev": st.plan.rev if st.plan else 0,
                "approved_rev": st.approved_rev,
                "current_task": (
                    {
                        "id": cur.id, "title": cur.title, "klass": cur.klass.value, "tools": list(cur.tools),
                        "targets": list(cur.targets), "status": cur.status.value,
                    }
                    if cur else None
                ),
            })
    except ServiceError as exc:
        return _service_error_result(exc)
    return _error_result("unknown_tool", f"unknown or unavailable tool '{name}'")


async def _attach_screenshot(
    core: Core,
    actor: Actor,
    session_id: str,
    res: ToolResult,
    content: list[types.TextContent | types.ImageContent],
) -> None:
    shot_ref = str((res.data or {}).get("screenshot_ref") or "")
    if not shot_ref:
        return
    try:
        raw, mime = await asyncio.to_thread(agent_sessions.read_image_artifact, core, actor, session_id, shot_ref)
    except (ServiceError, OSError):
        log.warning("mcp screenshot artifact unavailable for session=%s ref=%s", session_id, shot_ref[:12])
        return
    if len(raw) > MAX_IMAGE_BYTES:
        log.warning("mcp screenshot artifact omitted (%d bytes > %d cap)", len(raw), MAX_IMAGE_BYTES)
        return
    content.append(types.ImageContent(type="image", data=base64.b64encode(raw).decode("ascii"), mime_type=mime))


def _session_lab_id(core: Core, actor: Actor, session_id: str) -> str:
    return agent_sessions.get(core, actor, session_id, messages=0).row.lab_id


async def _invoke_toolkit(
    core: Core,
    actor: Actor,
    spec: ToolSpec,
    raw_args: dict[str, Any],
    checker: PermissionChecker,
) -> types.CallToolResult:
    role_caps = await asyncio.to_thread(checker, core, actor, None)
    if not _capability_allowed(spec, role_caps):
        return _error_result("forbidden", f"permission denied for tool '{spec.name}' ({spec.capability})")

    unpacked = _unpack_toolkit_args(spec, raw_args)
    if isinstance(unpacked, str):
        return _error_result("invalid_args", unpacked)
    session_id, merged = unpacked

    err_msg = _validate_schema(copy.deepcopy(spec.schema) if spec.schema else {"type": "object"}, merged)
    if err_msg is not None:
        return _error_result("invalid_args", err_msg)

    effective_caps: set[str] | frozenset[str] | None = (
        None if role_caps is None else (role_caps if isinstance(role_caps, (set, frozenset)) else set(role_caps))
    )
    if spec.capability:
        try:
            lab_id = await asyncio.to_thread(_session_lab_id, core, actor, session_id)
        except ServiceError as exc:
            return _service_error_result(exc)
        lab_caps = await asyncio.to_thread(checker, core, actor, lab_id)
        if not _capability_allowed(spec, lab_caps):
            return _error_result("forbidden", f"permission denied for tool '{spec.name}' ({spec.capability})")
        effective_caps = (
            None if lab_caps is None else (lab_caps if isinstance(lab_caps, (set, frozenset)) else set(lab_caps))
        )

    def _load_activated() -> tuple[str, ...]:
        view = agent_sessions.get(core, actor, session_id, messages=0)
        mem = view.row.memory if isinstance(view.row.memory, dict) else {}
        raw_act = mem.get("activated_tools") or []
        return tuple(str(x) for x in raw_act if isinstance(x, str))

    def _on_activate(accepted: list[str], _reason: str) -> dict[str, Any]:
        from ..db.tables import AgentSession
        from ..services.toolcatalog import MAX_ACTIVE

        with core.db.session() as s:
            row = s.get(AgentSession, session_id)
            if row is None or row.owner_id != actor.id:
                return {"active_tools": []}
            mem = dict(row.memory or {})
            active = [str(x) for x in (mem.get("activated_tools") or []) if isinstance(x, str)]
            for name in accepted:
                if name in active:
                    active.remove(name)
                active.append(name)
            active = active[-MAX_ACTIVE:]
            mem["activated_tools"] = active
            row.memory = mem
        return {"active_tools": active}

    try:
        activated = await asyncio.to_thread(_load_activated)
        res = await asyncio.to_thread(
            toolkit_dispatch,
            core,
            actor,
            session_id,
            spec.name,
            merged,
            js_analyzer=None,
            allowed_caps=effective_caps,
            activated=activated,
            on_activate=_on_activate,
        )
    except ServiceError as exc:
        return _service_error_result(exc)

    content: list[types.TextContent | types.ImageContent] = [types.TextContent(type="text", text=res.render())]
    await _attach_screenshot(core, actor, session_id, res, content)
    return types.CallToolResult(content=content, is_error=not res.ok)


def build_mcp_server(
    core: Core,
    *,
    permission_checker: PermissionChecker | None = None,
    categories: Collection[str] | None = None,
    modes: Collection[Mode] | None = None,
) -> Server:
    """Build a public low-level `mcp.server.Server` exposing session helpers + permitted catalog tools."""
    checker = permission_checker or _default_allowed_capabilities
    allowed_categories = _resolve_categories(core, categories)
    allowed_modes = _resolve_modes(core, modes)
    cat_map = _category_map()

    enabled_specs = {
        name: spec for name, spec in CATALOG.items()
        if _spec_enabled(spec, allowed_categories, allowed_modes, cat_map)
    }
    tool_schemas = {name: _build_input_schema(spec) for name, spec in enabled_specs.items()}
    helper_tools = [
        types.Tool(name=name, description=desc, input_schema=copy.deepcopy(schema), annotations=ann)
        for name, (desc, schema, ann) in _HELPER_SPECS.items()
    ]

    def _get_schema(name: str) -> dict[str, Any] | None:
        if name in _HELPER_SPECS:
            return copy.deepcopy(_HELPER_SPECS[name][1])
        schema = tool_schemas.get(name)
        return copy.deepcopy(schema) if schema is not None else None

    async def _on_list_tools(
        _ctx: ServerRequestContext[Any],
        _params: types.PaginatedRequestParams | None,
    ) -> types.ListToolsResult:
        actor = require_actor()
        allowed_caps = await asyncio.to_thread(checker, core, actor, None)
        tools = list(helper_tools)
        for name, spec in enabled_specs.items():
            if not _capability_allowed(spec, allowed_caps):
                continue
            tools.append(types.Tool(
                name=name,
                description=spec.description,
                input_schema=copy.deepcopy(tool_schemas[name]),
                annotations=_annotations_for(spec),
            ))
        return types.ListToolsResult(tools=tools)

    async def _on_call_tool(
        _ctx: ServerRequestContext[Any],
        params: types.CallToolRequestParams,
    ) -> types.CallToolResult:
        actor = require_actor()
        raw_args = dict(params.arguments) if params.arguments is not None else {}
        if params.name in _HELPER_SPECS:
            err_msg = _validate_schema(_HELPER_SPECS[params.name][1], raw_args)
            if err_msg is not None:
                return _error_result("invalid_args", err_msg)
            return await _call_helper(core, actor, params.name, raw_args)
        spec = enabled_specs.get(params.name)
        if spec is None:
            return _error_result("unknown_tool", f"unknown or unavailable tool '{params.name}'")
        return await _invoke_toolkit(core, actor, spec, raw_args, checker)

    return Server(
        "AutoPwn",
        instructions=_INSTRUCTIONS,
        get_tool_input_schema=_get_schema,
        on_list_tools=_on_list_tools,
        on_call_tool=_on_call_tool,
    )


def _transport_security(core: Core) -> TransportSecuritySettings:
    raw = str(getattr(core.settings, "mcp_allowed_hosts", "") or "").strip()
    extra = [h.strip() for h in raw.split(",") if h.strip()]
    defaults = ["localhost:*", "127.0.0.1:*", "[::1]:*"]
    allowed = list(dict.fromkeys([*defaults, *extra]))
    return TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed)


def create_mcp_app(
    core: Core,
    *,
    permission_checker: PermissionChecker | None = None,
    categories: Collection[str] | None = None,
    modes: Collection[Mode] | None = None,
    max_request_body_size: int | None = None,
) -> PatAuthMiddleware:
    """Create the PAT-authenticated Streamable HTTP ASGI application served at `/mcp`."""
    limit = MAX_REQUEST_BODY_BYTES if max_request_body_size is None else max(1, int(max_request_body_size))
    server = build_mcp_server(
        core,
        permission_checker=permission_checker,
        categories=categories,
        modes=modes,
    )
    starlette_app = server.streamable_http_app(
        streamable_http_path="/mcp",
        json_response=True,
        stateless_http=True,
        host="0.0.0.0",
        max_request_body_size=limit,
        transport_security=_transport_security(core),
    )
    starlette_app.add_middleware(RequestBodyLimitMiddleware, max_body_size=limit)
    return PatAuthMiddleware(starlette_app, core)
