"""The agent's view of its tools (docs/architecture/04-agent.md section 4).

The toolkit is a thin layer over the services: read tools read through services, session tools
write the plan, memory, findings, or active tool slots, and touch/intrusive tools are submitted as
worker tool runs (where the plan contract and policy gate them, R15). Pure analysis delegates to
`autopwn.toolkit.analyzers.*` with zero `llm_gateway` imports.
"""
from __future__ import annotations

import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..domain.agent_plan import Klass, Mode, Phase, Plan, PlanKind, Task, from_dict_plan
from ..domain.redaction import Redactor
from ..domain.vault import Vault
from ..llm import ToolSpec
from ..services import agent_plans, agent_sessions, assets, findings, permissions, scans, tool_runs
from ..services.core import Actor, Core
from ..services.errors import NotFound, ServiceError
from ..services.toolcatalog import get as tool_spec
from ..services.toolcatalog import is_permitted, offered
from .analyzers import headers as hdr_analyzer
from .analyzers import js_surface as js_analyzer_mod
from .analyzers import jwt as jwt_analyzer
from .analyzers import traffic_diff as diff_analyzer
from .envelope import PAGE, _compact_value, read_artifact

_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_STATUS_POLL_MAX = 12.0
_STATUS_POLL_STEP = 0.5
_SUMMARY_PREVIEW_LIMIT = 2000
_SUMMARY_READ_MAX = 512 * 1024
_BROWSER_SUMMARY_KEYS = (
    "url", "title", "status", "console_errors", "screenshot_ref", "html_ref",
    "bundle_ref", "html_bytes", "bytes", "mime", "full_page", "checkpoint",
    "skipped", "reason", "count", "issue_count", "total", "script_count",
    "matched", "changed", "world", "truncated", "warning",
)

JsAnalyzer = Callable[[Actor, str, str], tuple[Any | None, str]]
ActivateFn = Callable[[list[str], str], dict[str, Any]]


@dataclass
class ToolResult:
    ok: bool = True
    content: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    ask: dict[str, Any] | None = None

    @classmethod
    def fail(cls, error: str, **data: Any) -> ToolResult:
        return cls(ok=False, error=error, data=data)

    def render(self) -> str:
        """Compact JSON of the payload or error for framing into the model context."""
        if not self.ok:
            return json.dumps({"error": self.error, **self.data}, ensure_ascii=False, default=str)
        body = {**({"summary": self.content} if self.content else {}), **self.data}
        return json.dumps(body, ensure_ascii=False, default=str) if body else (self.content or "(ok)")


@dataclass(frozen=True)
class _DispatchCtx:
    js_analyzer: JsAnalyzer | None = None
    allowed_caps: set[str] | frozenset[str] | None = None
    on_activate: ActivateFn | None = None
    poll_inline: bool = True


def specs(
    mode,
    task_tools: tuple[str, ...] = (),
    *,
    activated: tuple[str, ...] | list[str] = (),
    allowed_caps: set[str] | frozenset[str] | None = None,
) -> list[ToolSpec]:
    """The tool definitions to show the model now (name, description, JSON-Schema parameters)."""
    return [
        ToolSpec(s.name, s.description, s.schema)
        for s in offered(mode, task_tools, activated=activated, allowed_caps=allowed_caps)
    ]


def dispatch(
    core: Core,
    actor: Actor,
    session_id: str,
    name: str,
    args: dict[str, Any],
    *,
    js_analyzer: JsAnalyzer | None = None,
    allowed_caps: set[str] | frozenset[str] | None = None,
    activated: tuple[str, ...] | list[str] = (),
    on_activate: ActivateFn | None = None,
    poll_inline: bool = True,
) -> ToolResult:
    """Run one tool call. Mode, current task, and permissions come from the server, not the caller."""
    if not isinstance(args, dict):
        return ToolResult.fail("arguments must be an object")
    state = agent_plans.state(core, actor, session_id)
    task = state.plan.current if state.plan else None
    task_tools = tuple(task.tools) if task else ()
    spec = tool_spec(name)
    # Single enforcement point: never allow caller-supplied `allowed_caps` to widen beyond `effective_permissions`.
    with core.db.session() as s:
        try:
            lab_id = agent_sessions.mine_locked(s, actor, session_id).lab_id
            server_caps = permissions.permitted_capabilities(s, actor, lab_id)
        except ServiceError:
            server_caps = set()
    effective_caps = server_caps if allowed_caps is None else (server_caps & set(allowed_caps))
    if spec is None or name not in {
        s.name for s in offered(state.mode, task_tools, activated=activated, allowed_caps=effective_caps)
    }:
        if spec is not None and not is_permitted(spec, effective_caps):
            return ToolResult.fail(f"'{name}' is not permitted for your account", code="forbidden")
        return ToolResult.fail(f"'{name}' is not available in {state.mode.value} mode")
    dctx = _DispatchCtx(
        js_analyzer=js_analyzer,
        allowed_caps=effective_caps,
        on_activate=on_activate,
        poll_inline=poll_inline,
    )
    try:
        if spec.klass is Klass.READ:
            return _READ[name](core, actor, session_id, args, dctx)
        if spec.klass is Klass.SESSION:
            return _SESSION[name](core, actor, session_id, args, state.mode, dctx)
        run = tool_runs.submit(core, actor, session_id, name, args)
        return ToolResult(content=f"{name} {run.status}", data={"run": run.id, "status": run.status})
    except ServiceError as e:
        return ToolResult.fail(str(e), code=e.code)


# ── read tools (inline, through services) ──

def _list_assets(core, actor, session_id, args, _dctx=None):
    lab = _lab(core, actor, session_id)
    page = assets.listing(core, actor, lab)
    return ToolResult(data={"assets": [
        {"address": a.row.address, "hostname": a.row.hostname, "ports": [sv.port for sv in a.services], "findings": a.findings}
        for a in page.items
    ]})


def _list_findings(core, actor, session_id, args, _dctx=None):
    lab = _lab(core, actor, session_id)
    page = findings.listing(core, actor, lab, status=args.get("status"), band=args.get("band"), address=args.get("address"))
    return ToolResult(data={"findings": [
        {"id": f.row.id, "title": f.row.title, "address": f.address, "port": f.port, "band": f.row.band, "cvss": f.row.cvss, "status": f.row.status}
        for f in page.items
    ]})


def _read_scan(core, actor, session_id, args, _dctx=None):
    scan, runs = scans.get(core, actor, str(args.get("scan_id", "")))
    return ToolResult(data={"scan": scan.id, "status": scan.status,
                            "stages": [{"stage": r.stage, "status": r.status, "items": r.counts.get("items", 0)} for r in runs]})


def _get_coverage(core, actor, session_id, args, _dctx=None):
    return ToolResult(data={"coverage": assets.coverage(core, actor, _lab(core, actor, session_id))})


def _parse_int_arg(raw: Any, default: int, *, minimum: int, maximum: int) -> int:
    if raw is None:
        return default
    if isinstance(raw, bool):
        raise ValueError("must be an integer")
    val = int(raw)
    return max(minimum, min(val, maximum))


def _read_artifact_run_hint(core: Core, actor: Actor, session_id: str, ref: str) -> str | None:
    try:
        run = tool_runs.visible(core, actor, ref)
    except ServiceError:
        return None
    if run.session_id != session_id:
        return None
    if run.result_ref and agent_sessions.artifact_allowed(core, actor, session_id, run.result_ref):
        return f"'{ref}' is a tool run ID, not an artifact ref; call read_artifact(ref=\"{run.result_ref}\")"
    meta_art = str((run.args or {}).get("_artifact") or "")
    if meta_art and agent_sessions.artifact_allowed(core, actor, session_id, meta_art):
        return f"'{ref}' is a tool run ID, not an artifact ref; call read_artifact(ref=\"{meta_art}\")"
    return f"'{ref}' is a tool run ID ({run.tool}, status={run.status}); call tool_status(run=\"{ref}\") first"


def _read_artifact(core, actor, session_id, args, _dctx=None):
    ref = str(args.get("ref", ""))
    if not agent_sessions.artifact_allowed(core, actor, session_id, ref):
        if hint := _read_artifact_run_hint(core, actor, session_id, ref):
            return ToolResult.fail(hint)
        return ToolResult.fail("no such artifact")
    try:
        offset = _parse_int_arg(args.get("offset"), 0, minimum=0, maximum=10_000_000)
        limit = _parse_int_arg(args.get("limit"), PAGE, minimum=1, maximum=PAGE)
    except (TypeError, ValueError):
        return ToolResult.fail("offset and limit must be integers", code="invalid_arguments")
    return ToolResult(data=read_artifact(core.files, ref, grep=str(args.get("grep", "")), offset=offset, limit=limit))


def _compact_browser_summary_dict(tool: str, parsed: dict[str, Any]) -> dict[str, Any]:
    is_env = parsed.get("schema_version") == 1 and isinstance(parsed.get("data"), dict)
    data: dict[str, Any] = parsed["data"] if is_env else parsed
    out: dict[str, Any] = {}
    if is_env:
        for meta_key in ("kind", "subkind", "origin"):
            if parsed.get(meta_key):
                out[meta_key] = parsed[meta_key]
    for key in _BROWSER_SUMMARY_KEYS:
        if key in data and data[key] is not None:
            out[key] = data[key]
    snap = data.get("snapshot")
    if isinstance(snap, dict):
        snap_total = int(snap.get("total") or 0)
        out["snapshot"] = {"total": snap_total, "truncated": bool(snap.get("truncated", False))}
        if not str(data.get("title") or "").strip() and snap_total == 0:
            out.setdefault(
                "warning",
                "page appears blank or unloaded (empty title and 0 interactive elements); "
                "check status/console_errors or wait for SPA render before claiming the UI loaded",
            )
    if isinstance(data.get("security_issues"), list):
        out["security_issues_count"] = len(data["security_issues"])
    if "result" in data:
        out["result"] = _compact_value(data["result"], depth=1)
    if "exception" in data:
        out["exception"] = data["exception"]
    if not out:
        return _compact_value(data, depth=0)
    return out


def _attach_summary_fields(payload: dict[str, Any], preview: Any, shot_ref: str) -> str:
    payload["summary"] = preview
    if not isinstance(preview, dict):
        return shot_ref
    if preview.get("url"):
        payload["url"] = preview["url"]
    if "title" in preview:
        payload["title"] = preview["title"]
    if isinstance(preview.get("snapshot"), dict):
        payload["snapshot_total"] = preview["snapshot"].get("total", 0)
    cand = preview.get("screenshot_ref")
    if not shot_ref and isinstance(cand, str) and _SHA256.match(cand):
        return cand
    return shot_ref


def _read_summary_preview(core: Core, tool: str, artifact_ref: str) -> Any:
    if not artifact_ref or not _SHA256.match(artifact_ref):
        return None
    try:
        raw_bytes = core.files.read(artifact_ref)
    except Exception:
        return None
    if len(raw_bytes) > _SUMMARY_READ_MAX:
        return {"_truncated": True, "bytes": len(raw_bytes), "artifact_ref": artifact_ref}
    raw = raw_bytes.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw)
    except ValueError:
        return raw[:_SUMMARY_PREVIEW_LIMIT]
    if isinstance(parsed, dict) and (
        tool.startswith("browser_") or (parsed.get("schema_version") == 1 and isinstance(parsed.get("data"), dict))
    ):
        return _compact_browser_summary_dict(tool, parsed)
    rendered = json.dumps(parsed, ensure_ascii=False, default=str)
    if len(rendered) <= _SUMMARY_PREVIEW_LIMIT:
        return parsed
    return _compact_value(parsed, depth=0)


def _tool_status(core, actor, session_id, args, dctx: _DispatchCtx | None = None):
    dctx = dctx or _DispatchCtx()
    run_id = str(args.get("run", ""))
    run = tool_runs.visible(core, actor, run_id)
    if run.session_id != session_id:
        raise NotFound("no such tool run")
    if dctx.poll_inline:
        wait_arg = args.get("wait")
        try:
            max_wait = _STATUS_POLL_MAX if wait_arg is None else max(0.0, min(float(wait_arg), _STATUS_POLL_MAX))
        except (TypeError, ValueError):
            max_wait = _STATUS_POLL_MAX
        deadline = time.monotonic() + max_wait
        while run.status in ("queued", "running") and time.monotonic() < deadline:
            time.sleep(min(_STATUS_POLL_STEP, max(0.05, deadline - time.monotonic())))
            run = tool_runs.visible(core, actor, run_id)
    payload: dict[str, Any] = {"run": run.id, "tool": run.tool, "status": run.status, "result": run.result_ref, "error": run.error}
    artifact_ref = str((run.args or {}).get("_artifact") or "") or (run.result_ref if _SHA256.match(run.result_ref or "") else "")
    shot_ref = str((run.args or {}).get("_screenshot") or "")
    if artifact_ref and _SHA256.match(artifact_ref):
        payload["artifact"] = artifact_ref
        preview = _read_summary_preview(core, run.tool, artifact_ref)
        if preview is not None:
            shot_ref = _attach_summary_fields(payload, preview, shot_ref)
        with core.db.session() as s:
            agent_sessions.record_artifact(s, session_id, artifact_ref)
            if shot_ref and _SHA256.match(shot_ref):
                agent_sessions.record_artifact(s, session_id, shot_ref)
    if shot_ref and _SHA256.match(shot_ref):
        payload["screenshot_ref"] = shot_ref
    return ToolResult(data=payload)


def _traffic_inventory(core, actor, session_id, args, _dctx=None):
    page = tool_runs.flows(core, actor, session_id, limit=200)
    seen: dict[tuple, dict] = {}
    for f in page.items:
        seen.setdefault((f.method, f.host, f.url), {"method": f.method, "host": f.host, "url": f.url, "status": f.status})
    return ToolResult(data={"endpoints": list(seen.values())})


def _traffic_search(core, actor, session_id, args, _dctx=None):
    needle = str(args.get("q", "")).lower()
    page = tool_runs.flows(core, actor, session_id, limit=200)
    hits = [{"id": f.id, "method": f.method, "url": f.url, "status": f.status} for f in page.items if needle in f.url.lower()]
    return ToolResult(data={"flows": hits[:50]})


def _traffic_inspect(core, actor, session_id, args, _dctx=None):
    flow = tool_runs.flow(core, actor, session_id, args.get("flow_id"))
    return ToolResult(data={"method": flow.method, "url": flow.url, "status": flow.status,
                            "request_headers": flow.req_headers, "response_headers": flow.resp_headers, "meta": flow.meta})


def _http_headers_audit(core, actor, session_id, args, _dctx=None):
    host_filter = str(args.get("host") or "").strip().lower()
    page = tool_runs.flows(core, actor, session_id, limit=100)
    seen: set[tuple[str, str]] = set()
    issues: list[dict[str, Any]] = []
    checked = 0
    for f in page.items:
        if f.verdict != "allowed" or not f.resp_headers:
            continue
        if host_filter and (f.host or "").lower() != host_filter:
            continue
        checked += 1
        req_hdrs = {str(k).lower(): str(v) for k, v in (f.req_headers or {}).items()}
        found = hdr_analyzer.audit_flow_headers(
            dict(f.resp_headers or {}),
            is_https=(f.url or "").lower().startswith("https://"),
            req_origin=req_hdrs.get("origin", ""),
            url=f.url,
            has_auth=bool(req_hdrs.get("authorization")),
            status=int(f.status or 0),
        )
        for issue in found:
            key = (issue["check"], f.host)
            if key not in seen:
                seen.add(key)
                issues.append(issue)
    return ToolResult(data={"flows_checked": checked, "issue_count": len(issues), "issues": issues[:40]})


def _read_flow_body(core: Core, ref: str, red: Redactor) -> tuple[str, int]:
    if not ref:
        return "", 0
    try:
        raw = core.files.read(ref)
        return red.scrub(raw.decode("utf-8", errors="replace")), len(raw)
    except Exception:
        return "", 0


def _scrub_headers(headers: dict | None, red: Redactor) -> dict[str, str]:
    return {
        str(k).lower(): red.scrub(f"{k}: {v}").partition(": ")[2]
        for k, v in (headers or {}).items()
    }


def _traffic_diff(core, actor, session_id, args, _dctx=None):
    flow_a = tool_runs.flow(core, actor, session_id, args.get("flow_a"))
    flow_b = tool_runs.flow(core, actor, session_id, args.get("flow_b"))
    red = Redactor(_load_session_vault(core, session_id))
    body_a, size_a = _read_flow_body(core, flow_a.resp_body_ref, red)
    body_b, size_b = _read_flow_body(core, flow_b.resp_body_ref, red)
    ha = _scrub_headers(flow_a.resp_headers, red)
    hb = _scrub_headers(flow_b.resp_headers, red)
    bdiff = diff_analyzer.diff_bodies(
        body_a[:20_000], body_b[:20_000],
        max_lines=60, fromfile=f"flow:{flow_a.id}", tofile=f"flow:{flow_b.id}",
    )
    return ToolResult(data={
        "flow_a": {"id": flow_a.id, "method": flow_a.method, "url": red.scrub(flow_a.url), "status": flow_a.status, "bytes": size_a},
        "flow_b": {"id": flow_b.id, "method": flow_b.method, "url": red.scrub(flow_b.url), "status": flow_b.status, "bytes": size_b},
        "same_status": flow_a.status == flow_b.status,
        "size_delta": size_b - size_a,
        "headers_diff": diff_analyzer.diff_headers(ha, hb),
        "json_diff": bdiff["json_diff"],
        "body_diff": bdiff["diff"][:1200],
    })


def _jwt_audit(core, actor, session_id, args, _dctx=None):
    vault = _load_session_vault(core, session_id)
    now = core.clock()
    tokens: list[dict[str, Any]] = []
    for entry in vault.manifest():
        ph = entry["placeholder"]
        raw = vault.inject(ph)
        if entry["kind"] != "jwt":
            hits = jwt_analyzer.find_embedded_jwts(raw)
            if not hits:
                continue
            raw = hits[0]
        report = jwt_analyzer.inspect_jwt(raw, now=now)
        if report is not None:
            tokens.append({"placeholder": ph, **report})
    return ToolResult(data={"jwt_count": len(tokens), "tokens": tokens[:25]})


def _load_session_vault(core: Core, session_id: str) -> Vault:
    try:
        from ..services.vault_store import VaultStore
        return VaultStore.from_core(core).load(session_id)
    except Exception:
        return Vault()


def _browser_extract_js_surface(core, actor, session_id, args, dctx: _DispatchCtx | None = None):
    dctx = dctx or _DispatchCtx()
    ref = str(args.get("ref", ""))
    if not agent_sessions.artifact_allowed(core, actor, session_id, ref):
        return ToolResult.fail("no such artifact")
    try:
        raw = core.files.read(ref)
    except (FileNotFoundError, ValueError):
        return ToolResult.fail("no such artifact")
    except Exception:
        return ToolResult.fail("artifact integrity check failed")
    red = Redactor(_load_session_vault(core, session_id))
    safe_js = red.scrub(raw.decode("utf-8", errors="replace"))[:60_000]
    static_info = js_analyzer_mod.extract(safe_js)
    payload: dict[str, Any] = {"ref": ref, **static_info}
    if dctx.js_analyzer is not None:
        analysis, note = dctx.js_analyzer(actor, session_id, safe_js)
        if analysis is not None:
            payload["llm_analysis"] = analysis
        elif note:
            payload["llm_note"] = note
    return ToolResult(data=payload)


# ── session tools (inline writes) ──

def _record_agent_finding(core, actor, session_id, args, _mode=None, _dctx=None):
    lab_id = _lab(core, actor, session_id)
    raw_port = args.get("port")
    port = int(raw_port) if raw_port is not None and str(raw_port).isdigit() else None
    saved = findings.record_agent_finding(
        core, actor, lab_id, session_id,
        title=str(args.get("title") or ""),
        target=str(args.get("target") or ""),
        severity=str(args.get("severity") or "medium"),
        port=port,
        url=str(args.get("url") or ""),
        cwe=str(args.get("cwe") or ""),
        description=str(args.get("description") or ""),
        remediation=str(args.get("remediation") or ""),
        evidence=str(args.get("evidence") or ""),
    )
    return ToolResult(content=f"recorded finding {saved['finding_id']}", data=saved)


def _activate_tools(core, actor, session_id, args, mode, dctx: _DispatchCtx | None = None):
    dctx = dctx or _DispatchCtx()
    raw_tools = args.get("tools")
    reason = str(args.get("reason") or "").strip()[:300]
    if not isinstance(raw_tools, list) or not raw_tools:
        return ToolResult.fail("activate_tools requires a non-empty list of tool names", code="invalid_arguments")
    accepted: list[str] = []
    rejected: dict[str, str] = {}
    for item in raw_tools[:10]:
        tname = str(item or "").strip()
        spec = tool_spec(tname)
        if spec is None or spec.is_session:
            rejected[tname or "(empty)"] = "unknown_or_session_tool"
        elif mode not in spec.modes:
            rejected[tname] = f"not_available_in_{mode.value}"
        elif not is_permitted(spec, dctx.allowed_caps):
            rejected[tname] = "forbidden"
        elif tname not in accepted:
            accepted.append(tname)
    meta = dctx.on_activate(accepted, reason) if (accepted and dctx.on_activate is not None) else {}
    data: dict[str, Any] = {"accepted": accepted, "rejected": rejected, **meta}
    summary = f"activated {len(accepted)} tool(s)" if accepted else "no tools activated"
    if accepted and mode in (Mode.EXECUTE, Mode.VALIDATE):
        view = agent_sessions.get(core, actor, session_id, messages=0)
        plan = from_dict_plan(view.row.plan)
        if plan and plan.current:
            allowed_in_task = set(plan.current.tools)
            blocked = [
                tname for tname in accepted
                if (spec := tool_spec(tname)) is not None
                and spec.klass not in (Klass.READ, Klass.SESSION)
                and tname not in allowed_in_task
            ]
            if blocked:
                data["not_in_current_task"] = blocked
                data["current_task"] = plan.current.id
                summary += (
                    f"; note: {blocked} are NOT in current task {plan.current.id} — "
                    f"call update_task(task_id='{plan.current.id}', status='done') to advance "
                    "or propose_plan to add them before invoking"
                )
    return ToolResult(content=summary, data=data)


def _ask_user(core, actor, session_id, args, _mode=None, _dctx=None):
    question = str(args.get("question", "")).strip()
    options = [str(o) for o in (args.get("options") or [])][:4]
    if not question or not 2 <= len(options) <= 4:
        return ToolResult.fail("ask_user needs a question and 2 to 4 options")
    return ToolResult(content="asked", ask={"question": question, "options": options})


def _propose_plan(core, actor, session_id, args, _mode=None, _dctx=None):
    if "_not_json" in args:
        return ToolResult.fail(
            "the plan arguments were not valid JSON; resend propose_plan with a JSON "
            'object like {"goal": ..., "phases": [{"title": ..., "tasks": [{...}]}]}'
        )
    try:
        plan = plan_from_args(args)
    except (KeyError, ValueError, TypeError, AttributeError) as e:
        return ToolResult.fail(f"the plan is malformed: {e}")
    result = agent_plans.propose(core, actor, session_id, plan)
    return ToolResult(content=f"proposed revision {result.rev}", data={"rev": result.rev, "tasks": len(result.tasks)})


def _update_task(core, actor, session_id, args, _mode=None, _dctx=None):
    plan = agent_plans.update_task(
        core, actor, session_id,
        str(args.get("task_id", "")), str(args.get("status", "")), str(args.get("note", "")),
    )
    current = plan.current
    return ToolResult(content="task updated", data={"current": current.id if current else None})


def _remember(core, actor, session_id, args, _mode=None, _dctx=None):
    memory = agent_sessions.remember(core, actor, session_id, str(args.get("note", "")), str(args.get("kind", "note")))
    counts = {k: len(v) for k, v in memory.items() if k in agent_sessions.MEMORY_KINDS and isinstance(v, list)}
    return ToolResult(content="noted", data={"memory": counts})


def plan_from_args(args: dict[str, Any]) -> Plan:
    """Turn the model's JSON into a domain Plan (existing open task ids may be preserved across revisions)."""
    kind = PlanKind(args.get("kind", "full"))
    phases = []
    for p in args.get("phases", []):
        if not isinstance(p, dict):
            raise ValueError("each phase must be an object with a title and a list of tasks")
        tasks = []
        for t in p.get("tasks", []):
            if not isinstance(t, dict):
                raise ValueError("each task must be an object with at least a title")
            tasks.append(Task(
                id=str(t.get("id", "")).strip(), title=str(t.get("title", "")), why=str(t.get("why", "")),
                klass=Klass(t.get("klass", "read")), tools=list(t.get("tools", [])),
                targets=list(t.get("targets", [])), max_calls=int(t.get("max_calls", 0) or 0),
                done_when=str(t.get("done_when", "")),
            ))
        phases.append(Phase(str(p.get("title", "")), tasks))
    return Plan(0, kind, str(args.get("goal", "")), phases)


def _lab(core: Core, actor: Actor, session_id: str) -> str:
    return agent_sessions.get(core, actor, session_id, messages=0).row.lab_id


_READ = {
    "list_assets": _list_assets,
    "list_findings": _list_findings,
    "read_scan": _read_scan,
    "get_coverage": _get_coverage,
    "read_artifact": _read_artifact,
    "tool_status": _tool_status,
    "traffic_inventory": _traffic_inventory,
    "traffic_search": _traffic_search,
    "traffic_inspect": _traffic_inspect,
    "traffic_diff": _traffic_diff,
    "http_headers_audit": _http_headers_audit,
    "jwt_audit": _jwt_audit,
    "browser_extract_js_surface": _browser_extract_js_surface,
}
_SESSION = {
    "ask_user": _ask_user,
    "propose_plan": _propose_plan,
    "update_task": _update_task,
    "remember": _remember,
    "record_agent_finding": _record_agent_finding,
    "activate_tools": _activate_tools,
}
