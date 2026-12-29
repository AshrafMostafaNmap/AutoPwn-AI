"""The agent's tool runs: submit a scoped tool, follow it, read its flows.

Submit order is fixed by R15: the **plan contract** is checked first (is this tool and target part
of the current task?), and only then the **policy** (lab open, window, permission, scope on the
resolved IPs). A call the contract refuses never becomes a row and never reaches the queue.
"""
from __future__ import annotations

from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db.paging import Page, page
from ..db.tables import AgentSession, FindingRow, HttpFlow, ToolRun, User, new_id
from ..domain.agent_plan import Klass, Plan, from_dict_plan, refusal
from ..domain.scope import InvalidTarget
from . import agent_sessions, alerts, audit, events, permissions, policy
from .access import access_to
from .core import Actor, Core
from .errors import Conflict, Forbidden, Invalid, NotFound, TooMany
from .queue import TOOL
from .toolcatalog import get as tool_spec

QUEUED = ("queued", "awaiting_approval", "running")
MAX_ACTIVE_TOOL_RUNS = 2                        # R13 / G65: at most 2 concurrent agent tools per user
_INACTIVE_CONTRACT_STATUSES = ("denied", "cancelled")


def _http_host(raw_url: str, *, field_name: str = "url") -> str:
    text = str(raw_url).strip()
    if not text:
        return ""
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise Invalid(f"{field_name} must use http:// or https:// with a valid host", "invalid_scheme")
    return parts.hostname


def _append_url_hosts(out: list[str], raw: object, *, field_name: str) -> None:
    if isinstance(raw, str) and raw.strip():
        out.append(_http_host(raw, field_name=field_name))
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, str) and item.strip():
                out.append(_http_host(item, field_name=field_name))


def _append_browser_arg_hosts(out: list[str], tool: str, args: dict) -> None:
    if tool == "browser_eval_capture" and isinstance(args.get("params"), dict):
        _append_url_hosts(out, args["params"].get("url"), field_name="params.url")
    if tool == "browser_inspect_network":
        if isinstance(args.get("rule"), dict) and args["rule"].get("set_url"):
            _append_url_hosts(out, args["rule"]["set_url"], field_name="rule.set_url")
        if args.get("set_url"):
            _append_url_hosts(out, args["set_url"], field_name="set_url")
        if args.get("target_url"):
            _append_url_hosts(out, args["target_url"], field_name="target_url")
    if tool == "browser_inspect_storage":
        if isinstance(args.get("cookie"), dict) and args["cookie"].get("url"):
            _append_url_hosts(out, args["cookie"]["url"], field_name="cookie.url")
        if args.get("cookie_url"):
            _append_url_hosts(out, args["cookie_url"], field_name="cookie_url")
        if isinstance(args.get("cookies"), list):
            for cookie in args["cookies"]:
                if isinstance(cookie, dict) and cookie.get("url"):
                    _append_url_hosts(out, cookie["url"], field_name="cookies.url")


def _extract_target_hosts(tool: str, args: dict) -> list[str]:
    """Extract every target host/IP from all target/URL fields; reject non-http(s) URL schemes."""
    out: list[str] = []
    raw_targets = args.get("targets")
    if isinstance(raw_targets, list):
        out.extend(str(t) for t in raw_targets if str(t).strip())
    elif raw_targets:
        out.append(str(raw_targets))
    if args.get("target"):
        out.append(str(args["target"]))
    if args.get("domain"):
        out.append(str(args["domain"]))
    for key in ("url", "urls"):
        if key in args and args[key]:
            _append_url_hosts(out, args[key], field_name=key)
    _append_browser_arg_hosts(out, tool, args)
    return list(dict.fromkeys(out))


def _check_tool_limit(s: Session, actor: Actor) -> None:
    s.scalars(select(User.id).where(User.id == actor.id).with_for_update(key_share=True)).one()
    active = s.scalar(select(func.count()).select_from(ToolRun).where(
        ToolRun.owner_id == actor.id, ToolRun.status.in_(("queued", "running")))) or 0
    if active >= MAX_ACTIVE_TOOL_RUNS:
        raise TooMany("you already have 2 active tool runs; wait for one to finish", "tool_limit")


def _queue_run(core: Core, run_id: str, queue: str) -> None:
    try:
        core.queue.send(TOOL, run_id, queue=queue)
    except Exception as e:
        with core.db.session() as s:
            failed = s.get(ToolRun, run_id)
            if failed is not None:
                failed.status = "failed"
                failed.error = "the task queue is not reachable"
                failed.finished_at = core.clock()
        raise Conflict("the task queue is not reachable, try again shortly", "queue_unavailable") from e


def _resolve_targets_for_submit(
    session: AgentSession,
    spec,
    args: dict,
    targets: list[str],
    hosts: dict,
    resolver: policy.Resolver,
) -> tuple[list[str], dict[str, list[str]], list[str]]:
    explicit_url = any(args.get(k) for k in ("url", "urls"))
    effective = list(targets)
    if not effective and not explicit_url and spec.queue == "browser":
        plan = from_dict_plan(session.plan)
        if plan and plan.current and plan.current.targets:
            effective = list(plan.current.targets)
    try:
        resolved = policy.resolve(effective, hosts, resolver) if spec.scoped else {}
    except InvalidTarget as e:
        raise Invalid(str(e), "invalid_target") from None
    return effective, resolved, [ip for found in resolved.values() for ip in found]


def _persist_submitted_run(
    core: Core,
    s: Session,
    actor: Actor,
    session: AgentSession,
    access,
    spec,
    tool: str,
    args: dict,
    ips: list[str],
    targets: list[str],
) -> tuple[str, bool]:
    intrusive = spec.klass is Klass.INTRUSIVE
    needs_approval = intrusive and not policy.should_auto_approve(access, spec.klass)
    if not needs_approval:
        _check_tool_limit(s, actor)
    status = "awaiting_approval" if needs_approval else "queued"
    run = ToolRun(
        id=new_id(), lab_id=session.lab_id, owner_id=actor.id, session_id=session.id,
        task_ref=_current_task(session), tool=tool, args={**args, "_resolved": ips},
        klass=spec.klass.value, queue=spec.queue, status=status, created_at=core.clock(),
    )
    s.add(run)
    s.flush()
    if needs_approval:
        _await_approval(core, s, session, run, ips)
    elif intrusive:
        audit.record(
            core, s, actor, "agent.tool_auto_approved", session.lab_id,
            session=session.id, tool=tool, run=run.id, targets=ips or targets,
            autonomy_mode=access.autonomy_mode, auto_approve_intrusive=access.auto_approve_intrusive,
        )
    audit.record(
        core, s, actor, "agent.tool_submitted", session.lab_id, session=session.id, tool=tool,
        run=run.id, targets=ips or targets, autonomy_mode=access.autonomy_mode,
    )
    return run.id, needs_approval


def submit(core: Core, actor: Actor, session_id: str, tool: str, args: dict, *,
           resolver: policy.Resolver = policy.dns) -> ToolRun:
    """Check permissions, contract, then policy, then queue (R15). Respects `cyber_range_auto`."""
    spec = tool_spec(tool)
    if spec is None or spec.klass in (Klass.READ, Klass.SESSION):
        raise Invalid(f"'{tool}' is not a tool that runs in the worker", "not_a_tool")
    raw_targets = _extract_target_hosts(tool, args)
    refused = ""
    denied = None
    cap_denied = False
    run_id = lab_id = None
    needs_approval = spec.klass is Klass.INTRUSIVE
    with core.db.session() as s:
        session = agent_sessions.require_writable_session(s, actor, session_id, lock=True)
        lab_id = session.lab_id
        access = access_to(s, actor, lab_id)
        if spec.capability and spec.capability not in permissions.permitted_capabilities(s, actor, lab_id):
            cap_denied = True
            audit.record(core, s, actor, "agent.tool_refused", lab_id, session=session_id,
                         tool=tool, reason=f"capability '{spec.capability}' denied")
        else:
            targets, resolved, ips = _resolve_targets_for_submit(session, spec, args, raw_targets, access.lab.hosts, resolver)
            refused = _contract(s, session, tool, ips)
            if not refused and spec.scoped:
                denied = policy.check(s, actor, lab_id, spec.techniques, targets, action="agent.chat",
                                      resolver=resolver, now=core.clock(), resolved=resolved)
            if refused:
                audit.record(core, s, actor, "agent.tool_refused", lab_id, session=session_id, tool=tool, reason=refused)
            elif denied is not None and not denied.allowed:
                audit.record(core, s, actor, "agent.tool_refused", lab_id, session=session_id, tool=tool,
                             reason=denied.reason or denied.code)
            elif denied is None or denied.allowed:
                run_id, needs_approval = _persist_submitted_run(
                    core, s, actor, session, access, spec, tool, args, ips, targets,
                )
    if cap_denied:
        raise Forbidden(f"'{tool}' is not permitted for your account", "forbidden")
    if refused:
        raise Forbidden(refused, "not_in_task")
    if denied is not None and not denied.allowed:
        raise denied.error()
    events.publish(core, lab_id, "tool_run.updated", owner=actor.id, session=session_id, run=run_id, tool=tool,
                   status="awaiting_approval" if needs_approval else "queued")
    if needs_approval:
        events.publish(core, lab_id, "approvals.changed")
        events.publish(core, lab_id, "alerts.changed")
    else:
        _queue_run(core, run_id, spec.queue)
    return visible(core, actor, run_id)


def _await_approval(core: Core, s, session: AgentSession, run: ToolRun, ips: list[str]) -> None:
    """An intrusive tool asks a supervisor and the current task waits (R3, G16). No worker is held."""
    from ..db.tables import Approval
    from ..domain.agent_plan import TaskStatus, from_dict_plan, move
    finding_id = run.args.get("finding_id")
    if finding_id:
        finding = s.get(FindingRow, finding_id)
        if finding is None or finding.lab_id != session.lab_id or finding.owner_id != session.owner_id:
            raise NotFound("no such finding")
    target = (ips or run.args.get("targets") or [""])[0]
    approval = Approval(lab_id=session.lab_id, tool_run_id=run.id, finding_id=finding_id,
                        technique=run.tool, target=target,
                        requested_by=session.owner_id, created_at=core.clock())
    s.add(approval)
    s.flush()
    run.approval_id = approval.id
    alerts.add(core, s, session.lab_id, "approval_requested", f"{run.tool} on {target} needs an approval")
    plan = from_dict_plan(session.plan)
    if plan and plan.current and plan.current.status is TaskStatus.IN_PROGRESS:
        move(plan.current, TaskStatus.AWAITING_APPROVAL)
        from ..domain import to_dict
        session.plan, session.plan_rev = to_dict(plan), plan.rev
        session.mode = "validate"
    s.flush()


def _current_task(session: AgentSession) -> str | None:
    plan = from_dict_plan(session.plan)
    return plan.current.id if plan and plan.current else None


def _contract(s: Session, session: AgentSession, tool: str, ips: list[str]) -> str:
    plan: Plan | None = from_dict_plan(session.plan)
    calls = 0
    if plan and plan.current:
        calls = s.scalar(select(func.count()).select_from(ToolRun).where(
            ToolRun.session_id == session.id,
            ToolRun.task_ref == plan.current.id,
            ToolRun.status.notin_(_INACTIVE_CONTRACT_STATUSES),
        )) or 0
    return refusal(plan, session.approved_rev, tool, ips, calls=calls)


def visible(core: Core, actor: Actor, run_id: str) -> ToolRun:
    with core.db.session() as s:
        run = s.get(ToolRun, run_id)
        if run is None or run.owner_id != actor.id:
            raise NotFound("no such tool run")
        return run


def listing(core: Core, actor: Actor, session_id: str, *, limit: int = 50, after: str | None = None) -> Page[ToolRun]:
    with core.db.session() as s:
        agent_sessions.mine_locked(s, actor, session_id)
        query = select(ToolRun).where(ToolRun.session_id == session_id)
        return page(s, query, (ToolRun.created_at, ToolRun.id), limit=limit, after=after, descending=False)


def flows(core: Core, actor: Actor, session_id: str, *, limit: int = 50, after: str | None = None) -> Page[HttpFlow]:
    """The HTTP the proxy recorded for this session (read-only; the owner's own)."""
    with core.db.session() as s:
        agent_sessions.mine_locked(s, actor, session_id)
        query = select(HttpFlow).where(HttpFlow.session_id == session_id)
        return page(s, query, (HttpFlow.ts, HttpFlow.id), limit=limit, after=after)


def flow(core: Core, actor: Actor, session_id: str, flow_id) -> HttpFlow:
    """One flow by id, scoped to this session and owner. A bad id is just 'no such flow' (R15, N5)."""
    try:
        fid = int(flow_id)
    except (TypeError, ValueError):
        raise NotFound("no such flow") from None
    with core.db.session() as s:
        agent_sessions.mine_locked(s, actor, session_id)
        row = s.scalars(select(HttpFlow).where(HttpFlow.id == fid, HttpFlow.session_id == session_id,
                                               HttpFlow.owner_id == actor.id)).one_or_none()
        if row is None:
            raise NotFound("no such flow")
        return row


def flow_detail(core: Core, actor: Actor, flow_id, *, max_preview: int = 8000) -> tuple[HttpFlow, str, str]:
    """One recorded flow by id, strictly owner-scoped, with redacted body previews (T11.2, N2)."""
    from ..domain.redaction import Redactor
    from ..domain.vault import Vault
    try:
        fid = int(flow_id)
    except (TypeError, ValueError):
        raise NotFound("no such flow") from None
    with core.db.session() as s:
        row = s.scalars(select(HttpFlow).where(HttpFlow.id == fid, HttpFlow.owner_id == actor.id)).one_or_none()
        if row is None:
            raise NotFound("no such flow")
    vault = Vault()
    if row.session_id:
        try:
            from .vault_store import VaultStore
            vault = VaultStore.from_core(core).load(row.session_id)
        except Exception:
            import logging
            logging.getLogger(__name__).warning("failed loading session vault %s for flow detail", row.session_id, exc_info=True)
    red = Redactor(vault)

    def preview(ref: str) -> str:
        if not ref:
            return ""
        try:
            data = core.files.read(ref)
        except Exception:
            return ""
        # Scrub full stored text BEFORE slicing so secrets straddling max_preview cannot leak.
        return red.scrub(data.decode("utf-8", errors="replace"))[:max_preview]

    return row, preview(row.req_body_ref), preview(row.resp_body_ref)
