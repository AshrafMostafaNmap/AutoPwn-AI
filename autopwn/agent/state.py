"""The state block rebuilt before every model call (docs/architecture/04-agent.md section 4.4).

Research blames pentest-agent failure mostly on lost context, so the state lives in the database
and is shown afresh each turn instead of trusting the conversation's memory. The block is built by
code and kept small (about 2000 tokens): the user and lab, the effective scope, the mode and its
tools, the whole plan one line per task with the current task in detail, a lab summary, the working
memory, and what budget is left. Detail beyond this comes from the read tools, not from the prompt.
"""
from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select

from ..db.tables import AgentSession, HttpFlow, ToolRun
from ..domain.agent_plan import Plan, TaskStatus, from_dict_plan, mode_of
from ..services import assets, findings, labs, skills
from ..services.core import Actor, Core
from ..services.toolcatalog import offered

MAX_CHARS = 8000                        # ~2000 tokens
_MARK = {TaskStatus.PENDING: "□", TaskStatus.IN_PROGRESS: "▶", TaskStatus.AWAITING_APPROVAL: "⏸",
         TaskStatus.DONE: "✓", TaskStatus.FAILED: "✕", TaskStatus.SKIPPED: "–"}


@dataclass(frozen=True)
class Budget:
    tokens_left: int | None             # None = no limit
    calls_left: int
    steps_left: int


def block(core: Core, actor: Actor, session: AgentSession, budget: Budget) -> str:
    view = labs.get(core, actor, session.lab_id)
    access = view.access
    plan = from_dict_plan(session.plan)
    mode = mode_of(plan, session.approved_rev)
    lines = [f"## You\n- {actor.username} ({access.role}) in lab \"{view.lab.name}\"",
             f"- techniques allowed here: {', '.join(access.techniques()) or 'none'}",
             f"- in scope: {', '.join(access.scope.in_scope) or 'nothing'}",
             f"- excluded: {', '.join(access.scope.out_of_scope) or 'nothing'}",
             f"\n## Mode: {mode.value}",
             f"- tools you can use now: {', '.join(s.name for s in offered(mode, _task_tools(plan)))}"]
    lines.append(_plan_lines(plan))
    lines.append(_recent_actions(core, session.id))
    lines.append(_web_surface(core, session.id))
    lines.append(_lab_summary(core, actor, session.lab_id))
    lines.append(_skill_hints(core, actor, session.lab_id))
    lines.append(_memory(session))
    left = "no limit" if budget.tokens_left is None else f"{budget.tokens_left:,} tokens"
    lines.append(f"\n## Budget\n- {left}, {budget.calls_left} model calls and {budget.steps_left} steps left this turn")
    return "\n".join(part for part in lines if part)[:MAX_CHARS]


def _task_tools(plan: Plan | None) -> tuple[str, ...]:
    return tuple(plan.current.tools) if plan and plan.current else ()


def _run_target(args: dict) -> str:
    for key in ("url", "target"):
        if args.get(key):
            return str(args[key])
    for key in ("targets", "_resolved"):
        v = args.get(key)
        if isinstance(v, list) and v:
            return str(v[0])
    return ""


def _recent_actions(core: Core, session_id: str, limit: int = 8) -> str:
    """The last few tool runs and their outcomes, so each turn the model sees what it tried and what
    failed (incl. async browser/scan runs that complete after the turn that queued them). Lost context
    is the main pentest-agent failure mode, and a bare failure the model never sees makes it repeat."""
    with core.db.session() as s:
        rows = list(s.scalars(
            select(ToolRun).where(ToolRun.session_id == session_id)
            .order_by(ToolRun.created_at.desc(), ToolRun.id.desc()).limit(limit)
        ).all())
    if not rows:
        return ""
    lines = ["\n## Recent actions (newest first — react to these; never repeat a failed call unchanged)"]
    for r in rows:
        tgt = _run_target(r.args or {})
        tgt = f" {tgt}" if tgt else ""
        detail = f" — {r.error.strip()[:200]}" if (r.status == "failed" and r.error) else ""
        lines.append(f"- {r.tool}{tgt}: {r.status}{detail}")
    return "\n".join(lines)


def _vault_and_redactor(core: Core, session_id: str):
    from ..domain.redaction import Redactor
    from ..domain.vault import Vault
    try:
        from ..services.vault_store import VaultStore
        vault = VaultStore.from_settings(core.settings).load(session_id)
    except Exception:
        vault = Vault()
    return vault, Redactor(vault)


def _clean_prompt_text(text: str, limit: int = 80) -> str:
    return "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in text).strip()[:limit]


def _web_surface(core: Core, session_id: str, limit: int = 6) -> str:
    """Compact summary of recorded HTTP traffic and vaulted session secrets (zero secret values)."""
    from urllib.parse import urlsplit
    with core.db.session() as s:
        flows = list(s.execute(
            select(HttpFlow.verdict, HttpFlow.method, HttpFlow.url, HttpFlow.status)
            .where(HttpFlow.session_id == session_id)
            .order_by(HttpFlow.ts.desc(), HttpFlow.id.desc()).limit(200)
        ).all())
    vault, red = _vault_and_redactor(core, session_id)
    vault_count = len(vault)
    if not flows and vault_count == 0:
        return ""
    allowed = sum(1 for verdict, _m, _u, _st in flows if verdict == "allowed")
    denied = len(flows) - allowed
    parts = [f"\n## Web surface\n- flows: {allowed} allowed, {denied} denied"]
    if vault_count:
        noun = "token" if vault_count == 1 else "tokens"
        parts.append(f"- session vault: {vault_count} vaulted {noun} (use «secret:...» placeholders; run `jwt_audit` for JWTs)")
    seen_ep: list[str] = []
    for verdict, method, url, status in flows:
        if verdict != "allowed":
            continue
        path = _clean_prompt_text(red.scrub(urlsplit(url or "").path or "/"), 80)
        entry = f"{method} {path} ({status})"
        if entry not in seen_ep:
            seen_ep.append(entry)
        if len(seen_ep) >= limit:
            break
    if seen_ep:
        parts.append("- recent endpoints: " + ", ".join(seen_ep))
    return "\n".join(parts)[:600]


def _plan_lines(plan: Plan | None) -> str:
    if plan is None or not plan.tasks:
        return "\n## Plan\n- none yet. Converse with the operator, inspect in-scope targets and lab data, and propose a plan only when actionable work is agreed."
    rows = [f"## Plan (revision {plan.rev}, {plan.kind.value})\n- goal: {plan.goal}"]
    for phase in plan.phases:
        rows.append(f"**{phase.title}**")
        for t in phase.tasks:
            meta = f" [{', '.join(t.tools)} → {', '.join(t.targets)}]" if (t.tools or t.targets) else ""
            rows.append(f"  {_MARK[t.status]} {t.id} {t.title}{meta}")
    if (task := plan.current) is not None:
        rows.append(f"\n### Current task {task.id}: {task.title}")
        rows.append(f"- why: {task.why}" if task.why else "")
        rows.append(f"- tools: {', '.join(task.tools)} · targets: {', '.join(task.targets)} · up to {task.max_calls} calls")
        rows.append(f"- done when: {task.done_when}" if task.done_when else "")
    return "\n".join(r for r in rows if r)


def _lab_summary(core: Core, actor: Actor, lab_id: str) -> str:
    top = findings.listing(core, actor, lab_id, limit=5).items
    cov = assets.coverage(core, actor, lab_id)
    gaps = [c for c in cov if c["gaps"]]
    rows = ["\n## Lab so far"]
    rows.append(f"- {len(cov)} host(s); {len(gaps)} still have gaps")
    if top:
        rows.append("- highest-risk findings:")
        rows += [f"  - {f.row.title} on {f.address}{f':{f.port}' if f.port else ''} ({f.row.band}, risk {f.row.risk_score})" for f in top]
    if gaps:
        rows.append("- gaps: " + "; ".join(f"{c['address']}: {', '.join(c['gaps'])}" for c in gaps[:8]))
    return "\n".join(rows)


def _skill_hints(core: Core, actor: Actor, lab_id: str) -> str:
    """Compact list of service-matched `/slug` methodologies available in this lab (T9.12, P13.5)."""
    page = assets.listing(core, actor, lab_id, limit=50)
    names = {sv.name for a in page.items for sv in a.services if sv.name}
    matched = skills.for_services(core, actor, names) if names else skills.listing(core, actor)[:5]
    if not matched:
        return ""
    return "\n## Available skills\n- " + ", ".join(f"/{s.slug}" for s in matched[:6])


def _memory(session: AgentSession) -> str:
    memory = session.memory or {}
    rows: list[str] = []
    if summary := str(memory.get("summary") or "").strip():
        rows.append(f"\n## Session Summary\n{summary}")
    kinds = ("inventory", "hypothesis", "tried", "note")             # 'artifacts'/'summary' are code-managed
    if any(memory.get(k) for k in kinds):
        rows.append("\n## Working memory")
        for kind in kinds:
            for item in (memory.get(kind) or [])[-8:]:
                rows.append(f"- [{kind}] {item}")
    return "\n".join(rows)
