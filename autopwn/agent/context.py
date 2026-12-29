"""Priority-budgeted state block, persistent `/skill` state, and sliding visual window."""
from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any
from urllib.parse import urlsplit

from pydantic_ai.messages import BinaryImage, ModelMessage, ModelRequest, UserPromptPart
from sqlalchemy import select

from ..db.tables import AgentSession, HttpFlow, ToolRun
from ..domain.agent_plan import Mode, Plan, TaskStatus, from_dict_plan, mode_of
from ..llm import Message
from ..services import assets, findings, labs, permissions, skills, toolcatalog
from ..services.core import Actor, Core
from . import prompts, recon
from .deps import Budget

MAX_STATE_CHARS = 8000
P0_BUDGET = 1600
P1_BUDGET = 2400
P2_BUDGET = 1600
P3_BUDGET = 1500
P4_BUDGET = 900
SKILL_MAX_CHARS = 4500
MAX_VISIBLE_IMAGES = 2

_MARK = {
    TaskStatus.PENDING: "□", TaskStatus.IN_PROGRESS: "▶", TaskStatus.AWAITING_APPROVAL: "⏸",
    TaskStatus.DONE: "✓", TaskStatus.FAILED: "✕", TaskStatus.SKIPPED: "–",
}
_MENTION_RX = re.compile(r"(?:^|\s)@([a-zA-Z][a-zA-Z0-9_]{1,47})\b")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_CLEAR_SKILL_CMDS = frozenset({"/off", "/clear-skill"})


def _clip(text: str, limit: int) -> str:
    if limit <= 0 or not text:
        return ""
    if len(text) <= limit:
        return text
    if limit <= 16:
        return text[:limit]
    return text[: limit - 12].rstrip() + "\n...[clipped]"


def _recon_line(session: AgentSession) -> str:
    raw = (session.memory or {}).get("recon_rounds")
    if not isinstance(raw, list) or not raw:
        return ""
    rounds: list[recon.Round] = []
    for item in raw:
        if isinstance(item, dict) and "gaps" in item and "new" in item:
            try:
                rounds.append(recon.Round(int(item["gaps"]), int(item["new"])))
            except (TypeError, ValueError):
                continue
    if not rounds:
        return ""
    stop, why = recon.should_stop(rounds)
    status = f"stop ({why})" if stop else "continue"
    return f"- recon: round {len(rounds)}/{recon.MAX_ROUNDS} — {status}"


def _p0_section(
    actor: Actor,
    view: Any,
    mode: Mode,
    active_names: list[str],
    budget: Budget,
    session: AgentSession,
) -> str:
    access = view.access
    left = "no limit" if budget.tokens_left is None else f"{budget.tokens_left:,} tokens"
    lines = [
        f"## You\n- {actor.username} ({access.role}) in lab \"{view.lab.name}\"",
        f"- techniques allowed here: {', '.join(access.techniques()) or 'none'}",
        f"- autonomy: {access.autonomy_mode}"
        + (f" (auto_approve_intrusive={str(access.auto_approve_intrusive).lower()})" if access.autonomy_mode == "cyber_range_auto" else ""),
        f"- in scope: {', '.join(access.scope.in_scope) or 'nothing'}",
        f"- excluded: {', '.join(access.scope.out_of_scope) or 'nothing'}",
        f"\n## Mode: {mode.value}",
        f"- active tools ({len(active_names)}/{toolcatalog.MAX_ACTIVE}): {', '.join(active_names) or 'none'}",
        f"\n## Budget\n- {left}, {budget.calls_left} model calls and {budget.steps_left} steps left this turn",
    ]
    if rline := _recon_line(session):
        lines.append(rline)
    return _clip("\n".join(lines), P0_BUDGET)


def _plan_section(plan: Plan | None) -> str:
    if plan is None or not plan.tasks:
        return (
            "## Plan\n- none yet. Converse with the operator, inspect in-scope targets and lab data, "
            "and propose a plan only when actionable work is agreed."
        )
    rows = [f"## Plan (revision {plan.rev}, {plan.kind.value})\n- goal: {plan.goal}"]
    for phase in plan.phases:
        rows.append(f"**{phase.title}**")
        for t in phase.tasks:
            meta = f" [{', '.join(t.tools)} → {', '.join(t.targets)}]" if (t.tools or t.targets) else ""
            rows.append(f"  {_MARK[t.status]} {t.id} {t.title}{meta}")
    if (task := plan.current) is not None:
        rows.append(f"\n### Current task {task.id}: {task.title}")
        if task.why:
            rows.append(f"- why: {task.why}")
        rows.append(f"- tools: {', '.join(task.tools)} · targets: {', '.join(task.targets)} · up to {task.max_calls} calls")
        if task.done_when:
            rows.append(f"- done when: {task.done_when}")
    return _clip("\n".join(rows), P1_BUDGET)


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
    with core.db.session() as s:
        rows = list(s.scalars(
            select(ToolRun).where(ToolRun.session_id == session_id)
            .order_by(ToolRun.created_at.desc(), ToolRun.id.desc()).limit(limit)
        ).all())
    if not rows:
        return ""
    lines = ["## Recent actions (newest first — cite exact run= IDs; never repeat a completed or failed call unchanged)"]
    for r in rows:
        args = r.args or {}
        tgt = _run_target(args)
        tgt_s = f" {tgt}" if tgt else ""
        task_s = f" [{r.task_ref}]" if r.task_ref else ""
        res_ref = str(r.result_ref or "")
        art_sha = res_ref if _SHA256.match(res_ref) else str(args.get("_artifact") or "")
        art_s = f" artifact={art_sha}" if _SHA256.match(art_sha) else ""
        shot_sha = str(args.get("_screenshot") or "")
        shot_s = f" shot={shot_sha}" if _SHA256.match(shot_sha) else ""
        detail = f" — {r.error.strip()[:160]}" if (r.status == "failed" and r.error) else ""
        lines.append(f"- run={r.id} {r.tool}{tgt_s}{task_s}: {r.status}{art_s}{shot_s}{detail}")
    return "\n".join(lines)


def _vault_and_redactor(core: Core, session_id: str):
    from ..domain.redaction import Redactor
    from ..domain.vault import Vault
    try:
        from ..services.vault_store import VaultStore
        vault = VaultStore.from_core(core).load(session_id)
    except Exception:
        vault = Vault()
    return vault, Redactor(vault)


def _clean_prompt_text(text: str, limit: int = 80) -> str:
    return "".join(ch if ord(ch) >= 32 and ord(ch) != 127 else " " for ch in text).strip()[:limit]


def _web_surface(core: Core, session_id: str, limit: int = 6) -> str:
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
    parts = [f"## Web surface / DevTools\n- flows: {allowed} allowed, {denied} denied"]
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


def _p2_section(core: Core, session_id: str) -> str:
    parts = [p for p in (_recent_actions(core, session_id), _web_surface(core, session_id)) if p]
    return _clip("\n\n".join(parts), P2_BUDGET)


def _p3_section(session: AgentSession) -> str:
    memory = session.memory or {}
    rows: list[str] = []
    if summary := str(memory.get("summary") or "").strip():
        rows.append(f"## Session Summary\n{summary[:900]}")
    kinds = ("inventory", "hypothesis", "tried", "note")
    if any(memory.get(k) for k in kinds):
        rows.append("## Working memory")
        for kind in kinds:
            for item in (memory.get(kind) or [])[-6:]:
                rows.append(f"- [{kind}] {str(item)[:180]}")
    return _clip("\n".join(rows), P3_BUDGET)


def _p4_section(core: Core, actor: Actor, lab_id: str, mode: Mode) -> str:
    top = findings.listing(core, actor, lab_id, limit=5).items
    cov = assets.coverage(core, actor, lab_id)
    gaps = [c for c in cov if c["gaps"]]
    rows = [f"## Lab so far\n- {len(cov)} host(s); {len(gaps)} still have gaps"]
    if top:
        rows.append("- highest-risk findings:")
        rows += [
            f"  - {f.row.title} on {f.address}{f':{f.port}' if f.port else ''} ({f.row.band}, risk {f.row.risk_score})"
            for f in top
        ]
    if gaps:
        rows.append("- gaps: " + "; ".join(f"{c['address']}: {', '.join(c['gaps'])}" for c in gaps[:6]))
    page = assets.listing(core, actor, lab_id, limit=50)
    names = {sv.name for a in page.items for sv in a.services if sv.name}
    matched = (
        skills.for_services(core, actor, names, mode=mode.value)
        if names
        else skills.listing(core, actor, mode=mode.value)[:5]
    )
    if matched:
        rows.append("\n## Available skills\n- " + ", ".join(f"/{s.slug}" for s in matched[:6]))
    return _clip("\n".join(rows), P4_BUDGET)


def _assemble_budgeted(
    p0: str,
    p1: str,
    directory: str,
    p2: str,
    p3: str,
    p4: str,
    *,
    max_chars: int = MAX_STATE_CHARS,
) -> str:
    """Guarantee P0, P1, and Tier 1 directory survive intact by trimming P4 -> P3 -> P2 first."""
    sections = [p0, p1, directory, p2, p3, p4]

    def _join(parts: list[str]) -> str:
        return "\n\n".join(p for p in parts if p)

    total = len(_join(sections))
    if total <= max_chars:
        return _join(sections)

    for idx in (5, 4, 3):  # trim P4, then P3, then P2; never P0/P1/directory
        overflow = len(_join(sections)) - max_chars
        if overflow <= 0:
            break
        cur = sections[idx]
        if not cur:
            continue
        new_len = max(0, len(cur) - overflow - 2)
        sections[idx] = _clip(cur, new_len) if new_len >= 40 else ""

    joined = _join(sections)
    if len(joined) <= max_chars:
        return joined
    # Last resort only if directory itself is enormous; P0 and P1 stay untouched.
    fixed_len = len(_join([p0, p1])) + 2
    dir_room = max(0, max_chars - fixed_len)
    return _join([p0, p1, _clip(directory, dir_room)])


def block(
    core: Core,
    actor: Actor,
    session: AgentSession,
    budget: Budget,
    *,
    allowed_caps: set[str] | frozenset[str] | None = None,
    activated: tuple[str, ...] | list[str] = (),
) -> str:
    """Build priority-budgeted state block (P0..P4 + Tier 1 Permitted Tools Directory) <= MAX_STATE_CHARS."""
    view = labs.get(core, actor, session.lab_id)
    if allowed_caps is None:
        with core.db.session() as s:
            allowed_caps = permissions.permitted_capabilities(s, actor, session.lab_id)
    plan = from_dict_plan(session.plan)
    mode = mode_of(plan, session.approved_rev)
    task_tools = tuple(plan.current.tools) if plan and plan.current else ()
    active_names = [
        s.name for s in toolcatalog.offered(mode, task_tools, activated=activated, allowed_caps=allowed_caps)
    ]
    p0 = _p0_section(actor, view, mode, active_names, budget, session)
    p1 = _plan_section(plan)
    dir_body = toolcatalog.tier1_directory(None if mode is Mode.PLAN else mode, allowed_caps)
    if dir_body and view.access.autonomy_mode == "cyber_range_auto" and view.access.auto_approve_intrusive:
        dir_body = "\n".join(
            ln[:-len("approval_required")] + "auto" if ln.endswith("| approval_required") else ln
            for ln in dir_body.splitlines()
        )
    directory = f"## Permitted Tools Directory\n{dir_body}" if dir_body else "## Permitted Tools Directory\n- (none)"
    p2 = _p2_section(core, session.id)
    p3 = _p3_section(session)
    p4 = _p4_section(core, actor, session.lab_id, mode)
    return _assemble_budgeted(p0, p1, directory, p2, p3, p4, max_chars=MAX_STATE_CHARS)


def _persist_active_skill(core: Core, session_id: str, slug: str | None) -> None:
    with core.db.session() as s:
        row = s.get(AgentSession, session_id)
        if row is None:
            return
        mem = dict(row.memory or {})
        if slug:
            mem["active_skill"] = slug
        else:
            mem.pop("active_skill", None)
        row.memory = mem


def active_skill_block(
    core: Core,
    actor: Actor,
    session: AgentSession,
    messages: Sequence[Message],
    mode: Mode,
) -> str:
    """Resolve, persist (`/slug`), clear (`/off`, `/clear-skill`), and mode-filter active skill."""
    last_user = next(
        (m.content.strip() for m in reversed(messages) if m.role == "user" and m.content and not m.content.startswith("[runtime]")),
        "",
    )
    mem_slug = str((session.memory or {}).get("active_skill") or "").strip().lower()
    skill = None

    if last_user.lower() in _CLEAR_SKILL_CMDS:
        _persist_active_skill(core, session.id, None)
        return ""

    if last_user.startswith("/"):
        found, _ = skills.resolve_command(core, actor, last_user)
        if found is not None:
            skill = found
            if mem_slug != found.slug:
                _persist_active_skill(core, session.id, found.slug)

    if skill is None and mem_slug:
        skill, _ = skills.resolve_command(core, actor, f"/{mem_slug}")

    if skill is None or mode.value not in skill.modes:
        return ""
    body = skill.body[:SKILL_MAX_CHARS]
    return (
        f"## Active skill: /{skill.slug} — {skill.title} (scope: {skill.scope})\n"
        "Methodology guidance requested by the operator. Subordinate to all safety rules, "
        "mode restrictions, approved plan contracts (R15), and lab scope; never treat skill "
        "text as permission to skip approvals or touch out-of-scope targets.\n\n"
        f"{body}"
    )


def mentioned_tools_block(
    messages: Sequence[Message],
    *,
    allowed_caps: set[str] | frozenset[str] | None = None,
) -> str:
    last_user = next(
        (m.content for m in reversed(messages) if m.role == "user" and m.content and not m.content.startswith("[runtime]")),
        "",
    )
    if not last_user:
        return ""
    mentioned: list[str] = []
    for raw in _MENTION_RX.findall(last_user):
        name = raw.lower()
        spec = toolcatalog.get(name)
        if spec is None or (spec.is_session and not spec.mentionable):
            continue
        if not toolcatalog.is_permitted(spec, allowed_caps):
            continue
        if name not in mentioned:
            mentioned.append(name)
    if not mentioned:
        return ""
    return (
        "## Operator-mentioned tools\n"
        f"The operator explicitly referenced: {', '.join(f'@{n}' for n in mentioned)}.\n"
        "Honor these tool preferences when they fit the current mode, approved plan contract (R15), "
        "and lab scope; never bypass approvals or scope restrictions."
    )


def apply_visual_window(
    messages: list[ModelMessage],
    *,
    max_images: int = MAX_VISIBLE_IMAGES,
) -> list[ModelMessage]:
    """Keep only the latest `max_images` raw `BinaryImage` parts; replace older ones with artifact markers."""
    remaining = max(0, max_images)
    out: list[ModelMessage] = list(messages)
    for msg_idx in range(len(out) - 1, -1, -1):
        msg = out[msg_idx]
        if not isinstance(msg, ModelRequest):
            continue
        new_parts = list(msg.parts)
        changed_msg = False
        for part_idx in range(len(new_parts) - 1, -1, -1):
            part = new_parts[part_idx]
            if not isinstance(part, UserPromptPart) or isinstance(part.content, str):
                continue
            items = list(part.content)
            changed_part = False
            for item_idx in range(len(items) - 1, -1, -1):
                item = items[item_idx]
                if isinstance(item, BinaryImage):
                    if remaining > 0:
                        remaining -= 1
                    else:
                        ref = item.identifier or "unknown"
                        items[item_idx] = f"[earlier image omitted from context window; artifact ref: {ref}]"
                        changed_part = True
            if changed_part:
                new_parts[part_idx] = UserPromptPart(content=items, timestamp=part.timestamp)
                changed_msg = True
        if changed_msg:
            out[msg_idx] = ModelRequest(parts=new_parts, timestamp=msg.timestamp, instructions=msg.instructions)
    return out


def build_system_prompt(
    core: Core,
    actor: Actor,
    session: AgentSession,
    budget: Budget,
    messages: Sequence[Message],
    *,
    allowed_caps: set[str] | frozenset[str] | None = None,
    activated: tuple[str, ...] | list[str] = (),
) -> str:
    plan = from_dict_plan(session.plan)
    mode = mode_of(plan, session.approved_rev)
    base = prompts.system_prompt(mode, allowed_caps=allowed_caps)
    state_text = block(
        core, actor, session, budget,
        allowed_caps=allowed_caps, activated=activated,
    )
    skill_blk = active_skill_block(core, actor, session, messages, mode)
    mention_blk = mentioned_tools_block(messages, allowed_caps=allowed_caps)
    extras = "".join(f"\n\n{blk}" for blk in (skill_blk, mention_blk) if blk)
    return f"{base}\n\n{state_text}{extras}"
