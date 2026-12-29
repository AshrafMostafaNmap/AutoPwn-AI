"""The agent's plan: a contract of tasks (docs/architecture/04-agent.md section 4.2).

The agent proposes a revision, the user approves it, and from then on it is locked: the agent
may only report the state of the current task. A tool call that touches a target is accepted
only if the current task names that tool and covers every target.
"""
from __future__ import annotations

import enum
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace

from .scope import Scope, network
from .serde import from_dict

PHASES = ("Recon", "Detect", "Validate", "Report")
MAX_TASKS = 12
MAX_CALLS = 20
EXPLORE_CALLS = 60               # web roaming is branchy and read-like, so it gets a bigger budget


class TaskStatus(enum.StrEnum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    AWAITING_APPROVAL = "awaiting_approval"
    DONE = "done"
    FAILED = "failed"
    SKIPPED = "skipped"

    @property
    def closed(self) -> bool:
        return self in (TaskStatus.DONE, TaskStatus.FAILED, TaskStatus.SKIPPED)

    @property
    def active(self) -> bool:
        return self in (TaskStatus.IN_PROGRESS, TaskStatus.AWAITING_APPROVAL)


class Klass(enum.StrEnum):
    """What a task or tool may do. `session` is for tools only: it writes the plan, nothing else.
    `explore` is host-scoped roaming (G78): a read/touch toolset used freely on one host."""
    READ = "read"
    SESSION = "session"
    TOUCH = "touch"
    INTRUSIVE = "intrusive"
    EXPLORE = "explore"


class Mode(enum.StrEnum):
    PLAN = "plan"
    EXECUTE = "execute"
    VALIDATE = "validate"


class PlanKind(enum.StrEnum):
    RECON = "recon"
    FULL = "full"


S = TaskStatus
_MOVES = {
    S.PENDING: {S.IN_PROGRESS, S.SKIPPED},
    S.IN_PROGRESS: {S.AWAITING_APPROVAL, S.DONE, S.FAILED, S.SKIPPED},
    S.AWAITING_APPROVAL: {S.IN_PROGRESS, S.SKIPPED},
}
_TOUCHES = (Klass.TOUCH, Klass.INTRUSIVE)       # a task that acts on a named tool+target, and whose `done` needs a result
_ACTS = (Klass.TOUCH, Klass.INTRUSIVE, Klass.EXPLORE)    # gated by the current task on every call


def max_calls_cap(klass: Klass) -> int:
    return EXPLORE_CALLS if klass is Klass.EXPLORE else MAX_CALLS


class PlanError(ValueError):
    """The change is not allowed. `code` is stable and goes to the API and the model."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Task:
    id: str
    title: str
    why: str = ""
    klass: Klass = Klass.READ
    tools: list[str] = field(default_factory=list)          # "tool:profile"
    targets: list[str] = field(default_factory=list)        # IPs and CIDRs
    max_calls: int = 0
    done_when: str = ""
    status: TaskStatus = TaskStatus.PENDING
    note: str = ""
    result_refs: list[str] = field(default_factory=list)    # successful runs only, written by the server


@dataclass
class Phase:
    title: str
    tasks: list[Task] = field(default_factory=list)


@dataclass
class Plan:
    rev: int
    kind: PlanKind
    goal: str
    phases: list[Phase] = field(default_factory=list)
    last_id: int = 0                                        # ids are never reused between revisions

    @property
    def tasks(self) -> list[Task]:
        return [t for p in self.phases for t in p.tasks]

    @property
    def current(self) -> Task | None:
        return next((t for t in self.tasks if t.status.active), None)

    @property
    def finished(self) -> bool:
        return all(t.status.closed for t in self.tasks)

    def task(self, task_id: str) -> Task:
        for t in self.tasks:
            if t.id == task_id:
                return t
        raise PlanError("unknown_task", f"there is no task {task_id}")


def problems(plan: Plan, tools: Mapping[str, Klass], scope: Scope) -> list[str]:
    """Why a proposal cannot be shown to the user. `tools` maps every "tool:profile" to its class."""
    titles = [p.title for p in plan.phases]
    out = []
    if not plan.goal.strip():
        out.append("the plan needs a goal")
    if titles != [p for p in PHASES if p in titles]:
        out.append(f"phases must be in this order, each at most once: {', '.join(PHASES)}")
    if not plan.tasks or any(not p.tasks for p in plan.phases):
        out.append("every phase needs at least one task")
    if len(plan.tasks) > MAX_TASKS:
        out.append(f"a plan has at most {MAX_TASKS} tasks")
    if plan.kind is PlanKind.RECON and (titles != ["Recon"] or any(t.klass is Klass.INTRUSIVE for t in plan.tasks)):
        out.append("a recon plan has one phase, Recon, and nothing intrusive")
    return out + [f"{t.id}: {p}" for t in plan.tasks if not t.status.closed for p in _task_problems(t, tools, scope)]


def _task_problems(t: Task, tools: Mapping[str, Klass], scope: Scope) -> list[str]:
    out = [] if t.title.strip() else ["the task needs a title"]
    if t.klass is Klass.SESSION:
        return [*out, "a task is read, touch or intrusive"]
    if unknown := [x for x in t.tools if x not in tools]:
        return [*out, f"unknown tool {', '.join(unknown)}"]
    if t.klass not in _ACTS:
        return out + ([f"{x} needs a {tools[x].value} task" for x in t.tools if tools[x] in _TOUCHES])
    if not t.tools or not t.targets:
        out.append("the task must name its tools and targets")
    if t.klass is Klass.EXPLORE:
        out += [f"{x} cannot be in an explore task (it is intrusive)" for x in t.tools if tools[x] is Klass.INTRUSIVE]
    else:
        out += [f"{x} needs a task of its own class ({tools[x].value})" for x in t.tools if tools[x] is not t.klass]
    cap = max_calls_cap(t.klass)
    if not 1 <= t.max_calls <= cap:
        out.append(f"max_calls must be between 1 and {cap}")
    if t.targets and not (decision := scope.check(t.targets)).allowed:
        out.append(decision.reason)
    return out


def mode_of(plan: Plan | None, approved_rev: int | None) -> Mode:
    """Computed by the server on every step; nothing the model says changes it."""
    if plan is None or approved_rev != plan.rev or plan.finished:
        return Mode.PLAN
    task = plan.current
    return Mode.VALIDATE if task is not None and task.klass is Klass.INTRUSIVE else Mode.EXECUTE


def refusal(plan: Plan | None, approved_rev: int | None, tool: str, targets: Iterable[str], *, calls: int = 0) -> str:
    """Why the current task does not allow this call, or "" when it does. `calls` is how many
    the task already made."""
    if plan is None or approved_rev != plan.rev:
        return "no approved plan covers this call"
    task = plan.current
    if task is None or task.status is not S.IN_PROGRESS:
        return "no task is running"
    if task.klass not in _ACTS or tool not in task.tools:
        return f"{tool} is not part of task {task.id}"
    targets = list(targets)
    if not targets or not Scope(task.targets).check(targets).allowed:
        return f"a target is not part of task {task.id}"
    if calls >= task.max_calls:
        return f"task {task.id} has used its {task.max_calls} calls"
    return ""


def start_next(plan: Plan) -> Task | None:
    """Start the first pending task, unless one is already active."""
    if plan.current is not None:
        return plan.current
    task = next((t for t in plan.tasks if t.status is S.PENDING), None)
    if task is not None:
        move(task, S.IN_PROGRESS)
    return task


def move(task: Task, status: TaskStatus, *, note: str = "") -> None:
    """A state change made by the server."""
    if status not in _MOVES.get(task.status, set()):
        raise PlanError("invalid_status", f"task {task.id} cannot go from {task.status.value} to {status.value}")
    if status is S.DONE and task.klass in _TOUCHES and not task.result_refs:
        raise PlanError("no_result", f"task {task.id} has no successful result yet")
    task.status = status
    task.note = note or task.note


def agent_update(plan: Plan, task_id: str, status: TaskStatus, note: str = "") -> Task:
    """What `update_task` may do: close the current task, or leave a note on it."""
    task = plan.task(task_id)
    if task is not plan.current:
        raise PlanError("not_current", f"{task_id} is not the current task")
    if status is task.status:
        task.note = note or task.note
        return task
    if not status.closed:
        raise PlanError("invalid_status", "a task can be set to done, failed or skipped")
    move(task, status, note=note)
    return task


def revise(old: Plan | None, proposal: Plan) -> Plan:
    """The next revision. Closed tasks stay exactly as they were while the same work goes on; an
    open task that keeps its id stays that task; everything else gets a new id."""
    if old is None:
        old = Plan(0, proposal.kind, "")
    keep = old.kind is PlanKind.RECON or not old.finished
    closed = {p.title: [t for t in p.tasks if t.status.closed and keep] for p in old.phases}
    reusable = {t.id for t in old.tasks if not t.status.closed}
    closed_ids = {t.id for t in old.tasks if t.status.closed}
    new: dict[str, list[Task]] = {}
    last_id = old.last_id
    for phase in proposal.phases:
        for t in phase.tasks:
            if t.id in closed_ids:
                continue                                    # finished work cannot be rewritten
            if t.id in reusable:
                reusable.discard(t.id)
                task_id = t.id
            else:
                last_id += 1
                task_id = f"T{last_id}"
            new.setdefault(phase.title, []).append(replace(t, id=task_id, status=S.PENDING, note="", result_refs=[]))
    order = [*PHASES, *(p.title for p in proposal.phases if p.title not in PHASES)]
    phases = [Phase(title, [*closed.get(title, []), *new.get(title, [])]) for title in order]
    return Plan(old.rev + 1, proposal.kind, proposal.goal, [p for p in phases if p.tasks], last_id)


def normalized_targets(targets: Iterable[str]) -> list[str]:
    return [str(n) if n.num_addresses > 1 else str(n.network_address) for n in map(network, targets) if n is not None]


def from_dict_plan(data: dict | None) -> Plan | None:
    """A stored plan, or None when the session has none yet."""
    return from_dict(Plan, data) if data else None
