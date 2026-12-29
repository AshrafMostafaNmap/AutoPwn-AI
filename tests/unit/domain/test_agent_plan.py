"""N9: an approved plan is a contract."""
from __future__ import annotations

import copy
from dataclasses import fields

import pytest

from autopwn.domain import from_dict, to_dict
from autopwn.domain.agent_plan import (
    EXPLORE_CALLS,
    MAX_TASKS,
    PHASES,
    Klass,
    Mode,
    Phase,
    Plan,
    PlanError,
    PlanKind,
    Task,
    TaskStatus,
    agent_update,
    max_calls_cap,
    mode_of,
    move,
    problems,
    refusal,
    revise,
    start_next,
)
from autopwn.domain.scope import Scope
from tests.conftest import spec

SPEC = spec("agent_plan")
TOOLS = {"nmap:top-ports": Klass.TOUCH, "nuclei:cve": Klass.TOUCH, "validate_finding": Klass.INTRUSIVE, "list_findings": Klass.READ,
         "http_request": Klass.TOUCH, "traffic_inventory": Klass.READ}
LAB = Scope(["172.30.66.0/24"], ["172.30.66.1"])
HOST = "172.30.66.21"


def task(id="T1", klass=Klass.TOUCH, tools=("nuclei:cve",), targets=(HOST,), max_calls=3, **kw):
    return Task(id, kw.pop("title", "Check known CVEs"), klass=klass, tools=list(tools), targets=list(targets), max_calls=max_calls, **kw)


def plan(*tasks, rev=1, kind=PlanKind.FULL, phase="Detect", last_id=9):
    return Plan(rev, kind, "Find outdated services", [Phase(phase, list(tasks))], last_id)


def test_constants_match_the_spec():
    assert [s.value for s in TaskStatus] == SPEC["statuses"] and list(PHASES) == SPEC["phases"] and MAX_TASKS == SPEC["max_tasks"]


@pytest.mark.parametrize(("a", "b"), SPEC["transitions"]["allowed"])
def test_allowed_moves(a, b):
    t = task(status=TaskStatus(a), result_refs=["tool_run:1"])
    move(t, TaskStatus(b))
    assert t.status == b


@pytest.mark.parametrize(("a", "b"), SPEC["transitions"]["refused"])
def test_refused_moves(a, b):
    with pytest.raises(PlanError, match="cannot go"):
        move(task(status=TaskStatus(a), result_refs=["tool_run:1"]), TaskStatus(b))


@pytest.mark.parametrize("case", SPEC["allows"], ids=lambda c: c["name"])
def test_a_call_must_fit_the_current_task(case):
    p = plan(task(status=TaskStatus.IN_PROGRESS))
    why = refusal(p, 1 if case.get("approved", True) else None, case["tool"], case["targets"], calls=case.get("calls", 0))
    assert (why == "") is case["ok"], why


def test_nothing_runs_while_the_task_waits_for_approval_or_is_only_reading():
    assert refusal(plan(task(status=TaskStatus.AWAITING_APPROVAL)), 1, "nuclei:cve", [HOST]) == "no task is running"
    assert refusal(plan(task()), 1, "nuclei:cve", [HOST]) == "no task is running"
    reading = task(klass=Klass.READ, status=TaskStatus.IN_PROGRESS)
    assert "not part of" in refusal(plan(reading), 1, "nuclei:cve", [HOST])
    assert refusal(None, None, "nuclei:cve", [HOST])


def test_a_task_target_may_be_a_range():
    p = plan(task(targets=["172.30.66.16/28"], status=TaskStatus.IN_PROGRESS))
    assert refusal(p, 1, "nuclei:cve", [HOST]) == "" and refusal(p, 1, "nuclei:cve", ["172.30.66.40"])


@pytest.mark.parametrize(("klass", "mode"), SPEC["mode_for_klass"].items())
def test_the_server_computes_the_mode(klass, mode):
    p = plan(task(klass=Klass(klass), status=TaskStatus.IN_PROGRESS))
    assert mode_of(p, 1) == mode
    assert mode_of(p, None) is Mode.PLAN and mode_of(p, 0) is Mode.PLAN and mode_of(None, None) is Mode.PLAN


def test_a_finished_plan_goes_back_to_plan_mode():
    assert mode_of(plan(task(status=TaskStatus.DONE), task("T2", status=TaskStatus.SKIPPED)), 1) is Mode.PLAN


@pytest.mark.parametrize(("klass", "needed"), SPEC["done_needs_result"].items())
def test_done_needs_a_result(klass, needed):
    p = plan(task(klass=Klass(klass), status=TaskStatus.IN_PROGRESS))
    if needed:
        with pytest.raises(PlanError) as e:
            agent_update(p, "T1", TaskStatus.DONE)
        assert e.value.code == "no_result"
        p.tasks[0].result_refs.append("tool_run:881")
    assert agent_update(p, "T1", TaskStatus.DONE, "2 hosts").status is TaskStatus.DONE and p.tasks[0].note == "2 hosts"


def test_the_agent_only_reports_on_the_current_task():
    p = plan(task(status=TaskStatus.IN_PROGRESS), task("T2"))
    for task_id, status, code in (("T2", TaskStatus.SKIPPED, "not_current"), ("T9", TaskStatus.DONE, "unknown_task"),
                                  ("T1", TaskStatus.AWAITING_APPROVAL, "invalid_status"), ("T1", TaskStatus.PENDING, "invalid_status")):
        with pytest.raises(PlanError) as e:
            agent_update(p, task_id, status)
        assert e.value.code == code
    assert agent_update(p, "T1", TaskStatus.IN_PROGRESS, "half way").note == "half way"


def test_one_task_is_active_at_a_time():
    p = plan(task(), task("T2"))
    assert start_next(p).id == "T1" and start_next(p).id == "T1"
    move(p.tasks[0], TaskStatus.FAILED)
    assert start_next(p).id == "T2" and p.current.id == "T2"
    move(p.tasks[1], TaskStatus.SKIPPED)
    assert start_next(p) is None and p.finished


def test_a_good_plan_has_no_problems():
    p = Plan(1, PlanKind.FULL, "g", [Phase("Detect", [task()]), Phase("Validate", [task("T2", Klass.INTRUSIVE, ["validate_finding"])]),
                                     Phase("Report", [task("T3", Klass.READ, [], [], 0)])])
    assert problems(p, TOOLS, LAB) == []


@pytest.mark.parametrize(("change", "why"), [
    ({"tools": ["rm:-rf"]}, "unknown tool"), ({"tools": ["validate_finding"]}, "task of its own class"), ({"tools": []}, "name its tools"),
    ({"targets": ["172.30.66.1"]}, "out of scope"), ({"targets": ["10.0.0.1"]}, "not in the lab"), ({"max_calls": 0}, "max_calls"),
    ({"max_calls": 999}, "max_calls"), ({"title": " "}, "title"), ({"klass": Klass.SESSION}, "read, touch or intrusive"),
    ({"klass": Klass.READ}, "needs a touch task"),
])
def test_bad_tasks_never_reach_the_user(change, why):
    t = task()
    for k, v in change.items():
        setattr(t, k, v)
    assert any(why in p for p in problems(plan(t), TOOLS, LAB))


def test_bad_plans_never_reach_the_user():
    assert any("order" in p for p in problems(Plan(1, PlanKind.FULL, "g", [Phase("Report", [task()]), Phase("Recon", [task("T2")])]), TOOLS, LAB))
    assert any("at most 12" in p for p in problems(plan(*[task(f"T{i}") for i in range(13)]), TOOLS, LAB))
    assert any("recon plan" in p for p in problems(plan(task(), kind=PlanKind.RECON), TOOLS, LAB))
    assert any("at least one" in p for p in problems(Plan(1, PlanKind.FULL, "g"), TOOLS, LAB))


def test_revise_keeps_finished_work_and_never_reuses_an_id():
    old = plan(task("T1", status=TaskStatus.DONE, note="ok", result_refs=["tool_run:1"]), task("T2", status=TaskStatus.IN_PROGRESS),
               task("T3"), last_id=3)
    proposal = plan(task("T1", title="rewritten"), task("T2", max_calls=5), task("new"), rev=99, last_id=0)
    new = revise(old, proposal)
    assert (new.rev, [t.id for t in new.tasks], new.last_id) == (2, ["T1", "T2", "T4"], 4)
    assert new.tasks[0] == old.tasks[0]
    assert new.tasks[1].status is TaskStatus.PENDING and new.tasks[1].max_calls == 5


def test_a_proposal_cannot_claim_progress():
    new = revise(None, plan(task("x", status=TaskStatus.DONE, result_refs=["tool_run:7"], note="done already")))
    assert (new.tasks[0].id, new.tasks[0].status, new.tasks[0].result_refs, new.tasks[0].note) == ("T1", TaskStatus.PENDING, [], "")


def test_recon_results_stay_but_a_finished_full_plan_starts_fresh():
    done = task(status=TaskStatus.DONE, result_refs=["tool_run:1"])
    recon = plan(copy.deepcopy(done), kind=PlanKind.RECON, phase="Recon", last_id=1)
    assert [p.title for p in revise(recon, plan(task("a"))).phases] == ["Recon", "Detect"]
    fresh = revise(plan(copy.deepcopy(done), last_id=1), plan(task("a")))
    assert [t.id for t in fresh.tasks] == ["T2"]


def test_plan_round_trips_through_json():
    p = plan(task(status=TaskStatus.IN_PROGRESS))
    assert from_dict(Plan, to_dict(p)) == p
    assert set(SPEC["locked_fields"]) <= {f.name for f in fields(Task)}


# ── explore tasks (G78) ──

ESPEC = SPEC["explore"]


def explore_task(status=TaskStatus.IN_PROGRESS, **kw):
    t = ESPEC["task"]
    return task(klass=Klass.EXPLORE, tools=tuple(t["tools"]), targets=tuple(t["targets"]), max_calls=t["max_calls"],
                title="Explore web01", status=status, **kw)


def test_an_explore_task_is_valid_and_gets_a_bigger_budget():
    assert max_calls_cap(Klass.EXPLORE) == EXPLORE_CALLS == SPEC["max_calls_cap"]["explore"]
    p = plan(explore_task(status=TaskStatus.PENDING), phase="Recon")
    assert problems(p, TOOLS, LAB) == []


def test_an_explore_task_refuses_intrusive_tools_and_an_over_budget():
    bad_tools = Task("T1", "x", klass=Klass.EXPLORE, tools=["validate_finding"], targets=[HOST], max_calls=5)
    assert any("intrusive" in x for x in problems(plan(bad_tools, phase="Recon"), TOOLS, LAB))
    over = explore_task(status=TaskStatus.PENDING)
    over.max_calls = EXPLORE_CALLS + 1
    assert any("max_calls" in x for x in problems(plan(over, phase="Recon"), TOOLS, LAB))


@pytest.mark.parametrize("case", ESPEC["allows"], ids=lambda c: c["name"])
def test_a_call_in_an_explore_task(case):
    p = plan(explore_task(), phase="Recon")
    why = refusal(p, 1, case["tool"], case["targets"], calls=case.get("calls", 0))
    assert (why == "") is case["ok"], why


def test_an_explore_task_runs_in_execute_mode_and_needs_no_result():
    p = plan(explore_task(), phase="Recon")
    assert mode_of(p, 1) is Mode.EXECUTE
    assert agent_update(p, "T1", TaskStatus.DONE, "mapped 12 endpoints").status is TaskStatus.DONE
