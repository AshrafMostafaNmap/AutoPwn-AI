import { describe, expect, it } from "vitest";

import type { LabEvent } from "../../shared/api/events-schema";
import { apply, fromDetail, initialState, needsRefetch, planDiff, progress, type Plan, type SessionDetail, type SessionState } from "./session-store";

const plan = (rev: number, tasks: { id: string; title: string; status?: string }[]): Plan => ({
  rev, goal: "g", phases: [{ title: "P", tasks: tasks.map((t) => ({
    id: t.id, title: t.title, why: "w", klass: "touch", tools: [], targets: [], done_when: "", status: t.status ?? "pending", note: "", result_refs: [],
  })) }],
});

function ev(kind: LabEvent["kind"], data: Record<string, unknown>): LabEvent {
  return { id: 1, lab_id: "lab1", kind, at: 0, data };
}
const base = (): SessionState => ({ ...initialState("sess1"), status: "running" });

describe("session reducer", () => {
  it("ignores events for another session", () => {
    const st = base();
    expect(apply(st, ev("message.delta", { session: "other", text: "x" }))).toBe(st);
  });

  it("appends message deltas, then drops them on refetch so text is not duplicated", () => {
    let st = base();
    st = apply(st, ev("message.delta", { session: "sess1", text: "Hel" }));
    st = apply(st, ev("message.delta", { session: "sess1", text: "lo" }));
    expect(st.streaming).toBe("Hello");
    const detail = { id: "sess1", title: "T", status: "waiting_user", mode: "plan", plan_rev: 0,
      approved_rev: null, messages: [{ id: 1, role: "assistant", content: "Hello", created_at: 0 }],
      memory: {}, plan: null } as unknown as SessionDetail;
    st = fromDetail(st, detail);
    expect(st.streaming).toBe("");
    expect(st.messages).toHaveLength(1);
    expect(st.messages[0]!.content).toBe("Hello");
  });

  it("shows a question from the event and clears it when the session goes running again", () => {
    let st = base();
    st = apply(st, ev("question.asked", { session: "sess1", question: "How deep?", options: ["A", "B"] }));
    expect(st.question).toEqual({ question: "How deep?", options: ["A", "B"] });
    st = apply(st, ev("session.updated", { session: "sess1", status: "running" }));
    expect(st.question).toBeNull();
    expect(st.streaming).toBe("");
  });

  it("keeps the question while waiting, upserts a step, tracks mode", () => {
    let st = base();
    st = apply(st, ev("question.asked", { session: "sess1", question: "q", options: [] }));
    st = apply(st, ev("session.updated", { session: "sess1", status: "waiting_user" }));
    expect(st.question).not.toBeNull();
    st = apply(st, ev("tool_run.updated", { session: "sess1", run: "r1", tool: "nmap", status: "running" }));
    st = apply(st, ev("tool_run.updated", { session: "sess1", run: "r1", tool: "nmap", status: "done" }));
    expect(st.steps).toEqual([{ id: "r1", tool: "nmap", status: "done" }]);
    st = apply(st, ev("mode.changed", { session: "sess1", mode: "execute" }));
    expect(st.mode).toBe("execute");
  });

  it("flags which events need a transcript refetch", () => {
    expect(needsRefetch("message.delta")).toBe(false);
    expect(needsRefetch("session.updated")).toBe(true);
    expect(needsRefetch("plan.approved")).toBe(true);
  });

  it("applies task.updated to the plan live", () => {
    let st: SessionState = { ...base(), plan: plan(1, [{ id: "T1", title: "Scan" }, { id: "T2", title: "Check" }]) };
    st = apply(st, ev("task.updated", { session: "sess1", task: "T1", status: "done" }));
    expect(st.plan!.phases[0]!.tasks[0]!.status).toBe("done");
    expect(st.plan!.phases[0]!.tasks[1]!.status).toBe("pending");
  });

  it("clears the plan diff when a revision is approved", () => {
    let st: SessionState = { ...base(), prevPlan: plan(1, [{ id: "T1", title: "Scan" }]) };
    st = apply(st, ev("plan.approved", { session: "sess1", rev: 2 }));
    expect(st.prevPlan).toBeNull();
  });

  it("updates the session title live on session.updated", () => {
    let st = base();
    st = apply(st, ev("session.updated", { session: "sess1", status: "waiting_user", title: "Juice Shop Auth Audit" }));
    expect(st.title).toBe("Juice Shop Auth Audit");
    expect(st.status).toBe("waiting_user");
  });

  it("does not wipe live streaming text on out-of-order session.updated(status='running')", () => {
    let st = base();
    st = apply(st, ev("message.delta", { session: "sess1", text: "Partial " }));
    st = apply(st, ev("message.delta", { session: "sess1", text: "answer" }));
    expect(st.streaming).toBe("Partial answer");
    st = apply(st, ev("session.updated", { session: "sess1", status: "running" }));
    expect(st.streaming).toBe("Partial answer");
    expect(st.status).toBe("running");
  });
});

describe("progress", () => {
  it("counts the current task position", () => {
    expect(progress(plan(1, [{ id: "T1", title: "a", status: "done" }, { id: "T2", title: "b" }, { id: "T3", title: "c" }])))
      .toMatchObject({ current: 2, total: 3 });
    expect(progress(plan(1, [{ id: "T1", title: "a", status: "done" }, { id: "T2", title: "b", status: "skipped" }])))
      .toMatchObject({ current: 2, total: 2, task: null });
  });
});

describe("planDiff", () => {
  it("reports added, removed and changed tasks by id", () => {
    const a = plan(1, [{ id: "T1", title: "Scan" }, { id: "T2", title: "Check" }]);
    const b = plan(2, [{ id: "T1", title: "Scan harder" }, { id: "T3", title: "Exploit" }]);
    expect(planDiff(a, b)).toEqual({ added: ["Exploit"], removed: ["Check"], changed: ["Scan harder"] });
    expect(planDiff(a, a)).toBeNull();
  });

  it("detects tools and targets changes even when revise() allocates new task ids", () => {
    const a: Plan = {
      rev: 1, goal: "g", phases: [{ title: "Recon", tasks: [
        { id: "T1", title: "Port scan", why: "map", klass: "touch", tools: ["nmap"], targets: ["172.30.66.0/24"], done_when: "", status: "pending", note: "", result_refs: [] },
      ] }],
    };
    const b: Plan = {
      rev: 2, goal: "g", phases: [{ title: "Recon", tasks: [
        { id: "T3", title: "Port scan", why: "map", klass: "touch", tools: ["nmap"], targets: ["172.30.66.10/32"], done_when: "", status: "pending", note: "", result_refs: [] },
      ] }],
    };
    expect(planDiff(a, b)).toEqual({ added: [], removed: [], changed: ["Port scan"] });
  });

  it("hydrates and clears pending_question from SessionDetail across reloads", () => {
    const detailWithQ = {
      id: "sess1", lab_id: "lab1", title: "T", status: "waiting_user", mode: "plan", plan_rev: 0,
      approved_rev: null, messages: [], memory: {}, plan: null,
      pending_question: { question: "Pick depth", options: ["Fast", "Deep"] },
    } as unknown as SessionDetail;
    const st1 = fromDetail(initialState("sess1"), detailWithQ);
    expect(st1.question).toEqual({ question: "Pick depth", options: ["Fast", "Deep"] });

    const detailCleared = { ...detailWithQ, pending_question: null } as unknown as SessionDetail;
    const st2 = fromDetail(st1, detailCleared);
    expect(st2.question).toBeNull();
  });
});
