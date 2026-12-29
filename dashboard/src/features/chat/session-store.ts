// One chat session's live state, kept outside React so a token delta repaints only the streaming
// bubble — not the message list, the plan card or the composer. Components read slices through
// useSyncExternalStore with selectors; unchanged slices keep their identity, so they do not re-render.
//
// The reducer is pure and easy to test. Reconciliation (when to refetch the canonical transcript) is
// a side effect the Chat page drives: the backend streams message.delta while generating and commits
// the finished message to the DB before the next non-delta event, so any non-delta event means
// "refetch and drop the streaming tail". See autopwn/agent/loop.py (_post_assistant precedes _wait).

import { useSyncExternalStore } from "react";

import type { components } from "../../shared/api/schema";
import type { LabEvent } from "../../shared/api/events-schema";

export type AgentMessage = components["schemas"]["AgentMessage"];
export type SessionDetail = components["schemas"]["SessionDetail"];
export type ContextStats = components["schemas"]["ContextStats"];
export type Plan = { rev: number; goal: string; phases: Phase[] };
export type Phase = { title: string; tasks: Task[] };
export type Task = {
  id: string; title: string; why: string; klass: string; tools: string[];
  targets: string[]; done_when: string; status: string; note: string; result_refs: string[];
};
export type Step = {
  id: string;
  tool: string;
  status: string;
  screenshotRef?: string;
  url?: string;
  durationMs?: number | null;
  error?: string;
  flowId?: number | null;
  startedAt?: number;
  createdAt?: number;
};
export type Question = { question: string; options: string[] };

export interface SessionState {
  id: string;
  labId: string;
  title: string;
  status: string;            // idle | running | waiting_user | paused | error
  mode: string;              // plan | execute | validate
  modelId: string;
  readOnly: boolean;
  readOnlyReason: string;
  autonomyMode: string;
  memory: Record<string, string[]>;
  planRev: number;
  approvedRev: number | null;
  messages: AgentMessage[];
  plan: Plan | null;
  prevPlan: Plan | null;     // the plan before the current revision, for the change diff
  steps: Step[];
  question: Question | null;
  context: ContextStats | null;
  streaming: string;         // the assistant tail being generated right now
}

// Human + screen-reader wording for a task status.
export const TASK_STATUS_TEXT: Record<string, string> = {
  pending: "Not started", in_progress: "In progress", awaiting_approval: "Waiting for approval",
  done: "Done", failed: "Failed", skipped: "Skipped",
};

export function tasksOf(plan: Plan | null): Task[] {
  return plan ? plan.phases.flatMap((ph) => ph.tasks) : [];
}

// "N of M": M tasks total, N the position of the current (first unfinished) one, or M when all done.
export function progress(plan: Plan | null): { current: number; total: number; task: Task | null } {
  const tasks = tasksOf(plan);
  const done = (s: string): boolean => s === "done" || s === "skipped";
  const i = tasks.findIndex((t) => !done(t.status));
  if (i < 0) return { current: tasks.length, total: tasks.length, task: null };
  return { current: i + 1, total: tasks.length, task: tasks[i] ?? null };
}

export interface PlanDiff { added: string[]; removed: string[]; changed: string[]; }

function sameList(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

function taskChanged(o: Task, n: Task): boolean {
  return o.title !== n.title || o.why !== n.why || !sameList(o.tools, n.tools) || !sameList(o.targets, n.targets);
}

// What changed from one plan revision to the next, matching by task id then normalized title.
export function planDiff(prev: Plan | null, next: Plan | null): PlanDiff | null {
  if (!prev || !next) return null;
  const oldTasks = tasksOf(prev);
  const newTasks = tasksOf(next);
  const oldById = new Map(oldTasks.map((t) => [t.id, t]));
  const matchedOld = new Set<string>();
  const matchedNew = new Set<string>();
  const changed: string[] = [];

  for (const t of newTasks) {
    const o = oldById.get(t.id);
    if (!o) continue;
    matchedOld.add(o.id);
    matchedNew.add(t.id);
    if (taskChanged(o, t)) changed.push(t.title);
  }

  const oldByTitle = new Map(
    oldTasks.filter((t) => !matchedOld.has(t.id)).map((t) => [t.title.trim().toLowerCase(), t]),
  );
  for (const t of newTasks) {
    if (matchedNew.has(t.id)) continue;
    const o = oldByTitle.get(t.title.trim().toLowerCase());
    if (!o) continue;
    oldByTitle.delete(t.title.trim().toLowerCase());
    matchedOld.add(o.id);
    matchedNew.add(t.id);
    if (taskChanged(o, t)) changed.push(t.title);
  }

  const added = newTasks.filter((t) => !matchedNew.has(t.id)).map((t) => t.title);
  const removed = oldTasks.filter((t) => !matchedOld.has(t.id)).map((t) => t.title);
  return added.length || removed.length || changed.length ? { added, removed, changed } : null;
}

export function initialState(id: string): SessionState {
  return {
    id, labId: "", title: "", status: "idle", mode: "plan", modelId: "",
    readOnly: false, readOnlyReason: "", autonomyMode: "supervised", memory: {},
    planRev: 0, approvedRev: null, messages: [], plan: null, prevPlan: null,
    steps: [], question: null, context: null, streaming: "",
  };
}

// Replace everything we can read back from the server. Keeps live-only slices (steps, question,
// streaming) under the caller's control — fromDetail clears streaming because the message it held is
// now a committed row.
export function fromDetail(prev: SessionState, d: SessionDetail): SessionState {
  const plan = (d.plan as Plan | null) ?? null;
  const approved = d.approved_rev ?? null;
  // Remember the prior plan when the revision moves, and clear the diff once approved.
  let prevPlan = prev.plan && plan && prev.plan.rev !== plan.rev ? prev.plan : prev.prevPlan;
  if (plan && approved === plan.rev) prevPlan = null;
  const serverQ = d.pending_question;
  const question = d.status !== "waiting_user"
    ? null
    : serverQ !== undefined
      ? serverQ
      : prev.question;
  return {
    ...prev,
    id: d.id,
    labId: d.lab_id,
    title: d.title,
    status: d.status,
    mode: d.mode,
    modelId: d.model_id ?? "",
    readOnly: d.read_only ?? false,
    readOnlyReason: d.read_only_reason ?? "",
    autonomyMode: d.autonomy_mode ?? "supervised",
    memory: d.memory ?? {},
    planRev: d.plan_rev,
    approvedRev: approved,
    messages: d.messages,
    plan,
    prevPlan,
    streaming: "",
    question,
    context: d.context !== undefined ? d.context : prev.context,
  };
}

function s(v: unknown): string { return typeof v === "string" ? v : ""; }

function upsertStep(steps: Step[], step: Step): Step[] {
  const i = steps.findIndex((x) => x.id === step.id);
  const prev = i >= 0 ? steps[i] : undefined;
  const nextStatus = step.status || prev?.status || "";
  const startedAt = nextStatus === "running"
    ? (step.startedAt ?? prev?.startedAt)
    : undefined;
  const merged: Step = {
    id: step.id,
    tool: step.tool || prev?.tool || "",
    status: nextStatus,
    screenshotRef: step.screenshotRef || prev?.screenshotRef,
    url: step.url || prev?.url,
    durationMs: step.durationMs ?? prev?.durationMs,
    error: step.error || prev?.error,
    flowId: step.flowId ?? prev?.flowId,
    ...(startedAt !== undefined ? { startedAt } : {}),
    ...(step.createdAt !== undefined || prev?.createdAt !== undefined
      ? { createdAt: step.createdAt ?? prev?.createdAt }
      : {}),
  };
  if (!prev) return [...steps, merged];
  const next = steps.slice();
  next[i] = merged;
  return next;
}

// The pure transition. Events for another session (the socket carries the whole lab) are ignored.
export function apply(state: SessionState, ev: LabEvent): SessionState {
  if (s(ev.data.session) !== state.id) return state;
  switch (ev.kind) {
    case "message.delta":
      return { ...state, streaming: state.streaming + s(ev.data.text) };
    case "question.asked":
      return {
        ...state,
        streaming: "",
        question: {
          question: s(ev.data.question),
          options: Array.isArray(ev.data.options) ? ev.data.options.filter((o): o is string => typeof o === "string") : [],
        },
      };
    case "tool_run.updated": {
      const summary = (ev.data.summary && typeof ev.data.summary === "object")
        ? ev.data.summary as Record<string, unknown>
        : undefined;
      const screenshotRef = s(summary?.screenshot_ref) || undefined;
      const url = s(summary?.url) || undefined;
      const rawDuration = summary?.duration_ms;
      const durationMs = typeof rawDuration === "number" ? rawDuration : undefined;
      const error = s(ev.data.error) || s(summary?.error) || undefined;
      const rawFlow = summary?.flow_id;
      const flowId = typeof rawFlow === "number" ? rawFlow : undefined;
      const nextStatus = s(ev.data.status);
      const startedAt = nextStatus === "running" && typeof ev.at === "number" && ev.at > 0
        ? ev.at
        : undefined;
      const createdAt = typeof ev.at === "number" && ev.at > 0 ? ev.at : undefined;
      return {
        ...state,
        steps: upsertStep(state.steps, {
          id: s(ev.data.run),
          tool: s(ev.data.tool),
          status: nextStatus,
          screenshotRef,
          url,
          durationMs,
          error,
          flowId,
          startedAt,
          createdAt,
        }),
      };
    }
    case "mode.changed":
      return { ...state, mode: s(ev.data.mode) || state.mode };
    case "task.updated": {
      // Reflect the status change live; a refetch later reconciles notes and result refs.
      if (!state.plan) return state;
      const taskId = s(ev.data.task);
      const status = s(ev.data.status);
      if (!taskId || !status) return state;
      const phases = state.plan.phases.map((ph) => ({
        ...ph, tasks: ph.tasks.map((t) => t.id === taskId ? { ...t, status, note: s(ev.data.note) || t.note } : t),
      }));
      return { ...state, plan: { ...state.plan, phases } };
    }
    case "plan.approved":
      return { ...state, prevPlan: null };     // the diff is resolved once a revision is approved
    case "session.updated": {
      const status = s(ev.data.status) || state.status;
      const title = s(ev.data.title) || state.title;
      // Never wipe live streaming deltas on an out-of-order session.updated(status="running");
      // fromDetail clears streaming once the committed message is refetched.
      return {
        ...state,
        status,
        title,
        streaming: state.streaming,
        question: status === "waiting_user" ? state.question : null,
      };
    }
    default:
      return state;           // plan.proposed, plan.approved, task.updated: the page refetches
  }
}

// A non-delta event means the streamed message is committed; refetch to reconcile.
export function needsRefetch(kind: LabEvent["kind"]): boolean {
  return kind === "plan.proposed" || kind === "plan.approved" || kind === "task.updated" ||
    kind === "session.updated" || kind === "tool_run.updated";
}

export interface Store {
  subscribe: (fn: () => void) => () => void;
  get: () => SessionState;
  set: (next: SessionState) => void;
}

export function createStore(id: string): Store {
  let state = initialState(id);
  const listeners = new Set<() => void>();
  return {
    subscribe(fn) { listeners.add(fn); return () => listeners.delete(fn); },
    get() { return state; },
    set(next) { if (next !== state) { state = next; listeners.forEach((l) => l()); } },
  };
}

export function useSlice<T>(store: Store, select: (s: SessionState) => T): T {
  return useSyncExternalStore(store.subscribe, () => select(store.get()));
}
