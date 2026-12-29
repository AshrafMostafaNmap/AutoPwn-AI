// Pure chronological chat timeline interleaving messages, per-turn tool-step groups,
// and deduplicated consecutive model-failure error cards (oldest top -> newest bottom).

import { detectModelFailureMessage, parseChatError } from "./errors";
import type { AgentMessage, Step } from "./session-store";

export type TimelineEntry =
  | { kind: "message"; key: string; message: AgentMessage }
  | { kind: "error_group"; key: string; raw: string; count: number; latestId: number }
  | { kind: "step_group"; key: string; steps: Step[] };

type EventItem =
  | { kind: "message"; ts: number; order: number; message: AgentMessage }
  | { kind: "step"; ts: number; order: number; step: Step };

function isVisibleMessage(m: AgentMessage): boolean {
  if (m.role === "user") return true;
  if (m.role !== "assistant") return false;
  if (m.content.trim().length > 0) return true;
  return Array.isArray(m.tool_calls) && m.tool_calls.some((tc) => tc.name.trim().length > 0);
}

function isToolCallOnly(m: AgentMessage): boolean {
  return (
    m.role === "assistant"
    && m.content.trim().length === 0
    && Array.isArray(m.tool_calls)
    && m.tool_calls.some((tc) => tc.name.trim().length > 0)
  );
}

function errorSignature(raw: string): string {
  const parsed = parseChatError(raw, { isModelFailure: true });
  return `${parsed.headline}\0${parsed.summary}`;
}

export function buildTimeline(messages: AgentMessage[], steps: Step[]): TimelineEntry[] {
  const items: EventItem[] = [];
  let order = 0;

  messages.forEach((m, idx) => {
    if (!isVisibleMessage(m)) return;
    const ts = typeof m.created_at === "number" && Number.isFinite(m.created_at) && m.created_at > 0
      ? m.created_at
      : idx * 1e-6;
    items.push({ kind: "message", ts, order: order++, message: m });
  });

  steps.forEach((step) => {
    const ts = typeof step.createdAt === "number" && Number.isFinite(step.createdAt) && step.createdAt > 0
      ? step.createdAt
      : Number.POSITIVE_INFINITY;
    items.push({ kind: "step", ts, order: order++, step });
  });

  // Ascending chronological order; messages win equal-timestamp ties so prose precedes tool steps.
  items.sort((a, b) => {
    if (a.ts !== b.ts) return a.ts - b.ts;
    if (a.kind !== b.kind) return a.kind === "message" ? -1 : 1;
    return a.order - b.order;
  });

  // Pass 1: group adjacent steps and collapse consecutive identical model-failure cards.
  const entries: TimelineEntry[] = [];
  let lastErrSig = "";

  for (const item of items) {
    if (item.kind === "step") {
      lastErrSig = "";
      const prev = entries[entries.length - 1];
      if (prev && prev.kind === "step_group") {
        prev.steps.push(item.step);
      } else {
        entries.push({ kind: "step_group", key: `steps-${item.step.id}`, steps: [item.step] });
      }
      continue;
    }

    const m = item.message;
    if (m.role === "assistant" && m.content.trim() && detectModelFailureMessage(m.content)) {
      const sig = errorSignature(m.content);
      const prev = entries[entries.length - 1];
      if (prev && prev.kind === "error_group" && lastErrSig === sig) {
        prev.count += 1;
        prev.raw = m.content;
        prev.latestId = m.id;
      } else {
        entries.push({ kind: "error_group", key: `err-${m.id}`, raw: m.content, count: 1, latestId: m.id });
        lastErrSig = sig;
      }
      continue;
    }

    lastErrSig = "";
    entries.push({ kind: "message", key: `msg-${m.id}`, message: m });
  }

  // Pass 2: drop redundant tool-call-only rows right before a step_group covering them (or polling tool_status).
  const out: TimelineEntry[] = [];
  for (let i = 0; i < entries.length; i += 1) {
    const cur = entries[i]!;
    const next = entries[i + 1];
    if (cur.kind === "message" && isToolCallOnly(cur.message) && next && next.kind === "step_group") {
      const callNames = cur.message.tool_calls
        .map((tc) => tc.name.trim())
        .filter((name) => name.length > 0);
      const stepTools = new Set(next.steps.map((st) => st.tool));
      const redundant = callNames.length > 0 && callNames.every((n) => n === "tool_status" || stepTools.has(n));
      if (redundant) continue;
    }
    out.push(cur);
  }
  return out;
}
