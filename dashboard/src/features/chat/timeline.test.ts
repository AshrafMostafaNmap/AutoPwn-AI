import { describe, expect, it } from "vitest";

import type { AgentMessage, Step } from "./session-store";
import { buildTimeline } from "./timeline";

function msg(
  id: number,
  role: AgentMessage["role"],
  content: string,
  created_at: number,
  tool_calls: AgentMessage["tool_calls"] = [],
): AgentMessage {
  return { id, role, content, created_at, attachments: [], tool_calls };
}

function step(id: string, tool: string, createdAt?: number, status = "completed"): Step {
  return { id, tool, status, ...(createdAt !== undefined ? { createdAt } : {}) };
}

describe("buildTimeline", () => {
  it("interleaves messages and tool-run groups strictly from oldest to newest", () => {
    const messages = [
      msg(1, "user", "Inspect router", 10),
      msg(2, "assistant", "Starting T1 browser check", 11),
      msg(3, "assistant", "T1 finished, starting T2 nmap", 30),
      msg(4, "tool", "raw tool output", 31),
      msg(5, "assistant", "T2 running", 40),
    ];
    const steps = [
      step("s1", "browser_session", 12),
      step("s2", "browser_inspect_dom", 14),
      step("s3", "nmap", 32),
    ];

    const out = buildTimeline(messages, steps);
    expect(out.map((e) => e.kind)).toEqual(["message", "message", "step_group", "message", "step_group", "message"]);
    expect(out[2]?.kind === "step_group" ? out[2].steps.map((s) => s.id) : []).toEqual(["s1", "s2"]);
    expect(out[4]?.kind === "step_group" ? out[4].steps.map((s) => s.id) : []).toEqual(["s3"]);
    expect(out[5]?.kind === "message" ? out[5].message.content : "").toBe("T2 running");
  });

  it("collapses consecutive identical model-failure assistant errors into one error_group", () => {
    const messages = [
      msg(1, "user", "hi", 10),
      msg(2, "assistant", "_The model call failed: litellm.RateLimitError: 429 too many requests_", 11),
      msg(3, "assistant", "_The model call failed: litellm.RateLimitError: 429 too many requests_", 12),
      msg(4, "user", "list plan", 20),
      msg(5, "assistant", "_The model call failed: no model is configured for this, ask an administrator_", 21),
      msg(6, "assistant", "_The model call failed: no model is configured for this, ask an administrator_", 22),
      msg(7, "user", "retry", 30),
    ];
    const out = buildTimeline(messages, []);
    expect(out.map((e) => e.kind)).toEqual(["message", "error_group", "message", "error_group", "message"]);
    expect(out[1]?.kind === "error_group" ? out[1].count : 0).toBe(2);
    expect(out[3]?.kind === "error_group" ? out[3].count : 0).toBe(2);
  });

  it("keeps un-timestamped steps safely at the tail without shuffling messages", () => {
    const messages = [
      msg(1, "user", "first", 0),
      msg(2, "assistant", "second", 0),
    ];
    const steps = [step("live-1", "browser_session", undefined, "running"), step("live-2", "nmap", 0, "running")];
    const out = buildTimeline(messages, steps);
    expect(out.map((e) => e.kind)).toEqual(["message", "message", "step_group"]);
    expect(out[2]?.kind === "step_group" ? out[2].steps.map((s) => s.id) : []).toEqual(["live-1", "live-2"]);
  });

  it("hides redundant tool-call-only rows right before matching step_group but preserves inline tools", () => {
    const messages = [
      msg(1, "assistant", "  ", 10, [{ id: "tc1", name: "list_assets" }]),
      msg(2, "assistant", "  ", 15, [{ id: "tc2", name: "browser_session" }, { id: "tc3", name: "tool_status" }]),
      msg(3, "assistant", "Done", 25),
    ];
    const steps = [step("s1", "browser_session", 16)];
    const out = buildTimeline(messages, steps);
    expect(out.map((e) => e.kind)).toEqual(["message", "step_group", "message"]);
    expect(out[0]?.kind === "message" ? out[0].message.id : -1).toBe(1);
  });
});
