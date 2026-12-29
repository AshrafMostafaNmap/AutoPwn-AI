import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import { createStore, type AgentMessage, type Plan } from "./session-store";
import {
  Composer, MessageList, NowBar, PlanApprovalBanner, PlanCard, QuestionCard, StepList, StreamingBubble, ThinkingRow, Timeline,
} from "./view";

function withMessages(messages: AgentMessage[]) {
  const store = createStore("s1");
  store.set({ ...store.get(), messages });
  return store;
}

const SAMPLE_PLAN: Plan = {
  rev: 1,
  goal: "Test lab",
  phases: [
    {
      title: "Recon",
      tasks: [
        { id: "t1", title: "Scan ports", klass: "touch", tools: ["port_scan"], targets: ["10.0.0.5"], why: "map", done_when: "", status: "done", note: "", result_refs: [] },
        { id: "t2", title: "Check CVEs", klass: "touch", tools: ["nuclei_scan"], targets: ["10.0.0.5"], why: "find", done_when: "", status: "in_progress", note: "", result_refs: [] },
        { id: "t3", title: "Validate SQLi", klass: "intrusive", tools: ["http_request"], targets: ["10.0.0.5"], why: "prove", done_when: "", status: "awaiting_approval", note: "", result_refs: [] },
      ],
    },
  ],
};

describe("MessageList", () => {
  it("renders user and assistant text and skips tool/system turns", () => {
    const store = withMessages([
      { id: 1, role: "user", content: "scan web01", created_at: 0, attachments: [], tool_calls: [] },
      { id: 2, role: "assistant", content: "On it.", created_at: 1, attachments: [], tool_calls: [] },
      { id: 3, role: "tool", content: "raw nmap output", created_at: 2, attachments: [], tool_calls: [] },
      { id: 4, role: "system", content: "system text", created_at: 3, attachments: [], tool_calls: [] },
    ]);
    render(<MessageList store={store} />);
    expect(screen.getByText("scan web01")).toBeTruthy();
    expect(screen.getByText("On it.")).toBeTruthy();
    expect(screen.queryByText("raw nmap output")).toBeNull();
    expect(screen.queryByText("system text")).toBeNull();
  });

  it("renders compact inert tool-call chips for tool-call-only assistant messages", () => {
    const store = withMessages([
      {
        id: 1,
        role: "assistant",
        content: "   ",
        created_at: 0,
        attachments: [],
        tool_calls: [
          { id: "tc-1", name: "list_assets" },
          { id: "tc-2", name: "propose_plan" },
          { id: "tc-3", name: "<script>alert(1)</script>" },
        ],
      },
      { id: 2, role: "assistant", content: "", created_at: 1, attachments: [], tool_calls: [] },
    ]);
    const { container } = render(<MessageList store={store} />);
    expect(screen.getByText("list_assets")).toBeTruthy();
    expect(screen.getByText("propose_plan")).toBeTruthy();
    expect(screen.getByText("<script>alert(1)</script>")).toBeTruthy();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelectorAll(".tool-call-row")).toHaveLength(1);
  });

  it("renders agent text as plain text, never as HTML (untrusted content)", () => {
    const store = withMessages([
      { id: 1, role: "assistant", content: '<img src=x onerror="alert(1)">hi', created_at: 0, attachments: [], tool_calls: [] },
    ]);
    const { container } = render(<MessageList store={store} />);
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText('<img src=x onerror="alert(1)">hi')).toBeTruthy();
  });

  it("renders model-failure assistant messages as compact collapsible ErrorCard and supports message copy feedback", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const store = withMessages([
      { id: 1, role: "assistant", content: "Clean reply", created_at: 0, attachments: [], tool_calls: [] },
      {
        id: 2,
        role: "assistant",
        content: "_The model call failed: litellm.APITimeoutError: timed out https://docs.litellm.ai/timeout_",
        created_at: 1,
        attachments: [],
        tool_calls: [],
      },
    ]);
    render(<MessageList store={store} />);
    expect(screen.getByText("Request timed out")).toBeTruthy();
    expect(screen.queryByText(/docs\.litellm\.ai/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Technical details" }));
    expect(screen.getByText(/docs\.litellm\.ai/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Copy message" }));
    await waitFor(() => expect(writeText).toHaveBeenCalledWith("Clean reply"));
    expect(await screen.findByRole("button", { name: "Copied message" })).toBeTruthy();
  });
});

describe("QuestionCard", () => {
  it("answers with the chosen option text", () => {
    const store = createStore("s1");
    store.set({ ...store.get(), question: { question: "How deep?", options: ["Light", "Full"] } });
    const onAnswer = vi.fn();
    render(<QuestionCard store={store} onAnswer={onAnswer} />);
    fireEvent.click(screen.getByText("Full"));
    expect(onAnswer).toHaveBeenCalledWith("Full");
  });
});

describe("NowBar & PlanCard minimalism", () => {
  it("suppresses NowBar while awaiting initial plan approval", () => {
    const store = createStore("s-unapproved");
    store.set({ ...store.get(), plan: SAMPLE_PLAN, planRev: 1, approvedRev: null });
    const { container } = render(<NowBar store={store} onOpen={() => {}} />);
    expect(container.firstChild).toBeNull();
  });

  it("renders segmented .cells progress bar once approved", () => {
    const store = createStore("s2");
    store.set({ ...store.get(), plan: SAMPLE_PLAN, planRev: 1, approvedRev: 1 });
    const { container } = render(<NowBar store={store} onOpen={() => {}} />);
    expect(container.querySelectorAll(".cells i")).toHaveLength(3);
    expect(container.querySelectorAll(".cells i.f")).toHaveLength(1);
    expect(container.querySelectorAll(".cells i.r")).toHaveLength(1);
    expect(container.querySelectorAll(".cells i.w")).toHaveLength(1);
    expect(screen.getByText("2 of 3")).toBeTruthy();
  });

  it("auto-collapses PlanCard once approved and expands when awaiting approval", () => {
    const store = createStore("s-plan");
    store.set({ ...store.get(), plan: SAMPLE_PLAN, planRev: 1, approvedRev: null });
    render(<PlanCard store={store} canApprove onApprove={() => {}} onChange={() => {}} />);
    expect(screen.getByText("Scan ports")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Approve plan" })).toBeTruthy();

    // Once approved, PlanCard collapses to a single-line summary bar.
    act(() => { store.set({ ...store.get(), approvedRev: 1 }); });
    expect(screen.queryByText("Scan ports")).toBeNull();
    expect(screen.getByText(/Approved, 3 tasks/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve plan" })).toBeNull();
  });

  it("shows Rev badge, goal, tools, targets, and inline Change plan revision form", () => {
    const store = createStore("s-revise");
    store.set({ ...store.get(), plan: SAMPLE_PLAN, planRev: 2, approvedRev: null });
    const onRequestChange = vi.fn();
    render(
      <PlanCard store={store} canApprove onApprove={() => {}} onChange={() => {}} onRequestChange={onRequestChange} />,
    );
    expect(screen.getByText("Rev 2")).toBeTruthy();
    expect(screen.getByText("Test lab")).toBeTruthy();
    expect(screen.getByText("port_scan")).toBeTruthy();
    expect(screen.getAllByText("10.0.0.5").length).toBeGreaterThan(0);

    fireEvent.click(screen.getByRole("button", { name: "Change plan" }));
    const revInput = screen.getByLabelText("Plan revision details");
    fireEvent.change(revInput, { target: { value: "Focus only on port 80" } });
    fireEvent.click(screen.getByRole("button", { name: "Send revision" }));
    expect(onRequestChange).toHaveBeenCalledWith("Focus only on port 80");
  });
});

describe("StepList & ThinkingRow", () => {
  it("renders interactive running/failed steps and collapses >3 finished steps", () => {
    const onInspect = vi.fn();
    const store = createStore("s-steps");
    store.set({
      ...store.get(),
      steps: [
        { id: "1", tool: "list_assets", status: "done" },
        { id: "2", tool: "nmap", status: "failed" },
        { id: "3", tool: "http_request", status: "running" },
      ],
    });
    const { container, rerender } = render(<StepList store={store} onInspect={onInspect} />);
    const failedBtn = screen.getByRole("button", { name: "Failed nmap" });
    expect(failedBtn).toBeTruthy();
    fireEvent.click(failedBtn);
    expect(onInspect).toHaveBeenCalledTimes(1);
    expect(container.querySelector(".dot.run")).toBeTruthy();
    expect(container.querySelector(".sh")?.textContent).toBe("Running http_request");

    // 4 finished steps collapse into one toggle.
    act(() => {
      store.set({
        ...store.get(),
        steps: [
          { id: "1", tool: "a", status: "done" },
          { id: "2", tool: "b", status: "done" },
          { id: "3", tool: "c", status: "done" },
          { id: "4", tool: "d", status: "done" },
        ],
      });
    });
    rerender(<StepList store={store} onInspect={onInspect} />);
    const toggle = screen.getByRole("button", { name: "Ran 4 tools" });
    expect(screen.queryByRole("button", { name: "Ran a" })).toBeNull();
    fireEvent.click(toggle);
    expect(screen.getByRole("button", { name: "Ran a" })).toBeTruthy();
  });

  it("shows Thinking… only while running without streaming text or running tool steps, with live elapsed timer", () => {
    vi.useFakeTimers();
    try {
      const store = createStore("s-think");
      store.set({ ...store.get(), status: "running", streaming: "", steps: [] });
      render(<ThinkingRow store={store} />);
      expect(screen.getByText("Thinking…")).toBeTruthy();

      act(() => { vi.advanceTimersByTime(3000); });
      expect(screen.getByText("3 s")).toBeTruthy();

      act(() => { store.set({ ...store.get(), streaming: "Hello" }); });
      expect(screen.queryByText("Thinking…")).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("shows completed, running, and failed count chips on collapsed StepList when mixed", () => {
    const store = createStore("s-mixed");
    store.set({
      ...store.get(),
      steps: [
        { id: "1", tool: "a", status: "done", durationMs: 1200 },
        { id: "2", tool: "b", status: "done", durationMs: 800 },
        { id: "3", tool: "c", status: "done", durationMs: 500 },
        { id: "4", tool: "d", status: "failed", durationMs: 300, error: "boom" },
        { id: "5", tool: "e", status: "running" },
      ],
    });
    render(<StepList store={store} />);
    expect(screen.getByRole("button", { name: /Ran 4 tools/ })).toBeTruthy();
    expect(screen.getByText("3 done")).toBeTruthy();
    expect(screen.getByText("1 running")).toBeTruthy();
    expect(screen.getByText("1 failed")).toBeTruthy();
    expect(screen.getByRole("button", { name: /Running e/ })).toBeTruthy();
  });
});

describe("Composer design parity & model picker", () => {
  it("lights 1/2/3 .m3 pips for plan/execute/validate mode and supports approved model picker", async () => {
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") return { data: [] };
      if (path === "/api/llm/available") {
        return {
          data: [
            { id: "openrouter/nvidia/nemotron:free", context: 1000000, tools: true },
          ],
        };
      }
      return { data: undefined };
    }) as never);
    const onModelChange = vi.fn();

    try {
      const store = createStore("s3");
      store.set({ ...store.get(), mode: "validate" });
      const { container } = render(
        <Composer
          store={store}
          canChat
          labId="lab-1"
          modelId=""
          onModelChange={onModelChange}
          onSend={() => {}}
          onStop={() => {}}
          onResume={() => {}}
        />,
      );
      expect(container.querySelectorAll(".m3 i.f")).toHaveLength(3);
      expect(screen.getByText("Validate")).toBeTruthy();

      await waitFor(() => expect(screen.getByRole("button", { name: "Choose model" })).toBeTruthy());
      fireEvent.click(screen.getByRole("button", { name: "Choose model" }));
      fireEvent.click(screen.getByRole("option", { name: /nemotron:free/ }));
      expect(onModelChange).toHaveBeenCalledWith("openrouter/nvidia/nemotron:free");
    } finally {
      getSpy.mockRestore();
    }
  });
});

describe("Timeline & PlanApprovalBanner", () => {
  it("renders T1 steps between T1 and T2, deduplicates errors with x2, attaches single Retry, and puts StreamingBubble last", () => {
    const onRetry = vi.fn();
    const store = createStore("s-tl");
    store.set({
      ...store.get(),
      status: "error",
      streaming: "Live tail text",
      messages: [
        { id: 1, role: "user", content: "Inspect router", created_at: 10, attachments: [], tool_calls: [] },
        { id: 2, role: "assistant", content: "T1 starting", created_at: 11, attachments: [], tool_calls: [] },
        { id: 3, role: "assistant", content: "T2 starting", created_at: 30, attachments: [], tool_calls: [] },
        { id: 4, role: "assistant", content: "_The model call failed: litellm.RateLimitError: 429 rate limited_", created_at: 31, attachments: [], tool_calls: [] },
        { id: 5, role: "assistant", content: "_The model call failed: litellm.RateLimitError: 429 rate limited_", created_at: 32, attachments: [], tool_calls: [] },
      ],
      steps: [
        { id: "st-1", tool: "browser_session", status: "completed", createdAt: 15 },
      ],
    });
    const { container } = render(
      <>
        <Timeline store={store} canRetry onRetry={onRetry} />
        <StreamingBubble store={store} />
      </>,
    );
    const text = container.textContent ?? "";
    expect(text.indexOf("T1 starting")).toBeLessThan(text.indexOf("Ran browser_session"));
    expect(text.indexOf("Ran browser_session")).toBeLessThan(text.indexOf("T2 starting"));
    expect(text.indexOf("T2 starting")).toBeLessThan(text.indexOf("Rate limit reached"));
    expect(text.indexOf("Rate limit reached")).toBeLessThan(text.indexOf("Live tail text"));
    expect(screen.getByLabelText("Repeated 2 times").textContent).toBe("×2");
    expect(screen.getAllByRole("button", { name: "Retry / Continue" })).toHaveLength(1);
    fireEvent.click(screen.getByRole("button", { name: "Retry / Continue" }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it("shows PlanApprovalBanner only while awaiting approval and hides it once approved", () => {
    const onOpen = vi.fn();
    const onApprove = vi.fn();
    const store = createStore("s-banner");
    store.set({ ...store.get(), plan: SAMPLE_PLAN, planRev: 2, approvedRev: 1 });
    const { container } = render(
      <PlanApprovalBanner store={store} canApprove onOpenPlan={onOpen} onApprove={onApprove} />,
    );
    expect(screen.getByText("Plan Rev 2")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "View Plan" }));
    expect(onOpen).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "Approve plan" }));
    expect(onApprove).toHaveBeenCalledWith(2);

    act(() => { store.set({ ...store.get(), approvedRev: 2 }); });
    expect(container.firstChild).toBeNull();
  });
});
