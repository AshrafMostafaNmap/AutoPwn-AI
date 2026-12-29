import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { clearApiCache } from "../../../shared/api/cache";
import { client } from "../../../shared/api/client";
import type { components } from "../../../shared/api/schema";
import { createStore } from "../session-store";
import { Inspector } from "../Inspector";
import { buildShotItems, type DevToolsEnvelope } from "./envelopes";
import BrowserPanel from "./BrowserPanel";

type ToolRun = components["schemas"]["AgentToolRun"];

afterEach(() => {
  vi.restoreAllMocks();
  clearApiCache();
});

const SAMPLE_RUNS: ToolRun[] = [
  {
    id: "r-1",
    session_id: "s1",
    tool: "browser_screenshot",
    klass: "read",
    status: "completed",
    result_ref: "1".repeat(64),
    screenshot_ref: "a".repeat(64),
    artifact_refs: ["a".repeat(64)],
    flow_id: 42,
    duration_ms: 215,
    error: "",
    created_at: 100,
    finished_at: 101,
    task_ref: "t1",
  },
  {
    id: "r-2",
    session_id: "s1",
    tool: "browser_navigate",
    klass: "touch",
    status: "completed",
    result_ref: "2".repeat(64),
    screenshot_ref: "b".repeat(64),
    artifact_refs: ["b".repeat(64)],
    flow_id: 43,
    duration_ms: 480,
    error: "",
    created_at: 200,
    finished_at: 201,
    task_ref: "t1",
  },
];

const SAMPLE_ENVELOPES: DevToolsEnvelope[] = [
  {
    schema_version: 1,
    kind: "devtools.application",
    subkind: "storage",
    origin: "http://172.30.66.10",
    captured_at: "2026-12-26T10:00:00Z",
    truncated: false,
    flow_id: 42,
    data: {
      cookies: [{ name: "sid", value: "<img src=x onerror=alert(1)>cookie" }],
      localStorage: { theme: "<script>evil()</script>" },
    },
  },
  {
    schema_version: 1,
    kind: "devtools.sources",
    subkind: "scripts",
    origin: "http://172.30.66.10",
    captured_at: "2026-12-26T10:01:00Z",
    truncated: true,
    flow_id: 42,
    data: {
      scripts: [{ url: "http://172.30.66.10/app.js", snippet: "<svg onload=alert(1)>" }],
    },
  },
  {
    schema_version: 1,
    kind: "devtools.console",
    subkind: "logs",
    origin: "http://172.30.66.10",
    captured_at: "2026-12-26T10:02:00Z",
    truncated: false,
    data: {
      messages: [{ level: "error", text: "<script>alert('xss')</script>boom" }],
    },
  },
  {
    schema_version: 1,
    kind: "devtools.network",
    subkind: "requests",
    origin: "http://172.30.66.10",
    captured_at: "2026-12-26T10:03:00Z",
    truncated: false,
    flow_id: 42,
    data: {
      requests: [{ method: "GET", url: "http://172.30.66.10/api/me", status: 200, headers: { "x-xss": "<b>raw</b>" } }],
    },
  },
];

describe("BrowserPanel & DevTools views", () => {
  it("renders untrusted cookies, sources, console, and network values strictly as inert React text and jumps via flow_id", async () => {
    const fakeBlob = new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: "image/png" });
    vi.spyOn(client, "GET").mockResolvedValue({ data: fakeBlob } as never);
    let urlIdx = 0;
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => `blob:shot-${++urlIdx}`);
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const onJumpToFlow = vi.fn();

    const { container } = render(
      <BrowserPanel
        sessionId="s1"
        runs={SAMPLE_RUNS}
        envelopes={SAMPLE_ENVELOPES}
        onJumpToFlow={onJumpToFlow}
      />,
    );

    // Application tab (default): inert cookie & storage text
    expect(screen.getByText(/<img src=x onerror=alert\(1\)>cookie/)).toBeTruthy();
    expect(screen.getByText(/<script>evil\(\)<\/script>/)).toBeTruthy();
    expect(container.querySelector("script")).toBeNull();
    await waitFor(() => expect(container.querySelectorAll(".devtools-frame img")).toHaveLength(2));

    // Sources sub-tab
    fireEvent.click(screen.getByRole("tab", { name: /^Sources/i }));
    expect(screen.getByText(/<svg onload=alert\(1\)>/)).toBeTruthy();
    expect(container.querySelector("svg[onload]")).toBeNull();

    // Console sub-tab
    fireEvent.click(screen.getByRole("tab", { name: /^Console/i }));
    expect(screen.getByText(/<script>alert\('xss'\)<\/script>boom/)).toBeTruthy();
    expect(container.querySelector("script")).toBeNull();

    // Network sub-tab + flow_id jump link
    fireEvent.click(screen.getByRole("tab", { name: /^Network/i }));
    expect(screen.getByText(/<b>raw<\/b>/)).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: /Flow #42/i })[0]!);
    expect(onJumpToFlow).toHaveBeenCalledWith(42);
  });

  it("opens native dialog lightbox from ShotsFilmstrip with ArrowLeft/ArrowRight navigation, zoom toggle, download button, and Esc restore", async () => {
    const fakeBlob = new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: "image/png" });
    const getSpy = vi.spyOn(client, "GET").mockResolvedValue({ data: fakeBlob } as never);
    let urlIdx = 0;
    vi.spyOn(URL, "createObjectURL").mockImplementation(() => `blob:film-${++urlIdx}`);
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    render(<BrowserPanel sessionId="s1" runs={SAMPLE_RUNS} envelopes={SAMPLE_ENVELOPES} />);

    const firstThumb = await screen.findByRole("button", { name: /browser_screenshot/i });
    firstThumb.focus();
    fireEvent.click(firstThumb);

    const dialog = await screen.findByRole("dialog");
    expect(dialog.tagName).toBe("DIALOG");
    const dlBtn = screen.getByRole("button", { name: /Download/i });
    fireEvent.click(dlBtn);
    await waitFor(() => expect(getSpy).toHaveBeenCalledWith(
      "/api/agent/sessions/{session_id}/artifacts/{sha}",
      expect.objectContaining({
        params: expect.objectContaining({ query: { download: true } }),
        parseAs: "blob",
      }),
    ));

    // ArrowRight moves to second screenshot
    fireEvent.keyDown(window, { key: "ArrowRight" });
    await waitFor(() => expect(screen.getByText(/2 \/ 2/)).toBeTruthy());

    // ArrowLeft moves back to first screenshot
    fireEvent.keyDown(window, { key: "ArrowLeft" });
    await waitFor(() => expect(screen.getByText(/1 \/ 2/)).toBeTruthy());

    // Zoom/fit toggle
    const zoomBtn = screen.getByRole("button", { name: /Zoom in/i });
    fireEvent.click(zoomBtn);
    expect(screen.getByRole("button", { name: /Fit to screen/i })).toBeTruthy();

    // Esc closes lightbox and restores focus to trigger
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(document.activeElement).toBe(firstThumb);
  });

  it("lazy-loads BrowserPanel inside Inspector and jumps from Network flow_id to HTTP tab", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}/tool-runs") return { data: { items: SAMPLE_RUNS, next: null } };
      if (path === "/api/agent/sessions/{session_id}/flows") {
        return {
          data: {
            items: [{ id: 42, method: "GET", url: "http://172.30.66.10/login", host: "172.30.66.10", status: 200, verdict: "allowed", ts: 1, duration_ms: 10 }],
            next: null,
          },
        };
      }
      if (path === "/api/agent/flows/{flow_id}") {
        return {
          data: {
            id: 42, method: "GET", url: "http://172.30.66.10/login", host: "172.30.66.10", ip: "172.30.66.10",
            status: 200, verdict: "allowed", ts: 1, duration_ms: 10, content_type: "text/html", reason: "",
            req_headers: {}, resp_headers: {}, meta: {}, req_body_preview: "", resp_body_preview: "ok",
          },
        };
      }
      return { data: new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: "image/png" }) };
    }) as never);
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:lazy-1");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    const store = createStore("s1");
    render(<Inspector store={store} sessionId="s1" onClose={() => {}} />);

    fireEvent.click(screen.getByRole("tab", { name: "Browser" }));
    await waitFor(() => expect(screen.getByRole("tab", { name: /^Network/i })).toBeTruthy());
    fireEvent.click(screen.getByRole("tab", { name: /^Network/i }));

    fireEvent.click(await screen.findByRole("button", { name: /Flow #42/i }));
    await waitFor(() => expect(screen.getByRole("tab", { name: "HTTP" }).getAttribute("aria-selected")).toBe("true"));
    expect(await screen.findByText("http://172.30.66.10/login")).toBeTruthy();
  });

  it("reads console item.type when item.level is absent and uses browser_eval_capture fallback label", () => {
    const conEnv: DevToolsEnvelope = {
      schema_version: 1,
      kind: "devtools.console",
      subkind: "console",
      origin: "http://172.30.66.10",
      captured_at: "2026-12-26T10:02:00Z",
      truncated: false,
      data: {
        messages: [{ type: "error", text: "backend type error" }],
      },
    };
    render(<BrowserPanel sessionId="s-type" runs={[]} envelopes={[conEnv]} />);
    fireEvent.click(screen.getByRole("tab", { name: /^Console/i }));
    const errBadge = screen.getByText("error");
    expect(errBadge.className).toContain("devtools-err");
    expect(screen.getByText("backend type error")).toBeTruthy();

    const shots = buildShotItems(
      [{
        id: "r-empty",
        session_id: "s-type",
        tool: "",
        klass: "touch",
        status: "completed",
        result_ref: "",
        screenshot_ref: "c".repeat(64),
        artifact_refs: [],
        duration_ms: 10,
        error: "",
        created_at: 50,
        finished_at: 51,
        task_ref: "",
      }],
      [{
        schema_version: 1,
        kind: "devtools.screenshot",
        subkind: "",
        origin: "http://172.30.66.10",
        captured_at: "2026-12-26T10:03:00Z",
        truncated: false,
        data: { screenshot_ref: "d".repeat(64) },
      }],
    );
    expect(shots[0]?.label).toBe("browser_eval_capture");
    expect(shots[1]?.label).toBe("browser_eval_capture");
  });

  it("lazily fetches and caches DevTools JSON envelopes for browser ToolRun result_refs when Browser tab opens", async () => {
    const shaApp = "1".repeat(64);
    const shaCon = "2".repeat(64);
    const shaBad = "3".repeat(64);
    const shaImg = "4".repeat(64);
    const shaNmap = "5".repeat(64);
    const shaSession = "6".repeat(64);
    const fetchedShas: string[] = [];

    const runs: ToolRun[] = [
      {
        id: "tr-app", session_id: "s-env", tool: "browser_inspect_storage", klass: "read", status: "completed",
        result_ref: shaApp, screenshot_ref: "", artifact_refs: [shaApp], duration_ms: 50, error: "",
        created_at: 1, finished_at: 2, task_ref: "",
      },
      {
        id: "tr-app-dup", session_id: "s-env", tool: "browser_inspect_storage", klass: "read", status: "completed",
        result_ref: shaApp, screenshot_ref: "", artifact_refs: [shaApp], duration_ms: 50, error: "",
        created_at: 3, finished_at: 4, task_ref: "",
      },
      {
        id: "tr-con", session_id: "s-env", tool: "browser_eval_capture", klass: "touch", status: "completed",
        result_ref: shaCon, screenshot_ref: "", artifact_refs: [shaCon], duration_ms: 40, error: "",
        created_at: 5, finished_at: 6, task_ref: "",
      },
      {
        id: "tr-bad", session_id: "s-env", tool: "browser_eval_capture", klass: "touch", status: "completed",
        result_ref: shaBad, screenshot_ref: "", artifact_refs: [shaBad], duration_ms: 30, error: "",
        created_at: 7, finished_at: 8, task_ref: "",
      },
      {
        id: "tr-session", session_id: "s-env", tool: "browser_session", klass: "touch", status: "completed",
        result_ref: shaSession, screenshot_ref: "", artifact_refs: [shaSession], duration_ms: 25, error: "",
        created_at: 8, finished_at: 9, task_ref: "",
      },
      {
        id: "tr-img", session_id: "s-env", tool: "browser_eval_capture", klass: "touch", status: "completed",
        result_ref: shaImg, screenshot_ref: shaImg, artifact_refs: [shaImg], duration_ms: 20, error: "",
        created_at: 9, finished_at: 10, task_ref: "",
      },
      {
        id: "tr-nmap", session_id: "s-env", tool: "nmap", klass: "touch", status: "completed",
        result_ref: shaNmap, screenshot_ref: "", artifact_refs: [shaNmap], duration_ms: 90, error: "",
        created_at: 11, finished_at: 12, task_ref: "",
      },
    ];

    vi.spyOn(client, "GET").mockImplementation((async (path: string, opts?: { params?: { path?: { sha?: string } } }) => {
      if (path === "/api/agent/sessions/{session_id}/tool-runs") return { data: { items: runs, next: null } };
      if (path === "/api/agent/sessions/{session_id}/flows") return { data: { items: [], next: null } };
      if (path === "/api/agent/sessions/{session_id}/artifacts/{sha}/json") {
        const sha = opts?.params?.path?.sha ?? "";
        fetchedShas.push(sha);
        if (sha === shaApp) {
          return {
            data: {
              schema_version: 1, kind: "application", subkind: "storage",
              origin: "http://172.30.66.10", captured_at: "2026-12-26T10:00:00Z", truncated: false,
              data: { localStorage: { auth_mode: "jwt" } },
            },
          };
        }
        if (sha === shaCon) {
          return {
            data: {
              schema_version: 1, kind: "console", subkind: "console",
              origin: "http://172.30.66.10", captured_at: "2026-12-26T10:01:00Z", truncated: false,
              data: { messages: [{ type: "error", text: "uncaught boom" }] },
            },
          };
        }
        return { error: { detail: "artifact is not a JSON envelope" }, response: new Response("", { status: 400 }) };
      }
      return { data: new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: "image/png" }) };
    }) as never);
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:env-shot");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    const store = createStore("s-env");
    render(<Inspector store={store} sessionId="s-env" onClose={() => {}} />);

    // Not fetched until Browser tab opens
    await waitFor(() => expect(fetchedShas).toHaveLength(0));

    fireEvent.click(screen.getByRole("tab", { name: "Browser" }));
    await waitFor(() => expect(screen.getByText("auth_mode")).toBeTruthy());
    expect(screen.getByText("jwt")).toBeTruthy();

    // Deduped, skips screenshot_ref match and non-browser tool
    expect(fetchedShas.sort()).toEqual([shaApp, shaCon, shaBad].sort());

    fireEvent.click(screen.getByRole("tab", { name: /^Console/i }));
    expect(screen.getByText("uncaught boom")).toBeTruthy();
    expect(screen.getByText("error").className).toContain("devtools-err");

    // Re-opening Browser tab uses cache (including ignored 400 ref)
    fireEvent.click(screen.getByRole("tab", { name: "Plan" }));
    fireEvent.click(screen.getByRole("tab", { name: "Browser" }));
    await waitFor(() => expect(screen.getByText("auth_mode")).toBeTruthy());
    expect(fetchedShas).toHaveLength(3);
  });

  it("clarifies compaction budget vs full model context window in Inspector Context tab", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}/tool-runs") return { data: { items: [], next: null } };
      if (path === "/api/agent/tools") return { data: [] };
      if (path === "/api/llm/available") {
        return {
          data: [{ id: "anthropic/claude-sonnet-4", context: 200000, tools: true, supports_vision: true }],
        };
      }
      return { data: undefined };
    }) as never);

    const store = createStore("s-ctx");
    store.set({
      ...store.get(),
      modelId: "anthropic/claude-sonnet-4",
      context: { used_tokens: 10500, limit_tokens: 21000, pct: 50, has_summary: false, compacted_messages: 0 },
    });

    render(<Inspector store={store} sessionId="s-ctx" labId="lab-1" onClose={() => {}} />);
    fireEvent.click(screen.getByRole("tab", { name: "Context" }));

    await waitFor(() => expect(screen.getByText("Compaction budget")).toBeTruthy());
    expect(screen.getByText(/10\.5k \/ 21k/)).toBeTruthy();
    await waitFor(() => expect(screen.getByText(/200k/)).toBeTruthy());
  });
});
