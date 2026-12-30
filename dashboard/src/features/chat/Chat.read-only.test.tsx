import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as authMod from "../../app/AuthProvider";
import * as eventsMod from "../../app/LabEventsProvider";
import * as labsMod from "../../app/LabProvider";
import * as permsMod from "../../app/permissions";
import { clearApiCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import Chat from "./Chat";

afterEach(() => {
  vi.restoreAllMocks();
  clearApiCache();
});

function mockProviders(role: "student" | "supervisor" | "admin" = "student") {
  vi.spyOn(authMod, "useAuth").mockReturnValue({
    me: { id: "u1", username: "stu", display_name: "Student", role, must_change: false },
    booting: false,
    signIn: vi.fn(),
    signOut: vi.fn(),
    reloadMe: vi.fn(),
  });
  const lab = { id: "lab1", name: "Cyber Range", role, authorized: true, locked: false };
  vi.spyOn(labsMod, "useLabs").mockReturnValue({
    labs: [lab],
    labId: lab.id,
    current: lab,
    setLabId: vi.fn(),
    refresh: vi.fn().mockResolvedValue(undefined),
  });
}

describe("Chat Q4 read-only historical mode, orphan rollback, and Inspector Context (Feature C)", () => {
  it("shows read_only banner, hides mutations & Composer, skips WS, and keeps transcript viewable", async () => {
    mockProviders("student");
    const eventsSpy = vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue(null);
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}") {
        return {
          data: {
            id: "hist-1",
            lab_id: "lab1",
            owner_id: "u1",
            title: "Old Assessment",
            status: "waiting_user",
            mode: "plan",
            model_id: "openai/gpt-4o",
            plan_rev: 1,
            approved_rev: null,
            read_only: true,
            read_only_reason: "removed_from_lab",
            autonomy_mode: "supervised",
            memory: {},
            messages: [{ id: 1, role: "assistant", content: "Historical report summary.", created_at: 10, attachments: [], tool_calls: [] }],
            plan: {
              rev: 1,
              goal: "Old plan",
              phases: [{ title: "Recon", tasks: [{ id: "t1", title: "Scan", why: "", klass: "touch", tools: [], targets: [], done_when: "", status: "done", note: "", result_refs: [] }] }],
            },
          },
        };
      }
      if (path === "/api/agent/sessions/{session_id}/tool-runs") {
        return { data: { items: [], next: null } };
      }
      return { data: undefined };
    }) as never);

    render(
      <MemoryRouter initialEntries={["/chat/hist-1"]}>
        <Routes>
          <Route path="/chat/:sessionId" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText("Historical report summary.")).toBeTruthy());
    expect(screen.getByRole("status").textContent).toMatch(/removed from this lab/i);

    // No mutating controls rendered
    expect(screen.queryByLabelText("Message the agent")).toBeNull();
    expect(screen.queryByRole("button", { name: "Rename chat" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Archive chat" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Delete chat" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Stop" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Approve plan" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Change plan" })).toBeNull();

    // Header Plan button still opens the side-panel Plan tab in read-only mode
    fireEvent.click(screen.getByRole("button", { name: /^Plan\s*Rev 1\s*Needs approval$/i }));
    await waitFor(() => expect(screen.getByRole("tab", { name: "Plan" }).getAttribute("aria-selected")).toBe("true"));
    expect(screen.getByText("Old plan")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve plan" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Revise plan" })).toBeNull();

    // WS subscription skipped when read_only === true
    const callsWithLab = eventsSpy.mock.calls.filter((c) => c[0] === "lab1");
    expect(callsWithLab).toHaveLength(0);
  });

  it("displays autonomy_mode, auto_approve_intrusive, permitted tools.* capabilities, and active tools in Inspector Context", async () => {
    mockProviders("admin");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue({
      active: true,
      auto_approve_intrusive: true,
      autonomy_mode: "cyber_range_auto",
      effective: {
        "agent.chat": "all",
        "tools.recon": "all",
        "tools.browser_inspect": "all",
        "tools.intrusive": "none",
      },
      effective_role: "admin",
      lab_id: "lab1",
      lab_locked: false,
      overrides: [],
      role: "admin",
      sources: {},
      user_id: "u1",
      window_open: true,
    });
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}") {
        return {
          data: {
            id: "live-1",
            lab_id: "lab1",
            owner_id: "u1",
            title: "Range Run",
            status: "idle",
            mode: "execute",
            model_id: "openai/gpt-4o",
            plan_rev: 0,
            approved_rev: null,
            read_only: false,
            read_only_reason: "",
            autonomy_mode: "cyber_range_auto",
            memory: { active_tools: ["nmap", "browser_navigate"] },
            messages: [],
            plan: null,
          },
        };
      }
      if (path === "/api/agent/sessions/{session_id}/tool-runs") {
        return {
          data: {
            items: [{
              id: "tr1", session_id: "live-1", tool: "httpx_probe", klass: "touch", status: "failed",
              result_ref: "", screenshot_ref: "", artifact_refs: [], duration_ms: 340, error: "timeout",
              created_at: 1, finished_at: 2, task_ref: "t1",
            }],
            next: null,
          },
        };
      }
      if (path === "/api/agent/tools") {
        return { data: [] };
      }
      return { data: undefined };
    }) as never);

    render(
      <MemoryRouter initialEntries={["/chat/live-1"]}>
        <Routes>
          <Route path="/chat/:sessionId" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText("Range Run")).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Toggle inspector panel" }));
    fireEvent.click(screen.getByRole("tab", { name: "Context" }));

    await waitFor(() => expect(screen.getByText(/Cyber-range autonomous/i)).toBeTruthy());
    expect(screen.getByText(/auto-approve intrusive/i)).toBeTruthy();
    expect(screen.getByText("tools.recon")).toBeTruthy();
    expect(screen.getByText("tools.browser_inspect")).toBeTruthy();
    expect(screen.queryByText("tools.intrusive")).toBeNull();
    expect(screen.getByText("nmap")).toBeTruthy();
    expect(screen.getByText("browser_navigate")).toBeTruthy();
    expect(screen.getByText("httpx_probe")).toBeTruthy();
  });

  it("rolls back orphan session with DELETE when sending the first message fails", async () => {
    mockProviders("admin");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue(null);
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);
    vi.spyOn(client, "POST").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions") return { data: { id: "orphan-99" } };
      return { error: { detail: "Message rejected" } };
    }) as never);
    const deleteSpy = vi.spyOn(client, "DELETE").mockResolvedValue({} as never);

    render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Routes>
          <Route path="/chat" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    const ta = screen.getByLabelText("Message the agent");
    fireEvent.change(ta, { target: { value: "Hello agent" } });
    fireEvent.click(screen.getByRole("button", { name: "Send" }));

    await waitFor(() => expect(screen.getByRole("alert").textContent).toMatch(/Message rejected/i));
    expect(deleteSpy).toHaveBeenCalledWith("/api/agent/sessions/{session_id}", {
      params: { path: { session_id: "orphan-99" } },
    });
  });

  it("hides composer and starters on NewChat when agent.chat override denies access", () => {
    mockProviders("student");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue({
      active: true,
      auto_approve_intrusive: false,
      autonomy_mode: "supervised",
      effective: { "agent.chat": "none" },
      effective_role: "student",
      lab_id: "lab1",
      lab_locked: false,
      overrides: [],
      role: "student",
      sources: { "agent.chat": "user_override" },
      user_id: "u1",
      window_open: true,
    });
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);

    render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Routes>
          <Route path="/chat" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.queryByLabelText("Message the agent")).toBeNull();
    expect(screen.queryByText("Map live services & gaps")).toBeNull();
    expect(screen.getByText(/Agent chat is disabled/i)).toBeTruthy();
  });

  it("hides composer and starters on NewChat when lab permissions disable AI", () => {
    mockProviders("student");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue({
      active: true,
      auto_approve_intrusive: false,
      autonomy_mode: "supervised",
      effective: { "agent.chat": "none" },
      effective_role: "student",
      lab_id: "lab1",
      lab_locked: false,
      overrides: [],
      role: "student",
      sources: { "agent.chat": "lab_permissions" },
      user_id: "u1",
      window_open: true,
    });
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);

    render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Routes>
          <Route path="/chat" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.queryByLabelText("Message the agent")).toBeNull();
    expect(screen.queryByText("Map live services & gaps")).toBeNull();
    expect(screen.getByText(/AI is currently disabled/i)).toBeTruthy();
  });

  it("opens slash skill autocomplete downward on NewChat so it does not overlap the hero heading", async () => {
    mockProviders("admin");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue(null);
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/skills") {
        return {
          data: [{
            slug: "web-recon", scope: "builtin", title: "Web Recon",
            description: "Structured discovery", modes: ["plan"], services: ["http"], editable: false,
          }],
        };
      }
      return { data: [] };
    }) as never);

    render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Routes>
          <Route path="/chat" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    const ta = screen.getByLabelText("Message the agent");
    fireEvent.change(ta, { target: { value: "/" } });
    const listbox = await screen.findByRole("listbox", { name: "Skills" });
    expect(listbox.className).toContain("down");
  });

  it("shows one-click Retry / Continue ErrorCard when status==='error' and calls /resume", async () => {
    mockProviders("admin");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue(null);
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}") {
        return {
          data: {
            id: "err-1",
            lab_id: "lab1",
            owner_id: "u1",
            title: "Errored Run",
            status: "error",
            mode: "execute",
            model_id: "openai/gpt-4o",
            plan_rev: 0,
            approved_rev: null,
            read_only: false,
            read_only_reason: "",
            autonomy_mode: "supervised",
            memory: {},
            messages: [
              {
                id: 1,
                role: "assistant",
                content: "_The model call failed: 429 rate limit https://openrouter.ai/docs_",
                created_at: 10,
                attachments: [],
                tool_calls: [],
              },
            ],
            plan: null,
          },
        };
      }
      if (path === "/api/agent/sessions/{session_id}/tool-runs") {
        return { data: { items: [], next: null } };
      }
      return { data: [] };
    }) as never);
    const postSpy = vi.spyOn(client, "POST").mockResolvedValue({ data: { status: "running" } } as never);

    render(
      <MemoryRouter initialEntries={["/chat/err-1"]}>
        <Routes>
          <Route path="/chat/:sessionId" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    const retryBtn = await screen.findByRole("button", { name: "Retry / Continue" });
    expect(screen.getAllByText("Rate limit reached").length).toBeGreaterThanOrEqual(1);
    fireEvent.click(retryBtn);

    await waitFor(() => {
      expect(postSpy).toHaveBeenCalledWith("/api/agent/sessions/{session_id}/resume", {
        params: { path: { session_id: "err-1" } },
      });
    });
  });

  it("hides Retry / Continue button on errored read-only historical sessions", async () => {
    mockProviders("student");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue(null);
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}") {
        return {
          data: {
            id: "err-ro",
            lab_id: "lab1",
            owner_id: "u1",
            title: "Old Errored Run",
            status: "error",
            mode: "execute",
            model_id: "openai/gpt-4o",
            plan_rev: 0,
            approved_rev: null,
            read_only: true,
            read_only_reason: "removed_from_lab",
            autonomy_mode: "supervised",
            memory: {},
            messages: [
              { id: 1, role: "assistant", content: "_The model call failed: timeout_", created_at: 10, attachments: [], tool_calls: [] },
            ],
            plan: null,
          },
        };
      }
      if (path === "/api/agent/sessions/{session_id}/tool-runs") return { data: { items: [], next: null } };
      return { data: [] };
    }) as never);

    render(
      <MemoryRouter initialEntries={["/chat/err-ro"]}>
        <Routes>
          <Route path="/chat/:sessionId" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText("Request timed out")).toBeTruthy());
    expect(screen.queryByRole("button", { name: "Retry / Continue" })).toBeNull();
  });

  it("shows read-only pending-slice banner on NewChat and Session when effective slice is empty", async () => {
    mockProviders("student");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue({
      active: true,
      auto_approve_intrusive: false,
      autonomy_mode: "supervised",
      effective: { "agent.chat": "none" },
      effective_role: "student",
      lab_id: "lab1",
      lab_locked: false,
      overrides: [],
      role: "student",
      sources: { "agent.chat": "empty_slice" },
      user_id: "u1",
      window_open: true,
    });
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}") {
        return {
          data: {
            id: "empty-slice-sess",
            lab_id: "lab1",
            owner_id: "u1",
            title: "Earlier Work",
            status: "idle",
            mode: "plan",
            model_id: "openai/gpt-4o",
            plan_rev: 0,
            approved_rev: null,
            read_only: true,
            read_only_reason: "no_slice_assigned",
            autonomy_mode: "supervised",
            memory: {},
            messages: [{ id: 1, role: "assistant", content: "Previous findings.", created_at: 10, attachments: [], tool_calls: [] }],
            plan: null,
          },
        };
      }
      if (path === "/api/agent/sessions/{session_id}/tool-runs") return { data: { items: [], next: null } };
      return { data: [] };
    }) as never);

    const { unmount } = render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Routes>
          <Route path="/chat" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.queryByLabelText("Message the agent")).toBeNull();
    expect(screen.getByText(/No target slice is assigned/i)).toBeTruthy();
    unmount();

    render(
      <MemoryRouter initialEntries={["/chat/empty-slice-sess"]}>
        <Routes>
          <Route path="/chat/:sessionId" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );
    await waitFor(() => expect(screen.getByText("Previous findings.")).toBeTruthy());
    expect(screen.getByRole("status").textContent).toMatch(/no target slice is assigned/i);
    expect(screen.queryByLabelText("Message the agent")).toBeNull();
  });

  it("does not mount Composer or fetch /api/llm/available while student permissions are still loading", () => {
    mockProviders("student");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
    vi.spyOn(permsMod, "useMyPermissions").mockReturnValue(null);
    const getSpy = vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);

    render(
      <MemoryRouter initialEntries={["/chat"]}>
        <Routes>
          <Route path="/chat" element={<Chat />} />
        </Routes>
      </MemoryRouter>,
    );

    expect(screen.queryByLabelText("Message the agent")).toBeNull();
    expect(screen.getByText(/Checking lab permissions/i)).toBeTruthy();
    expect(getSpy).not.toHaveBeenCalledWith("/api/llm/available", expect.anything());
  });
});
