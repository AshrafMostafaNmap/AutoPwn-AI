import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../shared/api/client";
import type { EventHandlers } from "../shared/api/events";
import * as authMod from "./AuthProvider";
import * as eventsMod from "./LabEventsProvider";
import * as labsMod from "./LabProvider";
import Layout from "./Layout";
import * as themeMod from "./ThemeProvider";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Layout", () => {
  it("does not loop /api/agent/sessions when active session is missing and shows offline indicator", async () => {
    const getSpy = vi.spyOn(client, "GET").mockResolvedValue({ data: { items: [], next: null } } as never);
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "ana", username: "ana", display_name: "Ana", role: "student", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab = { id: "lab1", name: "Lab 1", role: "student" as const, authorized: true, locked: false };
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab],
      labId: lab.id,
      current: lab,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(themeMod, "useTheme").mockReturnValue({ theme: "light", dark: false, setTheme: vi.fn(), toggle: vi.fn() });

    render(
      <MemoryRouter initialEntries={["/chat/missing-session"]}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route path="chat" element={<div>Chat home</div>} />
            <Route path="chat/:sessionId" element={<div>Chat</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );
    await waitFor(() => expect(getSpy).toHaveBeenCalled());
    await new Promise((r) => setTimeout(r, 40));
    const sessionCalls = getSpy.mock.calls.filter((c) => c[0] === "/api/agent/sessions");
    expect(sessionCalls.length).toBeLessThanOrEqual(2);
    expect(screen.queryByText(/offline/i)).toBeNull();
    expect(screen.queryByText(/reconnecting/i)).toBeNull();
    await waitFor(() => expect(screen.getByText(/reconnecting/i)).toBeTruthy(), { timeout: 3500 });
    fireEvent.click(screen.getByLabelText("AutoPwn home"));
  });

  it("keeps Manage collapsed by default for admin with amber pendingRequests badge and expands on toggle", async () => {
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/requests") return { data: [{ lab_id: "lab1", user: "u1", username: "stu", lab_name: "Lab 1", note: "", requested_at: 1 }] };
      return { data: { items: [], next: null } };
    }) as never);
    let handlers: EventHandlers = {};
    vi.spyOn(eventsMod, "useLabEvents").mockImplementation((_labId, h) => {
      handlers = h;
      return true;
    });
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "adm", username: "adm", display_name: "Admin", role: "admin", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab = { id: "lab1", name: "Lab 1", role: "admin" as const, authorized: true, locked: false };
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab],
      labId: lab.id,
      current: lab,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(themeMod, "useTheme").mockReturnValue({ theme: "light", dark: false, setTheme: vi.fn(), toggle: vi.fn() });

    render(
      <MemoryRouter initialEntries={["/overview"]}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route path="overview" element={<div>Overview</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    const manageBtn = await screen.findByRole("button", { name: /manage/i });
    expect(manageBtn.getAttribute("aria-expanded")).toBe("false");
    // Amber pendingRequests badge surfaces even while Manage is collapsed
    await waitFor(() => expect(screen.getByLabelText("1 pending requests")).toBeTruthy());
    expect(screen.queryByRole("link", { name: "Audit log" })).toBeNull();

    // onResync reloads requests as well
    const callsBefore = vi.mocked(client.GET).mock.calls.filter((c) => c[0] === "/api/requests").length;
    act(() => { handlers.onResync?.(); });
    await waitFor(() => expect(vi.mocked(client.GET).mock.calls.filter((c) => c[0] === "/api/requests").length).toBeGreaterThan(callsBefore));

    fireEvent.click(manageBtn);
    expect(manageBtn.getAttribute("aria-expanded")).toBe("true");
    expect(screen.getByRole("link", { name: "Audit log" })).toBeTruthy();
  });

  it("drives NAV_GROUPS from labRole when labRole != me.role and clears stale sessions on lab switch", async () => {
    const many = Array.from({ length: 7 }, (_, i) => ({
      id: `s${i}`, lab_id: "lab1", title: `Session ${i}`, status: "waiting_user",
      mode: "plan", updated_at: 1700000000 - i * 10, created_at: 1700000000 - i * 10,
    }));
    vi.spyOn(client, "GET").mockImplementation((async (path: string, opts?: { params?: { query?: { lab_id?: string } } }) => {
      if (path === "/api/agent/sessions") {
        return { data: { items: opts?.params?.query?.lab_id === "lab1" ? many : [], next: null } };
      }
      return { data: { items: [], next: null } };
    }) as never);
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "sup", username: "sup", display_name: "Sup", role: "supervisor", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab1 = { id: "lab1", name: "Lab 1", role: "supervisor" as const, authorized: true, locked: false };
    const lab2 = { id: "lab2", name: "Lab 2", role: "viewer" as const, authorized: true, locked: false };
    const labsSpy = vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab1, lab2],
      labId: lab1.id,
      current: lab1,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(themeMod, "useTheme").mockReturnValue({ theme: "light", dark: false, setTheme: vi.fn(), toggle: vi.fn() });

    const { rerender } = render(
      <MemoryRouter initialEntries={["/overview"]}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route path="overview" element={<div>Overview</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText("Session 4")).toBeTruthy());
    expect(screen.getByRole("button", { name: "New session" })).toBeTruthy();

    // Switch to lab2 where global supervisor is viewer -> viewer nav, no New session, stale sessions cleared
    labsSpy.mockReturnValue({
      labs: [lab1, lab2],
      labId: lab2.id,
      current: lab2,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    rerender(
      <MemoryRouter initialEntries={["/overview"]}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route path="overview" element={<div>Overview</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.queryByRole("button", { name: "New session" })).toBeNull());
    expect(screen.queryByText("Session 4")).toBeNull();
    expect(screen.getByRole("button", { name: "Lab" })).toBeTruthy();
  });

  it("caps recent chats at 5 and expands all on Show all", async () => {
    const many = Array.from({ length: 7 }, (_, i) => ({
      id: `s${i}`, lab_id: "lab1", title: `Session ${i}`, status: "waiting_user",
      mode: "plan", updated_at: 1700000000 - i * 10, created_at: 1700000000 - i * 10,
    }));
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions") return { data: { items: many, next: null } };
      return { data: { items: [], next: null } };
    }) as never);
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "stu", username: "stu", display_name: "Student", role: "student", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab = { id: "lab1", name: "Lab 1", role: "student" as const, authorized: true, locked: false };
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab],
      labId: lab.id,
      current: lab,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(themeMod, "useTheme").mockReturnValue({ theme: "light", dark: false, setTheme: vi.fn(), toggle: vi.fn() });

    render(
      <MemoryRouter initialEntries={["/overview"]}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route path="overview" element={<div>Overview</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText("Session 4")).toBeTruthy());
    expect(screen.queryByText("Session 6")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /show all/i }));
    expect(screen.getByText("Session 6")).toBeTruthy();
  });

  it("loads historical archives lazily on toggle with read-only indicator", async () => {
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (
      path: string,
      opts?: { params?: { query?: { historical?: boolean } } },
    ) => {
      if (path === "/api/agent/sessions" && opts?.params?.query?.historical) {
        return {
          data: {
            items: [{
              id: "hist-9",
              lab_id: "old-lab",
              owner_id: "stu",
              title: "Archived Range Session",
              status: "idle",
              mode: "plan",
              model_id: "",
              plan_rev: 0,
              approved_rev: null,
              read_only: true,
              read_only_reason: "removed_from_lab",
              autonomy_mode: "supervised",
              last_active_at: 1700000000,
              created_at: 1700000000,
            }],
            next: null,
          },
        };
      }
      return { data: { items: [], next: null } };
    }) as never);
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(true);
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "stu", username: "stu", display_name: "Student", role: "student", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab = { id: "lab1", name: "Lab 1", role: "student" as const, authorized: true, locked: false };
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab],
      labId: lab.id,
      current: lab,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(themeMod, "useTheme").mockReturnValue({ theme: "light", dark: false, setTheme: vi.fn(), toggle: vi.fn() });

    render(
      <MemoryRouter initialEntries={["/overview"]}>
        <Routes>
          <Route path="/" element={<Layout />}>
            <Route path="overview" element={<div>Overview</div>} />
          </Route>
        </Routes>
      </MemoryRouter>,
    );

    const toggle = screen.getByRole("button", { name: /Historical archives/i });
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(getSpy.mock.calls.some((c) => {
      const q = (c[1] as { params?: { query?: { historical?: boolean } } } | undefined)?.params?.query;
      return c[0] === "/api/agent/sessions" && q?.historical === true;
    })).toBe(false);

    fireEvent.click(toggle);
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    await waitFor(() => expect(screen.getByRole("link", { name: /Archived Range Session/i })).toBeTruthy());
    expect(screen.getByText(/Read-only/i)).toBeTruthy();
  });

  it("respects OS prefers-color-scheme on first visit when matchMedia is available and defaults safely when absent", () => {
    window.localStorage.removeItem("autopwn.theme");
    const origMatchMedia = window.matchMedia;
    try {
      Object.defineProperty(window, "matchMedia", {
        configurable: true,
        value: vi.fn().mockReturnValue({ matches: true, addEventListener: vi.fn(), removeEventListener: vi.fn() }),
      });
      expect(themeMod.storedTheme()).toBe("dark");

      Object.defineProperty(window, "matchMedia", { configurable: true, value: undefined });
      expect(themeMod.storedTheme()).toBe("light");
    } finally {
      Object.defineProperty(window, "matchMedia", { configurable: true, value: origMatchMedia });
    }
  });
});
