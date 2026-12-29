import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client, type Role } from "../../shared/api/client";
import * as eventsMod from "../../app/LabEventsProvider";
import type { EventHandlers } from "../../shared/api/events";
import * as authMod from "../../app/AuthProvider";
import * as labsMod from "../../app/LabProvider";
import Scans from "./Scans";

function mockContext(meRole: Role, labRole: Role = meRole) {
  vi.spyOn(authMod, "useAuth").mockReturnValue({
    me: {
      id: "u1", username: "ana", display_name: "Ana", role: meRole, must_change: false,
    },
    booting: false,
    signIn: vi.fn(),
    signOut: vi.fn(),
    reloadMe: vi.fn(),
  });
  const lab = { id: "lab-1", name: "Web Range", role: labRole, authorized: true, locked: false };
  vi.spyOn(labsMod, "useLabs").mockReturnValue({
    labs: [lab],
    labId: lab.id,
    current: lab,
    setLabId: vi.fn(),
    refresh: vi.fn(),
  });
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("Scans page live updates and web technique", () => {
  it("subscribes to lab events, shows Live state, and refreshes scan list and timeline on stage events", async () => {
    mockContext("supervisor");
    let handlers: EventHandlers = {};
    vi.spyOn(eventsMod, "useLabEvents").mockImplementation((_labId, h) => {
      handlers = h;
      return true;
    });

    let listCalls = 0;
    let detailCalls = 0;
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/labs/{lab_id}/scans") {
        listCalls += 1;
        return {
          data: {
            items: [{
              id: "scan-12345678", lab_id: "lab-1", requested_by: "u1", schedule_id: null,
              status: listCalls > 1 ? "completed" : "running",
              targets_requested: ["172.30.66.20"], techniques: ["web"], rate_profile: "balanced",
              cancel_requested: false, error: "", created_at: 100, started_at: 100, finished_at: null,
            }],
            next: null,
          },
        };
      }
      if (path === "/api/scans/{scan_id}") {
        detailCalls += 1;
        return {
          data: {
            id: "scan-12345678", lab_id: "lab-1", requested_by: "u1", schedule_id: null,
            status: detailCalls > 1 ? "completed" : "running",
            targets_requested: ["172.30.66.20"], techniques: ["web"], rate_profile: "balanced",
            cancel_requested: false, error: "", created_at: 100, started_at: 100, finished_at: null,
            stages: detailCalls > 1
              ? [{ stage: "vulnscan", status: "completed", started_at: 100, finished_at: 105, error: "", items: 2, note: "2 report(s)", adapters: {} }]
              : [],
          },
        };
      }
      return { data: undefined };
    }) as never);

    render(<Scans />);
    await waitFor(() => expect(screen.getByText("172.30.66.20")).toBeTruthy());
    expect(screen.getByText("Live")).toBeTruthy();
    expect(listCalls).toBe(1);
    await waitFor(() => expect(detailCalls).toBe(1));

    vi.useFakeTimers();
    act(() => {
      handlers.onEvent?.({ id: 10, lab_id: "lab-1", kind: "stage.finished", at: 105, data: { scan: "scan-12345678" } });
    });
    await act(async () => {
      vi.advanceTimersByTime(250);
    });
    vi.useRealTimers();

    await waitFor(() => expect(listCalls).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(detailCalls).toBeGreaterThanOrEqual(2));
    await waitFor(() => expect(screen.getAllByText(/vuln\s*scan/i).length).toBeGreaterThanOrEqual(1));
  });

  it("exposes Web technique toggle gated by student perms.web", async () => {
    mockContext("student");
    vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/labs/{lab_id}") {
        return {
          data: {
            id: "lab-1", name: "Web Range", role: "student", authorized: true, locked: false,
            scope: { in_scope: ["172.30.66.20"], out_of_scope: [] },
            roe: { allowed: ["discovery", "port_scan", "vuln_scan", "web", "validation"], rate: "balanced", notes: "" },
            exposure: "isolated", window: null, hosts: {}, authorization: null, slice: ["172.30.66.20"],
            permissions: {
              discovery: true, port_scan: true, vuln_scan: true, web: false,
              validation: "off", report_export: false, ai: true, token_budget: 0,
            },
          },
        };
      }
      if (path === "/api/labs/{lab_id}/scans") return { data: { items: [], next: null } };
      return { data: undefined };
    }) as never);

    render(<Scans />);
    fireEvent.click(await screen.findByRole("button", { name: "New scan" }));
    const webBtn = await screen.findByRole("button", { name: "Web" });
    expect((webBtn as HTMLButtonElement).disabled).toBe(true);
    const portBtn = screen.getByRole("button", { name: "Port scan" });
    expect((portBtn as HTMLButtonElement).disabled).toBe(false);
  });

  it("renders styled student empty state with Browse labs link when no lab is selected", () => {
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "u1", username: "ana", display_name: "Ana", role: "student", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [],
      labId: null,
      current: null,
      setLabId: vi.fn(),
      refresh: vi.fn(),
    });

    render(<MemoryRouter><Scans /></MemoryRouter>);
    expect(screen.getByRole("link", { name: "Browse labs" }).getAttribute("href")).toBe("/mylabs");
  });
});
