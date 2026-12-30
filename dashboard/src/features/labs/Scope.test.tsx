import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client, type Role } from "../../shared/api/client";
import * as authMod from "../../app/AuthProvider";
import * as labsMod from "../../app/LabProvider";
import Scope from "./Scope";

const DETAIL = {
  id: "lab-1",
  name: "Web Range",
  locked: false,
  authorized: true,
  role: "admin" as Role,
  scope: { in_scope: ["172.30.66.0/24"], out_of_scope: [] },
  roe: {
    allowed: ["discovery", "port_scan", "vuln_scan", "web", "validation"] as const,
    rate: "balanced" as const,
    notes: "",
    autonomy_mode: "supervised" as const,
    auto_approve_intrusive: false,
    student_slice_policy: "isolated" as const,
  },
  exposure: "internal" as const,
  window: null,
  hosts: { "dvwa.range": "172.30.66.10" },
  authorization: { authorized_by: "Dr. Ali", ref: "ROE-1", doc_sha256: "", authorized_at: 1700000000 },
  permissions: null,
  slice: null,
};

function setup(role: Role) {
  vi.spyOn(authMod, "useAuth").mockReturnValue({
    me: { id: "u1", username: "u", display_name: "U", role, must_change: false },
    booting: false,
    signIn: vi.fn(),
    signOut: vi.fn(),
    reloadMe: vi.fn(),
  });
  const lab = { id: "lab-1", name: "Web Range", role, authorized: true, locked: false };
  vi.spyOn(labsMod, "useLabs").mockReturnValue({
    labs: [lab],
    labId: lab.id,
    current: lab,
    setLabId: vi.fn(),
    refresh: vi.fn().mockResolvedValue(undefined),
  });
  vi.spyOn(client, "GET").mockResolvedValue({ data: { ...DETAIL, role } } as never);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Scope & Rules RBAC, autonomy toggle, and admin inline editing", () => {
  it("allows admin to edit scope (via Dropdown), autonomy mode, hosts, and authorization", async () => {
    setup("admin");
    const patchSpy = vi.spyOn(client, "PATCH").mockImplementation((async (_p: string, opts?: { body?: Record<string, unknown> }) => ({
      data: { ...DETAIL, ...(opts?.body ?? {}) },
    })) as never);
    const putSpy = vi.spyOn(client, "PUT").mockImplementation((async (path: string, opts?: { body?: unknown }) => {
      if (path === "/api/labs/{lab_id}/hosts") return { data: { ...DETAIL, hosts: opts?.body as Record<string, string> } };
      return { data: { ...DETAIL, authorization: opts?.body } };
    }) as never);

    render(<MemoryRouter><Scope /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole("button", { name: "Edit scope" })).toBeTruthy());

    // Edit scope + exposure via custom Dropdown
    fireEvent.click(screen.getByRole("button", { name: "Edit scope" }));
    fireEvent.change(screen.getByLabelText("Edit in scope"), { target: { value: "172.30.66.10/32" } });
    fireEvent.click(screen.getByRole("button", { name: /Edit exposure/i }));
    fireEvent.click(await screen.findByRole("option", { name: "isolated" }));
    fireEvent.click(screen.getByRole("button", { name: "Save scope" }));
    await waitFor(() => expect(patchSpy).toHaveBeenCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-1" } },
      body: {
        name: "Web Range",
        scope: { in_scope: ["172.30.66.10/32"], out_of_scope: [] },
        roe: DETAIL.roe,
        exposure: "isolated",
        window: null,
        locked: false,
      },
    }));

    // Edit RoE: switch Supervised -> Cyber-Range Autonomous + auto_approve_intrusive + scope warning
    fireEvent.click(screen.getByRole("button", { name: "Edit rules" }));
    expect(screen.getByRole("button", { name: "Supervised" })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cyber-Range Autonomous" }));
    expect(screen.getByText(/Policy\.check/i)).toBeTruthy();
    expect(screen.getByText(/172\.30\.66\.0\/24/)).toBeTruthy();
    fireEvent.click(screen.getByLabelText(/Auto-approve intrusive/i));
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    await waitFor(() => expect(patchSpy).toHaveBeenCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-1" } },
      body: {
        name: "Web Range",
        scope: { in_scope: ["172.30.66.10/32"], out_of_scope: [] },
        roe: {
          allowed: ["discovery", "port_scan", "vuln_scan", "web", "validation"],
          rate: "balanced",
          notes: "",
          autonomy_mode: "cyber_range_auto",
          auto_approve_intrusive: true,
          student_slice_policy: "isolated",
        },
        exposure: "isolated",
        window: null,
        locked: false,
      },
    }));

    // Edit hosts
    fireEvent.click(screen.getByRole("button", { name: "Edit hosts" }));
    fireEvent.click(screen.getByRole("button", { name: "+ Add host" }));
    fireEvent.change(screen.getByLabelText("Hostname 2"), { target: { value: "app.univ.edu" } });
    fireEvent.change(screen.getByLabelText("IP address 2"), { target: { value: "172.30.66.10" } });
    fireEvent.click(screen.getByRole("button", { name: "Save hosts" }));
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/hosts", {
      params: { path: { lab_id: "lab-1" } },
      body: { "dvwa.range": "172.30.66.10", "app.univ.edu": "172.30.66.10" },
    }));

    // Edit authorization
    fireEvent.click(screen.getByRole("button", { name: "Edit authorization" }));
    fireEvent.change(screen.getByLabelText("Edit authorization reference"), { target: { value: "ROE-2026-99" } });
    fireEvent.click(screen.getByRole("button", { name: "Save authorization" }));
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/authorization", {
      params: { path: { lab_id: "lab-1" } },
      body: { authorized_by: "Dr. Ali", ref: "ROE-2026-99", doc_sha256: "", authorized_at: null },
    }));
  });

  it("stays strictly read-only for viewer and supervisor with clear cue", async () => {
    setup("viewer");
    const { unmount } = render(<MemoryRouter><Scope /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText("172.30.66.0/24")).toBeTruthy());
    expect(screen.getByText(/Read-only for your role/i)).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Edit|Authorize/i })).toBeNull();
    unmount();

    setup("supervisor");
    render(<MemoryRouter><Scope /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText("172.30.66.0/24")).toBeTruthy());
    expect(screen.getByText("Supervised")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Edit|Authorize/i })).toBeNull();
  });

  it("preserves exposure: null, supports rename, window editing, lock, revoke auth, doc_sha256, slice shrink warning, and delete", async () => {
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "u1", username: "u", display_name: "U", role: "admin", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab = { id: "lab-1", name: "Web Range", role: "admin" as Role, authorized: true, locked: false };
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab],
      labId: lab.id,
      current: lab,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    const nullExposureDetail = { ...DETAIL, exposure: null };
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/labs/{lab_id}/members") {
        return {
          data: [{
            user: { id: "s1", username: "ana", display_name: "Ana", email: "", role: "student" },
            access: "student",
            scans: 0,
            findings: 0,
            slice: ["172.30.66.50"],
            permissions: { discovery: true, port_scan: true, vuln_scan: true, web: true, report_export: true, ai: true, validation: "off", token_budget: 0 },
          }],
        };
      }
      return { data: nullExposureDetail };
    }) as never);
    const patchSpy = vi.spyOn(client, "PATCH").mockImplementation((async (_p: string, opts?: { body?: Record<string, unknown> }) => ({
      data: { ...nullExposureDetail, ...(opts?.body ?? {}) },
    })) as never);
    const putSpy = vi.spyOn(client, "PUT").mockImplementation((async (_p: string, opts?: { body?: unknown }) => ({
      data: { ...nullExposureDetail, authorization: opts?.body },
    })) as never);
    const delSpy = vi.spyOn(client, "DELETE").mockResolvedValue({ data: undefined } as never);

    render(
      <MemoryRouter initialEntries={["/scope"]}>
        <Routes>
          <Route path="/scope" element={<Scope />} />
          <Route path="/labs" element={<div>Labs Directory</div>} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByRole("button", { name: "Edit scope" })).toBeTruthy());

    // Rename + shrink warning + preserve exposure: null
    fireEvent.click(screen.getByRole("button", { name: "Edit scope" }));
    fireEvent.change(screen.getByLabelText("Lab name"), { target: { value: "Renamed Range" } });
    fireEvent.change(screen.getByLabelText("Edit in scope"), { target: { value: "172.30.66.10/32" } });
    await waitFor(() => expect(screen.getByText(/outside the updated scope/i)).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Save scope" }));
    await waitFor(() => expect(patchSpy).toHaveBeenCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-1" } },
      body: {
        name: "Renamed Range",
        scope: { in_scope: ["172.30.66.10/32"], out_of_scope: [] },
        roe: DETAIL.roe,
        exposure: null,
        window: null,
        locked: false,
      },
    }));

    // Time window editor
    fireEvent.click(screen.getByRole("button", { name: "Edit rules" }));
    fireEvent.click(screen.getByRole("button", { name: "Custom schedule" }));
    fireEvent.change(screen.getByLabelText("Window start (UTC)"), { target: { value: "08:00" } });
    fireEvent.change(screen.getByLabelText("Window end (UTC)"), { target: { value: "18:00" } });
    fireEvent.click(screen.getByRole("button", { name: "Save rules" }));
    await waitFor(() => expect(patchSpy).toHaveBeenLastCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-1" } },
      body: {
        name: "Renamed Range",
        scope: { in_scope: ["172.30.66.10/32"], out_of_scope: [] },
        roe: DETAIL.roe,
        exposure: null,
        window: { days: [0, 1, 2, 3, 4], start: "08:00", end: "18:00", tz: "UTC" },
        locked: false,
      },
    }));

    // doc_sha256 validation
    fireEvent.click(screen.getByRole("button", { name: "Edit authorization" }));
    fireEvent.change(screen.getByLabelText("Document SHA-256"), { target: { value: "bad-hash" } });
    fireEvent.click(screen.getByRole("button", { name: "Save authorization" }));
    expect(screen.getByRole("alert").textContent).toMatch(/64/i);
    const validSha = "a".repeat(64);
    fireEvent.change(screen.getByLabelText("Document SHA-256"), { target: { value: validSha } });
    fireEvent.click(screen.getByRole("button", { name: "Save authorization" }));
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/authorization", {
      params: { path: { lab_id: "lab-1" } },
      body: { authorized_by: "Dr. Ali", ref: "ROE-1", doc_sha256: validSha, authorized_at: null },
    }));

    // Hosts copy mentions DNS mapping & policy block
    fireEvent.click(screen.getByRole("button", { name: "Edit hosts" }));
    expect(screen.getByText(/DNS mapping/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    // Lock lab
    fireEvent.click(screen.getByRole("button", { name: "Lock lab" }));
    await waitFor(() => expect(patchSpy).toHaveBeenLastCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-1" } },
      body: { locked: true },
    }));

    // Revoke authorization
    fireEvent.click(screen.getByRole("button", { name: "Revoke authorization" }));
    expect(screen.getByRole("dialog", { name: /Revoke authorization/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    await waitFor(() => expect(delSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/authorization", {
      params: { path: { lab_id: "lab-1" } },
    }));

    // Delete lab
    fireEvent.click(screen.getByRole("button", { name: "Delete lab" }));
    expect(screen.getByRole("dialog", { name: /Delete lab/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Confirm delete" }));
    await waitFor(() => expect(delSpy).toHaveBeenCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-1" } },
    }));
    expect(await screen.findByText("Labs Directory")).toBeTruthy();
  });

  it("shows empty-slice read-only notice for students awaiting slice assignment", async () => {
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "s1", username: "ana", display_name: "Ana", role: "student", must_change: false },
      booting: false,
      signIn: vi.fn(),
      signOut: vi.fn(),
      reloadMe: vi.fn(),
    });
    const lab = { id: "lab-1", name: "Web Range", role: "student" as Role, authorized: true, locked: false };
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [lab],
      labId: lab.id,
      current: lab,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(client, "GET").mockResolvedValue({ data: { ...DETAIL, role: "student", slice: [] } } as never);

    render(<MemoryRouter><Scope /></MemoryRouter>);
    expect(await screen.findByText(/No target slice assigned yet/i)).toBeTruthy();
  });
});
