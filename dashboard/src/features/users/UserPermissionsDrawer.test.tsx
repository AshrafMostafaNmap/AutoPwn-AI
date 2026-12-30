import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import * as labsMod from "../../app/LabProvider";
import type { components } from "../../shared/api/schema";
import { UserPermissionsDrawer } from "./UserPermissionsDrawer";

type Account = components["schemas"]["Account"];
type UserPermissionsOut = components["schemas"]["UserPermissionsOut"];

function makeAccount(overrides: Partial<Account> = {}): Account {
  return {
    id: "u-stu",
    username: "ana",
    display_name: "Ana Student",
    email: "ana@uni.edu",
    role: "student",
    group_name: "CS-A",
    student_number: "2201",
    active: true,
    must_change: false,
    created_at: 100,
    ...overrides,
  };
}

function makePerms(overrides: Partial<UserPermissionsOut> = {}): UserPermissionsOut {
  return {
    user_id: "u-stu",
    role: "student",
    effective_role: "student",
    active: true,
    lab_id: null,
    lab_locked: false,
    window_open: true,
    autonomy_mode: "supervised",
    auto_approve_intrusive: false,
    effective: {
      "agent.chat": "slice",
      "tools.recon": "slice",
      "tools.web_crawl": "slice",
      "tools.http_craft": "none",
      "tools.browser_inspect": "slice",
      "tools.browser_interact": "slice",
      "tools.browser_eval": "none",
      "tools.intrusive": "none",
      "tools.findings_write": "slice",
      "results.read": "slice",
      "scans.start": "slice",
      "reports.create": "slice",
      "permissions.manage": "none",
      "users.manage": "none",
      "users.reset_staff": "none",
      "models.manage": "none",
    },
    sources: {
      "agent.chat": "matrix",
      "tools.recon": "matrix",
      "tools.web_crawl": "matrix",
      "tools.http_craft": "override_deny",
      "tools.browser_inspect": "matrix",
      "tools.browser_interact": "matrix",
      "tools.browser_eval": "matrix",
      "tools.intrusive": "matrix",
      "tools.findings_write": "matrix",
      "results.read": "matrix",
      "scans.start": "matrix",
      "reports.create": "matrix",
      "permissions.manage": "matrix",
      "users.manage": "matrix",
      "users.reset_staff": "matrix",
      "models.manage": "matrix",
    },
    overrides: [
      {
        user_id: "u-stu",
        action: "tools.http_craft",
        effect: "deny",
        reason: "Temporary pause",
        granted_by: "admin-1",
        granted_at: 200,
        expires_at: null,
        active: true,
      },
    ],
    ...overrides,
  };
}

function mockLabs() {
  const lab = { id: "lab-1", name: "Web Range", role: "admin" as const, authorized: true, locked: false };
  vi.spyOn(labsMod, "useLabs").mockReturnValue({
    labs: [lab],
    labId: lab.id,
    current: lab,
    setLabId: vi.fn(),
    refresh: vi.fn().mockResolvedValue(undefined),
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("UserPermissionsDrawer", () => {
  it("renders 3 tabs, dedicated Tool Capabilities section, and 3-state Inherit/Allow/Deny PUT/DELETE calls", async () => {
    mockLabs();
    const initial = makePerms();
    const afterAllow = makePerms({
      effective: { ...initial.effective, "tools.browser_eval": "slice" },
      sources: { ...initial.sources, "tools.browser_eval": "override_allow" },
      overrides: [
        ...initial.overrides,
        {
          user_id: "u-stu",
          action: "tools.browser_eval",
          effect: "allow",
          reason: "",
          granted_by: "admin-1",
          granted_at: 210,
          expires_at: null,
          active: true,
        },
      ],
    });
    const afterClear = makePerms({
      effective: { ...initial.effective, "tools.http_craft": "slice" },
      sources: { ...initial.sources, "tools.http_craft": "matrix" },
      overrides: [],
    });

    vi.spyOn(client, "GET").mockResolvedValue({ data: initial } as never);
    const putSpy = vi.spyOn(client, "PUT").mockResolvedValue({ data: afterAllow } as never);
    const delSpy = vi.spyOn(client, "DELETE").mockResolvedValue({ data: afterClear } as never);

    render(
      <MemoryRouter>
        <UserPermissionsDrawer user={makeAccount()} onClose={vi.fn()} />
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText("Tool Capabilities")).toBeTruthy());
    expect(screen.getByRole("tab", { name: "Global overrides" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Per-lab access" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Effective preview" })).toBeTruthy();

    for (const cap of [
      "tools.recon",
      "tools.web_crawl",
      "tools.http_craft",
      "tools.browser_inspect",
      "tools.browser_interact",
      "tools.browser_eval",
      "tools.intrusive",
      "tools.findings_write",
    ]) {
      expect(screen.getByText(cap)).toBeTruthy();
    }

    const evalRow = screen.getByTestId("perm-row-tools.browser_eval");
    fireEvent.click(within(evalRow).getByRole("button", { name: "Allow" }));

    // Account-wide warning dialog must appear before sending PUT; cancelling sends zero requests.
    const dlg1 = screen.getByRole("dialog", { name: /Apply account-wide permission override/i });
    expect(within(dlg1).getByText(/all labs/i)).toBeTruthy();
    fireEvent.click(within(dlg1).getByRole("button", { name: "Cancel" }));
    expect(putSpy).not.toHaveBeenCalled();

    fireEvent.click(within(evalRow).getByRole("button", { name: "Allow" }));
    const dlg2 = screen.getByRole("dialog", { name: /Apply account-wide permission override/i });
    fireEvent.click(within(dlg2).getByRole("button", { name: "Apply account-wide allow" }));

    await waitFor(() => expect(putSpy).toHaveBeenCalledWith(
      "/api/users/{user_id}/permissions/{action}",
      {
        params: { path: { user_id: "u-stu", action: "tools.browser_eval" } },
        body: { effect: "allow", reason: "" },
      },
    ));

    const httpRow = screen.getByTestId("perm-row-tools.http_craft");
    fireEvent.click(within(httpRow).getByRole("button", { name: "Inherit" }));
    await waitFor(() => expect(delSpy).toHaveBeenCalledWith(
      "/api/users/{user_id}/permissions/{action}",
      {
        params: { path: { user_id: "u-stu", action: "tools.http_craft" } },
      },
    ));
  });

  it("disables mutating Allow toggles for viewer accounts with a read-only notice", async () => {
    mockLabs();
    vi.spyOn(client, "GET").mockResolvedValue({
      data: makePerms({
        user_id: "u-vic",
        role: "viewer",
        effective_role: "viewer",
        overrides: [],
      }),
    } as never);

    render(
      <MemoryRouter>
        <UserPermissionsDrawer user={makeAccount({ id: "u-vic", username: "vic", role: "viewer" })} onClose={vi.fn()} />
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByText(/strictly read-only/i)).toBeTruthy());
    const evalRow = screen.getByTestId("perm-row-tools.browser_eval");
    expect((within(evalRow).getByRole("button", { name: "Allow" }) as HTMLButtonElement).disabled).toBe(true);
    const scansRow = screen.getByTestId("perm-row-scans.start");
    expect((within(scansRow).getByRole("button", { name: "Allow" }) as HTMLButtonElement).disabled).toBe(true);
    const resultsRow = screen.getByTestId("perm-row-results.read");
    expect((within(resultsRow).getByRole("button", { name: "Allow" }) as HTMLButtonElement).disabled).toBe(false);
  });

  it("queries ?lab_id= in Effective preview and renders final effective level and source", async () => {
    mockLabs();
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (_path: string, opts?: { params?: { query?: { lab_id?: string } } }) => {
      if (opts?.params?.query?.lab_id === "lab-1") {
        return {
          data: makePerms({
            lab_id: "lab-1",
            effective_role: "student",
            autonomy_mode: "cyber_range_auto",
            auto_approve_intrusive: true,
            effective: { "tools.http_craft": "none", "tools.recon": "slice" },
            sources: { "tools.http_craft": "lab_permissions", "tools.recon": "matrix" },
          }),
        };
      }
      return { data: makePerms() };
    }) as never);

    render(
      <MemoryRouter>
        <UserPermissionsDrawer user={makeAccount()} onClose={vi.fn()} />
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByRole("tab", { name: "Effective preview" })).toBeTruthy());
    fireEvent.click(screen.getByRole("tab", { name: "Effective preview" }));

    const labTrigger = await screen.findByRole("button", { name: /Preview lab/i });
    fireEvent.click(labTrigger);
    fireEvent.click(await screen.findByRole("option", { name: "Web Range" }));

    await waitFor(() => expect(getSpy).toHaveBeenCalledWith(
      "/api/users/{user_id}/permissions",
      { params: { path: { user_id: "u-stu" }, query: { lab_id: "lab-1" } } },
    ));
    await waitFor(() => expect(screen.getByText("lab_permissions")).toBeTruthy());
  });
});
