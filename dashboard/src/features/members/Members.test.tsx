import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import * as authMod from "../../app/AuthProvider";
import * as labsMod from "../../app/LabProvider";
import Members from "./Members";

function setup() {
  vi.spyOn(authMod, "useAuth").mockReturnValue({
    me: { id: "sam", username: "sam", display_name: "Sam", role: "supervisor", must_change: false },
    booting: false,
    signIn: vi.fn(),
    signOut: vi.fn(),
    reloadMe: vi.fn(),
  });
  const lab = { id: "lab1", name: "Lab 1", role: "supervisor" as const, authorized: true, locked: false };
  vi.spyOn(labsMod, "useLabs").mockReturnValue({
    labs: [lab],
    labId: lab.id,
    current: lab,
    setLabId: vi.fn(),
    refresh: vi.fn().mockResolvedValue(undefined),
  });
  vi.spyOn(client, "GET").mockResolvedValue({
    data: [{
      user: { id: "u1", username: "ana", display_name: "Ana", email: "", role: "student" },
      access: "student",
      scans: 0,
      findings: 0,
      slice: ["10.0.0.5"],
      permissions: { discovery: true, port_scan: true, vuln_scan: true, web: true, report_export: true, ai: true, validation: "off", token_budget: 1000 },
    }],
  } as never);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Members", () => {
  it("confirms password reset via ConfirmDialog without window.confirm and clamps token_budget >= 0", async () => {
    setup();
    const postSpy = vi.spyOn(client, "POST").mockResolvedValue({ data: { password: "tmp" } } as never);
    const confirmSpy = vi.spyOn(window, "confirm");

    render(<Members />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Reset password" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Reset password" }));
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog", { name: /Reset password/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(postSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Permissions" }));
    const input = screen.getByDisplayValue("1000");
    fireEvent.change(input, { target: { value: "-50" } });
    expect((input as HTMLInputElement).value).toBe("0");
  });

  it("shows Q4 historical retention copy in the Remove ConfirmDialog", async () => {
    setup();
    const delSpy = vi.spyOn(client, "DELETE").mockResolvedValue({ data: undefined } as never);

    render(<Members />);
    await waitFor(() => expect(screen.getByRole("button", { name: "Remove" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));

    expect(screen.getByRole("dialog", { name: /Remove member/i })).toBeTruthy();
    expect(screen.getByText(/read-only access to their historical agent sessions/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Remove member" }));
    await waitFor(() => expect(delSpy).toHaveBeenCalledWith(
      "/api/labs/{lab_id}/members/{user_id}",
      { params: { path: { lab_id: "lab1", user_id: "u1" } } },
    ));
  });

  it("saves both permissions and slice together without discarding either", async () => {
    setup();
    const putSpy = vi.spyOn(client, "PUT").mockImplementation((async (path: string, opts?: { body?: Record<string, unknown> }) => ({
      data: {
        user: { id: "u1", username: "ana", display_name: "Ana", email: "", role: "student" },
        access: "student",
        scans: 0,
        findings: 0,
        slice: path.endsWith("/slice") ? (opts?.body?.slice as string[]) : ["10.0.0.5"],
        permissions: path.endsWith("/permissions")
          ? opts?.body
          : { discovery: true, port_scan: true, vuln_scan: true, web: true, report_export: true, ai: true, validation: "off", token_budget: 1000 },
      },
    })) as never);

    render(<Members />);
    fireEvent.click(await screen.findByRole("button", { name: "Permissions" }));
    fireEvent.click(screen.getByRole("button", { name: "web" }));
    fireEvent.change(screen.getByLabelText(/Target slice/i), { target: { value: "10.0.0.8\n10.0.0.9" } });
    fireEvent.click(screen.getByRole("button", { name: "Save changes" }));

    await waitFor(() => {
      expect(putSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/members/{user_id}/permissions", {
        params: { path: { lab_id: "lab1", user_id: "u1" } },
        body: { discovery: true, port_scan: true, vuln_scan: true, web: false, report_export: true, ai: true, validation: "off", token_budget: 1000 },
      });
      expect(putSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/members/{user_id}/slice", {
        params: { path: { lab_id: "lab1", user_id: "u1" } },
        body: { slice: ["10.0.0.8", "10.0.0.9"], expected_slice: ["10.0.0.5"] },
      });
    });
    expect(await screen.findByText(/Saved/i)).toBeTruthy();
  });

  it("lets admin switch a supervisor account between supervisor and viewer and shows user picker in AddMember", async () => {
    vi.spyOn(authMod, "useAuth").mockReturnValue({
      me: { id: "adm", username: "admin", display_name: "Admin", role: "admin", must_change: false },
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
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/users") {
        return {
          data: {
            items: [{ id: "u2", username: "bob", display_name: "Bob", email: "", role: "student", active: true, must_change: false, group_name: "", student_number: "", created_at: 0 }],
            next: null,
          },
        };
      }
      return {
        data: [{
          user: { id: "sup1", username: "sara", display_name: "Sara", email: "", role: "supervisor" },
          access: "supervisor",
          scans: 0,
          findings: 0,
          slice: [],
          permissions: { discovery: true, port_scan: true, vuln_scan: true, web: true, report_export: true, ai: true, validation: "allowed", token_budget: 0 },
        }],
      };
    }) as never);
    const delSpy = vi.spyOn(client, "DELETE").mockResolvedValue({ data: undefined } as never);
    const postSpy = vi.spyOn(client, "POST").mockResolvedValue({ data: {} } as never);

    render(<Members />);
    fireEvent.click(await screen.findByRole("button", { name: /Lab role for sara/i }));
    fireEvent.click(await screen.findByRole("option", { name: "viewer" }));
    expect(screen.getByRole("dialog", { name: /Change lab role/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Switch role" }));
    await waitFor(() => {
      expect(delSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/members/{user_id}", {
        params: { path: { lab_id: "lab1", user_id: "sup1" } },
      });
      expect(postSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/members", {
        params: { path: { lab_id: "lab1" } },
        body: { username: "sara", student: null, access: "viewer", permissions: null, slice: null },
      });
    });

    fireEvent.click(screen.getByRole("button", { name: "Add member" }));
    const userInput = await screen.findByLabelText("Username");
    await waitFor(() => expect(userInput.getAttribute("list")).toBeTruthy());
  });

  it("previews bulk slice CSV, blocks Apply on row errors, and applies atomically once clean", async () => {
    setup();
    const postSpy = vi.spyOn(client, "POST").mockImplementation((async (path: string, opts?: { body?: { csv?: string } }) => {
      if (path === "/api/labs/{lab_id}/members/slices/preview") {
        const csv = opts?.body?.csv ?? "";
        if (csv.includes("10.9.9.9")) {
          return {
            data: {
              valid: false,
              snapshot_hash: "a".repeat(64),
              summary: { total: 1, valid: 0, changed: 0, unchanged: 0, cleared: 0, errors: 1 },
              rows: [{
                row_number: 2,
                username: "ana",
                user_id: "u1",
                current_slice: ["10.0.0.5"],
                next_slice: [],
                action: "error",
                errors: ["10.9.9.9 is not in the lab's scope"],
                warning: "",
              }],
            },
          };
        }
        return {
          data: {
            valid: true,
            snapshot_hash: "b".repeat(64),
            summary: { total: 1, valid: 1, changed: 1, unchanged: 0, cleared: 1, errors: 0 },
            rows: [{
              row_number: 2,
              username: "ana",
              user_id: "u1",
              current_slice: ["10.0.0.5"],
              next_slice: [],
              action: "clear",
              errors: [],
              warning: "",
            }],
          },
        };
      }
      if (path === "/api/labs/{lab_id}/members/slices/apply") {
        return { data: { updated: 0, cleared: 1, unchanged: 0, snapshot_hash: "c".repeat(64) } };
      }
      return { data: undefined };
    }) as never);

    render(<Members />);
    fireEvent.click(await screen.findByRole("button", { name: "Bulk slices CSV" }));

    const ta = screen.getByLabelText("Student slices CSV");
    fireEvent.change(ta, { target: { value: "username,slice\nana,10.9.9.9\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));

    expect(await screen.findByText(/10\.9\.9\.9 is not in the lab's scope/i)).toBeTruthy();
    const applyBtn = screen.getByRole("button", { name: /Apply batch/i }) as HTMLButtonElement;
    expect(applyBtn.disabled).toBe(true);

    fireEvent.change(ta, { target: { value: "username,slice\nana,NONE\n" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview changes" }));

    const validApply = await screen.findByRole("button", { name: /Apply batch \(1\)/i }) as HTMLButtonElement;
    expect(validApply.disabled).toBe(false);
    fireEvent.click(validApply);

    await waitFor(() => expect(postSpy).toHaveBeenCalledWith(
      "/api/labs/{lab_id}/members/slices/apply",
      {
        params: { path: { lab_id: "lab1" } },
        body: { csv: "username,slice\nana,NONE\n", snapshot_hash: "b".repeat(64) },
      },
    ));
    expect(await screen.findByText(/1 cleared to read-only/i)).toBeTruthy();
  });
});
