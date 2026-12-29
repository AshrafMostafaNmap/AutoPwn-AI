import { render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client, type Role } from "../../shared/api/client";
import * as authMod from "../../app/AuthProvider";
import * as eventsMod from "../../app/LabEventsProvider";
import * as labsMod from "../../app/LabProvider";
import Approvals from "./Approvals";

function setup(role: Role) {
  vi.spyOn(authMod, "useAuth").mockReturnValue({
    me: { id: "u1", username: "ana", display_name: "Ana", role, must_change: false },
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
  vi.spyOn(eventsMod, "useLabEvents").mockReturnValue(false);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Approvals", () => {
  it("shows an explicit error alert instead of empty state when the API fails", async () => {
    setup("supervisor");
    vi.spyOn(client, "GET").mockResolvedValue({
      error: { detail: "Approval service unavailable." },
    } as never);

    render(<Approvals />);
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Approval service unavailable.");
    expect(screen.queryByText(/Nothing is waiting/i)).toBeNull();
  });

  it("loads student requests from GET /api/labs/{lab_id}/approvals/mine", async () => {
    setup("student");
    const getSpy = vi.spyOn(client, "GET").mockResolvedValue({
      data: {
        items: [{
          id: "a1",
          finding: "sqli-check",
          technique: "validation",
          target: "172.30.66.10",
          requested_by: "ana",
          created_at: 100,
          status: "pending",
          decided_by: null,
          reason: "",
        }],
        next: null,
      },
    } as never);

    render(<Approvals />);
    await waitFor(() => expect(screen.getByText("My requests")).toBeTruthy());
    expect(getSpy).toHaveBeenCalledWith(
      "/api/labs/{lab_id}/approvals/mine",
      { params: { path: { lab_id: "lab-1" } } },
    );
    expect(screen.getByText("sqli-check")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Approve check" })).toBeNull();
  });
});
