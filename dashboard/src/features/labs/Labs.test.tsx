import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import * as labsMod from "../../app/LabProvider";
import Labs from "./Labs";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Labs page creation wizard, ConfirmDialog delete, and configure navigation", () => {
  it("submits structured hosts, RoE rate (via Dropdown), and inline authorization in POST /api/labs", async () => {
    const refresh = vi.fn().mockResolvedValue(undefined);
    const setLabId = vi.fn();
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [],
      labId: null,
      current: null,
      setLabId,
      refresh,
    });
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);
    const postSpy = vi.spyOn(client, "POST").mockResolvedValue({ data: { id: "lab-new" } } as never);

    render(<MemoryRouter><Labs /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole("button", { name: "New lab" })).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: "New lab" }));
    fireEvent.change(screen.getByLabelText("Lab name"), { target: { value: "Campus Range" } });
    fireEvent.change(screen.getByLabelText("In scope"), { target: { value: "172.30.66.0/24" } });
    fireEvent.change(screen.getByLabelText("Out of scope"), { target: { value: "172.30.66.1" } });

    fireEvent.click(screen.getByRole("button", { name: "+ Add host" }));
    fireEvent.change(screen.getByLabelText("Hostname 1"), { target: { value: "dvwa.lab" } });
    fireEvent.change(screen.getByLabelText("IP address 1"), { target: { value: "172.30.66.10" } });

    fireEvent.click(screen.getByRole("button", { name: /RoE rate/i }));
    fireEvent.click(await screen.findByRole("option", { name: "quiet" }));
    fireEvent.click(screen.getByLabelText("Authorize immediately"));
    fireEvent.change(screen.getByLabelText("Authorized by"), { target: { value: "Dr. Ahmed" } });
    fireEvent.change(screen.getByLabelText("Authorization reference"), { target: { value: "ROE-2026-07" } });

    fireEvent.click(screen.getByRole("button", { name: "Create lab" }));

    await waitFor(() => expect(postSpy).toHaveBeenCalledTimes(1));
    expect(postSpy).toHaveBeenCalledWith("/api/labs", {
      body: {
        name: "Campus Range",
        scope: { in_scope: ["172.30.66.0/24"], out_of_scope: ["172.30.66.1"] },
        exposure: "internal",
        roe: {
          allowed: ["discovery", "port_scan", "vuln_scan", "web", "validation"],
          rate: "quiet",
          notes: "",
          autonomy_mode: "supervised",
          auto_approve_intrusive: false,
          student_slice_policy: "isolated",
        },
        window: null,
        hosts: { "dvwa.lab": "172.30.66.10" },
        authorization: { authorized_by: "Dr. Ahmed", ref: "ROE-2026-07", doc_sha256: "", authorized_at: null },
      },
    });
  });

  it("selects the lab and navigates to /scope when clicking Configure", async () => {
    const setLabId = vi.fn();
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: true, locked: false }],
      labId: "lab-42",
      current: { id: "lab-42", name: "Web Range", role: "admin", authorized: true, locked: false },
      setLabId,
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(client, "GET").mockResolvedValue({
      data: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: true, locked: false }],
    } as never);

    render(
      <MemoryRouter initialEntries={["/labs"]}>
        <Routes>
          <Route path="/labs" element={<Labs />} />
          <Route path="/scope" element={<div>Scope Workspace</div>} />
        </Routes>
      </MemoryRouter>,
    );

    await waitFor(() => expect(screen.getByRole("button", { name: "Configure" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Configure" }));
    expect(setLabId).toHaveBeenCalledWith("lab-42");
    expect(await screen.findByText("Scope Workspace")).toBeTruthy();
  });

  it("uses ConfirmDialog instead of window.confirm when deleting a lab", async () => {
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false }],
      labId: "lab-42",
      current: { id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false },
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(client, "GET").mockResolvedValue({
      data: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false }],
    } as never);
    const delSpy = vi.spyOn(client, "DELETE").mockResolvedValue({ data: undefined } as never);
    const confirmSpy = vi.spyOn(window, "confirm");

    render(<MemoryRouter><Labs /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole("button", { name: "Delete" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(confirmSpy).not.toHaveBeenCalled();
    expect(screen.getByRole("dialog", { name: /Delete lab/i })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(delSpy).not.toHaveBeenCalled();

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    fireEvent.click(screen.getByRole("button", { name: "Delete lab" }));
    await waitFor(() => expect(delSpy).toHaveBeenCalledWith("/api/labs/{lab_id}", { params: { path: { lab_id: "lab-42" } } }));
  });

  it("shows a Cancel button inside AuthoriseButton", async () => {
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false }],
      labId: "lab-42",
      current: { id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false },
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(client, "GET").mockResolvedValue({
      data: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false }],
    } as never);

    render(<MemoryRouter><Labs /></MemoryRouter>);
    await waitFor(() => expect(screen.getByRole("button", { name: "Authorize" })).toBeTruthy());
    fireEvent.click(screen.getByRole("button", { name: "Authorize" }));
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    expect(screen.getByRole("button", { name: "Authorize" })).toBeTruthy();
  });

  it("shows empty state when there are no labs and validates CIDRs before POST /api/labs", async () => {
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [],
      labId: null,
      current: null,
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(client, "GET").mockResolvedValue({ data: [] } as never);
    const postSpy = vi.spyOn(client, "POST").mockResolvedValue({ data: { id: "lab-new" } } as never);

    render(<MemoryRouter><Labs /></MemoryRouter>);
    expect(await screen.findByText(/No labs yet/i)).toBeTruthy();

    fireEvent.click(screen.getAllByRole("button", { name: "New lab" })[0]!);
    fireEvent.change(screen.getByLabelText("Lab name"), { target: { value: "Bad Scope Lab" } });
    fireEvent.change(screen.getByLabelText("In scope"), { target: { value: "not-a-cidr" } });
    fireEvent.click(screen.getByRole("button", { name: "Create lab" }));
    expect(screen.getByRole("alert").textContent).toMatch(/CIDR|IP/i);
    expect(postSpy).not.toHaveBeenCalled();

    // Duplicate hostname warns without silent overwrite
    fireEvent.change(screen.getByLabelText("In scope"), { target: { value: "172.30.66.0/24" } });
    fireEvent.click(screen.getByRole("button", { name: "+ Add host" }));
    fireEvent.click(screen.getByRole("button", { name: "+ Add host" }));
    fireEvent.change(screen.getByLabelText("Hostname 1"), { target: { value: "dup.lab" } });
    fireEvent.change(screen.getByLabelText("IP address 1"), { target: { value: "172.30.66.10" } });
    fireEvent.change(screen.getByLabelText("Hostname 2"), { target: { value: "dup.lab" } });
    fireEvent.change(screen.getByLabelText("IP address 2"), { target: { value: "172.30.66.11" } });
    expect(screen.getByText(/Duplicate hostname/i)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Create lab" }));
    expect(postSpy).not.toHaveBeenCalled();
  });

  it("supports Lock lab button and Enter-to-save with aria-labels in AuthoriseButton", async () => {
    vi.spyOn(labsMod, "useLabs").mockReturnValue({
      labs: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false }],
      labId: "lab-42",
      current: { id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false },
      setLabId: vi.fn(),
      refresh: vi.fn().mockResolvedValue(undefined),
    });
    vi.spyOn(client, "GET").mockResolvedValue({
      data: [{ id: "lab-42", name: "Web Range", role: "admin", authorized: false, locked: false }],
    } as never);
    const patchSpy = vi.spyOn(client, "PATCH").mockResolvedValue({ data: {} } as never);
    const putSpy = vi.spyOn(client, "PUT").mockResolvedValue({ data: {} } as never);

    render(<MemoryRouter><Labs /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: "Lock" }));
    await waitFor(() => expect(patchSpy).toHaveBeenCalledWith("/api/labs/{lab_id}", {
      params: { path: { lab_id: "lab-42" } },
      body: { locked: true },
    }));

    fireEvent.click(screen.getByRole("button", { name: "Authorize" }));
    const byInput = screen.getByLabelText("Authorized by for Web Range");
    const refInput = screen.getByLabelText("Authorization reference for Web Range");
    fireEvent.change(byInput, { target: { value: "Dr. Ali" } });
    fireEvent.change(refInput, { target: { value: "ROE-7" } });
    fireEvent.keyDown(refInput, { key: "Enter" });
    await waitFor(() => expect(putSpy).toHaveBeenCalledWith("/api/labs/{lab_id}/authorization", {
      params: { path: { lab_id: "lab-42" } },
      body: { authorized_by: "Dr. Ali", ref: "ROE-7", doc_sha256: "", authorized_at: null },
    }));
  });
});
