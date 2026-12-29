import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client, type Role } from "../../shared/api/client";
import * as authMod from "../../app/AuthProvider";
import * as labsMod from "../../app/LabProvider";
import Approvals from "../approvals/Approvals";
import Assets from "../assets/Assets";
import Findings from "./Findings";
import Members from "../members/Members";
import Profile from "../profile/Profile";
import Reports from "../reports/Reports";

function mockContext(meRole: Role, labRole: Role = meRole) {
  vi.spyOn(authMod, "useAuth").mockReturnValue({
    me: {
      id: "u1", username: "sam", display_name: "Sam", role: meRole, must_change: false,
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
  cleanup();
  vi.restoreAllMocks();
});

describe("Paged results workflows", () => {
  it("submits a future risk expiry and keeps both loaded pages after the status changes", async () => {
    mockContext("supervisor");
    const row = {
      id: "f1", title: "First finding", band: "high", cvss: 7.5, risk_score: 7.5,
      status: "detected", address: "172.30.66.10", hostname: "", port: 80, source: "pipeline",
      created_at: 100, cve: [], cwe: "", remediation_note: "", evidence: [], history: [],
      raw_allowed: false, defensive_outcomes: [], resilience_delta: null, accepted_until: null,
    };
    const second = { ...row, id: "f2", title: "Second finding" };
    const future = "2099-07-01T12:30";
    const until = new Date(future).getTime() / 1000;
    let saved = false;
    let listRequests = 0;
    vi.spyOn(client, "GET").mockImplementation((async (path: string, options: { params: { query?: { after?: string } } }) => {
      if (path === "/api/labs/{lab_id}/findings") {
        listRequests += 1;
        return { data: options.params.query?.after ? { items: [second], next: null } : { items: [row], next: "page-2" } };
      }
      if (path === "/api/findings/{finding_id}") {
        return { data: saved ? { ...second, status: "risk_accepted", accepted_until: until } : second };
      }
      return { data: undefined };
    }) as never);
    const post = vi.spyOn(client, "POST").mockImplementation((async () => { saved = true; return {}; }) as never);

    render(<MemoryRouter><Findings /></MemoryRouter>);
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    fireEvent.click(await screen.findByRole("button", { name: /Second finding/ }));
    fireEvent.click(await screen.findByRole("button", { name: "Triage" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "Accept risk" }));
    fireEvent.change(screen.getByLabelText("Why accept this risk?"), { target: { value: "Scheduled replacement" } });
    const submit = screen.getByRole("button", { name: "Accept risk" });
    expect(submit).toHaveProperty("disabled", true);
    fireEvent.change(screen.getByLabelText("End date and time (local)"), { target: { value: future } });
    fireEvent.click(submit);
    await screen.findByText("Accepted until");
    expect(post).toHaveBeenCalledWith("/api/findings/{finding_id}/status", {
      params: { path: { finding_id: "f2" } },
      body: { status: "risk_accepted", reason: "Scheduled replacement", until },
    });
    expect(screen.getByRole("button", { name: /Second finding.*risk accepted/ })).toBeTruthy();
    expect(screen.getByRole("button", { name: /First finding/ })).toBeTruthy();
    expect(listRequests).toBe(2);
  });

  it("ignores an obsolete response even if the aborted request completes", async () => {
    mockContext("viewer");
    const row = { id: "f", title: "Stale record", band: "high", cvss: 7.5, risk_score: 7.5,
      status: "detected", address: "172.30.66.10", port: 80, source: "pipeline" };
    const older = { data: { items: [row], next: null } };
    let resolveOlder: (page: typeof older) => void = () => undefined;
    const pending = new Promise<typeof older>((resolve) => { resolveOlder = resolve; });
    const get = vi.spyOn(client, "GET").mockImplementation(((_path: string, options: { params: { query: { band?: string } } }) =>
      options.params.query.band === "high"
        ? Promise.resolve({ data: { items: [{ ...row, id: "new", title: "Current record" }], next: null } })
        : pending) as never);
    render(<MemoryRouter><Findings /></MemoryRouter>);
    expect(get).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByRole("button", { name: "High" }));
    await screen.findByText("Current record");
    await act(async () => { resolveOlder(older); await pending; });
    expect(screen.getByText("Current record")).toBeTruthy();
    expect(screen.queryByText("Stale record")).toBeNull();
  });

  it("retries a failed report page and follows the next cursor", async () => {
    mockContext("viewer");
    const report = { id: "a", kind: "executive", sha256: "a".repeat(64), created_by: "Staff", created_at: 100 };
    let requests = 0;
    vi.spyOn(client, "GET").mockImplementation((async (_path: string, options: { params: { query?: { after?: string } } }) => {
      requests += 1;
      if (requests === 1) return { error: { detail: "Report request failed." } };
      if (options.params.query?.after === "older") {
        return { data: { items: [{ ...report, id: "b", kind: "technical" }], next: null } };
      }
      return { data: { items: [report], next: "older" } };
    }) as never);
    render(<MemoryRouter><Reports /></MemoryRouter>);
    expect((await screen.findByRole("alert")).textContent).toBe("Report request failed.");
    expect(screen.queryByText("Loading reports…")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry reports" }));
    fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
    await screen.findByText("Technical report");
    expect(screen.getByText("Executive summary")).toBeTruthy();
  });

  it("stops the assets spinner after a transport failure", async () => {
    mockContext("viewer");
    vi.spyOn(client, "GET").mockRejectedValue(new Error("Network unavailable"));
    render(<Assets />);
    await screen.findByRole("alert");
    expect(screen.queryByText("Loading assets…")).toBeNull();
    expect(screen.getByRole("button", { name: "Retry assets" })).toBeTruthy();
  });
});

describe("Role-aware UI & RBAC alignment", () => {
  it("hides API tokens section for viewer on Profile and shows Signed-in devices (RBAC-4)", async () => {
    mockContext("viewer");
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/me") {
        return {
          data: {
            id: "v1", username: "vic", display_name: "Vic", email: "vic@lab", role: "viewer",
            active: true, must_change: false, group_name: "", student_number: "", created_at: 10,
          },
        };
      }
      if (path === "/api/me/sessions") return { data: [] };
      return { data: undefined };
    }) as never);

    render(<Profile />);
    await waitFor(() => expect(screen.getByText("Signed-in devices")).toBeTruthy());
    expect(screen.queryByText("API tokens")).toBeNull();
  });

  it("shows API tokens section for admin on Profile (Q5 / G93)", async () => {
    mockContext("admin");
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/me") {
        return {
          data: {
            id: "a1", username: "admin", display_name: "Admin", email: "admin@lab", role: "admin",
            active: true, must_change: false, group_name: "", student_number: "", created_at: 10,
          },
        };
      }
      if (path === "/api/me/tokens") return { data: [] };
      if (path === "/api/me/sessions") return { data: [] };
      return { data: undefined };
    }) as never);

    render(<Profile />);
    await waitFor(() => expect(screen.getByText("API tokens")).toBeTruthy());
    expect(screen.getByText("Signed-in devices")).toBeTruthy();
  });

  it("restricts supervisor on Members to student access, hides staff Remove, and shows fail-closed slice copy (RBAC-6)", async () => {
    mockContext("supervisor", "supervisor");
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/labs/{lab_id}/members") {
        return {
          data: [
            {
              user: { id: "s1", username: "ana", display_name: "Ana", email: "", role: "student", active: true, must_change: false, group_name: "", student_number: "", created_at: 0 },
              access: "student", scans: 0, findings: 0, slice: [],
              permissions: { discovery: true, port_scan: true, vuln_scan: false, web: false, validation: "off", report_export: false, ai: true, token_budget: 0 },
            },
            {
              user: { id: "u2", username: "boss", display_name: "Boss", email: "", role: "supervisor", active: true, must_change: false, group_name: "", student_number: "", created_at: 0 },
              access: "supervisor", scans: 0, findings: 0, slice: [],
              permissions: { discovery: true, port_scan: true, vuln_scan: true, web: true, validation: "allowed", report_export: true, ai: true, token_budget: 0 },
            },
          ],
        };
      }
      return { data: undefined };
    }) as never);

    render(<Members />);
    await waitFor(() => expect(screen.getByText("Ana")).toBeTruthy());

    // Only student row gets Remove (1 Remove button, not 2).
    expect(screen.getAllByRole("button", { name: "Remove" })).toHaveLength(1);

    // Fail-closed slice warning when empty.
    fireEvent.click(screen.getByRole("button", { name: "Permissions" }));
    expect(screen.getByText(/student cannot scan until you add targets/)).toBeTruthy();

    // Supervisor AddMember cannot pick viewer/supervisor.
    fireEvent.click(screen.getByRole("button", { name: "Add member" }));
    expect(screen.queryByRole("button", { name: /Access in this lab/i })).toBeNull();
    expect(screen.getByText(/Access in this lab:/i)).toBeTruthy();
  });

  it("treats global supervisor added as viewer on a lab as read-only on Findings and Approvals (RBAC-5, UI-14)", async () => {
    mockContext("supervisor", "viewer");
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/labs/{lab_id}/findings") {
        return {
          data: {
            items: [{
              id: "f1", title: "Exposed Redis", band: "high", cvss: 8.2, risk_score: 8.5,
              status: "detected", address: "172.30.66.10", port: 6379, source: "nmap",
            }],
            next: null,
          },
        };
      }
      if (path === "/api/findings/{finding_id}") {
        return {
          data: {
            id: "f1", title: "Exposed Redis", band: "high", cvss: 8.2, risk_score: 8.5,
            status: "detected", address: "172.30.66.10", hostname: "", port: 6379, source: "nmap",
            created_at: 100, cve: [], cwe: "", remediation_note: "", evidence: [], history: [],
            raw_allowed: false, defensive_outcomes: [], resilience_delta: null,
          },
        };
      }
      if (path === "/api/labs/{lab_id}/approvals") {
        return {
          data: {
            items: [{
              id: "a1", finding: "sqli-check", technique: "sqli-check", target: "172.30.66.10",
              requested_by: "ana", created_at: 100, status: "pending", decided_by: null, reason: "",
            }],
            next: null,
          },
        };
      }
      return { data: undefined };
    }) as never);

    const { unmount } = render(<MemoryRouter><Findings /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText("Exposed Redis")).toBeTruthy());
    expect(screen.getByText(/Read-only for your role/i)).toBeTruthy();
    fireEvent.click(screen.getByText("Exposed Redis"));
    await waitFor(() => expect(screen.getByRole("complementary", { name: "Finding details" })).toBeTruthy());
    expect(screen.queryByRole("button", { name: "Retest" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Triage" })).toBeNull();
    unmount();

    const { container } = render(<Approvals />);
    await waitFor(() => expect(screen.getByText(/Read-only for your role/)).toBeTruthy());
    expect(screen.queryByRole("button", { name: "Approve check" })).toBeNull();
    // Duplicate .raw is suppressed when finding === technique.
    expect(container.querySelector(".raw.mono")).toBeNull();
  });

  it("shows Findings mutation errors in red without closing the form and formats Explain cleanly (UI-10, RBAC-9)", async () => {
    mockContext("supervisor", "supervisor");
    vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/labs/{lab_id}/findings") {
        return {
          data: {
            items: [{
              id: "f1", title: "SQLi Login", band: "critical", cvss: 9.8, risk_score: 9.8,
              status: "detected", address: "172.30.66.10", port: 80, source: "nuclei",
            }],
            next: null,
          },
        };
      }
      if (path === "/api/findings/{finding_id}") {
        return {
          data: {
            id: "f1", title: "SQLi Login", band: "critical", cvss: 9.8, risk_score: 9.8,
            status: "detected", address: "172.30.66.10", hostname: "", port: 80, source: "nuclei",
            created_at: 100, cve: [], cwe: "", remediation_note: "", evidence: [], history: [],
            raw_allowed: false, defensive_outcomes: [], resilience_delta: null,
          },
        };
      }
      return { data: undefined };
    }) as never);
    vi.spyOn(client, "POST").mockImplementation((async (path: string) => {
      if (path === "/api/findings/{finding_id}/explain") {
        return { data: { ready: true, output: { text: "Use **parameterized queries**.", model: "nemotron" } } };
      }
      if (path === "/api/findings/{finding_id}/status") {
        return { error: { code: "forbidden", detail: "Cannot change status right now." } };
      }
      return { data: undefined };
    }) as never);

    render(<MemoryRouter><Findings /></MemoryRouter>);
    await waitFor(() => expect(screen.getByText("SQLi Login")).toBeTruthy());
    fireEvent.click(screen.getByText("SQLi Login"));
    await waitFor(() => expect(screen.getByRole("button", { name: "Explain" })).toBeTruthy());

    // Defensive validation section is hidden while empty.
    expect(screen.queryByText("Defensive validation")).toBeNull();

    // Explain formats structured output without raw JSON braces.
    fireEvent.click(screen.getByRole("button", { name: "Explain" }));
    await waitFor(() => expect(screen.getByText("parameterized queries")).toBeTruthy());
    expect(screen.queryByText(/"text":/)).toBeNull();

    // Triage menu opens False positive form; API error displays in red alert and keeps form open.
    fireEvent.click(screen.getByRole("button", { name: "Triage" }));
    fireEvent.click(screen.getByRole("menuitem", { name: "False positive" }));
    fireEvent.change(screen.getByLabelText("Why is this a false positive?"), { target: { value: "duplicate" } });
    fireEvent.click(screen.getByRole("button", { name: "Mark false positive" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Cannot change status right now.");
    expect(screen.getByLabelText("Why is this a false positive?")).toBeTruthy();
  });

  it("renders styled student empty states with Browse labs link when no lab is selected", () => {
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

    for (const view of [
      <Findings key="f" />,
      <Assets key="a" />,
      <Reports key="r" />,
    ]) {
      const { unmount } = render(<MemoryRouter>{view}</MemoryRouter>);
      const link = screen.getByRole("link", { name: "Browse labs" });
      expect(link.getAttribute("href")).toBe("/mylabs");
      unmount();
    }
  });
});
