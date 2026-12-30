// F01: Bulk CSV student slice preview/apply (all-or-nothing) + empty-slice read-only chat notice.

import { expect, test } from "@playwright/test";

import { mockAuthedApp } from "./helpers";

test.describe("F01 Student Slice Isolation & Bulk CSV", () => {
  test("supervisor previews invalid CSV (Apply blocked), fixes row, and applies slice batch atomically", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));

    await mockAuthedApp(page, {
      me: { id: "u-sup", username: "sam", display_name: "Sam Supervisor", role: "supervisor", must_change: false },
      labs: [{ id: "lab-1", name: "Web Range", role: "supervisor", authorized: true, locked: false }],
    });

    let anaSlice: string[] = [];
    const applyPayloads: unknown[] = [];

    await page.route("**/api/labs/lab-1/members", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([
          {
            user: {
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
            },
            access: "student",
            scans: 0,
            findings: 0,
            slice: anaSlice,
            permissions: {
              discovery: true,
              port_scan: true,
              vuln_scan: true,
              web: true,
              validation: "approval",
              report_export: true,
              ai: true,
              token_budget: 0,
            },
          },
        ]),
      }),
    );

    await page.route("**/api/labs/lab-1/members/slices/preview", (route) => {
      const body = route.request().postDataJSON() as { csv: string };
      if (body.csv.includes("10.9.9.9")) {
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            valid: false,
            snapshot_hash: "a".repeat(64),
            summary: { total: 1, valid: 0, changed: 0, unchanged: 0, cleared: 0, errors: 1 },
            rows: [
              {
                row_number: 2,
                username: "ana",
                user_id: "u-stu",
                current_slice: [],
                next_slice: [],
                action: "error",
                errors: ["10.9.9.9 is not in the lab's scope"],
                warning: "",
              },
            ],
          }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          valid: true,
          snapshot_hash: "b".repeat(64),
          summary: { total: 1, valid: 1, changed: 1, unchanged: 0, cleared: 0, errors: 0 },
          rows: [
            {
              row_number: 2,
              username: "ana",
              user_id: "u-stu",
              current_slice: [],
              next_slice: ["172.30.66.10"],
              action: "update",
              errors: [],
              warning: "",
            },
          ],
        }),
      });
    });

    await page.route("**/api/labs/lab-1/members/slices/apply", (route) => {
      applyPayloads.push(route.request().postDataJSON());
      anaSlice = ["172.30.66.10"];
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ updated: 1, cleared: 0, unchanged: 0, snapshot_hash: "c".repeat(64) }),
      });
    });

    await page.goto("/members");
    await expect(page.getByRole("heading", { name: "Members" })).toBeVisible();
    await page.getByRole("button", { name: "Bulk slices CSV" }).click();

    const textarea = page.getByLabel("Student slices CSV");
    await textarea.fill("username,slice\nana,10.9.9.9\n");
    await page.getByRole("button", { name: "Preview changes" }).click();

    await expect(page.getByText(/10\.9\.9\.9 is not in the lab's scope/i)).toBeVisible();
    await expect(page.getByRole("button", { name: /Apply batch/i })).toBeDisabled();
    expect(applyPayloads).toHaveLength(0);

    await textarea.fill("username,slice\nana,172.30.66.10\n");
    await page.getByRole("button", { name: "Preview changes" }).click();
    const applyBtn = page.getByRole("button", { name: /Apply batch \(1\)/i });
    await expect(applyBtn).toBeEnabled();
    await applyBtn.click();

    await expect.poll(() => applyPayloads.length).toBe(1);
    expect(applyPayloads[0]).toEqual({ csv: "username,slice\nana,172.30.66.10\n", snapshot_hash: "b".repeat(64) });
    await expect(page.getByText(/Applied slice batch: 1 updated/i)).toBeVisible();
    expect(errors).toEqual([]);
  });

  test("unassigned student sees empty-slice read-only chat notice and no composer", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));

    await mockAuthedApp(page, {
      me: { id: "u-stu", username: "ana", display_name: "Ana Student", role: "student", must_change: false },
      labs: [{ id: "lab-1", name: "Web Range", role: "student", authorized: true, locked: false }],
      permissions: {
        user_id: "u-stu",
        role: "student",
        effective_role: "student",
        active: true,
        lab_id: "lab-1",
        lab_locked: false,
        window_open: true,
        autonomy_mode: "supervised",
        auto_approve_intrusive: false,
        effective: { "agent.chat": "none", "results.read": "slice", "reports.read": "slice" },
        sources: { "agent.chat": "empty_slice", "results.read": "matrix", "reports.read": "matrix" },
        overrides: [],
      },
    });

    await page.goto("/chat");
    await expect(page.getByText(/No target slice is assigned/i)).toBeVisible();
    await expect(page.getByLabel("Message the agent")).toHaveCount(0);
    expect(errors).toEqual([]);
  });
});
