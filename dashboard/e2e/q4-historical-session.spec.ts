// Q4: Removed lab member opens Historical archives (?historical=true), reads transcript/plan
// strictly in read-only mode, sees no mutating controls, and triggers zero WebSocket loops.

import { expect, test } from "@playwright/test";

import { mockAuthedApp } from "./helpers";

test.describe("Q4 Historical Read-Only Session", () => {
  test("removed student opens Historical archives and views read-only transcript with no WS loop", async ({ page }) => {
    const errors: string[] = [];
    page.on("pageerror", (err) => errors.push(err.message));
    page.on("response", (response) => {
      if (response.status() >= 500) errors.push(`${response.status()} ${new URL(response.url()).pathname}`);
    });

    const { wsUrls } = await mockAuthedApp(page, {
      me: { id: "u-stu", username: "ana", display_name: "Ana Student", role: "student", must_change: false },
      labs: [],
      historicalSessions: [
        {
          id: "hist-1",
          lab_id: "lab-old",
          owner_id: "u-stu",
          title: "Old Assessment",
          status: "waiting_user",
          mode: "plan",
          model_id: "openai/gpt-4o",
          plan_rev: 1,
          approved_rev: null,
          created_at: 100,
          last_active_at: 200,
          read_only: true,
          read_only_reason: "removed_from_lab",
        },
      ],
    });

    await page.route("**/api/agent/sessions/hist-1", (route) => {
      if (route.request().method() !== "GET") return route.abort();
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "hist-1",
          lab_id: "lab-old",
          owner_id: "u-stu",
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
          messages: [
            { id: 1, role: "assistant", content: "Historical report summary.", created_at: 10, attachments: [] },
          ],
          plan: {
            rev: 1,
            goal: "Archived recon plan",
            phases: [
              {
                title: "Recon",
                tasks: [
                  {
                    id: "t1",
                    title: "Inspect headers",
                    why: "Verify baseline",
                    klass: "read",
                    tools: [],
                    targets: [],
                    done_when: "Recorded",
                    status: "done",
                    note: "",
                    result_refs: [],
                  },
                ],
              },
            ],
          },
        }),
      });
    });

    await page.route("**/api/skills", (route) => route.fulfill({ json: [] }));
    await page.route("**/api/agent/tools", (route) => route.fulfill({ json: [] }));
    await page.route(/\/api\/agent\/sessions\/hist-1\/tool-runs(?:\?.*)?$/, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ items: [], next: null }),
      }),
    );

    const histRequest = page.waitForRequest((req) => req.url().includes("/api/agent/sessions") && req.url().includes("historical=true"));

    await page.goto("/mylabs");
    await page.getByRole("button", { name: "Historical archives" }).click();
    await histRequest;

    await page.getByRole("link", { name: /Old Assessment/ }).click();
    await expect(page).toHaveURL(/\/chat\/hist-1$/);
    await expect(page.getByText("Historical report summary.")).toBeVisible();
    await expect(page.getByRole("status").filter({ hasText: /removed from this lab/i })).toBeVisible();

    // Mutating controls stay completely absent.
    await expect(page.getByLabel("Message the agent")).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Rename chat" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Archive chat" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Delete chat" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Stop" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Approve plan" })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Change plan" })).toHaveCount(0);

    // No WebSocket opened for a historical read-only session.
    expect(wsUrls).toHaveLength(0);
    expect(errors).toEqual([]);
  });
});
