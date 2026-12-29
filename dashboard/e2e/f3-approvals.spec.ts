// F3/F4: Supervisor approval workflow — live sidebar badge, inline deny reason (no window.prompt),
// approval decision, and viewer read-only enforcement.

import { expect, test } from "@playwright/test";

import { asUser, login, staffCreds, VIEWER } from "./helpers";

test.describe("Approvals workflow", () => {
  test("staff see pending badge, deny with inline reason, and approve pending checks", async ({ page }) => {
    const staff = staffCreds();
    test.skip(!staff.pass, "set E2E_SUPERVISOR_PASS or E2E_ADMIN_PASS to run");

    let dialogTriggered = false;
    page.on("dialog", (d) => {
      dialogTriggered = true;
      void d.dismiss();
    });

    await login(page, staff.user, staff.pass);
    await page.goto("/approvals");
    await expect(page.getByRole("heading", { name: "Approvals" })).toBeVisible();
    await expect(page.getByText("Loading approvals…")).toBeHidden();

    const denyButtons = page.getByRole("button", { name: "Deny", exact: true });
    const pendingCount = await denyButtons.count();
    test.skip(pendingCount === 0, "no pending approvals seeded in the current lab");

    // Sidebar displays live pending approvals badge before decisions drain the queue.
    await expect(page.locator('nav a[href="/approvals"] .badge')).toBeVisible();

    // Deny the first pending approval using the inline reason form (never window.prompt).
    await denyButtons.first().click();
    const reasonInput = page.getByPlaceholder("Optional reason for the operator");
    await expect(reasonInput).toBeVisible();
    await reasonInput.fill("Out of exercise maintenance window");
    await page.getByRole("button", { name: "Confirm deny" }).click();
    await expect(page.getByText(/Denied by .*Out of exercise maintenance window/)).toBeVisible();
    expect(dialogTriggered).toBe(false);

    // If a second pending approval exists, approve it and verify status transitions.
    const approveButtons = page.getByRole("button", { name: "Approve check" });
    if ((await approveButtons.count()) > 0) {
      await approveButtons.first().click();
      await expect(page.getByText(/Approved by /).first()).toBeVisible();
    }
  });

  test("viewer sees approvals strictly read-only", async ({ browser }) => {
    test.skip(!VIEWER.pass, "set E2E_VIEWER_PASS to run");
    await asUser(browser, VIEWER, async (page) => {
      await page.goto("/approvals");
      await expect(page.getByRole("heading", { name: "Approvals" })).toBeVisible();
      await expect(page.getByText("Loading approvals…")).toBeHidden();
      await expect(page.getByText(/Read-only for your role\./)).toBeVisible();
      await expect(page.getByRole("button", { name: "Approve check" })).toHaveCount(0);
      await expect(page.getByRole("button", { name: "Deny", exact: true })).toHaveCount(0);
    });
  });
});
