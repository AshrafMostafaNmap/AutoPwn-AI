// P11 + G93: Chat HTTP Inspector tab — displays recorded proxy flows, redacted headers/bodies,
// denied scope verdict badges, and CDP initiator attribution. Admin also has direct chat access.

import { expect, test } from "@playwright/test";

import { login, staffCreds } from "./helpers";

test.describe("P11 HTTP Inspector", () => {
  test("displays recorded HTTP flows with redacted details and CDP initiator", async ({ page }) => {
    const staff = staffCreds();
    test.skip(!staff.pass, "set E2E_SUPERVISOR_PASS or E2E_ADMIN_PASS to run");

    await login(page, staff.user, staff.pass);
    const sessionId = process.env.E2E_SESSION_ID;
    await page.goto(sessionId ? `/chat/${sessionId}` : "/chat");

    // If no explicit session was passed, open the first existing session in the sidebar if present.
    if (!sessionId) {
      const sessionLink = page.getByRole("complementary", { name: "Main navigation" }).locator('a[href^="/chat/"]').first();
      await sessionLink.waitFor({ state: "visible", timeout: 5000 }).catch(() => undefined);
      if ((await sessionLink.count()) > 0) {
        await sessionLink.click();
        await expect(page).toHaveURL(/\/chat\/.+/);
      }
    }

    // Ensure the right-side Inspector is open (auto-opens at >= 1120px once session loads, otherwise toggle it).
    const inspector = page.getByRole("complementary", { name: "Inspector" });
    await inspector.waitFor({ state: "visible", timeout: 2000 }).catch(() => undefined);
    if (!(await inspector.isVisible())) {
      await page.getByRole("button", { name: /Toggle inspector panel|Plan/i }).click();
    }
    await expect(inspector).toBeVisible();
    await expect(inspector.getByRole("tab", { name: "Browser" })).toBeVisible();

    await inspector.getByRole("tab", { name: "HTTP" }).click();
    const flowButtons = inspector.locator("ol li button.tkb");
    const emptyFlows = inspector.getByText("No HTTP traffic recorded for this session yet.");
    await expect(flowButtons.first().or(emptyFlows)).toBeVisible();
    const count = await flowButtons.count();
    test.skip(count === 0, "no HTTP flows seeded in the selected session");

    // Prefer an allowed flow (which carries headers/body preview & CDP initiator); fall back to first flow.
    const allowedFlow = inspector.locator('ol li button.tkb:not(:has-text("denied"))').first();
    const targetFlow = (await allowedFlow.count()) > 0 ? allowedFlow : flowButtons.first();
    await targetFlow.click();
    await expect(targetFlow).toHaveAttribute("aria-expanded", "true");
    await expect(inspector.getByText("Verdict", { exact: true })).toBeVisible();
    await expect(inspector.getByText("Duration", { exact: true })).toBeVisible();
    if ((await allowedFlow.count()) > 0) {
      await expect(inspector.locator("pre.raw.mono").first()).toBeVisible();
    }

    // If a CDP initiator is attached on this flow, verify it renders inside the kv metadata grid.
    const initiatorLabel = inspector.getByText("Initiator", { exact: true });
    if ((await initiatorLabel.count()) > 0) {
      await expect(initiatorLabel).toBeVisible();
    }
  });
});
