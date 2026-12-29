// F2: staff start a new scan and see it appear in the scan list.

import { expect, test } from "@playwright/test";

import { ADMIN, login } from "./helpers";

test("staff start a scan", async ({ page }) => {
  test.skip(!ADMIN.pass, "set E2E_ADMIN_PASS to run");
  await login(page, ADMIN.user, ADMIN.pass);

  await page.goto("/scans");
  await expect(page.getByRole("heading", { name: "Scans" })).toBeVisible();

  await page.getByRole("button", { name: "New scan" }).click();
  await page.getByPlaceholder("172.30.66.20").fill("172.30.66.21");
  await page.getByRole("button", { name: "Start scan" }).click();

  // A scan row shows a short id once the request is accepted.
  await expect(page.getByText(/Scan [0-9a-f]{8}/).first()).toBeVisible();
});
