// F1: an admin signs in, toggles autonomy mode options, and creates a lab in the list.

import { expect, test } from "@playwright/test";

import { ADMIN, login } from "./helpers";

test("admin creates a lab and toggles autonomy mode", async ({ page }) => {
  test.skip(!ADMIN.pass, "set E2E_ADMIN_PASS to run");
  await login(page, ADMIN.user, ADMIN.pass);

  await page.goto("/labs");
  await expect(page.getByRole("heading", { name: "Labs" })).toBeVisible();

  const name = `Z-E2E Lab ${Date.now()}`;
  await page.getByRole("button", { name: "New lab" }).click();
  await page.getByLabel("Lab name").fill(name);

  // Exercise Wave 3C autonomy toggle and return to supervised default before saving.
  const autonomyGroup = page.getByRole("group", { name: "Autonomy mode" });
  await autonomyGroup.getByRole("button", { name: "Cyber-Range Autonomous" }).click();
  await expect(page.getByRole("note")).toContainText("172.30.66.0/24");
  await autonomyGroup.getByRole("button", { name: "Supervised" }).click();

  await page.getByRole("button", { name: "Create lab" }).click();
  await expect(page.getByText(name)).toBeVisible();
});
