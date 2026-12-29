// F7 (start): a student with a temporary password is forced to change it, then lands in the chat.

import { expect, test } from "@playwright/test";

import { login, STUDENT } from "./helpers";

test("student changes the temporary password and reaches the chat", async ({ page }) => {
  test.skip(!STUDENT.pass, "set E2E_STUDENT_TEMP_PASS to run");
  await login(page, STUDENT.user, STUDENT.pass);

  // The forced change-password screen.
  await expect(page).toHaveURL(/\/change-password$/);
  const next = `Chosen-${Date.now()}-pw`;
  await page.getByPlaceholder("Current password").fill(STUDENT.pass);
  await page.getByPlaceholder(/New password/).fill(next);
  await page.getByPlaceholder("Confirm new password").fill(next);
  await page.getByRole("button", { name: "Save password" }).click();

  // Lands in the chat with a working composer.
  await expect(page).toHaveURL(/\/chat$/);
  await expect(page.getByLabel("Message the agent")).toBeVisible();
});
