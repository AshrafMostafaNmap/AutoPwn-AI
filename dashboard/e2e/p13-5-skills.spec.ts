// P13.5 + Track 2.1: Pluggable Markdown Skills — chat '/' slash-command autocomplete,
// staff shared playbook CRUD via custom Dropdown & ConfirmDialog, .md upload, N2 isolation, and viewer read-only.

import { expect, test } from "@playwright/test";

import { asUser, confirmDialog, login, selectDropdown, staffCreds, STUDENT_ACTIVE, VIEWER } from "./helpers";

test.describe("P13.5 Skills & Slash Commands", () => {
  test("chat composer shows / slash-command picker with built-in skills", async ({ page }) => {
    const staff = staffCreds();
    test.skip(!staff.pass, "set E2E_SUPERVISOR_PASS or E2E_ADMIN_PASS to run");

    await login(page, staff.user, staff.pass);
    await page.goto("/chat");

    const composer = page.getByLabel("Message the agent");
    await expect(composer).toBeVisible();
    await composer.fill("/purp");

    const listbox = page.getByRole("listbox", { name: "Skills" });
    await expect(listbox).toBeVisible();
    await expect(listbox.getByRole("option", { name: /\/purple-exercise/ })).toBeVisible();

    await composer.press("Enter");
    await expect(composer).toHaveValue("/purple-exercise ");
  });

  test("staff manage shared skills via editor, custom Dropdown, ConfirmDialog, and .md upload", async ({ page }) => {
    const staff = staffCreds();
    test.skip(!staff.pass, "set E2E_SUPERVISOR_PASS or E2E_ADMIN_PASS to run");

    await login(page, staff.user, staff.pass);
    await page.goto("/skills");
    await expect(page.getByRole("heading", { name: "Skills" })).toBeVisible();

    const slug = `e2e-shared-${Date.now()}`;
    await page.getByRole("button", { name: "New skill" }).click();
    await page.getByLabel("Slash command slug").fill(slug);
    await selectDropdown(page, "Visibility", "Shared (team)");
    await page.getByLabel(/Markdown content/).fill(
      `---\ntitle: E2E Shared Playbook\ndescription: Temporary E2E shared skill.\nmodes: [plan]\nservices: [http]\n---\n# E2E Shared\n1. Check scope.\n`,
    );
    await page.getByRole("button", { name: "Save skill" }).click();
    await expect(page.getByRole("status")).toContainText(`Saved /${slug} (shared)`);

    // Clean up created shared skill via ConfirmDialog.
    await page.getByRole("button", { name: "Delete" }).click();
    await confirmDialog(page, "Delete skill");
    await expect(page.getByRole("status")).toContainText(`Deleted /${slug}.`);

    // Upload a .md skill file under personal scope (inferred from active tab) and delete it.
    const upSlug = `e2e-up-${Date.now()}`;
    await page.getByRole("tab", { name: /^Personal/ }).click();
    await page.locator('input[type="file"]').setInputFiles({
      name: `${upSlug}.md`,
      mimeType: "text/markdown",
      buffer: Buffer.from(
        `---\ntitle: Uploaded E2E Skill\ndescription: Uploaded via E2E.\nmodes: [plan]\nservices: [http]\n---\n# Uploaded\n1. Inspect headers.\n`,
      ),
    });
    await expect(page.getByRole("status")).toContainText(`Uploaded /${upSlug} (personal)`);
    await page.getByRole("button", { name: "Delete" }).click();
    await confirmDialog(page, "Delete skill");
    await expect(page.getByRole("status")).toContainText(`Deleted /${upSlug}.`);
  });

  test("student personal skill is isolated from staff (N2) and viewer is read-only", async ({ browser }) => {
    const staff = staffCreds();
    test.skip(!STUDENT_ACTIVE.pass || !staff.pass, "set E2E_STUDENT_PASS and staff pass to run");

    const studentSlug = `e2e-stu-${Date.now()}`;
    await asUser(browser, STUDENT_ACTIVE, async (stuPage) => {
      await stuPage.goto("/skills");
      await expect(stuPage.getByRole("heading", { name: "Skills" })).toBeVisible();
      // Students never see the shared upload scope selector.
      await expect(stuPage.getByLabel("Upload scope")).toHaveCount(0);

      await stuPage.getByRole("button", { name: "New skill" }).click();
      await stuPage.getByRole("button", { name: /^Visibility\b/i }).click();
      const options = stuPage.getByRole("listbox");
      await expect(options).toBeVisible();
      await expect(options.getByRole("option", { name: /Shared/i })).toHaveCount(0);
      await stuPage.keyboard.press("Escape");

      await stuPage.getByLabel("Slash command slug").fill(studentSlug);
      await stuPage.getByRole("button", { name: "Save skill" }).click();
      await expect(stuPage.getByRole("status")).toContainText(`Saved /${studentSlug} (personal)`);
    });

    // Staff must NOT see the student's personal skill (N2 isolation).
    await asUser(browser, staff, async (staffPage) => {
      await staffPage.goto("/skills");
      await expect(staffPage.getByRole("heading", { name: "Skills" })).toBeVisible();
      await expect(staffPage.getByText(`/${studentSlug}`, { exact: true })).toHaveCount(0);
    });

    // Student cleans up their own personal skill.
    await asUser(browser, STUDENT_ACTIVE, async (stuPage) => {
      await stuPage.goto("/skills");
      await stuPage.getByRole("button", { name: new RegExp(`/${studentSlug}`) }).click();
      await stuPage.getByRole("button", { name: "Delete" }).click();
      await confirmDialog(stuPage, "Delete skill");
      await expect(stuPage.getByRole("status")).toContainText(`Deleted /${studentSlug}.`);
    });

    if (VIEWER.pass) {
      await asUser(browser, VIEWER, async (viewerPage) => {
        await viewerPage.goto("/skills");
        // Viewers have no chat/skills nav route and are redirected away from the skill editor.
        await expect(viewerPage).not.toHaveURL(/\/skills$/);
        await expect(viewerPage.getByRole("button", { name: "New skill" })).toHaveCount(0);
        await expect(viewerPage.getByRole("button", { name: "Upload .md" })).toHaveCount(0);
      });
    }
  });
});
