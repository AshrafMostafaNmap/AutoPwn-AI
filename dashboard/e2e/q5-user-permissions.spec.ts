// Q5: Admin opens UserPermissionsDrawer, toggles 3-state Inherit/Allow/Deny overrides,
// verifies viewer mutating toggles are locked, and checks Effective preview (?lab_id=).

import { expect, test } from "@playwright/test";

import { mockAuthedApp, selectDropdown, type MockPermissions } from "./helpers";

function makePerms(overrides: Partial<MockPermissions> = {}): MockPermissions {
  return {
    user_id: "u-stu",
    role: "student",
    effective_role: "student",
    active: true,
    lab_id: null,
    lab_locked: false,
    window_open: true,
    autonomy_mode: "supervised",
    auto_approve_intrusive: false,
    effective: {
      "agent.chat": "slice",
      "tools.recon": "slice",
      "tools.web_crawl": "slice",
      "tools.http_craft": "none",
      "tools.browser_inspect": "slice",
      "tools.browser_interact": "slice",
      "tools.browser_eval": "none",
      "tools.intrusive": "none",
      "tools.findings_write": "slice",
      "results.read": "slice",
      "scans.start": "slice",
      "reports.create": "slice",
      "permissions.manage": "none",
      "users.manage": "none",
      "users.reset_staff": "none",
      "models.manage": "none",
    },
    sources: {
      "tools.http_craft": "override_deny",
      "tools.browser_eval": "matrix",
    },
    overrides: [
      {
        user_id: "u-stu",
        action: "tools.http_craft",
        effect: "deny",
        reason: "Temporary pause",
        granted_by: "u-admin",
        granted_at: 200,
        expires_at: null,
        active: true,
      },
    ],
    ...overrides,
  };
}

test.describe("Q5 User Permissions Drawer", () => {
  test("admin toggles 3-state overrides, checks Effective preview, and viewer mutating toggles stay locked", async ({ page }) => {
    await mockAuthedApp(page, {
      me: { id: "u-admin", username: "admin", display_name: "Admin User", role: "admin", must_change: false },
      labs: [{ id: "lab-1", name: "Web Range", role: "admin", authorized: true, locked: false }],
    });

    let stuPerms = makePerms();
    const putCalls: Array<{ url: string; body: unknown }> = [];
    const deleteCalls: string[] = [];
    const previewQueries: string[] = [];

    await page.route(/\/api\/users(\?.*)?$/, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          items: [
            {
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
            {
              id: "u-vic",
              username: "vic",
              display_name: "Vic Viewer",
              email: "vic@uni.edu",
              role: "viewer",
              group_name: "",
              student_number: "",
              active: true,
              must_change: false,
              created_at: 101,
            },
          ],
          next: null,
        }),
      }),
    );

    await page.route("**/api/users/u-stu/permissions/tools.browser_eval", (route) => {
      if (route.request().method() === "PUT") {
        putCalls.push({ url: route.request().url(), body: route.request().postDataJSON() });
        stuPerms = makePerms({
          effective: { ...stuPerms.effective, "tools.browser_eval": "slice" },
          sources: { ...stuPerms.sources, "tools.browser_eval": "override_allow" },
          overrides: [
            ...stuPerms.overrides,
            {
              user_id: "u-stu",
              action: "tools.browser_eval",
              effect: "allow",
              reason: "",
              granted_by: "u-admin",
              granted_at: 210,
              expires_at: null,
              active: true,
            },
          ],
        });
        return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(stuPerms) });
      }
      return route.fallback();
    });

    await page.route("**/api/users/u-stu/permissions/tools.http_craft", (route) => {
      if (route.request().method() === "DELETE") {
        deleteCalls.push(route.request().url());
        stuPerms = makePerms({
          effective: { ...stuPerms.effective, "tools.http_craft": "slice" },
          sources: { ...stuPerms.sources, "tools.http_craft": "matrix" },
          overrides: [],
        });
        return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(stuPerms) });
      }
      return route.fallback();
    });

    await page.route(/\/api\/users\/u-stu\/permissions(\?.*)?$/, (route) => {
      const url = new URL(route.request().url());
      const labId = url.searchParams.get("lab_id");
      if (labId) {
        previewQueries.push(labId);
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify(
            makePerms({
              lab_id: labId,
              autonomy_mode: "cyber_range_auto",
              auto_approve_intrusive: true,
              effective: { ...stuPerms.effective, "tools.http_craft": "none" },
              sources: { ...stuPerms.sources, "tools.http_craft": "lab_permissions" },
            }),
          ),
        });
      }
      return route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify(stuPerms) });
    });

    await page.route(/\/api\/users\/u-vic\/permissions(\?.*)?$/, (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify(
          makePerms({
            user_id: "u-vic",
            role: "viewer",
            effective_role: "viewer",
            overrides: [],
          }),
        ),
      }),
    );

    await page.goto("/users");
    await expect(page.getByRole("heading", { name: "Users" })).toBeVisible();

    const anaRow = page.locator(".tr.tr-users").filter({ hasText: "@ana" });
    await anaRow.getByRole("button", { name: "Permissions" }).click();

    await expect(page.getByText("Tool Capabilities")).toBeVisible();
    const evalRow = page.getByTestId("perm-row-tools.browser_eval");
    await evalRow.getByRole("button", { name: "Allow" }).click();
    const confirmDlg = page.getByRole("dialog", { name: /Apply account-wide permission override/i });
    await expect(confirmDlg).toBeVisible();
    await expect(confirmDlg).toContainText(/all labs/i);
    await confirmDlg.getByRole("button", { name: "Cancel" }).click();
    await expect(confirmDlg).toBeHidden();
    expect(putCalls.length).toBe(0);

    await evalRow.getByRole("button", { name: "Allow" }).click();
    await expect(confirmDlg).toBeVisible();
    await confirmDlg.getByRole("button", { name: "Apply account-wide allow" }).click();
    await expect.poll(() => putCalls.length).toBe(1);
    expect(putCalls[0]?.body).toEqual({ effect: "allow", reason: "" });

    const httpRow = page.getByTestId("perm-row-tools.http_craft");
    await httpRow.getByRole("button", { name: "Inherit" }).click();
    await expect.poll(() => deleteCalls.length).toBe(1);

    await page.getByRole("tab", { name: "Effective preview" }).click();
    await selectDropdown(page, "Preview lab", "Web Range");
    await expect.poll(() => previewQueries).toEqual(["lab-1"]);
    await expect(page.getByText("lab_permissions")).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(page.getByText("Tool Capabilities")).toHaveCount(0);

    // Viewer mutating overrides must be disabled while read-only overrides stay editable.
    const vicRow = page.locator(".tr.tr-users").filter({ hasText: "@vic" });
    await vicRow.getByRole("button", { name: "Permissions" }).click();
    await expect(page.getByText(/strictly read-only/i)).toBeVisible();
    await expect(page.getByTestId("perm-row-tools.browser_eval").getByRole("button", { name: "Allow" })).toBeDisabled();
    await expect(page.getByTestId("perm-row-scans.start").getByRole("button", { name: "Allow" })).toBeDisabled();
    await expect(page.getByTestId("perm-row-results.read").getByRole("button", { name: "Allow" })).toBeEnabled();
  });
});
