// Accessibility & responsive verification at 390px mobile viewport:
// dark/light theme toggle, 44px coarse-pointer tap targets, ArtifactImage <dialog> lightbox
// keyboard navigation & Escape focus restore, and prefers-reduced-motion: reduce.

import { expect, test } from "@playwright/test";

import { mockAuthedApp, TEST_PNG } from "./helpers";

test.use({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true });

test.describe("Accessibility & Responsive (390px)", () => {
  test("checks mobile layout, theme toggle, 44px touch targets, lightbox keyboard nav, and reduced motion", async ({ page }) => {
    await page.emulateMedia({ reducedMotion: "reduce" });

    const shaA = "a".repeat(64);
    const shaB = "b".repeat(64);

    await mockAuthedApp(page, {
      me: { id: "u-admin", username: "admin", display_name: "Admin User", role: "admin", must_change: false },
      labs: [{ id: "lab-1", name: "Cyber Range", role: "admin", authorized: true, locked: false }],
    });

    await page.route("**/api/agent/sessions/shot-1", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "shot-1",
          lab_id: "lab-1",
          owner_id: "u-admin",
          title: "Mobile Check",
          status: "idle",
          mode: "execute",
          model_id: "vision/pro",
          plan_rev: 0,
          approved_rev: null,
          read_only: false,
          read_only_reason: "",
          autonomy_mode: "supervised",
          memory: {},
          messages: [{ id: 1, role: "assistant", content: "Ready to review screenshots.", created_at: 10, attachments: [] }],
          plan: null,
        }),
      }),
    );

    await page.route("**/api/agent/sessions/shot-1/tool-runs*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          items: [
            {
              id: "r1",
              session_id: "shot-1",
              tool: "browser_screenshot",
              klass: "read",
              status: "completed",
              result_ref: "",
              screenshot_ref: shaA,
              artifact_refs: [shaA],
              flow_id: null,
              duration_ms: 120,
              error: "",
              created_at: 100,
              finished_at: 101,
              task_ref: "",
            },
            {
              id: "r2",
              session_id: "shot-1",
              tool: "browser_navigate",
              klass: "touch",
              status: "completed",
              result_ref: "",
              screenshot_ref: shaB,
              artifact_refs: [shaB],
              flow_id: null,
              duration_ms: 210,
              error: "",
              created_at: 200,
              finished_at: 201,
              task_ref: "",
            },
          ],
          next: null,
        }),
      }),
    );

    await page.route("**/api/agent/sessions/shot-1/flows*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ items: [], next: null }),
      }),
    );

    await page.route("**/api/agent/sessions/shot-1/artifacts/*", (route) =>
      route.fulfill({ status: 200, contentType: "image/png", body: TEST_PNG }),
    );

    await page.route("**/api/skills", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
    );

    await page.route("**/api/agent/tools", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
    );

    await page.route("**/api/llm/available*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify([{ id: "vision/pro", context: 128000, tools: true, supports_vision: true }]),
      }),
    );

    await page.route("**/api/labs/lab-1", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "lab-1",
          name: "Cyber Range",
          hosts: {},
          scope: { in_scope: ["172.30.66.0/24"], out_of_scope: [] },
        }),
      }),
    );

    await page.goto("/chat/shot-1");
    await expect(page.getByText("Ready to review screenshots.")).toBeVisible();

    // No horizontal overflow at 390px.
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(1);

    // Coarse-pointer / mobile 44px minimum target size check on primary controls.
    const navBtnBox = await page.getByRole("button", { name: "Open navigation" }).boundingBox();
    const attachBtnBox = await page.getByRole("button", { name: "Attach image", exact: true }).boundingBox();
    expect(navBtnBox && navBtnBox.height).toBeGreaterThanOrEqual(44);
    expect(attachBtnBox && attachBtnBox.height).toBeGreaterThanOrEqual(44);

    // Reduced motion kill-switch keeps transition/animation durations suppressed.
    const maxMotion = await page.evaluate(() => {
      const el = document.querySelector(".app");
      if (!el) return 0;
      const cs = getComputedStyle(el);
      const parse = (v: string) => Math.max(...v.split(",").map((p) => Number.parseFloat(p.trim()) || 0));
      return Math.max(parse(cs.animationDuration), parse(cs.transitionDuration));
    });
    expect(maxMotion).toBeLessThanOrEqual(0.01);

    // Dark/light theme switching via mobile bar ThemeMenu.
    const mobileBar = page.locator(".mobile-bar");
    await mobileBar.getByRole("button", { name: /^Theme:/i }).click();
    await page.getByRole("menuitemradio", { name: "Dark" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await mobileBar.getByRole("button", { name: /^Theme:/i }).click();
    await page.getByRole("menuitemradio", { name: "Light" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");

    // Open Inspector -> Browser -> ShotsFilmstrip -> native <dialog> lightbox keyboard nav + Esc focus restore.
    await page.getByRole("button", { name: "Toggle inspector panel" }).click();
    await page.getByRole("tab", { name: "Browser" }).click();

    const filmstrip = page.getByRole("region", { name: "Captured screenshots filmstrip" });
    const firstThumb = filmstrip.getByRole("button", { name: /Open browser_screenshot/i });
    await expect(firstThumb).toBeVisible();
    await firstThumb.focus();
    await firstThumb.click();

    const dialog = page.getByRole("dialog");
    await expect(dialog).toBeVisible();
    await expect(dialog).toHaveAttribute("aria-modal", "true");

    await page.keyboard.press("ArrowRight");
    await expect(dialog.getByText("2 / 2")).toBeVisible();
    await page.keyboard.press("ArrowLeft");
    await expect(dialog.getByText("1 / 2")).toBeVisible();
    await dialog.getByRole("button", { name: "Zoom in" }).click();
    await expect(dialog.getByRole("button", { name: "Fit to screen" })).toBeVisible();

    await page.keyboard.press("Escape");
    await expect(dialog).toHaveCount(0);
    await expect(firstThumb).toBeFocused();
  });
});
