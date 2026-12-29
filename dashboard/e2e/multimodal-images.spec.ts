// Multimodal image uploads: PNG/JPEG/WEBP preview & upload progress, SVG rejection,
// aria-disabled + vision switch CTA when supports_vision === false, and Browser -> Shots filmstrip.

import { expect, test } from "@playwright/test";

import { mockAuthedApp, TEST_PNG } from "./helpers";

test.describe("Multimodal Composer & Vision Gating", () => {
  test("uploads PNG/JPEG/WEBP, rejects SVG, gates non-vision models with CTA, and renders Shots filmstrip", async ({ page }) => {
    const shaA = "d".repeat(64);
    const shaB = "e".repeat(64);
    const uploadCount: string[] = [];
    let currentModelId = "vision/pro";

    await mockAuthedApp(page, {
      me: { id: "u-admin", username: "admin", display_name: "Admin User", role: "admin", must_change: false },
      labs: [{ id: "lab-1", name: "Cyber Range", role: "admin", authorized: true, locked: false }],
    });

    await page.route("**/api/agent/sessions/mm-1", (route) => {
      if (route.request().method() === "PATCH") {
        const body = route.request().postDataJSON() as { model_id?: string };
        if (typeof body.model_id === "string") {
          currentModelId = body.model_id;
        }
        return route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            id: "mm-1",
            lab_id: "lab-1",
            owner_id: "u-admin",
            title: "Multimodal Run",
            status: "idle",
            mode: "execute",
            model_id: currentModelId,
            plan_rev: 0,
            approved_rev: null,
            read_only: false,
            read_only_reason: "",
            autonomy_mode: "supervised",
            memory: {},
            messages: [],
            plan: null,
          }),
        });
      }
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "mm-1",
          lab_id: "lab-1",
          owner_id: "u-admin",
          title: "Multimodal Run",
          status: "idle",
          mode: "execute",
          model_id: currentModelId,
          plan_rev: 0,
          approved_rev: null,
          read_only: false,
          read_only_reason: "",
          autonomy_mode: "supervised",
          memory: {},
          messages: [],
          plan: null,
        }),
      });
    });

    await page.route("**/api/agent/sessions/mm-1/attachments", async (route) => {
      const idx = uploadCount.length + 1;
      uploadCount.push(`upload-${idx}`);
      await route.fulfill({
        status: 201,
        contentType: "application/json",
        body: JSON.stringify({
          sha256: String(idx).repeat(64).slice(0, 64),
          mime: "image/png",
          size: TEST_PNG.length,
          width: 1,
          height: 1,
          name: `img-${idx}.png`,
        }),
      });
    });

    await page.route("**/api/agent/sessions/mm-1/tool-runs*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          items: [
            {
              id: "r1",
              session_id: "mm-1",
              tool: "browser_screenshot",
              klass: "read",
              status: "completed",
              result_ref: "",
              screenshot_ref: shaA,
              artifact_refs: [shaA],
              flow_id: null,
              duration_ms: 90,
              error: "",
              created_at: 100,
              finished_at: 101,
              task_ref: "",
            },
            {
              id: "r2",
              session_id: "mm-1",
              tool: "browser_click",
              klass: "touch",
              status: "completed",
              result_ref: "",
              screenshot_ref: shaB,
              artifact_refs: [shaB],
              flow_id: null,
              duration_ms: 140,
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

    await page.route("**/api/agent/sessions/mm-1/flows*", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ items: [], next: null }) }),
    );

    await page.route("**/api/agent/sessions/mm-1/artifacts/*", (route) =>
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
        body: JSON.stringify([
          { id: "vision/pro", context: 128000, tools: true, supports_vision: true },
          { id: "text/only", context: 64000, tools: true, supports_vision: false },
        ]),
      }),
    );

    await page.route("**/api/labs/lab-1", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ id: "lab-1", name: "Cyber Range", hosts: {}, scope: { in_scope: [] } }),
      }),
    );

    await page.goto("/chat/mm-1");
    const fileInput = page.getByLabel("Attach image files");

    // Reject SVG client-side with zero uploads.
    await fileInput.setInputFiles({
      name: "xss.svg",
      mimeType: "image/svg+xml",
      buffer: Buffer.from("<svg xmlns='http://www.w3.org/2000/svg'/>"),
    });
    await expect(page.getByRole("alert")).toContainText(/PNG|JPEG|WEBP/i);
    expect(uploadCount).toHaveLength(0);

    // Accept PNG, JPEG, and WEBP with preview strip and mocked upload calls.
    await fileInput.setInputFiles([
      { name: "shot.png", mimeType: "image/png", buffer: TEST_PNG },
      { name: "shot.jpg", mimeType: "image/jpeg", buffer: Buffer.from([0xff, 0xd8, 0xff, 0xe0]) },
      { name: "shot.webp", mimeType: "image/webp", buffer: Buffer.from("RIFF\x00\x00\x00\x00WEBP") },
    ]);
    await expect(page.locator(".comp-attach-thumb")).toHaveCount(3);
    await expect.poll(() => uploadCount.length).toBe(3);

    // Switch to a text-only model and verify aria-disabled + Switch to vision model CTA.
    await page.getByRole("button", { name: "Choose model" }).click();
    await page.getByRole("listbox", { name: "Models" }).getByRole("option", { name: /only/i }).click();
    await expect(page.getByRole("button", { name: "Attach image", exact: true })).toHaveAttribute("aria-disabled", "true");
    await expect(page.getByText(/Selected model does not support images/i)).toBeVisible();
    await page.getByRole("button", { name: "Switch to vision model" }).click();
    await expect(page.getByRole("button", { name: "Attach image", exact: true })).not.toHaveAttribute("aria-disabled", "true");

    // Verify Browser -> Shots filmstrip renders both authenticated PNG screenshots cleanly.
    const inspector = page.getByRole("complementary", { name: "Inspector" });
    if (!(await inspector.isVisible())) {
      await page.getByRole("button", { name: "Toggle inspector panel" }).click();
    }
    await inspector.getByRole("tab", { name: "Browser" }).click();
    const frames = inspector.locator(".devtools-frame img");
    await expect(frames).toHaveCount(2);
    const loadedWidths = await frames.evaluateAll((imgs) =>
      imgs.map((el) => (el instanceof HTMLImageElement ? el.naturalWidth : 0)),
    );
    expect(loadedWidths.every((w) => w > 0)).toBe(true);
  });
});
