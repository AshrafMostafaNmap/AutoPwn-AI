// Inspector -> Browser lazy DevTools sub-tabs (Application, Sources, Console, Network),
// ShotsFilmstrip thumbnails, inert rendering of untrusted XSS payloads, and flow_id jump to HTTP.

import { expect, test } from "@playwright/test";

import { mockAuthedApp, TEST_PNG } from "./helpers";

test.describe("Inspector Browser DevTools & XSS Inertness", () => {
  test("loads lazy Browser sub-tabs, renders untrusted payloads inert, and jumps via flow_id to HTTP tab", async ({ page }) => {
    let dialogTriggered = false;
    page.on("dialog", (d) => {
      dialogTriggered = true;
      void d.dismiss();
    });

    const shaA = "c".repeat(64);

    await mockAuthedApp(page, {
      me: { id: "u-admin", username: "admin", display_name: "Admin User", role: "admin", must_change: false },
      labs: [{ id: "lab-1", name: "Cyber Range", role: "admin", authorized: true, locked: false }],
    });

    await page.route("**/api/agent/sessions/dev-1", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: "dev-1",
          lab_id: "lab-1",
          owner_id: "u-admin",
          title: "DevTools Audit",
          status: "idle",
          mode: "execute",
          model_id: "vision/pro",
          plan_rev: 0,
          approved_rev: null,
          read_only: false,
          read_only_reason: "",
          autonomy_mode: "supervised",
          memory: {},
          messages: [
            {
              id: 1,
              role: "assistant",
              content: "Observed `<script>window.__xss=1</script>` and <img src=x onerror=window.__xss=2> in response.",
              created_at: 10,
              attachments: [],
            },
          ],
          plan: null,
        }),
      }),
    );

    await page.route("**/api/agent/sessions/dev-1/tool-runs*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          items: [
            {
              id: "r-flow",
              session_id: "dev-1",
              tool: "browser_navigate",
              klass: "touch",
              status: "completed",
              result_ref: "",
              screenshot_ref: shaA,
              artifact_refs: [shaA],
              flow_id: 42,
              duration_ms: 300,
              error: "",
              created_at: 100,
              finished_at: 101,
              task_ref: "",
            },
          ],
          next: null,
        }),
      }),
    );

    await page.route("**/api/agent/sessions/dev-1/flows*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          items: [
            {
              id: 42,
              method: "GET",
              url: "http://172.30.66.10/login",
              host: "172.30.66.10",
              status: 200,
              verdict: "allowed",
              ts: 1,
              duration_ms: 14,
            },
          ],
          next: null,
        }),
      }),
    );

    await page.route("**/api/agent/flows/42", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          id: 42,
          method: "GET",
          url: "http://172.30.66.10/login",
          host: "172.30.66.10",
          ip: "172.30.66.10",
          status: 200,
          verdict: "allowed",
          ts: 1,
          duration_ms: 14,
          content_type: "text/html",
          reason: "",
          req_headers: { "x-probe": "<svg onload=window.__xss=3>" },
          resp_headers: { server: "<script>window.__xss=4</script>" },
          meta: {},
          req_body_preview: "",
          resp_body_preview: "<img src=x onerror=alert('xss')>body-ok",
        }),
      }),
    );

    await page.route("**/api/agent/sessions/dev-1/artifacts/*", (route) =>
      route.fulfill({ status: 200, contentType: "image/png", body: TEST_PNG }),
    );

    await page.route("**/api/skills", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
    );

    await page.route("**/api/agent/tools", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
    );

    await page.route("**/api/llm/available*", (route) =>
      route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify([]) }),
    );

    await page.route("**/api/labs/lab-1", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ id: "lab-1", name: "Cyber Range", hosts: {}, scope: { in_scope: [] } }),
      }),
    );

    await page.goto("/chat/dev-1");
    await expect(page.getByText(/Observed/)).toBeVisible();

    const inspector = page.getByRole("complementary", { name: "Inspector" });
    if (!(await inspector.isVisible())) {
      await page.getByRole("button", { name: "Toggle inspector panel" }).click();
    }
    await expect(inspector).toBeVisible();

    // Open lazy Browser tab and step through Application, Sources, Console, and Network sub-tabs.
    await inspector.getByRole("tab", { name: "Browser" }).click();
    await expect(inspector.getByRole("tab", { name: /^Application/i })).toBeVisible();
    await expect(inspector.locator(".devtools-frame img").first()).toBeVisible();

    await inspector.getByRole("tab", { name: /^Sources/i }).click();
    await expect(inspector.getByRole("tab", { name: /^Sources/i })).toHaveAttribute("aria-selected", "true");

    await inspector.getByRole("tab", { name: /^Console/i }).click();
    await expect(inspector.getByRole("tab", { name: /^Console/i })).toHaveAttribute("aria-selected", "true");

    await inspector.getByRole("tab", { name: /^Network/i }).click();
    await inspector.getByRole("button", { name: /Flow #42/i }).click();

    // Flow jump switches to HTTP tab and renders untrusted XSS payloads strictly as inert text.
    await expect(inspector.getByRole("tab", { name: "HTTP" })).toHaveAttribute("aria-selected", "true");
    await expect(inspector.getByText(/<svg onload=window\.__xss=3>/)).toBeVisible();
    await expect(inspector.getByText(/<img src=x onerror=alert\('xss'\)>body-ok/)).toBeVisible();

    const xssValue = await page.evaluate(() => Object.getOwnPropertyDescriptor(window, "__xss")?.value);
    expect(xssValue).toBeUndefined();
    expect(dialogTriggered).toBe(false);
    expect(await page.locator("img[onerror], svg[onload]").count()).toBe(0);
  });
});
