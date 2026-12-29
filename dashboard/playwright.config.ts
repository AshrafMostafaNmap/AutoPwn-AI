// Playwright E2E suite. Runs against either a live AutoPwn server (`E2E_BASE_URL`, including
// self-signed HTTPS on :8443) or a local Vite dev server (default http://localhost:5173).
// Not part of `npm run gate`; run with `npm run e2e` after `npx playwright install chromium`
// (or set E2E_BROWSER_CHANNEL=msedge|chrome to use a locally installed browser).
//
// Credentials come from the environment so no secret lives in the repo:
//   E2E_BASE_URL (default http://localhost:5173)
//   E2E_ADMIN_USER / E2E_ADMIN_PASS
//   E2E_SUPERVISOR_USER / E2E_SUPERVISOR_PASS
//   E2E_STUDENT_USER / E2E_STUDENT_PASS / E2E_STUDENT_TEMP_PASS
//   E2E_VIEWER_USER / E2E_VIEWER_PASS

import { defineConfig, devices } from "@playwright/test";

const externalBaseURL = process.env.E2E_BASE_URL;
const baseURL = externalBaseURL ?? "http://localhost:5173";
const channel = process.env.E2E_BROWSER_CHANNEL || undefined;

export default defineConfig({
  testDir: "./e2e",
  fullyParallel: false,
  workers: 1,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [["github"], ["list"]] : "list",
  use: {
    baseURL,
    ignoreHTTPSErrors: true,
    trace: "on-first-retry",
  },
  projects: [
    {
      name: "chromium",
      use: {
        ...devices["Desktop Chrome"],
        ...(channel ? { channel } : {}),
      },
    },
  ],
  // Only spawn the Vite dev server when no external E2E_BASE_URL is provided.
  ...(externalBaseURL
    ? {}
    : {
        webServer: {
          command: "npm run dev",
          url: baseURL,
          reuseExistingServer: !process.env.CI,
          timeout: 120_000,
        },
      }),
});
