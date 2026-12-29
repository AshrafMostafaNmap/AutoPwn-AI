// Track 2 Purple Team E2E: Blue Team defensive outcomes + resilience delta,
// ATT&CK Navigator v4.5 + SARIF 2.1.0 + IOC exports + Live IOC feed tabs, and Audit hash-chain verification.

import { readFile } from "node:fs/promises";

import { expect, test } from "@playwright/test";

import { asUser, login, selectDropdown, staffCreds, VIEWER } from "./helpers";

test.describe("Purple Team Outcomes, Exports & Audit Chain", () => {
  test("staff correct assessments and compare distinct defensive cycles", async ({ page }) => {
    const staff = staffCreds();
    test.skip(!staff.pass, "set E2E_SUPERVISOR_PASS or E2E_ADMIN_PASS to run");

    const signedIn = page.waitForResponse((response) => response.url().endsWith("/api/auth/login") && response.ok());
    await login(page, staff.user, staff.pass);
    const session = (await (await signedIn).json()) as { access_token: string };
    await page.goto("/findings");
    await expect(page.getByRole("heading", { name: "Findings" })).toBeVisible();

    const rows = page.locator("table.findings tbody tr");
    const emptyFindings = page.getByText(/No findings match/);
    await expect(rows.first().or(emptyFindings)).toBeVisible();
    test.skip((await rows.count()) === 0, "no findings seeded in the current lab");
    const findingRequest = page.waitForResponse((response) => /\/api\/findings\/[^/]+$/.test(response.url()) && response.ok());
    await rows.first().locator("button.link").click();
    const finding = (await (await findingRequest).json()) as { id: string; defensive_outcomes: { cycle: number | null }[] };
    test.skip(finding.defensive_outcomes.some((entry) => entry.cycle !== null), "requires a fixture finding with no explicit cycles");

    const detail = page.getByRole("complementary", { name: "Finding details" });
    await expect(detail).toBeVisible();

    const legacy = await page.request.post(`/api/findings/${finding.id}/defensive`, {
      headers: { Authorization: `Bearer ${session.access_token}` },
      data: { outcome: "logged", detection_latency_s: 1 },
    });
    expect(legacy.status()).toBe(201);
    await page.reload();
    await rows.first().locator("button.link").click();
    await expect(detail.getByText("Historical record").first()).toBeVisible();

    const newCycle = async (outcome: string, latency: string) => {
      await detail.getByRole("button", { name: "Triage" }).click();
      await page.getByRole("menuitem", { name: "Record new cycle" }).click();
      await selectDropdown(page, "Outcome", outcome, detail);
      await detail.getByLabel("Latency (s)").fill(latency);
      await detail.getByRole("button", { name: "Save outcome" }).click();
      await expect(detail.getByRole("status")).toContainText("Defensive assessment recorded.");
    };

    await newCycle("detected", "180");
    await expect(detail.getByText("Baseline established.")).toBeVisible();
    await detail.getByRole("button", { name: "Correct cycle 1" }).click();
    await detail.getByLabel("Latency (s)").fill("95");
    await detail.getByRole("button", { name: "Save correction" }).click();
    await expect(detail.getByText("Cycle 1 · Superseded")).toBeVisible();
    await expect(detail.getByText("Baseline established.")).toBeVisible();

    await newCycle("responded", "110");
    await expect(detail.getByText("Since baseline · Mixed")).toBeVisible();
    await newCycle("responded", "15");
    await expect(detail.getByText("Since previous cycle · Improved")).toBeVisible();
    await newCycle("responded", "60");
    await expect(detail.getByText("Since baseline · Improved")).toBeVisible();
    await expect(detail.getByText("Since previous cycle · Regressed")).toBeVisible();
    await newCycle("responded", "");
    await expect(detail.getByText("Since previous cycle · Insufficient data")).toBeVisible();
  });

  test("staff download ATT&CK v4.5 layer and SARIF 2.1.0, view Live IOC feed, and verify audit chain", async ({ page }) => {
    const staff = staffCreds();
    test.skip(!staff.pass, "set E2E_SUPERVISOR_PASS or E2E_ADMIN_PASS to run");

    await login(page, staff.user, staff.pass);
    await page.goto("/reports");
    await expect(page.getByRole("heading", { name: "Reports", exact: true })).toBeVisible();

    await page.getByRole("tab", { name: "Exports" }).click();
    const attackCard = page.locator(".card").filter({ has: page.getByRole("heading", { name: "ATT&CK Navigator Layer" }) });
    const attackDownloadPromise = page.waitForEvent("download");
    await attackCard.getByRole("button", { name: "Download JSON" }).click();
    const attackDownload = await attackDownloadPromise;
    const attackPath = await attackDownload.path();
    expect(attackPath).toBeTruthy();
    const attackJson = JSON.parse(await readFile(attackPath!, "utf-8")) as {
      domain: string;
      versions: { layer: string };
      gradient?: { colors: string[] };
    };
    expect(attackJson.domain).toBe("enterprise-attack");
    expect(attackJson.versions.layer).toBe("4.5");
    expect(attackJson.gradient?.colors?.length).toBeGreaterThanOrEqual(2);

    const sarifCard = page.locator(".card").filter({ has: page.getByRole("heading", { name: "SARIF 2.1.0" }) });
    const sarifDownloadPromise = page.waitForEvent("download");
    await sarifCard.getByRole("button", { name: "Download SARIF" }).click();
    const sarifDownload = await sarifDownloadPromise;
    const sarifPath = await sarifDownload.path();
    expect(sarifPath).toBeTruthy();
    const sarifJson = JSON.parse(await readFile(sarifPath!, "utf-8")) as {
      version: string;
      runs: unknown[];
    };
    expect(sarifJson.version).toBe("2.1.0");
    expect(Array.isArray(sarifJson.runs)).toBe(true);

    // Open Live IOC & activity feed tab.
    await page.getByRole("tab", { name: "Live IOC Feed" }).click();
    await expect(page.getByRole("button", { name: "Refresh" })).toBeVisible();

    // Verify hash-chained audit log integrity.
    await page.goto("/audit");
    await expect(page.getByRole("heading", { name: "Audit" })).toBeVisible();
    await page.getByRole("button", { name: "Verify chain" }).click();
    await expect(page.getByRole("status")).toContainText(/Chain intact · \d+ entries\./);
  });

  test("viewer can verify audit chain and inspect outcomes but cannot mutate findings", async ({ browser }) => {
    test.skip(!VIEWER.pass, "set E2E_VIEWER_PASS to run");
    await asUser(browser, VIEWER, async (page) => {
      await page.goto("/findings");
      const rows = page.locator("table.findings tbody tr");
      const emptyFindings = page.getByText(/No findings match/);
      await expect(rows.first().or(emptyFindings)).toBeVisible();
      if ((await rows.count()) > 0) {
        await rows.first().locator("button.link").click();
        const detail = page.getByRole("complementary", { name: "Finding details" });
        await expect(detail).toBeVisible();
        await expect(detail.getByRole("button", { name: "Triage" })).toHaveCount(0);
        await expect(detail.getByRole("button", { name: "Retest" })).toHaveCount(0);
      }

      await page.goto("/audit");
      await page.getByRole("button", { name: "Verify chain" }).click();
      await expect(page.getByRole("status")).toContainText(/Chain intact · \d+ entries\./);
    });
  });
});
