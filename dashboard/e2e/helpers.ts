import { expect, type Browser, type BrowserContext, type Locator, type Page } from "@playwright/test";

export interface Creds {
  user: string;
  pass: string;
}

export interface MockUser {
  id: string;
  username: string;
  display_name: string;
  role: "admin" | "supervisor" | "student" | "viewer";
  must_change: boolean;
}

export interface MockLab {
  id: string;
  name: string;
  role: "admin" | "supervisor" | "student" | "viewer";
  authorized: boolean;
  locked: boolean;
}

export interface MockPermissions {
  user_id: string;
  role: "admin" | "supervisor" | "student" | "viewer";
  effective_role: "admin" | "supervisor" | "student" | "viewer";
  active: boolean;
  lab_id: string | null;
  lab_locked: boolean;
  window_open: boolean;
  autonomy_mode: "supervised" | "cyber_range_auto";
  auto_approve_intrusive: boolean;
  effective: Record<string, string>;
  sources: Record<string, string>;
  overrides: Array<{
    user_id: string;
    action: string;
    effect: "allow" | "deny";
    reason: string;
    granted_by: string;
    granted_at: number;
    expires_at: number | null;
    active: boolean;
  }>;
}

export interface MockSessionSummary {
  id: string;
  lab_id: string;
  owner_id: string;
  title: string;
  status: string;
  mode: string;
  model_id: string;
  plan_rev: number;
  approved_rev: number | null;
  created_at: number;
  last_active_at: number;
  archived?: boolean;
  read_only?: boolean;
  read_only_reason?: string;
}

// Valid 1x1 PNG image bytes for mocked artifact/attachment tests.
export const TEST_PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);

export const ADMIN: Creds = {
  user: process.env.E2E_ADMIN_USER ?? "admin",
  pass: process.env.E2E_ADMIN_PASS ?? "",
};

export const SUPERVISOR: Creds = {
  user: process.env.E2E_SUPERVISOR_USER ?? "supervisor",
  pass: process.env.E2E_SUPERVISOR_PASS ?? "",
};

export const STUDENT: Creds = {
  user: process.env.E2E_STUDENT_USER ?? "student",
  pass: process.env.E2E_STUDENT_TEMP_PASS ?? "",
};

export const STUDENT_ACTIVE: Creds = {
  user: process.env.E2E_STUDENT_ACTIVE_USER ?? "student_active",
  pass: process.env.E2E_STUDENT_PASS ?? "",
};

export const VIEWER: Creds = {
  user: process.env.E2E_VIEWER_USER ?? "viewer",
  pass: process.env.E2E_VIEWER_PASS ?? "",
};

export function staffCreds(): Creds {
  return SUPERVISOR.pass ? SUPERVISOR : ADMIN;
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Sign in through the login screen; returns at the role's landing page.
export async function login(page: Page, user: string, pass: string): Promise<void> {
  await page.goto("/login");
  await page.locator('input[autocomplete="username"]').fill(user);
  await page.locator('input[type="password"]').fill(pass);
  await page.getByRole("button", { name: /sign in/i }).click();
  await expect(page).not.toHaveURL(/\/login$/);
}

// Run a callback inside an isolated browser context authenticated as the given user.
export async function asUser<T>(browser: Browser, creds: Creds, fn: (page: Page) => Promise<T>): Promise<T> {
  const ctx: BrowserContext = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await ctx.newPage();
  try {
    await login(page, creds.user, creds.pass);
    return await fn(page);
  } finally {
    await ctx.close();
  }
}

// Select an option from the portalled custom <Dropdown> component.
export async function selectDropdown(
  page: Page,
  label: string,
  optionName: string,
  scope?: Locator,
): Promise<void> {
  const root = scope ?? page;
  const trigger = root.getByRole("button", { name: new RegExp(`^${escapeRegex(label)}\\b`, "i") });
  await trigger.click();
  const listbox = page.getByRole("listbox");
  await expect(listbox).toBeVisible();
  await listbox.getByRole("option", { name: optionName, exact: true }).click();
}

// Confirm the active native <dialog> rendered by ConfirmDialog.
export async function confirmDialog(page: Page, confirmLabel: string): Promise<void> {
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: confirmLabel, exact: true }).click();
}

export interface MockAuthState {
  wsUrls: string[];
}

export async function mockAuthedApp(
  page: Page,
  options: {
    me: MockUser;
    labs?: MockLab[];
    permissions?: MockPermissions;
    sessions?: MockSessionSummary[];
    historicalSessions?: MockSessionSummary[];
  },
): Promise<MockAuthState> {
  const wsUrls: string[] = [];
  const labs = options.labs ?? [];
  const sessions = options.sessions ?? [];
  const historicalSessions = options.historicalSessions ?? [];
  const perms: MockPermissions = options.permissions ?? {
    user_id: options.me.id,
    role: options.me.role,
    effective_role: options.me.role,
    active: true,
    lab_id: labs[0]?.id ?? null,
    lab_locked: false,
    window_open: true,
    autonomy_mode: "supervised",
    auto_approve_intrusive: false,
    effective: options.me.role === "admin"
      ? {
          "agent.chat": "all",
          "lab.approve": "all",
          "users.manage": "all",
          "permissions.manage": "all",
          "tools.recon": "all",
          "tools.web_crawl": "all",
          "tools.http_craft": "all",
          "tools.browser_inspect": "all",
          "tools.browser_interact": "all",
          "tools.browser_eval": "all",
          "tools.intrusive": "all",
          "tools.findings_write": "all",
        }
      : {
          "agent.chat": options.me.role === "viewer" ? "none" : "slice",
          "results.read": "slice",
        },
    sources: {},
    overrides: [],
  };

  await page.routeWebSocket(/\/api\/events/, (ws) => {
    wsUrls.push(ws.url());
    ws.onMessage(() => {
      ws.send(JSON.stringify({ kind: "ready" }));
    });
  });

  await page.route("**/api/auth/refresh", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ access_token: "e2e-mock-token", user: options.me }),
    }),
  );

  await page.route("**/api/me", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(options.me),
    }),
  );

  await page.route("**/api/me/permissions**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(perms),
    }),
  );

  await page.route("**/api/labs", (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(labs),
    });
  });

  await page.route("**/api/requests**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify([]),
    }),
  );

  await page.route("**/api/labs/*/approvals**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ items: [], next: null }),
    }),
  );

  await page.route(/\/api\/agent\/sessions(\?.*)?$/, (route) => {
    if (route.request().method() !== "GET") return route.fallback();
    const url = new URL(route.request().url());
    const historical = url.searchParams.get("historical") === "true";
    return route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ items: historical ? historicalSessions : sessions, next: null }),
    });
  });

  return { wsUrls };
}
