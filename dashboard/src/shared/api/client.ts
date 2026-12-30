// The one place the dashboard talks to the API (the user's rule: a deep, isolated module).
//
// The access token lives in memory only — never localStorage, never a cookie read from JS. The
// refresh token is an HttpOnly cookie on /api/auth that the browser sends for us; a 401 triggers a
// single-flight refresh (one request even under concurrency) and one retry. On boot we try refresh
// once, so a reload keeps the session. Every request is same-origin with credentials.

import createClient from "openapi-fetch";

import { problemText } from "./problem";
import type { paths, components } from "./schema";

export type Session = components["schemas"]["Session"];
export type Me = components["schemas"]["Me"];
export type Role = Me["role"];

export interface Api {
  client: ReturnType<typeof createClient<paths>>;
  token: () => string | null;
  boot: () => Promise<Me | null>;
  login: (username: string, password: string) => Promise<Me>;
  logout: () => Promise<void>;
  refresh: () => Promise<boolean>;
  onSignedOut: (fn: () => void) => () => void;
}

const SESSION_HINT_KEY = "autopwn.signed_in";

function readSessionHint(): boolean {
  try {
    return typeof localStorage !== "undefined" && localStorage.getItem(SESSION_HINT_KEY) === "1";
  } catch {
    return false;
  }
}

function writeSessionHint(present: boolean): void {
  try {
    if (typeof localStorage === "undefined") return;
    if (present) localStorage.setItem(SESSION_HINT_KEY, "1");
    else localStorage.removeItem(SESSION_HINT_KEY);
  } catch {
    // Ignore storage restriction errors in private browsing modes.
  }
}

function isAuthPath(input: RequestInfo | URL): boolean {
  const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  return url.includes("/api/auth/");
}

export function createApi(fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis)): Api {
  let access: string | null = null;
  let refreshing: Promise<boolean> | null = null;
  const signedOut = new Set<() => void>();

  function announceSignedOut(): void {
    access = null;
    writeSessionHint(false);
    for (const fn of signedOut) fn();
  }

  async function doRefresh(): Promise<boolean> {
    const r = await fetchImpl("/api/auth/refresh", { method: "POST", credentials: "include" });
    if (!r.ok) {
      announceSignedOut();
      return false;
    }
    access = ((await r.json()) as Session).access_token;
    writeSessionHint(true);
    return true;
  }

  function refresh(): Promise<boolean> {
    refreshing ??= doRefresh().finally(() => {
      refreshing = null;
    });
    return refreshing;
  }

  // The fetch openapi-fetch uses: preserves Request headers (e.g. Content-Type: application/json),
  // adds the bearer token, and retries once after a single-flight refresh.
  const authedFetch: typeof fetch = async (input, init) => {
    const call = (): Promise<Response> => {
      const req = input instanceof Request ? input.clone() : input;
      const headers = new Headers(input instanceof Request ? input.headers : undefined);
      if (init?.headers) new Headers(init.headers).forEach((v, k) => headers.set(k, v));
      if (access) headers.set("Authorization", `Bearer ${access}`);
      return fetchImpl(req, { ...init, headers, credentials: "include" });
    };
    let r = await call();
    if (r.status === 401 && !isAuthPath(input)) {
      if (await refresh()) r = await call();
    }
    return r;
  };

  // Same-origin: the dev server proxies /api and the cookie is scoped there. openapi-fetch needs an
  // absolute base to parse URLs (jsdom and the browser both provide location.origin).
  const baseUrl = typeof location !== "undefined" ? location.origin : "http://localhost";
  const client = createClient<paths>({ baseUrl, fetch: authedFetch });

  async function login(username: string, password: string): Promise<Me> {
    const r = await fetchImpl("/api/auth/login", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (!r.ok) {
      const body: unknown = await r.json().catch(() => ({}));
      throw new Error(problemText(body, "sign-in failed"));
    }
    const s = (await r.json()) as Session;
    access = s.access_token;
    writeSessionHint(true);
    return s.user;
  }

  async function boot(): Promise<Me | null> {
    // Avoid guaranteed-401 console noise on fresh unauthenticated visits to /login.
    if (typeof location !== "undefined" && location.pathname === "/login" && !readSessionHint()) {
      return null;
    }
    if (!(await refresh())) return null;
    const { data } = await client.GET("/api/me");
    return data ?? null;
  }

  async function logout(): Promise<void> {
    await fetchImpl("/api/auth/logout", { method: "POST", credentials: "include" }).catch(() => {});
    announceSignedOut();
  }

  function onSignedOut(fn: () => void): () => void {
    signedOut.add(fn);
    return () => signedOut.delete(fn);
  }

  return { client, token: () => access, boot, login, logout, refresh, onSignedOut };
}

export const api = createApi();
export const client = api.client;
