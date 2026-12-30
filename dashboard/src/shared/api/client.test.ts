import { describe, expect, it, vi } from "vitest";

import { createApi } from "./client";

const ME = { id: "ana", username: "ana", display_name: "Ana", role: "student", must_change: false };

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

describe("api client", () => {
  it("refreshes once under concurrent 401s, then retries", async () => {
    let served = 0;
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes("/api/auth/refresh")) return json({ access_token: "A", expires_in: 900, user: ME });
      if (url.includes("/api/me")) {
        served += 1;
        return served <= 2 ? new Response(null, { status: 401 }) : json(ME); // first calls 401, retries 200
      }
      return new Response(null, { status: 404 });
    });
    const { client } = createApi(fetchMock as unknown as typeof fetch);

    const [a, b] = await Promise.all([client.GET("/api/me"), client.GET("/api/me")]);

    expect(a.data).toEqual(ME);
    expect(b.data).toEqual(ME);
    const refreshes = fetchMock.mock.calls.filter((c) => String(c[0]).includes("/api/auth/refresh"));
    expect(refreshes).toHaveLength(1); // single-flight
  });

  it("does not loop refresh on an auth endpoint, and signs out on a failed refresh", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/auth/refresh")) return new Response(null, { status: 401 });
      return new Response(null, { status: 401 });
    });
    const signedOut = vi.fn();
    const { client, onSignedOut, token } = createApi(fetchMock as unknown as typeof fetch);
    onSignedOut(signedOut);

    const { error } = await client.GET("/api/me");
    expect(error).toBeDefined();
    expect(signedOut).toHaveBeenCalledOnce();
    expect(token()).toBeNull();
  });

  it("keeps the access token after login", async () => {
    const fetchMock = vi.fn(async () => json({ access_token: "tok", expires_in: 900, user: ME }));
    const { login, token } = createApi(fetchMock as unknown as typeof fetch);
    const me = await login("ana", "pw");
    expect(me).toEqual(ME);
    expect(token()).toBe("tok");
  });

  it("preserves Request Content-Type header on JSON PUT/POST calls via openapi-fetch", async () => {
    let seenContentType: string | null = null;
    let seenAuth: string | null = null;
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes("/api/auth/login")) return json({ access_token: "tok123", expires_in: 900, user: ME });
      const hdrs = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
      seenContentType = hdrs.get("content-type");
      seenAuth = hdrs.get("authorization");
      return json({ slug: "demo", scope: "personal", title: "Demo", description: "", modes: [], services: [], editable: true, body: "", raw: "" });
    });
    const { login, client } = createApi(fetchMock as unknown as typeof fetch);
    await login("ana", "pw");
    await client.PUT("/api/skills/{scope}/{slug}", {
      params: { path: { scope: "personal", slug: "demo" } },
      body: { markdown: "# Demo" },
    });
    expect(seenContentType).toContain("application/json");
    expect(seenAuth).toBe("Bearer tok123");
  });

  it("formats problem JSON on login error and announces sign-out on logout", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes("/api/auth/login")) return json({ title: "Unauthorized", detail: "bad creds", error: "bad creds" }, 401);
      return new Response(null, { status: 204 });
    });
    const signedOut = vi.fn();
    const { login, logout, onSignedOut } = createApi(fetchMock as unknown as typeof fetch);
    onSignedOut(signedOut);

    await expect(login("ana", "wrong")).rejects.toThrow("bad creds");
    await logout();
    expect(signedOut).toHaveBeenCalledOnce();
  });

  it("skips unauthenticated /api/auth/refresh noise on fresh /login visits when no session hint is set", async () => {
    window.localStorage.removeItem("autopwn.signed_in");
    window.history.pushState({}, "", "/login");
    const fetchMock = vi.fn(async () => new Response(null, { status: 401 }));
    try {
      const { boot } = createApi(fetchMock as unknown as typeof fetch);
      expect(await boot()).toBeNull();
      expect(fetchMock).not.toHaveBeenCalled();

      // Once a session hint exists, /login still restores the active session via refresh.
      window.localStorage.setItem("autopwn.signed_in", "1");
      const okFetch = vi.fn(async (input: RequestInfo | URL) => {
        const url = String(input instanceof Request ? input.url : input);
        if (url.includes("/api/auth/refresh")) return json({ access_token: "A", expires_in: 900, user: ME });
        return json(ME);
      });
      const authed = createApi(okFetch as unknown as typeof fetch);
      expect(await authed.boot()).toEqual(ME);
      expect(okFetch).toHaveBeenCalled();
    } finally {
      window.localStorage.removeItem("autopwn.signed_in");
      window.history.pushState({}, "", "/");
    }
  });
});
