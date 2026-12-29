import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import { createStore } from "./session-store";
import { Inspector } from "./view";

describe("Inspector HTTP tab (T11.4)", () => {
  it("lists recorded flows and expands redacted detail safely as plain text", async () => {
    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (path: string) => {
      if (path === "/api/agent/sessions/{session_id}/tool-runs") {
        return { data: { items: [], next: null } };
      }
      if (path === "/api/agent/sessions/{session_id}/flows") {
        return {
          data: {
            items: [
              { id: 11, method: "GET", url: "http://web.lab/admin", host: "web.lab", status: 200, verdict: "allowed", ts: 1, duration_ms: 14 },
              { id: 12, method: "GET", url: "http://127.0.0.1/secret", host: "127.0.0.1", status: 403, verdict: "denied", ts: 2, duration_ms: 3 },
            ],
            next: null,
          },
        };
      }
      if (path === "/api/agent/flows/{flow_id}") {
        return {
          data: {
            id: 11, method: "GET", url: "http://web.lab/admin", host: "web.lab", ip: "10.0.0.5",
            status: 200, verdict: "allowed", ts: 1, duration_ms: 14, content_type: "text/html", reason: "",
            req_headers: { host: "web.lab" }, resp_headers: { "set-cookie": "sid=«secret:cookie.1»" },
            meta: { initiator: { type: "script", url: "http://web.lab/app.js", lineNumber: 42 } },
            req_body_preview: "", resp_body_preview: "<script>alert(1)</script>ok",
          },
        };
      }
      return { data: undefined };
    }) as never);

    try {
      const store = createStore("s1");
      const { container } = render(<Inspector store={store} sessionId="s1" onClose={() => {}} />);

      const httpTab = screen.getByRole("tab", { name: "HTTP" });
      fireEvent.click(httpTab);

      await waitFor(() => {
        expect(screen.getByText("http://web.lab/admin")).toBeTruthy();
        expect(screen.getByText("http://127.0.0.1/secret")).toBeTruthy();
        expect(screen.getByText("denied")).toBeTruthy();
      });

      fireEvent.click(screen.getByText("http://web.lab/admin"));
      await waitFor(() => {
        expect(screen.getByText("<script>alert(1)</script>ok")).toBeTruthy();
        expect(screen.getByText("script · http://web.lab/app.js:42")).toBeTruthy();
      });
      expect(container.querySelector("script")).toBeNull();
      expect(container.querySelector(".raw.mono")).toBeTruthy();
    } finally {
      getSpy.mockRestore();
    }
  });

  it("filters flows, diffs two selected flows, copies safe curl, and prefills Replay/Mutate", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    const onPrefill = vi.fn();

    const detailById: Record<number, Record<string, unknown>> = {
      11: {
        id: 11, method: "GET", url: "http://web.lab/api/items/1", host: "web.lab", ip: "172.30.66.20",
        status: 200, verdict: "allowed", ts: 1, duration_ms: 10, content_type: "application/json", reason: "",
        req_headers: { host: "web.lab", authorization: "Bearer «secret:auth.1»" },
        resp_headers: { "x-mode": "a", server: "nginx" },
        meta: {}, req_body_preview: "", resp_body_preview: '{"id":1,"role":"user"}',
      },
      12: {
        id: 12, method: "POST", url: "http://web.lab/api/items/2", host: "web.lab", ip: "172.30.66.20",
        status: 403, verdict: "denied", ts: 2, duration_ms: 25, content_type: "application/json", reason: "blocked",
        req_headers: { host: "web.lab", "content-type": "application/json" },
        resp_headers: { "x-mode": "b", server: "nginx", "x-extra": "1" },
        meta: {}, req_body_preview: '{"note":"hi"}', resp_body_preview: '{"id":2,"admin":false}',
      },
    };

    const getSpy = vi.spyOn(client, "GET").mockImplementation((async (path: string, opts?: { params?: { path?: { flow_id?: number } } }) => {
      if (path === "/api/agent/sessions/{session_id}/tool-runs") {
        return { data: { items: [], next: null } };
      }
      if (path === "/api/agent/sessions/{session_id}/flows") {
        return {
          data: {
            items: [
              { id: 11, method: "GET", url: "http://web.lab/api/items/1", host: "web.lab", status: 200, verdict: "allowed", ts: 1, duration_ms: 10 },
              { id: 12, method: "POST", url: "http://web.lab/api/items/2", host: "web.lab", status: 403, verdict: "denied", ts: 2, duration_ms: 25 },
            ],
            next: null,
          },
        };
      }
      if (path === "/api/agent/flows/{flow_id}") {
        const fid = opts?.params?.path?.flow_id ?? 0;
        return { data: detailById[fid] };
      }
      return { data: undefined };
    }) as never);

    try {
      const store = createStore("s1");
      render(<Inspector store={store} sessionId="s1" onClose={() => {}} onPrefill={onPrefill} />);
      fireEvent.click(screen.getByRole("tab", { name: "HTTP" }));

      await waitFor(() => {
        expect(screen.getByText("http://web.lab/api/items/1")).toBeTruthy();
        expect(screen.getByText("http://web.lab/api/items/2")).toBeTruthy();
      });

      // Filter by method hides flow 11 (custom Dropdown, zero native <select>).
      fireEvent.click(screen.getByRole("button", { name: /Filter by method/i }));
      fireEvent.click(screen.getByRole("option", { name: "POST" }));
      expect(screen.queryByText("http://web.lab/api/items/1")).toBeNull();
      expect(screen.getByText("http://web.lab/api/items/2")).toBeTruthy();
      fireEvent.click(screen.getByRole("button", { name: /Filter by method/i }));
      fireEvent.click(screen.getByRole("option", { name: "All methods" }));

      // Expand flow 11, copy redacted curl, trigger Replay/Mutate prefill, and mark as A.
      fireEvent.click(screen.getByText("http://web.lab/api/items/1"));
      await waitFor(() => expect(screen.getByRole("button", { name: "Copy curl" })).toBeTruthy());
      fireEvent.click(screen.getByRole("button", { name: "Copy curl" }));
      await waitFor(() => expect(writeText).toHaveBeenCalledTimes(1));
      const curl = String(writeText.mock.calls[0]?.[0] ?? "");
      expect(curl).toContain("curl -i -X GET");
      expect(curl).toContain("-- 'http://web.lab/api/items/1'");
      expect(curl).toContain("«secret:auth.1»");
      expect(curl.toLowerCase()).not.toContain("-h 'host:");

      fireEvent.click(screen.getByRole("button", { name: "Replay" }));
      expect(onPrefill).toHaveBeenCalledWith(expect.stringMatching(/@http_replay $/));
      fireEvent.click(screen.getByRole("button", { name: "Mutate" }));
      expect(onPrefill).toHaveBeenCalledWith(expect.stringMatching(/@http_replay_mutate $/));

      fireEvent.click(screen.getByRole("button", { name: "Compare A" }));
      fireEvent.click(screen.getByText("http://web.lab/api/items/2"));
      await waitFor(() => expect(screen.getByRole("button", { name: "Compare B" })).toBeTruthy());
      fireEvent.click(screen.getByRole("button", { name: "Compare B" }));

      await waitFor(() => {
        expect(screen.getByText(/Diff #11 → #12/)).toBeTruthy();
        expect(screen.getByText(/200 → 403/)).toBeTruthy();
        expect(screen.getByText(/\+15 ms/)).toBeTruthy();
        expect(screen.getByText(/x-mode: a → b/)).toBeTruthy();
        expect(screen.getByText(/\+ x-extra: 1/)).toBeTruthy();
      });
    } finally {
      getSpy.mockRestore();
    }
  });
});
