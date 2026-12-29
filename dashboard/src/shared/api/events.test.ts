import { describe, expect, it, vi } from "vitest";

import { openEvents, type EventDeps, type TimerHandle } from "./events";
import type { LabEvent } from "./events-schema";

class FakeWS {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSING = 2;
  static CLOSED = 3;
  static instances: FakeWS[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: string }) => void) | null = null;
  onclose: ((e: { code: number }) => void) | null = null;
  readyState: number = WebSocket.OPEN;
  sent: string[] = [];
  constructor(public url: string) {
    FakeWS.instances.push(this);
  }
  send(d: string) {
    this.sent.push(d);
  }
  close() {}
  emit(frame: unknown) {
    this.onmessage?.({ data: JSON.stringify(frame) });
  }
}

function deps(over: Partial<EventDeps> = {}): { deps: EventDeps; timers: Array<() => void>; refresh: ReturnType<typeof vi.fn> } {
  const active = new Map<TimerHandle, () => void>();
  let nextId = 1;
  const timers: Array<() => void> = [];
  const refresh = vi.fn(async () => true);
  return {
    timers,
    refresh,
    deps: {
      token: () => "tok",
      refresh,
      WebSocketImpl: FakeWS as unknown as typeof WebSocket,
      url: (lab, since) => `ws://x/api/events?lab_id=${lab}&since=${since}`,
      setTimer: (fn, ms) => {
        const id = nextId++;
        active.set(id, fn);
        if (ms < 60_000) timers.push(fn);
        return id;
      },
      clearTimer: (id) => {
        active.delete(id);
      },
      ...over,
    },
  };
}

describe("events client", () => {
  it("sends the token, tracks ids, and resumes with since", () => {
    FakeWS.instances = [];
    const seen: LabEvent[] = [];
    const { deps: d, timers } = deps();
    openEvents("web", { onEvent: (e) => seen.push(e) }, d);

    const ws = FakeWS.instances[0]!;
    ws.onopen!();
    expect(ws.sent).toEqual(["tok"]); // the first message is the access token
    ws.emit({ kind: "ready" });
    ws.emit({ id: 7, lab_id: "web", kind: "task.updated", at: 1, data: {} });
    expect(seen.map((e) => e.id)).toEqual([7]);

    ws.onclose!({ code: 1006 }); // a network drop
    expect(timers).toHaveLength(1);
    timers[0]!(); // the back-off fires
    expect(FakeWS.instances[1]!.url).toContain("since=7"); // resumes after the last id
  });

  it("asks callers to resync on a gap", () => {
    FakeWS.instances = [];
    const onResync = vi.fn();
    const { deps: d } = deps();
    openEvents("web", { onResync }, d);
    FakeWS.instances[0]!.emit({ kind: "resync" });
    expect(onResync).toHaveBeenCalledOnce();
  });

  it("replies pong to server ping frames without triggering resync", () => {
    FakeWS.instances = [];
    const onResync = vi.fn();
    const onEvent = vi.fn();
    const { deps: d } = deps();
    openEvents("web", { onResync, onEvent }, d);
    const ws = FakeWS.instances[0]!;
    ws.onopen!();
    ws.emit({ kind: "ping" });
    expect(ws.sent).toEqual(["tok", "pong"]);
    expect(onResync).not.toHaveBeenCalled();
    expect(onEvent).not.toHaveBeenCalled();
  });

  it("refreshes then reconnects on a 4401 close", async () => {
    FakeWS.instances = [];
    const { deps: d, refresh } = deps();
    openEvents("web", {}, d);
    FakeWS.instances[0]!.onclose!({ code: 4401 });
    expect(refresh).toHaveBeenCalledOnce();
    await Promise.resolve();
    await Promise.resolve();
    expect(FakeWS.instances).toHaveLength(2); // reconnected after refresh
  });

  it("stops for good on a 4404 close", () => {
    FakeWS.instances = [];
    const { deps: d, refresh, timers } = deps();
    openEvents("web", {}, d);
    FakeWS.instances[0]!.onclose!({ code: 4404 });
    expect(refresh).not.toHaveBeenCalled();
    expect(timers).toHaveLength(0);
    expect(FakeWS.instances).toHaveLength(1);
  });

  it("stop() cancels reconnect", () => {
    FakeWS.instances = [];
    const clearTimer = vi.fn();
    const { deps: d } = deps({ clearTimer });
    const stop = openEvents("web", {}, d);
    FakeWS.instances[0]!.onclose!({ code: 1006 });
    stop();
    expect(clearTimer).toHaveBeenCalled();
  });

  it("ignores malformed JSON, caps 4401 retries, checks readyState before pong, and refreshes when token missing", async () => {
    FakeWS.instances = [];
    const { deps: d, timers, refresh } = deps();
    openEvents("web", {}, d);
    const ws = FakeWS.instances[0]!;
    // malformed JSON does not throw
    expect(() => ws.onmessage?.({ data: "{bad-json" } as MessageEvent)).not.toThrow();
    // does not send pong when closed
    ws.readyState = WebSocket.CLOSED;
    ws.emit({ kind: "ping" });
    expect(ws.sent).toEqual([]);
    // caps 4401 retries at 3
    for (let i = 0; i < 4; i++) {
      FakeWS.instances[FakeWS.instances.length - 1]!.onclose!({ code: 4401 });
      await Promise.resolve();
      await Promise.resolve();
      if (timers.length > 0) timers.pop()!();
    }
    expect(refresh.mock.calls.length).toBeLessThanOrEqual(3);

    // refreshes when token is initially missing
    FakeWS.instances = [];
    let tok: string | null = null;
    const refresh2 = vi.fn(async () => {
      tok = "fresh";
      return true;
    });
    const d2 = deps({ token: () => tok, refresh: refresh2 });
    openEvents("web", {}, d2.deps);
    expect(refresh2).toHaveBeenCalledOnce();
    await Promise.resolve();
    await Promise.resolve();
    expect(FakeWS.instances).toHaveLength(1);
  });

  it("uses deps.WebSocketImpl.OPEN, reconnects when refresh rejects, notifies onAuthFailed at cap, and avoids duplicate pending timers", async () => {
    class AltWS extends FakeWS {
      static OPEN = 42;
      static CLOSED = 99;
      static CLOSING = 98;
      static CONNECTING = 97;
    }

    // 1) deps.WebSocketImpl.OPEN governs pong readyState check
    FakeWS.instances = [];
    const alt = deps({ WebSocketImpl: AltWS as unknown as typeof WebSocket });
    openEvents("web", {}, alt.deps);
    const altWs = FakeWS.instances[0]!;
    altWs.readyState = 42;
    altWs.onopen!();
    altWs.emit({ kind: "ping" });
    expect(altWs.sent).toEqual(["tok", "pong"]);

    // 2) refresh rejection falls back to reconnect() instead of dying silently
    FakeWS.instances = [];
    const rejectRefresh = vi.fn(async () => {
      throw new Error("network down");
    });
    const dReject = deps({ refresh: rejectRefresh });
    openEvents("web", {}, dReject.deps);
    FakeWS.instances[0]!.onclose!({ code: 4401 });
    await Promise.resolve();
    await Promise.resolve();
    expect(dReject.timers).toHaveLength(1);
    dReject.timers.shift()!();
    expect(FakeWS.instances).toHaveLength(2);

    // 3) duplicate close while reconnect timer is pending does not stack timers
    FakeWS.instances[1]!.onclose!({ code: 1006 });
    FakeWS.instances[1]!.onclose!({ code: 1006 });
    expect(dReject.timers).toHaveLength(1);

    // 4) MAX_AUTH_RETRIES exhaustion invokes onAuthFailed and sets live=false
    FakeWS.instances = [];
    const onAuthFailed = vi.fn();
    const onLive = vi.fn();
    const dCap = deps();
    openEvents("web", { onAuthFailed, onLive }, dCap.deps);
    for (let i = 0; i < 4; i++) {
      FakeWS.instances[FakeWS.instances.length - 1]!.onclose!({ code: 4401 });
      await Promise.resolve();
      await Promise.resolve();
      while (dCap.timers.length > 0) dCap.timers.shift()!();
    }
    expect(onAuthFailed).toHaveBeenCalledOnce();
    expect(onLive).toHaveBeenLastCalledWith(false);
  });

  it("falls back to HTTPS SSE stream when WebSocket fails before opening", async () => {
    FakeWS.instances = [];
    const seen: LabEvent[] = [];
    const onLive = vi.fn();
    const onReady = vi.fn();
    const encoder = new TextEncoder();
    const stream = new ReadableStream<Uint8Array>({
      start(ctrl) {
        ctrl.enqueue(encoder.encode('data: {"kind":"ready"}\n\n'));
        ctrl.enqueue(encoder.encode('data: {"id":12,"lab_id":"web","kind":"task.updated","at":1,"data":{}}\n\n'));
        ctrl.enqueue(encoder.encode('data: {"kind":"ping"}\n\n'));
        ctrl.close();
      },
    });
    const fetchUrls: string[] = [];
    const fetchImpl = vi.fn(async (input: RequestInfo | URL) => {
      fetchUrls.push(String(input));
      return new Response(stream, { status: 200, headers: { "Content-Type": "text/event-stream" } });
    }) as unknown as typeof fetch;

    const { deps: d, timers } = deps({
      fetchImpl,
      streamUrl: (lab, since) => `/api/events/stream?lab_id=${lab}&since=${since}`,
    });
    const stop = openEvents("web", { onEvent: (e) => seen.push(e), onLive, onReady }, d);

    // Pre-open WS drop immediately switches to SSE without waiting for backoff timer.
    FakeWS.instances[0]!.onclose!({ code: 1006 });
    await vi.waitFor(() => {
      expect(onReady).toHaveBeenCalledOnce();
      expect(seen.map((e) => e.id)).toEqual([12]);
    });
    expect(onLive).toHaveBeenCalledWith(true);
    expect(fetchUrls[0]).toBe("/api/events/stream?lab_id=web&since=0");
    // Stream closed cleanly -> schedules reconnect that reuses SSE with since=12.
    await vi.waitFor(() => {
      expect(timers.length).toBeGreaterThanOrEqual(1);
    });
    const nextFetch = vi.fn(async (input: RequestInfo | URL) => {
      fetchUrls.push(String(input));
      return new Response(null, { status: 404 });
    });
    (fetchImpl as unknown as { mockImplementationOnce: (fn: unknown) => void }).mockImplementationOnce(nextFetch);
    timers.shift()!();
    await vi.waitFor(() => {
      expect(fetchUrls[1]).toBe("/api/events/stream?lab_id=web&since=12");
    });
    stop();
  });

  it("handles WebSocket constructor throw, SSE 401 refresh, and stop() abort", async () => {
    const refresh = vi.fn(async () => true);
    let aborted = false;
    const fetchImpl = vi.fn()
      .mockImplementationOnce(async () => new Response(null, { status: 401 }))
      .mockImplementationOnce(async (_url: string, init?: RequestInit) => {
        const sig = init?.signal;
        if (sig) {
          sig.addEventListener("abort", () => {
            aborted = true;
          });
        }
        const pending = new ReadableStream<Uint8Array>({
          start() {
            // keep stream open until aborted
          },
        });
        return new Response(pending, { status: 200 });
      }) as unknown as typeof fetch;

    class ThrowingWS {
      static CONNECTING = 0;
      static OPEN = 1;
      static CLOSING = 2;
      static CLOSED = 3;
      constructor() {
        throw new Error("ws blocked");
      }
    }

    const { deps: d } = deps({
      WebSocketImpl: ThrowingWS as unknown as typeof WebSocket,
      fetchImpl,
      refresh,
      streamUrl: (lab, since) => `/api/events/stream?lab_id=${lab}&since=${since}`,
    });
    const stop = openEvents("web", {}, d);
    await vi.waitFor(() => {
      expect(refresh).toHaveBeenCalledOnce();
      expect((fetchImpl as unknown as ReturnType<typeof vi.fn>).mock.calls.length).toBe(2);
    });
    stop();
    expect(aborted).toBe(true);
  });
});
