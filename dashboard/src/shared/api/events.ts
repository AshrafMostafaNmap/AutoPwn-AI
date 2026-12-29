// Live lab events over WebSocket /api/events with automatic HTTPS SSE fallback (/api/events/stream)
// when WebSocket upgrades are blocked by a webview or proxy.
//
// The socket can't carry headers, so the first message is the access token as text. We resume with
// ?since=<lastId>, reconnect with back-off, refresh-and-retry on a 4401 close (or 401 stream), and
// stop on 4404 (or 403/404 stream). A "resync" frame asks callers to refetch. The core takes its
// dependencies so it can be driven by fakes in tests; React components use LabEventsProvider.

import { api } from "./client";
import { isControl, type LabEvent, type ServerFrame } from "./events-schema";

export const NOT_SIGNED_IN = 4401;
export const NOT_ALLOWED = 4404;
const MAX_BACKOFF = 15000;
const MAX_AUTH_RETRIES = 3;
const LIVENESS_TIMEOUT_MS = 60_000;

export interface EventHandlers {
  onEvent?: (e: LabEvent) => void;
  onReady?: () => void;
  onResync?: () => void;
  onLive?: (live: boolean) => void;
  onAuthFailed?: () => void;
}

export type TimerHandle = ReturnType<typeof setTimeout> | number;

export interface EventDeps {
  token: () => string | null;
  refresh: () => Promise<boolean>;
  WebSocketImpl: typeof WebSocket;
  url: (labId: string, since: number) => string;
  setTimer: (fn: () => void, ms: number) => TimerHandle;
  clearTimer: (id: TimerHandle) => void;
  fetchImpl?: typeof fetch;
  streamUrl?: (labId: string, since: number) => string;
}

function defaultUrl(labId: string, since: number): string {
  const secure = typeof location !== "undefined" && location.protocol === "https:";
  const host = typeof location !== "undefined" ? location.host : "localhost";
  const q = new URLSearchParams({ lab_id: labId });
  if (since > 0) q.set("since", String(since));
  return `${secure ? "wss" : "ws"}://${host}/api/events?${q.toString()}`;
}

function defaultStreamUrl(labId: string, since: number): string {
  const q = new URLSearchParams({ lab_id: labId });
  if (since > 0) q.set("since", String(since));
  return `/api/events/stream?${q.toString()}`;
}

export function defaultDeps(): EventDeps {
  return {
    token: api.token,
    refresh: api.refresh,
    WebSocketImpl: WebSocket,
    url: defaultUrl,
    setTimer: (fn, ms) => globalThis.setTimeout(fn, ms),
    clearTimer: (id) => globalThis.clearTimeout(id),
    fetchImpl: globalThis.fetch.bind(globalThis),
    streamUrl: defaultStreamUrl,
  };
}

function isPing(frame: ServerFrame): boolean {
  return frame.kind === "ping";
}

function closeQuietly(socket: WebSocket): void {
  try {
    socket.close();
  } catch {
    // ignore close failure
  }
}

// Open a resuming connection. Returns a stop() that closes it and cancels any pending reconnect.
export function openEvents(labId: string, handlers: EventHandlers, deps: EventDeps = defaultDeps()): () => void {
  let since = 0;
  let tries = 0;
  let authTries = 0;
  let stopped = false;
  let refreshing = false;
  let wsOpenedOnce = false;
  let useStream = false;
  let ws: WebSocket | null = null;
  let streamAbort: AbortController | null = null;
  let timer: TimerHandle | undefined;
  let watchdog: TimerHandle | undefined;

  const setLive = (v: boolean): void => handlers.onLive?.(v);

  const clearPendingTimer = (): void => {
    if (timer !== undefined) {
      deps.clearTimer(timer);
      timer = undefined;
    }
  };

  const clearWatchdog = (): void => {
    if (watchdog !== undefined) {
      deps.clearTimer(watchdog);
      watchdog = undefined;
    }
  };

  const abortStream = (): void => {
    if (streamAbort) {
      const ac = streamAbort;
      streamAbort = null;
      ac.abort();
    }
  };

  const scheduleOpen = (ms: number): void => {
    if (stopped || timer !== undefined) return;
    timer = deps.setTimer(() => {
      timer = undefined;
      open();
    }, ms);
  };

  const reconnect = (): void => {
    if (stopped || timer !== undefined) return;
    tries += 1;
    scheduleOpen(Math.min(MAX_BACKOFF, 1000 * 2 ** Math.min(tries, 4)));
  };

  const armWatchdog = (): void => {
    clearWatchdog();
    if (stopped) return;
    watchdog = deps.setTimer(() => {
      if (stopped || (!ws && !streamAbort)) return;
      if (ws) {
        const stale = ws;
        ws = null;
        stale.onclose = null;
        closeQuietly(stale);
      }
      abortStream();
      setLive(false);
      reconnect();
    }, LIVENESS_TIMEOUT_MS);
  };

  const handleFrame = (raw: string, onPing?: () => void): void => {
    let frame: ServerFrame;
    try {
      frame = JSON.parse(raw) as ServerFrame;
    } catch {
      return;
    }
    armWatchdog();
    if (isControl(frame)) {
      if (isPing(frame)) {
        onPing?.();
        return;
      }
      if (frame.kind === "ready") {
        tries = 0;
        authTries = 0;
        setLive(true);
        handlers.onReady?.();
      } else {
        handlers.onResync?.();
      }
      return;
    }
    since = Math.max(since, frame.id);
    handlers.onEvent?.(frame);
  };

  const retryWithRefresh = (): void => {
    if (stopped || refreshing || timer !== undefined) return;
    if (authTries >= MAX_AUTH_RETRIES) {
      setLive(false);
      handlers.onAuthFailed?.();
      return;
    }
    refreshing = true;
    authTries += 1;
    const delay = authTries === 1 ? 0 : Math.min(MAX_BACKOFF, 500 * 2 ** (authTries - 2));
    void deps.refresh()
      .then((ok) => {
        refreshing = false;
        if (stopped) return;
        if (!ok) {
          setLive(false);
          handlers.onAuthFailed?.();
          return;
        }
        if (delay === 0) open();
        else scheduleOpen(delay);
      })
      .catch(() => {
        refreshing = false;
        if (!stopped) reconnect();
      });
  };

  const drainSse = async (ac: AbortController, body: ReadableStream<Uint8Array>): Promise<void> => {
    const reader = body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    try {
      while (!stopped && streamAbort === ac) {
        const { done, value } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        let nl = buffer.indexOf("\n");
        while (nl >= 0) {
          const line = buffer.slice(0, nl).trim();
          buffer = buffer.slice(nl + 1);
          if (line.startsWith("data:")) handleFrame(line.slice(5).trim());
          nl = buffer.indexOf("\n");
        }
      }
    } finally {
      void reader.cancel().catch(() => undefined);
    }
  };

  const openStream = (token: string): void => {
    if (!deps.fetchImpl || stopped) return;
    abortStream();
    const ac = new AbortController();
    streamAbort = ac;
    const targetUrl = (deps.streamUrl ?? defaultStreamUrl)(labId, since);
    void deps.fetchImpl(targetUrl, {
      method: "GET",
      credentials: "include",
      headers: { Authorization: `Bearer ${token}`, Accept: "text/event-stream" },
      signal: ac.signal,
    }).then(async (res) => {
      if (stopped || streamAbort !== ac) return;
      if (res.status === 401) {
        streamAbort = null;
        clearWatchdog();
        setLive(false);
        retryWithRefresh();
        return;
      }
      if (res.status === 403 || res.status === 404) {
        streamAbort = null;
        clearWatchdog();
        setLive(false);
        return;
      }
      if (!res.ok || !res.body) {
        streamAbort = null;
        clearWatchdog();
        setLive(false);
        reconnect();
        return;
      }
      armWatchdog();
      await drainSse(ac, res.body);
      if (stopped || streamAbort !== ac) return;
      streamAbort = null;
      clearWatchdog();
      setLive(false);
      reconnect();
    }).catch(() => {
      if (stopped || streamAbort !== ac) return;
      streamAbort = null;
      clearWatchdog();
      setLive(false);
      reconnect();
    });
  };

  const openWs = (token: string): void => {
    let socket: WebSocket;
    try {
      socket = new deps.WebSocketImpl(deps.url(labId, since));
    } catch {
      if (deps.fetchImpl) {
        useStream = true;
        openStream(token);
      } else {
        reconnect();
      }
      return;
    }
    let opened = false;
    ws = socket;
    socket.onopen = () => {
      if (stopped || ws !== socket) {
        closeQuietly(socket);
        return;
      }
      opened = true;
      wsOpenedOnce = true;
      socket.send(token);
      armWatchdog();
    };
    socket.onmessage = (m: MessageEvent) => {
      if (stopped || ws !== socket) return;
      handleFrame(m.data as string, () => {
        if (socket.readyState === deps.WebSocketImpl.OPEN) socket.send("pong");
      });
    };
    socket.onclose = (e: CloseEvent) => {
      if (ws === socket) ws = null;
      clearWatchdog();
      setLive(false);
      if (stopped || e.code === NOT_ALLOWED) return;
      if (e.code === NOT_SIGNED_IN) {
        retryWithRefresh();
        return;
      }
      if (!opened && !wsOpenedOnce && deps.fetchImpl) {
        useStream = true;
        openStream(token);
        return;
      }
      reconnect();
    };
  };

  function open(): void {
    clearPendingTimer();
    const token = deps.token();
    if (stopped) return;
    if (!token) {
      retryWithRefresh();
      return;
    }
    if (useStream && deps.fetchImpl) openStream(token);
    else openWs(token);
  }

  open();
  return () => {
    stopped = true;
    clearWatchdog();
    clearPendingTimer();
    abortStream();
    if (!ws) return;
    const active = ws;
    ws = null;
    active.onclose = null;
    active.onmessage = null;
    // Wait for CONNECTING sockets to finish opening before closing to avoid noisy browser warnings.
    if (active.readyState === deps.WebSocketImpl.CONNECTING) {
      active.onopen = () => closeQuietly(active);
    } else if (active.readyState !== deps.WebSocketImpl.CLOSED && active.readyState !== deps.WebSocketImpl.CLOSING) {
      closeQuietly(active);
    }
  };
}
