// Ref-counted WebSocket event multiplexer: exactly 1 openEvents(labId) connection per active lab,
// fanned out to Layout, Chat, Approvals, Scans, and Alerts. StrictMode-safe micro-debounced teardown
// reuses the socket across synchronous double-mounts without noisy CONNECTING abort warnings.

import { createContext, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";

import { openEvents, type EventHandlers } from "../shared/api/events";

interface Listener {
  onEvent?: EventHandlers["onEvent"];
  onReady?: EventHandlers["onReady"];
  onResync?: EventHandlers["onResync"];
  onLive?: EventHandlers["onLive"];
  onAuthFailed?: EventHandlers["onAuthFailed"];
}

interface Hub {
  listeners: Set<Listener>;
  live: boolean;
  stop: (() => void) | null;
  teardownTimer: ReturnType<typeof setTimeout> | null;
}

interface LabEventsRegistry {
  subscribe: (labId: string, listener: Listener) => () => void;
}

function createRegistry(): LabEventsRegistry & { dispose: () => void } {
  const hubs = new Map<string, Hub>();

  const teardownHub = (labId: string, hub: Hub): void => {
    if (hub.teardownTimer !== null) {
      globalThis.clearTimeout(hub.teardownTimer);
      hub.teardownTimer = null;
    }
    hub.stop?.();
    hub.stop = null;
    hub.live = false;
    if (hubs.get(labId) === hub) hubs.delete(labId);
  };

  const ensureHub = (labId: string): Hub => {
    const existing = hubs.get(labId);
    if (existing) {
      if (existing.teardownTimer !== null) {
        globalThis.clearTimeout(existing.teardownTimer);
        existing.teardownTimer = null;
      }
      return existing;
    }
    const hub: Hub = { listeners: new Set(), live: false, stop: null, teardownTimer: null };
    hubs.set(labId, hub);
    hub.stop = openEvents(labId, {
      onEvent: (e) => {
        for (const l of hub.listeners) l.onEvent?.(e);
      },
      onReady: () => {
        for (const l of hub.listeners) l.onReady?.();
      },
      onResync: () => {
        for (const l of hub.listeners) l.onResync?.();
      },
      onLive: (live) => {
        hub.live = live;
        for (const l of hub.listeners) l.onLive?.(live);
      },
      onAuthFailed: () => {
        for (const l of hub.listeners) l.onAuthFailed?.();
      },
    });
    return hub;
  };

  return {
    subscribe(labId, listener) {
      const hub = ensureHub(labId);
      hub.listeners.add(listener);
      if (hub.live) listener.onLive?.(true);
      return () => {
        hub.listeners.delete(listener);
        if (hub.listeners.size > 0 || hub.teardownTimer !== null) return;
        hub.teardownTimer = globalThis.setTimeout(() => {
          hub.teardownTimer = null;
          if (hub.listeners.size === 0) teardownHub(labId, hub);
        }, 0);
      };
    },
    dispose() {
      for (const [labId, hub] of [...hubs.entries()]) {
        teardownHub(labId, hub);
      }
    },
  };
}

const Ctx = createContext<LabEventsRegistry | null>(null);

export function LabEventsProvider({ children }: { children: ReactNode }) {
  const registry = useMemo(() => createRegistry(), []);
  const disposeTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (disposeTimer.current !== null) {
      globalThis.clearTimeout(disposeTimer.current);
      disposeTimer.current = null;
    }
    return () => {
      disposeTimer.current = globalThis.setTimeout(() => {
        disposeTimer.current = null;
        registry.dispose();
      }, 0);
    };
  }, [registry]);
  return <Ctx value={registry}>{children}</Ctx>;
}

export interface UseLabEventsOptions {
  readOnly?: boolean;
}

export function useLabEvents(
  labId: string | null | undefined,
  handlers: EventHandlers,
  options?: UseLabEventsOptions,
): boolean {
  const registry = useContext(Ctx);
  const readOnly = options?.readOnly === true;
  const ref = useRef(handlers);
  useEffect(() => {
    ref.current = handlers;
  });
  const [live, setLive] = useState(false);

  useEffect(() => {
    if (!labId || readOnly) {
      return;
    }
    const listener: Listener = {
      onEvent: (e) => ref.current.onEvent?.(e),
      onReady: () => ref.current.onReady?.(),
      onResync: () => ref.current.onResync?.(),
      onLive: setLive,
      onAuthFailed: () => ref.current.onAuthFailed?.(),
    };
    const stop = registry ? registry.subscribe(labId, listener) : openEvents(labId, listener);
    return () => {
      stop();
      setLive(false);
    };
  }, [labId, readOnly, registry]);

  return labId && !readOnly ? live : false;
}
