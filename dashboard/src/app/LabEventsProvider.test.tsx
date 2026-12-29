import { act, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as eventsApi from "../shared/api/events";
import type { EventHandlers } from "../shared/api/events";
import { LabEventsProvider, useLabEvents } from "./LabEventsProvider";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function Subscriber({
  name,
  labId,
  readOnly = false,
  onEvent,
  onResync,
}: {
  name: string;
  labId: string | null;
  readOnly?: boolean;
  onEvent?: EventHandlers["onEvent"];
  onResync?: EventHandlers["onResync"];
}) {
  const live = useLabEvents(labId, { onEvent, onResync }, { readOnly });
  return <div data-testid={name}>{live ? "live" : "idle"}</div>;
}

describe("LabEventsProvider", () => {
  it("opens exactly 1 WebSocket across 3 subscribers and fans out events, resync, and live state", () => {
    vi.useFakeTimers();
    let captured: EventHandlers = {};
    const stopSpy = vi.fn();
    const openSpy = vi.spyOn(eventsApi, "openEvents").mockImplementation((_labId, h) => {
      captured = h;
      return stopSpy;
    });

    const aEvent = vi.fn();
    const bEvent = vi.fn();
    const cResync = vi.fn();

    const { unmount } = render(
      <LabEventsProvider>
        <Subscriber name="sub-a" labId="lab-1" onEvent={aEvent} />
        <Subscriber name="sub-b" labId="lab-1" onEvent={bEvent} />
        <Subscriber name="sub-c" labId="lab-1" onResync={cResync} />
      </LabEventsProvider>,
    );

    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(openSpy).toHaveBeenCalledWith("lab-1", expect.any(Object));

    act(() => {
      captured.onLive?.(true);
      captured.onEvent?.({ id: 1, lab_id: "lab-1", kind: "alerts.changed", at: 10, data: {} });
      captured.onResync?.();
    });

    expect(screen.getByTestId("sub-a").textContent).toBe("live");
    expect(screen.getByTestId("sub-b").textContent).toBe("live");
    expect(screen.getByTestId("sub-c").textContent).toBe("live");
    expect(aEvent).toHaveBeenCalledOnce();
    expect(bEvent).toHaveBeenCalledOnce();
    expect(cResync).toHaveBeenCalledOnce();
    expect(stopSpy).not.toHaveBeenCalled();

    unmount();
    vi.runAllTimers();
    expect(stopSpy).toHaveBeenCalledTimes(1);
  });

  it("reuses the single WebSocket under React StrictMode double-mount without aborting it", () => {
    vi.useFakeTimers();
    const stopSpy = vi.fn();
    const openSpy = vi.spyOn(eventsApi, "openEvents").mockReturnValue(stopSpy);

    const { unmount } = render(
      <StrictMode>
        <LabEventsProvider>
          <Subscriber name="sub-a" labId="lab-1" />
        </LabEventsProvider>
      </StrictMode>,
    );

    vi.advanceTimersByTime(100);
    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(stopSpy).not.toHaveBeenCalled();

    unmount();
    vi.runAllTimers();
    expect(stopSpy).toHaveBeenCalledTimes(1);
  });

  it("skips WebSocket subscription when readOnly is true (Q4 historical lab/session)", () => {
    const openSpy = vi.spyOn(eventsApi, "openEvents").mockReturnValue(vi.fn());

    render(
      <LabEventsProvider>
        <Subscriber name="sub-ro" labId="lab-old" readOnly />
      </LabEventsProvider>,
    );

    expect(openSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("sub-ro").textContent).toBe("idle");
  });
});
