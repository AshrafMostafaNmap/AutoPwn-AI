import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { client } from "../../shared/api/client";
import { ArtifactImage } from "./ArtifactImage";
import { apply, createStore } from "./session-store";
import { StepList } from "./view";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ArtifactImage authenticated blob rendering and lightbox", () => {
  it("loads via Bearer blob fetch, opens lightbox on click, closes on Escape, and revokes object URL on unmount", async () => {
    const fakeBlob = new Blob([new Uint8Array([0x89, 0x50, 0x4e, 0x47])], { type: "image/png" });
    const getSpy = vi.spyOn(client, "GET").mockResolvedValue({ data: fakeBlob } as never);
    const createUrl = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:shot-1");
    const revokeUrl = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    const { unmount } = render(
      <ArtifactImage sessionId="sess-1" sha={"a".repeat(64)} label="browser_screenshot" url="http://172.30.66.10/login" />,
    );

    const img = await screen.findByRole("img", { name: "browser_screenshot" });
    expect(img.getAttribute("src")).toBe("blob:shot-1");
    expect(getSpy).toHaveBeenCalledWith("/api/agent/sessions/{session_id}/artifacts/{sha}", {
      params: { path: { session_id: "sess-1", sha: "a".repeat(64) } },
      parseAs: "blob",
    });
    expect(createUrl).toHaveBeenCalledWith(fakeBlob);

    // Click opens lightbox dialog
    fireEvent.click(screen.getByRole("button", { name: /Open browser_screenshot screenshot/ }));
    expect(screen.getByRole("dialog", { name: "browser_screenshot" })).toBeTruthy();

    // Escape closes lightbox
    fireEvent.keyDown(window, { key: "Escape" });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // Unmount revokes Object URL
    unmount();
    expect(revokeUrl).toHaveBeenCalledWith("blob:shot-1");
  });

  it("renders inline screenshot beneath a StepList row when tool_run.updated includes screenshot_ref", async () => {
    const fakeBlob = new Blob([new Uint8Array([0xff, 0xd8, 0xff])], { type: "image/jpeg" });
    vi.spyOn(client, "GET").mockResolvedValue({ data: fakeBlob } as never);
    vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:shot-2");
    vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);

    const store = createStore("sess-2");
    store.set(apply(store.get(), {
      id: 1,
      kind: "tool_run.updated",
      at: 1,
      lab_id: "lab-1",
      data: {
        session: "sess-2",
        run: "r1",
        tool: "browser_navigate",
        status: "completed",
        summary: { screenshot_ref: "b".repeat(64), url: "http://172.30.66.10/" },
      },
    }));

    render(<StepList store={store} sessionId="sess-2" />);
    const img = await screen.findByRole("img", { name: "browser_navigate" });
    expect(img.getAttribute("src")).toBe("blob:shot-2");
  });
});
