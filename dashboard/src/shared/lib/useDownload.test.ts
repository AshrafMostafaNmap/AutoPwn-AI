import { afterEach, describe, expect, it, vi } from "vitest";

import { DOWNLOAD_REVOKE_DELAY_MS, downloadBlob } from "./useDownload";

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("downloadBlob", () => {
  it("clicks a download link and revokes the object URL after 1500ms", () => {
    vi.useFakeTimers();
    const createUrl = vi.spyOn(URL, "createObjectURL").mockReturnValue("blob:report-1");
    const revokeUrl = vi.spyOn(URL, "revokeObjectURL").mockImplementation(() => undefined);
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);

    const blob = new Blob(["# Report"], { type: "text/markdown" });
    downloadBlob(blob, "report.md");

    expect(DOWNLOAD_REVOKE_DELAY_MS).toBe(1500);
    expect(createUrl).toHaveBeenCalledWith(blob);
    expect(clickSpy).toHaveBeenCalledOnce();
    expect(revokeUrl).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1499);
    expect(revokeUrl).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(revokeUrl).toHaveBeenCalledWith("blob:report-1");
  });
});
