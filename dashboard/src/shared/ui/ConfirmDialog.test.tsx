import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ConfirmDialog } from "./ConfirmDialog";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("ConfirmDialog", () => {
  it("uses native showModal(), cancels on Escape, confirms, and restores focus to opener", () => {
    const showModal = vi.fn(function (this: HTMLDialogElement) {
      this.setAttribute("open", "");
    });
    const close = vi.fn(function (this: HTMLDialogElement) {
      this.removeAttribute("open");
    });
    Object.defineProperty(HTMLDialogElement.prototype, "showModal", { value: showModal, configurable: true });
    Object.defineProperty(HTMLDialogElement.prototype, "close", { value: close, configurable: true });

    const onConfirm = vi.fn();
    const onCancel = vi.fn();

    const { rerender } = render(
      <>
        <button type="button">Delete lab</button>
        <ConfirmDialog
          open={false}
          title="Delete lab?"
          message="This removes all scans and findings."
          confirmLabel="Delete"
          danger
          onConfirm={onConfirm}
          onCancel={onCancel}
        />
      </>,
    );

    const opener = screen.getByRole("button", { name: "Delete lab" });
    opener.focus();
    expect(document.activeElement).toBe(opener);

    rerender(
      <>
        <button type="button">Delete lab</button>
        <ConfirmDialog
          open
          title="Delete lab?"
          message="This removes all scans and findings."
          confirmLabel="Delete"
          danger
          onConfirm={onConfirm}
          onCancel={onCancel}
        />
      </>,
    );

    expect(showModal).toHaveBeenCalledOnce();
    const dialog = screen.getByRole("dialog", { name: "Delete lab?" });
    expect(screen.getByText("This removes all scans and findings.")).toBeTruthy();

    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(onCancel).toHaveBeenCalledOnce();

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    expect(onConfirm).toHaveBeenCalledOnce();

    rerender(
      <>
        <button type="button">Delete lab</button>
        <ConfirmDialog
          open={false}
          title="Delete lab?"
          message="This removes all scans and findings."
          confirmLabel="Delete"
          danger
          onConfirm={onConfirm}
          onCancel={onCancel}
        />
      </>,
    );

    expect(close).toHaveBeenCalled();
    expect(document.activeElement).toBe(opener);
  });
});
