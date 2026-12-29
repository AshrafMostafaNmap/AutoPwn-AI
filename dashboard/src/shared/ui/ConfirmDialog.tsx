// Native <dialog>.showModal() confirmation modal replacing window.confirm().
// Handles Escape cancellation, backdrop click close, and focus restoration to the opener.

import { useEffect, useId, useRef, type ReactNode } from "react";

import { Button } from "./Button";

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const openerRef = useRef<HTMLElement | null>(null);
  const titleId = useId();
  const descId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open) {
      openerRef.current = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      if (!dialog.open) {
        if (typeof dialog.showModal === "function") dialog.showModal();
        else dialog.setAttribute("open", "");
      }
    } else if (dialog.open || dialog.hasAttribute("open")) {
      if (typeof dialog.close === "function") dialog.close();
      else dialog.removeAttribute("open");
      openerRef.current?.focus?.({ preventScroll: true });
      openerRef.current = null;
    }
  }, [open]);

  useEffect(() => () => {
    const dialog = dialogRef.current;
    if (dialog && (dialog.open || dialog.hasAttribute("open"))) {
      if (typeof dialog.close === "function") dialog.close();
      else dialog.removeAttribute("open");
    }
    openerRef.current?.focus?.({ preventScroll: true });
    openerRef.current = null;
  }, []);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const onBackdropClick = (e: MouseEvent): void => {
      if (e.target === dialog) onCancel();
    };
    dialog.addEventListener("click", onBackdropClick);
    return () => {
      dialog.removeEventListener("click", onBackdropClick);
    };
  }, [onCancel]);

  return (
    <dialog
      ref={dialogRef}
      className="modal"
      aria-labelledby={titleId}
      aria-describedby={descId}
      onCancel={(e) => {
        e.preventDefault();
        onCancel();
      }}
    >
      <div className="modal-head">
        <h2 id={titleId} className="sb" style={{ fontSize: 16 }}>{title}</h2>
      </div>
      <div id={descId} className="modal-body s13 t2">
        {typeof message === "string" ? <p>{message}</p> : message}
      </div>
      <div className="modal-foot">
        <Button variant="g" disabled={busy} onClick={onCancel}>{cancelLabel}</Button>
        <Button variant={danger ? "danger" : "p"} disabled={busy} onClick={onConfirm}>{confirmLabel}</Button>
      </div>
    </dialog>
  );
}
