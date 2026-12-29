// Right-docked 490px slide-over drawer (design.zip COMPONENTS.md + ANIMATIONS.md).
// Handles Esc/shade close, inert #root when modal, focus trap/restore, scroll lock, and ghost exit.

import { useEffect, useLayoutEffect, useRef, type ReactNode } from "react";
import { createPortal } from "react-dom";

import { reducedMotion, stripIds } from "./motion";

let modalCount = 0;

function lockRoot(): () => void {
  const root = document.getElementById("root");
  if (!root) return () => undefined;
  modalCount += 1;
  root.setAttribute("inert", "");
  return () => {
    modalCount = Math.max(0, modalCount - 1);
    if (modalCount === 0) root.removeAttribute("inert");
  };
}

export function SidePanel({
  label,
  header,
  footer,
  onClose,
  role = "dialog",
  children,
}: {
  label: string;
  header?: ReactNode;
  footer?: ReactNode;
  onClose: () => void;
  role?: "dialog" | "complementary";
  children: ReactNode;
}) {
  const wrapRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);

  useLayoutEffect(() => {
    document.querySelectorAll(".drawer-wrap.leaving").forEach((el) => el.remove());
    const prev = document.activeElement as HTMLElement | null;
    const html = document.documentElement;
    html.classList.add("drawer-open");
    const releaseInert = role === "dialog" ? lockRoot() : () => undefined;
    closeRef.current?.focus({ preventScroll: true });
    const wrap = wrapRef.current;
    return () => {
      releaseInert();
      html.classList.remove("drawer-open");
      if (wrap && !reducedMotion()) {
        const parent = wrap.parentNode;
        if (parent && parent.isConnected) {
          const ghost = wrap.cloneNode(true) as HTMLElement;
          stripIds(ghost);
          ghost.classList.add("leaving");
          ghost.setAttribute("inert", "");
          ghost.setAttribute("aria-hidden", "true");
          parent.appendChild(ghost);
          const shade = ghost.querySelector<HTMLElement>(".drawer-shade");
          const panel = ghost.querySelector<HTMLElement>(".drawer");
          if (shade && typeof shade.animate === "function") {
            shade.animate([{ opacity: 1 }, { opacity: 0 }], { duration: 180, easing: "ease-in", fill: "forwards" });
          }
          if (panel && typeof panel.animate === "function") {
            panel.animate([{ translate: "0" }, { translate: "100% 0" }], { duration: 180, easing: "ease-in", fill: "forwards" })
              .onfinish = () => ghost.remove();
          } else {
            ghost.remove();
          }
        }
      }
      prev?.focus?.({ preventScroll: true });
    };
  }, [role]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent): void => {
      if (e.key === "Escape" && !e.defaultPrevented) { e.preventDefault(); onClose(); return; }
      if (e.key === "Tab" && role === "dialog" && wrapRef.current) {
        const focusable = [...wrapRef.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        )];
        if (focusable.length === 0) return;
        const first = focusable[0]!;
        const last = focusable[focusable.length - 1]!;
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose, role]);

  return createPortal(
    <div ref={wrapRef} className="drawer-wrap">
      <div className="drawer-shade" onClick={onClose} aria-hidden="true" />
      <aside className="drawer" role={role} aria-modal={role === "dialog" ? "true" : undefined} aria-label={label}>
        <div className="drawer-head">
          <div className="row sp" style={{ gap: 8, minWidth: 0 }}>{header}</div>
          <button ref={closeRef} type="button" className="drawer-close" aria-label="Close details" onClick={onClose}>
            <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor"
              strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
              <path d="M6 6l12 12M18 6L6 18" />
            </svg>
          </button>
        </div>
        <div className="drawer-body">{children}</div>
        {footer && <div className="drawer-foot">{footer}</div>}
      </aside>
    </div>,
    document.body,
  );
}
