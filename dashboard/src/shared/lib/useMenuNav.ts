// WAI-ARIA APG keyboard navigation for role="menu" popovers:
// ArrowDown/ArrowUp/Home/End roving focus, Escape close + trigger refocus, Tab close, outside click close.

import { useEffect, useLayoutEffect, type KeyboardEvent, type RefObject } from "react";

const MENU_ITEM_SELECTOR = '[role="menuitem"]:not([disabled]), [role="menuitemradio"]:not([disabled])';

export function useMenuNav({
  open,
  menuRef,
  triggerRef,
  containerRef,
  onClose,
}: {
  open: boolean;
  menuRef: RefObject<HTMLElement | null>;
  triggerRef: RefObject<HTMLElement | null>;
  containerRef?: RefObject<HTMLElement | null>;
  onClose: () => void;
}): (e: KeyboardEvent<HTMLElement>) => void {
  useLayoutEffect(() => {
    if (!open || !menuRef.current) return;
    const first = menuRef.current.querySelector<HTMLElement>(MENU_ITEM_SELECTOR);
    first?.focus({ preventScroll: true });
  }, [open, menuRef]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent): void => {
      const node = e.target as Node | null;
      const scope = containerRef?.current;
      if (scope) {
        if (!scope.contains(node)) onClose();
        return;
      }
      if (node && !menuRef.current?.contains(node) && !triggerRef.current?.contains(node)) onClose();
    };
    window.addEventListener("pointerdown", onPointerDown);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
    };
  }, [open, containerRef, menuRef, triggerRef, onClose]);

  return (e: KeyboardEvent<HTMLElement>): void => {
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      onClose();
      triggerRef.current?.focus({ preventScroll: true });
      return;
    }
    if (e.key === "Tab") {
      onClose();
      return;
    }
    const items = menuRef.current ? [...menuRef.current.querySelectorAll<HTMLElement>(MENU_ITEM_SELECTOR)] : [];
    if (items.length === 0) return;
    const idx = items.indexOf(document.activeElement as HTMLElement);
    let next: number | undefined;
    if (e.key === "ArrowDown") next = idx < 0 ? 0 : (idx + 1) % items.length;
    else if (e.key === "ArrowUp") next = idx <= 0 ? items.length - 1 : idx - 1;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = items.length - 1;
    if (next === undefined) return;
    e.preventDefault();
    items[next]?.focus({ preventScroll: true });
  };
}
