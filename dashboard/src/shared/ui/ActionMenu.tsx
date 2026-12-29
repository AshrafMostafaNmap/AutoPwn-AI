// Shared APG role="menu" popover button using useMenuNav (keyboard nav + Escape + focus restore).

import { useCallback, useId, useRef, useState, type ReactNode } from "react";

import { useMenuNav } from "../lib/useMenuNav";
import { Icon, PATHS } from "./Icon";
import { useExit } from "./motion";

export interface ActionMenuItem {
  id: string;
  label: string;
  description?: string;
  disabled?: boolean;
  onSelect: () => void;
}

export function ActionMenu({
  label,
  items,
  variant = "default",
  disabled = false,
  align = "right",
  menuWidth = 210,
  leading,
}: {
  label: string;
  items: ActionMenuItem[];
  variant?: "default" | "p" | "g";
  disabled?: boolean;
  align?: "left" | "right";
  menuWidth?: number;
  leading?: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();

  useExit(open, menuRef);

  const close = useCallback((): void => {
    setOpen(false);
  }, []);

  const onMenuKeyDown = useMenuNav({
    open,
    menuRef,
    triggerRef,
    containerRef: wrapRef,
    onClose: close,
  });

  const vClass = variant === "default" ? "" : ` ${variant}`;

  return (
    <div ref={wrapRef} style={{ position: "relative", display: "inline-flex" }}>
      <button
        ref={triggerRef}
        type="button"
        className={`btn${vClass}`}
        disabled={disabled}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={() => setOpen((cur) => !cur)}
        onKeyDown={(e) => {
          if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        {leading}
        <span>{label}</span>
        <Icon path={PATHS.down} size={14} />
      </button>
      {open && (
        <div
          ref={menuRef}
          id={menuId}
          className="pop menu"
          role="menu"
          tabIndex={-1}
          aria-label={label}
          style={{ [align]: 0, top: "calc(100% + 6px)", width: menuWidth }}
          onKeyDown={onMenuKeyDown}
        >
          {items.map((item) => (
            <button
              key={item.id}
              type="button"
              role="menuitem"
              className="mi"
              disabled={item.disabled}
              onClick={() => {
                close();
                triggerRef.current?.focus({ preventScroll: true });
                item.onSelect();
              }}
            >
              <span className="col" style={{ textAlign: "left", minWidth: 0 }}>
                <span className="b s13">{item.label}</span>
                {item.description && <span className="s12 cap">{item.description}</span>}
              </span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
