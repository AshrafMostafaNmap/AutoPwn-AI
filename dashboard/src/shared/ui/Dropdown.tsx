// Portalled custom <Dropdown> replacing native <select> (design.zip COMPONENTS.md).
// Supports keyboard navigation (Arrows, Home/End, type-ahead, Esc, Tab) and flip-up near viewport edge.

import { useEffect, useId, useLayoutEffect, useRef, useState, type CSSProperties, type KeyboardEvent } from "react";
import { createPortal } from "react-dom";

import { useExit } from "./motion";

export type DropdownOption<T extends string = string> = readonly [T, string];

export function Dropdown<T extends string = string>({
  value,
  options,
  onChange,
  label,
  prefix,
  ariaLabel,
  disabled = false,
  className = "dd",
}: {
  value: T;
  options: readonly DropdownOption<T>[];
  onChange: (next: T) => void;
  label?: string;
  prefix?: string;
  ariaLabel?: string;
  disabled?: boolean;
  className?: string;
}) {
  const [place, setPlace] = useState<CSSProperties | null>(null);
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const id = useId();
  const listId = `${id}-listbox`;
  const current = options.find(([v]) => v === value)?.[1] ?? value;

  useExit(place !== null, list);

  const open = (): void => {
    const el = button.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    const phone = window.innerWidth <= 700;
    const width = phone ? window.innerWidth - 24 : Math.max(r.width, 180);
    const below = window.innerHeight - r.bottom - 12;
    const above = r.top - 12;
    const up = below < Math.min(options.length * 40 + 14, 280) && above > below;
    setPlace({
      width,
      left: phone ? 12 : Math.max(8, Math.min(r.left, window.innerWidth - width - 8)),
      maxHeight: Math.min(320, Math.max(80, up ? above : below)),
      ...(up
        ? { bottom: window.innerHeight - r.top + 6, transformOrigin: "bottom" }
        : { top: r.bottom + 6, transformOrigin: "top" }),
    });
  };

  const close = (refocus = true): void => {
    setPlace(null);
    if (refocus) button.current?.focus({ preventScroll: true });
  };

  const pick = (v: T): void => {
    close();
    if (v !== value) onChange(v);
  };

  useLayoutEffect(() => {
    if (place && list.current) {
      const target = list.current.querySelector<HTMLElement>('[aria-selected="true"], [role="option"]');
      target?.focus({ preventScroll: false });
    }
  }, [place]);

  useEffect(() => {
    if (!place) return;
    const outside = (e: PointerEvent): void => {
      const node = e.target as Node | null;
      if (node && !list.current?.contains(node) && !button.current?.contains(node)) close(false);
    };
    const moved = (e: Event): void => {
      const node = e.target as Node | null;
      if (!node || !list.current?.contains(node)) close(false);
    };
    window.addEventListener("pointerdown", outside);
    window.addEventListener("scroll", moved, true);
    window.addEventListener("resize", moved);
    return () => {
      window.removeEventListener("pointerdown", outside);
      window.removeEventListener("scroll", moved, true);
      window.removeEventListener("resize", moved);
    };
  }, [place]);

  const onKeys = (e: KeyboardEvent<HTMLDivElement>): void => {
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); e.nativeEvent.stopImmediatePropagation(); close(); return; }
    if (e.key === "Tab") { close(); return; }
    const items = list.current ? [...list.current.querySelectorAll<HTMLButtonElement>('[role="option"]')] : [];
    if (items.length === 0) return;
    const at = items.indexOf(document.activeElement as HTMLButtonElement);
    let next: number | undefined;
    if (e.key === "ArrowDown") next = Math.min(at + 1, items.length - 1);
    else if (e.key === "ArrowUp") next = Math.max(at - 1, 0);
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = items.length - 1;
    else if (e.key.length === 1 && e.key !== " ") {
      const q = e.key.toLowerCase();
      for (let step = 1; step <= items.length; step += 1) {
        const idx = (Math.max(0, at) + step) % items.length;
        if ((items[idx]?.textContent ?? "").trim().toLowerCase().startsWith(q)) {
          next = idx;
          break;
        }
      }
    }
    if (next === undefined) return;
    e.preventDefault();
    items[next]?.focus();
  };

  const trigger = (
    <button
      ref={button}
      id={id}
      type="button"
      className={className}
      disabled={disabled}
      aria-haspopup="listbox"
      aria-expanded={place !== null}
      aria-controls={place ? listId : undefined}
      aria-label={ariaLabel ? `${ariaLabel}: ${current}` : undefined}
      aria-labelledby={label ? `${id}-label ${id}` : undefined}
      onClick={() => (place ? close() : open())}
      onKeyDown={(e) => {
        if (!place && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
          e.preventDefault();
          open();
        }
      }}
    >
      <span className="el">
        {prefix && <span className="dd-prefix">{prefix}: </span>}
        {current}
      </span>
      <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor"
        strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" style={{ flex: "none" }}>
        <path d="m6 9 6 6 6-6" />
      </svg>
    </button>
  );

  return (
    <>
      {label ? <div className="field"><span id={`${id}-label`} className="field-lbl">{label}</span>{trigger}</div> : trigger}
      {place && createPortal(
        <div
          ref={list}
          id={listId}
          className="dd-list"
          role="listbox"
          tabIndex={-1}
          aria-label={label || ariaLabel || prefix || "Options"}
          style={place}
          onKeyDown={onKeys}
        >
          {options.map(([v, text]) => (
            <button key={v} type="button" role="option" aria-selected={v === value} tabIndex={-1} onClick={() => pick(v)}>
              <span className="el">{text}</span>
              <span className="tick" aria-hidden="true">{v === value ? "✓" : ""}</span>
            </button>
          ))}
        </div>,
        document.body,
      )}
    </>
  );
}
