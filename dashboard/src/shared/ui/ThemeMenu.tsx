// Light / Dark / System theme menu button using shared APG useMenuNav keyboard handling.

import { useCallback, useId, useRef, useState } from "react";

import { useTheme, type Theme } from "../../app/ThemeProvider";
import { useMenuNav } from "../lib/useMenuNav";
import { useExit } from "./motion";

const THEME_GLYPH: Record<Theme, string> = {
  light: "M12 7a5 5 0 100 10 5 5 0 000-10zM12 1v3M12 20v3M4 12H1M23 12h-3M5 5L3 3M21 21l-2-2M5 19l-2 2M21 3l-2 2",
  dark: "M21 12.8A9 9 0 1111.2 3a7 7 0 009.8 9.8z",
  system: "M4 5h16v11H4zM9 20h6M12 16v4",
};

const OPTIONS: { id: Theme; label: string }[] = [
  { id: "light", label: "Light" },
  { id: "dark", label: "Dark" },
  { id: "system", label: "System" },
];

export function ThemeMenu({ up = false }: { up?: boolean }) {
  const { theme, dark, setTheme } = useTheme();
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

  return (
    <div ref={wrapRef} className={`themer${up ? " up" : ""}`}>
      <button
        ref={triggerRef}
        type="button"
        className="themer-button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={`Theme: ${theme}`}
        title={`Theme: ${theme}`}
        onClick={() => setOpen((v) => !v)}
        onKeyDown={(e) => {
          if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            setOpen(true);
          }
        }}
      >
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor"
          strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d={dark ? THEME_GLYPH.dark : THEME_GLYPH.light} />
        </svg>
      </button>
      {open && (
        <div
          ref={menuRef}
          id={menuId}
          className="themer-menu"
          role="menu"
          tabIndex={-1}
          aria-label="Choose theme"
          onKeyDown={onMenuKeyDown}
        >
          {OPTIONS.map((o) => (
            <button
              key={o.id}
              type="button"
              role="menuitemradio"
              aria-checked={theme === o.id}
              onClick={() => {
                setTheme(o.id);
                close();
                triggerRef.current?.focus({ preventScroll: true });
              }}
            >
              <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                <path d={THEME_GLYPH[o.id]} />
              </svg>
              <span>{o.label}</span>
              <span className="tick" aria-hidden="true">{theme === o.id ? "✓" : ""}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
