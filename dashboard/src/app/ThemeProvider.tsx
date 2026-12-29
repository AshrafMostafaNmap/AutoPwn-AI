// Theme: light is the default; dark is a choice, not an automatic flip. The preference (not a
// secret) is kept in localStorage; "system" follows the OS.

import { createContext, useContext, useEffect, useState, type ReactNode } from "react";

import { readStorage, writeStorage } from "../shared/lib/storage";

export type Theme = "light" | "dark" | "system";
const KEY = "autopwn.theme";

function prefersDark(): boolean {
  return typeof window !== "undefined"
    && typeof window.matchMedia === "function"
    && window.matchMedia("(prefers-color-scheme: dark)").matches;
}

export function storedTheme(): Theme {
  const v = readStorage(KEY);
  if (v === "dark" || v === "light" || v === "system") return v;
  return prefersDark() ? "dark" : "light";
}

export function resolve(theme: Theme): "light" | "dark" {
  if (theme !== "system") return theme;
  return prefersDark() ? "dark" : "light";
}

interface ThemeCtx {
  theme: Theme;
  dark: boolean;
  setTheme: (t: Theme) => void;
  toggle: () => void;
}

const Ctx = createContext<ThemeCtx | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [theme, setTheme] = useState<Theme>(storedTheme);
  const [osDark, setOsDark] = useState<boolean>(prefersDark);
  const dark = theme === "system" ? osDark : theme === "dark";

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = (e: MediaQueryListEvent): void => setOsDark(e.matches);
    mq.addEventListener?.("change", onChange);
    return () => mq.removeEventListener?.("change", onChange);
  }, []);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.dataset.theme = dark ? "dark" : "light";
    }
    writeStorage(KEY, theme);
  }, [theme, dark]);

  const toggle = () => setTheme(dark ? "light" : "dark");
  return <Ctx value={{ theme, dark, setTheme, toggle }}>{children}</Ctx>;
}

export function useTheme(): ThemeCtx {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error("useTheme outside ThemeProvider");
  return ctx;
}
