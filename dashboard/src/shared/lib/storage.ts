// Safe localStorage wrappers guarding SSR, disabled storage, SecurityError, and QuotaExceededError.

export function readStorage(key: string): string | null;
export function readStorage(key: string, fallback: string): string;
export function readStorage(key: string, fallback: string | null): string | null;
export function readStorage(key: string, fallback: string | null = null): string | null {
  try {
    if (typeof globalThis.localStorage === "undefined") return fallback;
    const value = globalThis.localStorage.getItem(key);
    return value === null ? fallback : value;
  } catch {
    return fallback;
  }
}

export function writeStorage(key: string, value: string): boolean {
  try {
    if (typeof globalThis.localStorage === "undefined") return false;
    globalThis.localStorage.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

export function removeStorage(key: string): boolean {
  try {
    if (typeof globalThis.localStorage === "undefined") return false;
    globalThis.localStorage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}
