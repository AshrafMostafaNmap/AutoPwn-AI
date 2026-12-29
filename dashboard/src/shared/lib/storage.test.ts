import { afterEach, describe, expect, it, vi } from "vitest";

import { readStorage, removeStorage, writeStorage } from "./storage";

afterEach(() => {
  vi.restoreAllMocks();
  try {
    localStorage.clear();
  } catch {
    // ignore
  }
});

describe("storage helpers", () => {
  it("reads, writes, and removes values when localStorage works", () => {
    expect(readStorage("k", "fallback")).toBe("fallback");
    expect(writeStorage("k", "hello")).toBe(true);
    expect(readStorage("k", "fallback")).toBe("hello");
    expect(removeStorage("k")).toBe(true);
    expect(readStorage("k", "fallback")).toBe("fallback");
  });

  it("swallows throwing localStorage operations and returns safe defaults", () => {
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new DOMException("quota", "QuotaExceededError");
    });
    vi.spyOn(Storage.prototype, "removeItem").mockImplementation(() => {
      throw new DOMException("blocked", "SecurityError");
    });

    expect(readStorage("k", "safe")).toBe("safe");
    expect(writeStorage("k", "v")).toBe(false);
    expect(removeStorage("k")).toBe(false);
  });

  it("handles missing localStorage gracefully", () => {
    const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
    Object.defineProperty(globalThis, "localStorage", { value: undefined, configurable: true });
    try {
      expect(readStorage("k", null)).toBeNull();
      expect(writeStorage("k", "v")).toBe(false);
      expect(removeStorage("k")).toBe(false);
    } finally {
      if (original) Object.defineProperty(globalThis, "localStorage", original);
    }
  });
});
