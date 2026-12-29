import { describe, expect, it, vi } from "vitest";

import { cachedFetch, clearApiCache, invalidateLabCache, invalidateLlmAvailCache, invalidateSkillsCache } from "./cache";

describe("cachedFetch", () => {
  it("deduplicates concurrent in-flight requests and caches resolved values until cleared", async () => {
    clearApiCache();
    let calls = 0;
    const loader = vi.fn(async () => {
      calls += 1;
      await new Promise((r) => setTimeout(r, 10));
      return { ok: calls };
    });

    const [a, b] = await Promise.all([cachedFetch("k1", loader, 1000), cachedFetch("k1", loader, 1000)]);
    expect(a).toEqual({ ok: 1 });
    expect(b).toEqual({ ok: 1 });
    expect(loader).toHaveBeenCalledTimes(1);

    const c = await cachedFetch("k1", loader, 1000);
    expect(c).toEqual({ ok: 1 });
    expect(loader).toHaveBeenCalledTimes(1);

    clearApiCache("other:");
    expect(await cachedFetch("k1", loader, 1000)).toEqual({ ok: 1 });
    expect(loader).toHaveBeenCalledTimes(1);

    clearApiCache("k1");
    expect(await cachedFetch("k1", loader, 1000)).toEqual({ ok: 2 });
    expect(loader).toHaveBeenCalledTimes(2);
  });

  it("evicts expired entries and does not cache undefined or rejected promises", async () => {
    clearApiCache();
    const fail = vi.fn(async () => {
      throw new Error("boom");
    });
    await expect(cachedFetch("fail", fail, 500)).rejects.toThrow("boom");
    await expect(cachedFetch("fail", fail, 500)).rejects.toThrow("boom");
    expect(fail).toHaveBeenCalledTimes(2);

    const undef = vi.fn(async () => undefined);
    await cachedFetch("undef", undef, 500);
    await cachedFetch("undef", undef, 500);
    expect(undef).toHaveBeenCalledTimes(2);

    let n = 0;
    const short = vi.fn(async () => ++n);
    expect(await cachedFetch("short", short, 1)).toBe(1);
    await new Promise((r) => setTimeout(r, 10));
    expect(await cachedFetch("short", short, 1)).toBe(2);
    expect(short).toHaveBeenCalledTimes(2);
  });

  it("prevents an in-flight loader from repopulating cache after clearApiCache", async () => {
    clearApiCache();
    let resolveFirst: (v: string) => void = () => undefined;
    const first = vi.fn(() => new Promise<string>((r) => { resolveFirst = r; }));
    const p1 = cachedFetch("user:me", first, 5000);
    clearApiCache();
    resolveFirst("old-user");
    await p1;

    const second = vi.fn(async () => "new-user");
    expect(await cachedFetch("user:me", second, 5000)).toBe("new-user");
    expect(second).toHaveBeenCalledTimes(1);
  });

  it("supports typed prefix invalidators for skills, lab, and llm availability", async () => {
    clearApiCache();
    let seq = 0;
    const load = (tag: string) => vi.fn(async () => `${tag}:${++seq}`);
    const s = load("skills");
    const l1 = load("lab1");
    const l2 = load("lab2");
    const llm = load("llm");

    await cachedFetch("skills:list", s, 5000);
    await cachedFetch("lab:1", l1, 5000);
    await cachedFetch("lab:2", l2, 5000);
    await cachedFetch("llm:avail:1", llm, 5000);

    invalidateSkillsCache();
    await cachedFetch("skills:list", s, 5000);
    await cachedFetch("lab:1", l1, 5000);
    expect(s).toHaveBeenCalledTimes(2);
    expect(l1).toHaveBeenCalledTimes(1);

    invalidateLabCache("1");
    await cachedFetch("lab:1", l1, 5000);
    await cachedFetch("lab:2", l2, 5000);
    expect(l1).toHaveBeenCalledTimes(2);
    expect(l2).toHaveBeenCalledTimes(1);

    invalidateLabCache();
    await cachedFetch("lab:2", l2, 5000);
    expect(l2).toHaveBeenCalledTimes(2);

    invalidateLlmAvailCache();
    await cachedFetch("llm:avail:1", llm, 5000);
    expect(llm).toHaveBeenCalledTimes(2);
  });
});
