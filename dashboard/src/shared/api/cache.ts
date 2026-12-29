// Tiny in-memory TTL + in-flight deduplication cache for read-only metadata GETs
// (eliminates duplicate /api/agent/tools, /api/skills, /api/labs/{id}, /api/llm/available bursts).

interface Entry {
  expiresAt: number;
  value: unknown;
}

const DEFAULT_TTL_MS = 30_000;
const entries = new Map<string, Entry>();
const inflight = new Map<string, Promise<unknown>>();
let generation = 0;

export function cachedFetch<T>(key: string, loader: () => Promise<T>, ttlMs = DEFAULT_TTL_MS): Promise<T> {
  const hit = entries.get(key);
  if (hit && hit.expiresAt > Date.now()) {
    return Promise.resolve(hit.value as T);
  }
  const pending = inflight.get(key);
  if (pending) return pending as Promise<T>;
  const gen = generation;
  const promise = loader()
    .then((value) => {
      if (value !== undefined && generation === gen) {
        entries.set(key, { expiresAt: Date.now() + ttlMs, value });
      }
      return value;
    })
    .finally(() => {
      if (inflight.get(key) === promise) inflight.delete(key);
    });
  inflight.set(key, promise);
  return promise;
}

export function clearApiCache(prefix?: string): void {
  generation += 1;
  if (!prefix) {
    entries.clear();
    inflight.clear();
    return;
  }
  for (const key of entries.keys()) {
    if (key.startsWith(prefix)) entries.delete(key);
  }
  for (const key of inflight.keys()) {
    if (key.startsWith(prefix)) inflight.delete(key);
  }
}

export function invalidateSkillsCache(): void {
  clearApiCache("skills:");
}

export function invalidateLabCache(labId?: string): void {
  clearApiCache(labId ? `lab:${labId}` : "lab:");
}

export function invalidateLlmAvailCache(): void {
  clearApiCache("llm:avail:");
}
