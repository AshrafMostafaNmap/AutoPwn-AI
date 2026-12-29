// Pure helpers (unit-tested): time, severity, sorting.

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export function severityRank(s: string | null | undefined): number {
  const i = SEVERITIES.indexOf((s ?? "").toLowerCase() as Severity);
  return i < 0 ? SEVERITIES.length : i;
}

// The severity-bar class for a band (design .lv l4..l1; info has no filled bars).
export function bandLevel(band: string): string {
  return { critical: "l4", high: "l3", medium: "l2", low: "l1", info: "" }[band] ?? "";
}

export function when(ts: number | null | undefined, now: number = Date.now() / 1000): string {
  if (ts == null) return "—";
  const d = now - ts;
  if (d < 0) {
    const remaining = -d;
    if (remaining < 60) return "in under a minute";
    if (remaining < 3600) return `in ${Math.floor(remaining / 60)} min`;
    if (remaining < 86400) return `in ${Math.floor(remaining / 3600)} h`;
    return datetime(ts);
  }
  if (d < 60) return "just now";
  if (d < 3600) return `${Math.floor(d / 60)} min ago`;
  if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
  return new Date(ts * 1000).toLocaleString();
}

export function datetime(ts: number | null | undefined, timeZone?: string): string {
  return ts == null ? "—" : new Date(ts * 1000).toLocaleString(undefined, { timeZone });
}

export function lines(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export type SortDir = "asc" | "desc";

export function sortBy<T>(items: T[], key: (t: T) => string | number, dir: SortDir = "asc"): T[] {
  const out = [...items].sort((a, b) => {
    const x = key(a);
    const y = key(b);
    return x < y ? -1 : x > y ? 1 : 0;
  });
  return dir === "asc" ? out : out.reverse();
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function humanBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

// A new password must be at least 12 characters and match its confirmation (mirrors the server).
export function passwordProblem(next: string, confirm: string): string {
  if (next.length < 12) return "Use at least 12 characters.";
  if (next !== confirm) return "The two passwords do not match.";
  return "";
}

export function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts.length > 1 ? (parts[parts.length - 1]?.[0] ?? "") : "")).toUpperCase() || "?";
}
