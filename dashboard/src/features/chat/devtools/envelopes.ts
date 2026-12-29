// Strict parser & types for versioned DevTools artifact envelopes (schema_version: 1).
// Normalizes both prefixed ("devtools.*") and short backend names from consumer.py.

import type { components } from "../../../shared/api/schema";
import type { LightboxShot } from "../ArtifactImage";

type ToolRun = components["schemas"]["AgentToolRun"];

export type DevToolsKind =
  | "devtools.application"
  | "devtools.sources"
  | "devtools.console"
  | "devtools.network"
  | "devtools.screenshot";

export interface DevToolsEnvelope {
  schema_version: 1;
  kind: DevToolsKind;
  subkind: string;
  origin: string;
  captured_at: string;
  truncated: boolean;
  data: Record<string, unknown>;
  flow_id?: number | null;
}

const KIND_MAP: Record<string, DevToolsKind> = {
  "devtools.application": "devtools.application",
  application: "devtools.application",
  "devtools.sources": "devtools.sources",
  sources: "devtools.sources",
  "devtools.console": "devtools.console",
  console: "devtools.console",
  "devtools.network": "devtools.network",
  network: "devtools.network",
  "devtools.screenshot": "devtools.screenshot",
  screenshot: "devtools.screenshot",
};

export function isRecord(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

export function parseDevToolsEnvelope(raw: unknown): DevToolsEnvelope | null {
  if (!isRecord(raw)) return null;
  if (raw.schema_version !== 1) return null;
  if (typeof raw.kind !== "string") return null;
  const kind = KIND_MAP[raw.kind];
  if (!kind) return null;
  const data = isRecord(raw.data) ? raw.data : {};
  const flowId = typeof raw.flow_id === "number" && Number.isFinite(raw.flow_id) ? raw.flow_id : null;
  return {
    schema_version: 1,
    kind,
    subkind: typeof raw.subkind === "string" ? raw.subkind : "",
    origin: typeof raw.origin === "string" ? raw.origin : "",
    captured_at: typeof raw.captured_at === "string" ? raw.captured_at : "",
    truncated: raw.truncated === true,
    data,
    flow_id: flowId,
  };
}

export function formatSafeText(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return String(value);
  }
}

export function formatCapturedAt(raw: string | number): string {
  if (!raw) return "";
  if (typeof raw === "number") {
    const ms = raw > 1e12 ? raw : raw * 1000;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? "" : d.toISOString().replace("T", " ").slice(0, 19);
  }
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return raw;
  return d.toISOString().replace("T", " ").slice(0, 19);
}

const SHA256_RE = /^[0-9a-f]{64}$/i;
const DEVTOOLS_ENVELOPE_TOOLS = new Set([
  "browser_inspect_storage",
  "browser_inspect_sources",
  "browser_inspect_network",
  "browser_eval_capture",
]);

export function collectBrowserEnvelopeShas(runs: ToolRun[]): string[] {
  const seen = new Set<string>();
  for (const r of runs) {
    if (!DEVTOOLS_ENVELOPE_TOOLS.has(r.tool)) continue;
    const ref = r.result_ref;
    if (!ref || !SHA256_RE.test(ref) || ref === r.screenshot_ref) continue;
    seen.add(ref);
  }
  return [...seen];
}

/** Build a chronological, deduplicated list of browser screenshots from runs & envelopes. */
export function buildShotItems(
  runs: ToolRun[],
  envelopes: DevToolsEnvelope[] = [],
): LightboxShot[] {
  const seen = new Set<string>();
  const items: Array<{ ts: number; shot: LightboxShot }> = [];

  const sortedRuns = [...runs].sort((a, b) => a.created_at - b.created_at);
  for (const r of sortedRuns) {
    if (!r.screenshot_ref || seen.has(r.screenshot_ref)) continue;
    seen.add(r.screenshot_ref);
    items.push({
      ts: r.created_at,
      shot: {
        sha: r.screenshot_ref,
        label: r.tool || "browser_eval_capture",
        subkind: r.tool || "screenshot",
        capturedAt: formatCapturedAt(r.created_at),
      },
    });
  }

  for (const env of envelopes) {
    if (env.kind !== "devtools.screenshot") continue;
    const sha = typeof env.data.screenshot_ref === "string" ? env.data.screenshot_ref : "";
    if (!sha || seen.has(sha)) continue;
    seen.add(sha);
    const parsedTs = env.captured_at ? Date.parse(env.captured_at) / 1000 : 0;
    items.push({
      ts: Number.isFinite(parsedTs) ? parsedTs : 0,
      shot: {
        sha,
        label: env.subkind || "browser_eval_capture",
        origin: env.origin,
        url: typeof env.data.url === "string" ? env.data.url : env.origin,
        subkind: env.subkind || "screenshot",
        capturedAt: formatCapturedAt(env.captured_at),
      },
    });
  }

  // Enrich run shots with origin metadata when matching envelope shares the same sha or flow_id
  for (const entry of items) {
    if (!entry.shot.origin) {
      const match = envelopes.find((e) => e.origin && (
        (typeof e.data.screenshot_ref === "string" && e.data.screenshot_ref === entry.shot.sha)
      ));
      if (match) entry.shot.origin = match.origin;
    }
  }

  return items.sort((a, b) => a.ts - b.ts).map((x) => x.shot);
}
