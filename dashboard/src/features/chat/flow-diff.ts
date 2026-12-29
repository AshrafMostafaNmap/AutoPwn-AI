// Pure helpers for the HTTP tab repeater: filtering, redacted diffing, and safe curl export.

import type { components } from "../../shared/api/schema";

type Flow = components["schemas"]["Flow"];
type FlowDetail = components["schemas"]["FlowDetail"];

const SKIP_CURL_HEADERS = new Set([
  "host",
  "content-length",
  "transfer-encoding",
  "proxy-authorization",
  "proxy-connection",
]);

export interface JsonKeyDiff {
  added: string[];
  removed: string[];
  changed: string[];
}

export interface FlowDiff {
  statusChanged: boolean;
  verdictChanged: boolean;
  durationDeltaMs: number | null;
  sizeDeltaBytes: number;
  addedHeaders: [string, string][];
  removedHeaders: [string, string][];
  changedHeaders: [string, string, string][];
  jsonKeys: JsonKeyDiff | null;
  bodyDiffLines: { kind: "add" | "del"; text: string }[];
}

export function filterFlows(
  flows: Flow[],
  query: string,
  method: string,
  statusFilter: string,
): Flow[] {
  const q = query.trim().toLowerCase();
  return flows.filter((f) => {
    if (method !== "ALL" && f.method.toUpperCase() !== method) return false;
    if (statusFilter === "allowed" && f.verdict !== "allowed") return false;
    if (statusFilter === "denied" && f.verdict !== "denied") return false;
    if (statusFilter === "errors" && (f.status == null || f.status < 400)) return false;
    if (q && !f.url.toLowerCase().includes(q) && !f.host.toLowerCase().includes(q)) return false;
    return true;
  });
}

const UTF8 = new TextEncoder();

function shellQuote(value: string, stripNewlines = true): string {
  const cleaned = stripNewlines ? value.replace(/\r|\n/g, "") : value;
  return `'${cleaned.replace(/'/g, "'\\''")}'`;
}

export function flowToCurl(flow: FlowDetail): string {
  const method = flow.method.replace(/[^A-Za-z]/g, "").toUpperCase() || "GET";
  const parts = [`curl -i -X ${method}`];
  for (const [rawKey, rawVal] of Object.entries(flow.req_headers)) {
    const key = rawKey.replace(/[\r\n:]/g, "").trim();
    if (!key || SKIP_CURL_HEADERS.has(key.toLowerCase())) continue;
    const val = String(rawVal).replace(/[\r\n]/g, "");
    parts.push(`-H ${shellQuote(`${key}: ${val}`)}`);
  }
  if (flow.req_body_preview) {
    parts.push(`-d ${shellQuote(flow.req_body_preview, false)}`);
  }
  // Terminate option parsing with `--` so a malformed URL can never be interpreted as a curl flag.
  parts.push(`-- ${shellQuote(flow.url)}`);
  return parts.join(" ");
}

function parseJsonObject(text: string): Record<string, unknown> | null {
  if (!text.trim().startsWith("{")) return null;
  try {
    const parsed: unknown = JSON.parse(text);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return null;
  }
  return null;
}

function normalizeHeaders(headers: Record<string, unknown>): Map<string, string> {
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(headers)) {
    map.set(k.toLowerCase(), String(v));
  }
  return map;
}

function diffBodyLines(aText: string, bText: string, limit = 24): { kind: "add" | "del"; text: string }[] {
  if (aText === bText) return [];
  const aLines = aText ? aText.split(/\r?\n/) : [];
  const bLines = bText ? bText.split(/\r?\n/) : [];
  const aSet = new Set(aLines);
  const bSet = new Set(bLines);
  const out: { kind: "add" | "del"; text: string }[] = [];
  for (const line of aLines) {
    if (!bSet.has(line)) {
      out.push({ kind: "del", text: line });
      if (out.length >= limit) return out;
    }
  }
  for (const line of bLines) {
    if (!aSet.has(line)) {
      out.push({ kind: "add", text: line });
      if (out.length >= limit) return out;
    }
  }
  return out;
}

export function diffFlows(a: FlowDetail, b: FlowDetail): FlowDiff {
  const hA = normalizeHeaders(a.resp_headers);
  const hB = normalizeHeaders(b.resp_headers);
  const addedHeaders: [string, string][] = [];
  const removedHeaders: [string, string][] = [];
  const changedHeaders: [string, string, string][] = [];

  for (const [k, vA] of hA) {
    if (!hB.has(k)) removedHeaders.push([k, vA]);
    else if (hB.get(k) !== vA) changedHeaders.push([k, vA, hB.get(k) ?? ""]);
  }
  for (const [k, vB] of hB) {
    if (!hA.has(k)) addedHeaders.push([k, vB]);
  }

  const objA = parseJsonObject(a.resp_body_preview);
  const objB = parseJsonObject(b.resp_body_preview);
  let jsonKeys: JsonKeyDiff | null = null;
  if (objA && objB) {
    const keysA = new Set(Object.keys(objA));
    const keysB = new Set(Object.keys(objB));
    const added = [...keysB].filter((k) => !keysA.has(k)).sort();
    const removed = [...keysA].filter((k) => !keysB.has(k)).sort();
    const changed = [...keysA]
      .filter((k) => keysB.has(k) && JSON.stringify(objA[k]) !== JSON.stringify(objB[k]))
      .sort();
    jsonKeys = { added, removed, changed };
  }

  return {
    statusChanged: a.status !== b.status,
    verdictChanged: a.verdict !== b.verdict,
    durationDeltaMs: a.duration_ms != null && b.duration_ms != null ? b.duration_ms - a.duration_ms : null,
    sizeDeltaBytes: UTF8.encode(b.resp_body_preview).byteLength - UTF8.encode(a.resp_body_preview).byteLength,
    addedHeaders: addedHeaders.sort(([x], [y]) => x.localeCompare(y)),
    removedHeaders: removedHeaders.sort(([x], [y]) => x.localeCompare(y)),
    changedHeaders: changedHeaders.sort(([x], [y]) => x.localeCompare(y)),
    jsonKeys,
    bodyDiffLines: diffBodyLines(a.resp_body_preview, b.resp_body_preview),
  };
}
