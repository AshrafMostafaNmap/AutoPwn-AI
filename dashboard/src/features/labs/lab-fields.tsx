// Shared form helpers for Labs and Scope admin editors (hosts map, RoE, autonomy toggle, presets).

import { useState } from "react";

import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { Dropdown } from "../../shared/ui/Dropdown";

export type Exposure = NonNullable<components["schemas"]["LabDetail"]["exposure"]>;
export type ExposureChoice = Exposure | "";
export type Technique = components["schemas"]["Engagement"]["allowed"][number];
export type Rate = components["schemas"]["Engagement"]["rate"];
export type AutonomyMode = components["schemas"]["Engagement"]["autonomy_mode"];
export type StudentSlicePolicy = NonNullable<components["schemas"]["Engagement"]["student_slice_policy"]>;
export type WindowValue = components["schemas"]["Window"] | null;

export const TECHNIQUES: readonly Technique[] = ["discovery", "port_scan", "vuln_scan", "web", "validation"];
export const RATE_OPTIONS = [
  ["quiet", "quiet"],
  ["balanced", "balanced"],
  ["aggressive", "aggressive"],
] as const;
export const EXPOSURE_OPTIONS = [
  ["isolated", "isolated"],
  ["internal", "internal"],
  ["internet", "internet"],
] as const;
export const EXPOSURE_SCOPE_OPTIONS = [
  ["", "Unspecified (none)"],
  ["isolated", "isolated"],
  ["internal", "internal"],
  ["internet", "internet"],
] as const;

const DAY_ITEMS: readonly { idx: number; short: string; label: string }[] = [
  { idx: 0, short: "Mon", label: "Monday" },
  { idx: 1, short: "Tue", label: "Tuesday" },
  { idx: 2, short: "Wed", label: "Wednesday" },
  { idx: 3, short: "Thu", label: "Thursday" },
  { idx: 4, short: "Fri", label: "Friday" },
  { idx: 5, short: "Sat", label: "Saturday" },
  { idx: 6, short: "Sun", label: "Sunday" },
];
const HHMM_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
const SHA256_RE = /^[0-9a-f]{64}$/i;

export interface HostEntry {
  id: number;
  host: string;
  ip: string;
}

interface ParsedNet {
  family: 4 | 6;
  value: bigint;
  prefix: number;
}

function parseIpv4(text: string): bigint | null {
  const parts = text.split(".");
  if (parts.length !== 4) return null;
  let out = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    out = (out << 8n) | BigInt(n);
  }
  return out;
}

function parseIpv6(text: string): bigint | null {
  const raw = text.toLowerCase();
  if (!raw.includes(":")) return null;
  const halves = raw.split("::");
  if (halves.length > 2) return null;
  const expandSide = (side: string): string[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: string[] = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4(tok);
        if (v4 === null) return null;
        out.push(((v4 >> 16n) & 0xffffn).toString(16));
        out.push((v4 & 0xffffn).toString(16));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(tok);
      }
    }
    return out;
  };
  const left = expandSide(halves[0] ?? "");
  const right = halves.length === 2 ? expandSide(halves[1] ?? "") : [];
  if (!left || !right) return null;
  let groups: string[];
  if (halves.length === 2) {
    const missing = 8 - left.length - right.length;
    if (missing < 0) return null;
    groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }
  let val = 0n;
  for (const g of groups) {
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

function parseIpOrCidr(entry: string): ParsedNet | null {
  const trimmed = entry.trim();
  if (!trimmed) return null;
  const slash = trimmed.indexOf("/");
  if (slash !== trimmed.lastIndexOf("/")) return null;
  const addrPart = slash === -1 ? trimmed : trimmed.slice(0, slash);
  const prefixPart = slash === -1 ? null : trimmed.slice(slash + 1);
  if (prefixPart !== null && !/^\d{1,3}$/.test(prefixPart)) return null;

  const v4 = parseIpv4(addrPart);
  if (v4 !== null) {
    const prefix = prefixPart === null ? 32 : Number(prefixPart);
    if (prefix < 0 || prefix > 32) return null;
    const mask = prefix === 0 ? 0n : (((1n << BigInt(prefix)) - 1n) << BigInt(32 - prefix));
    return { family: 4, value: v4 & mask, prefix };
  }

  const v6 = parseIpv6(addrPart);
  if (v6 !== null) {
    const prefix = prefixPart === null ? 128 : Number(prefixPart);
    if (prefix < 0 || prefix > 128) return null;
    const mask = prefix === 0 ? 0n : (((1n << BigInt(prefix)) - 1n) << BigInt(128 - prefix));
    return { family: 6, value: v6 & mask, prefix };
  }
  return null;
}

export function isValidDocSha256(sha: string): boolean {
  const trimmed = sha.trim();
  return trimmed === "" || SHA256_RE.test(trimmed);
}

export function validateScopeEntries(entries: string[], opts?: { requireNonEmpty?: boolean }): string {
  if (opts?.requireNonEmpty && entries.length === 0) {
    return "Enter at least one in-scope IP address or CIDR.";
  }
  for (const e of entries) {
    if (!parseIpOrCidr(e)) {
      return `'${e}' is not a valid IP address or CIDR range.`;
    }
  }
  return "";
}

export function entryInAnyRange(entry: string, ranges: string[]): boolean {
  const target = parseIpOrCidr(entry);
  if (!target) return false;
  for (const raw of ranges) {
    const net = parseIpOrCidr(raw);
    if (!net || net.family !== target.family) continue;
    if (target.prefix < net.prefix) continue;
    const bits = target.family === 4 ? 32 : 128;
    const mask = net.prefix === 0 ? 0n : (((1n << BigInt(net.prefix)) - 1n) << BigInt(bits - net.prefix));
    if ((target.value & mask) === net.value) return true;
  }
  return false;
}

export function defaultWindow(): NonNullable<WindowValue> {
  return { days: [0, 1, 2, 3, 4], start: "09:00", end: "17:00", tz: "UTC" };
}

export function windowValidationError(win: WindowValue): string {
  if (!win) return "";
  if (win.days.length === 0) return "Select at least one active day for the testing window.";
  if (!HHMM_RE.test(win.start) || !HHMM_RE.test(win.end)) {
    return "Testing window start and end times must use HH:MM format (UTC).";
  }
  if (win.start === win.end) return "Testing window start and end times cannot be identical.";
  if (!win.tz.trim()) return "Testing window timezone is required.";
  return "";
}

export function formatWindow(win: WindowValue): string {
  if (!win) return "Always open";
  const dayNames = [...win.days]
    .sort((a, b) => a - b)
    .map((d) => DAY_ITEMS.find((item) => item.idx === d)?.short ?? String(d))
    .join(", ");
  return `${dayNames || "No days"} · ${win.start}–${win.end} (${win.tz})`;
}

export function autonomyLabel(mode: AutonomyMode | undefined): string {
  return mode === "cyber_range_auto" ? "Cyber-Range Autonomous" : "Supervised";
}

export function studentSlicePolicyLabel(policy: StudentSlicePolicy | undefined): string {
  return policy === "lab_scope" ? "Full lab scope" : "Isolated (empty until assigned)";
}

export function duplicateHostnames(entries: HostEntry[]): string[] {
  const seen = new Set<string>();
  const dups = new Set<string>();
  for (const row of entries) {
    const key = row.host.trim().toLowerCase().replace(/\.$/, "");
    if (!key) continue;
    if (seen.has(key)) dups.add(key);
    else seen.add(key);
  }
  return [...dups];
}

export function mapToHostEntries(hosts: Record<string, string>): HostEntry[] {
  return Object.entries(hosts).map(([host, ip], i) => ({ id: i + 1, host, ip }));
}

export function parseHostLines(text: string, startId: number): HostEntry[] {
  const out: HostEntry[] = [];
  let nextId = startId;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const parts = line.split(/[\s,=]+/).filter(Boolean);
    const first = parts[0];
    const second = parts[1];
    if (!first || !second) continue;
    const firstIsIp = /^[\d.:a-fA-F]+$/.test(first) && (first.includes(".") || first.includes(":"));
    const host = firstIsIp ? second : first;
    const ip = firstIsIp ? first : second;
    if (host && ip) out.push({ id: nextId++, host, ip });
  }
  return out;
}

export function hostEntriesToMap(entries: HostEntry[]): { map: Record<string, string>; error: string } {
  const map: Record<string, string> = {};
  for (const row of entries) {
    const host = row.host.trim();
    const ip = row.ip.trim();
    if (!host && !ip) continue;
    if (!host || !ip) return { map, error: "Each host mapping needs both a domain/hostname and an IP address." };
    const key = host.toLowerCase().replace(/\.$/, "");
    if (key in map) {
      return { map, error: `Duplicate hostname '${key}'. Remove or rename the duplicate row before saving.` };
    }
    map[key] = ip;
  }
  return { map, error: "" };
}

export function HostListEditor({
  entries,
  onChange,
}: {
  entries: HostEntry[];
  onChange: (next: HostEntry[]) => void;
}) {
  const [pasteOpen, setPasteOpen] = useState(false);
  const [pasteText, setPasteText] = useState("");
  const dups = duplicateHostnames(entries);
  const nextId = (): number => entries.reduce((m, e) => Math.max(m, e.id), 0) + 1;

  const update = (id: number, key: "host" | "ip", value: string): void => {
    onChange(entries.map((r) => (r.id === id ? { ...r, [key]: value } : r)));
  };
  const remove = (id: number): void => onChange(entries.filter((r) => r.id !== id));
  const add = (): void => onChange([...entries, { id: nextId(), host: "", ip: "" }]);
  const applyPaste = (): void => {
    const parsed = parseHostLines(pasteText, nextId());
    if (parsed.length > 0) {
      const kept = entries.filter((e) => e.host.trim() || e.ip.trim());
      onChange([...kept, ...parsed]);
    }
    setPasteText("");
    setPasteOpen(false);
  };

  return (
    <div className="stack-sm">
      <div className="row row-between wrap gap-2">
        <span className="s13 t2">Domains &amp; hosts (hostname → IP)</span>
        <div className="row gap-1-5">
          <Button variant="g" onClick={() => setPasteOpen((v) => !v)}>{pasteOpen ? "Cancel paste" : "Bulk paste"}</Button>
          <Button onClick={add}>+ Add host</Button>
        </div>
      </div>
      {pasteOpen && (
        <div className="stack-xs">
          <textarea
            className="in mono"
            rows={3}
            placeholder={"dvwa.lab 172.30.66.10\napp.univ.edu 172.30.66.11"}
            aria-label="Bulk paste hosts"
            value={pasteText}
            onChange={(e) => setPasteText(e.target.value)}
          />
          <div className="row"><Button variant="p" onClick={applyPaste}>Add pasted hosts</Button></div>
        </div>
      )}
      {entries.length === 0 && !pasteOpen && (
        <p className="s12 t3">No static host mappings. DNS is used unless you map domains here.</p>
      )}
      {dups.length > 0 && (
        <p className="autonomy-warn" role="status">
          Duplicate hostname{dups.length > 1 ? "s" : ""}: <span className="mono">{dups.join(", ")}</span>. Rename or remove duplicates so one IP does not overwrite another.
        </p>
      )}
      {entries.map((row, idx) => (
        <div key={row.id} className="row gap-2">
          <input
            className="in mono"
            placeholder="domain.lab"
            aria-label={`Hostname ${idx + 1}`}
            value={row.host}
            onChange={(e) => update(row.id, "host", e.target.value)}
          />
          <input
            className="in mono"
            placeholder="172.30.66.10"
            aria-label={`IP address ${idx + 1}`}
            value={row.ip}
            onChange={(e) => update(row.id, "ip", e.target.value)}
          />
          <Button variant="g" aria-label={`Remove host ${idx + 1}`} onClick={() => remove(row.id)}>Remove</Button>
        </div>
      ))}
    </div>
  );
}

export function RoeEditor({
  allowed,
  rate,
  notes,
  autonomyMode,
  autoApproveIntrusive,
  studentSlicePolicy = "isolated",
  onAllowed,
  onRate,
  onNotes,
  onAutonomyMode,
  onAutoApproveIntrusive,
  onStudentSlicePolicy,
}: {
  allowed: Technique[];
  rate: Rate;
  notes: string;
  autonomyMode: AutonomyMode;
  autoApproveIntrusive: boolean;
  studentSlicePolicy?: StudentSlicePolicy;
  onAllowed: (next: Technique[]) => void;
  onRate: (next: Rate) => void;
  onNotes: (next: string) => void;
  onAutonomyMode: (next: AutonomyMode) => void;
  onAutoApproveIntrusive: (next: boolean) => void;
  onStudentSlicePolicy?: (next: StudentSlicePolicy) => void;
}) {
  const toggle = (t: Technique): void => {
    onAllowed(allowed.includes(t) ? allowed.filter((x) => x !== t) : [...allowed, t]);
  };
  return (
    <div className="stack-sm">
      <div className="stack-xs">
        <span className="s13 t2">Allowed techniques</span>
        <div className="row wrap gap-2-5">
          {TECHNIQUES.map((t) => (
            <label key={t} className="row s13 gap-1-5 pointer">
              <input type="checkbox" checked={allowed.includes(t)} onChange={() => toggle(t)} />
              <span className="mono">{t}</span>
            </label>
          ))}
        </div>
      </div>

      <div className="row wrap gap-3">
        <div className="min-w-180">
          <Dropdown
            label="Rate"
            ariaLabel="RoE rate"
            value={rate}
            options={RATE_OPTIONS}
            onChange={onRate}
          />
        </div>
        <label className="field sp min-w-220">
          <span className="field-lbl">Rules notes (optional)</span>
          <input className="in" aria-label="RoE notes" value={notes} onChange={(e) => onNotes(e.target.value)} placeholder="e.g. No DoS, lab hours only" />
        </label>
      </div>

      <div className="autonomy-box">
        <div className="row wrap row-between gap-2">
          <span className="s13 b">Autonomy mode</span>
          <div className="tabs" role="group" aria-label="Autonomy mode">
            <button
              type="button"
              className={`tab${autonomyMode === "supervised" ? " on" : ""}`}
              aria-pressed={autonomyMode === "supervised"}
              onClick={() => onAutonomyMode("supervised")}
            >
              Supervised
            </button>
            <button
              type="button"
              className={`tab${autonomyMode === "cyber_range_auto" ? " on" : ""}`}
              aria-pressed={autonomyMode === "cyber_range_auto"}
              onClick={() => onAutonomyMode("cyber_range_auto")}
            >
              Cyber-Range Autonomous
            </button>
          </div>
        </div>

        <label className="row s13 gap-2 pointer">
          <input
            type="checkbox"
            checked={autoApproveIntrusive}
            onChange={(e) => onAutoApproveIntrusive(e.target.checked)}
          />
          <span>Auto-approve intrusive checks inside authorized scope</span>
        </label>

        {autonomyMode === "cyber_range_auto" && (
          <p className="autonomy-warn" role="note">
            Isolated cyber range only (<span className="mono">172.30.66.0/24</span>): permitted in-scope plans and tool calls auto-approve and are audited. <span className="mono">Policy.check</span> and resolved-IP scope enforcement remain active at all times.
          </p>
        )}
      </div>

      {onStudentSlicePolicy && (
        <div className="autonomy-box">
          <div className="row wrap row-between gap-2">
            <span className="s13 b">Default slice for new students</span>
            <div className="tabs" role="group" aria-label="Default student slice policy">
              <button
                type="button"
                className={`tab${studentSlicePolicy === "isolated" ? " on" : ""}`}
                aria-pressed={studentSlicePolicy === "isolated"}
                onClick={() => onStudentSlicePolicy("isolated")}
              >
                Isolated (empty)
              </button>
              <button
                type="button"
                className={`tab${studentSlicePolicy === "lab_scope" ? " on" : ""}`}
                aria-pressed={studentSlicePolicy === "lab_scope"}
                onClick={() => onStudentSlicePolicy("lab_scope")}
              >
                Full lab scope
              </button>
            </div>
          </div>
          {studentSlicePolicy === "lab_scope" ? (
            <p className="autonomy-warn" role="note">
              New students added via CSV import, join approval, or manual addition without a slice will inherit the entire lab scope. Choose <strong>Isolated (empty)</strong> for per-student separation.
            </p>
          ) : (
            <p className="s12 t3">
              New students start with an empty slice (read-only) until a supervisor or admin assigns targets in Members.
            </p>
          )}
        </div>
      )}
    </div>
  );
}

export function TimeWindowEditor({
  value,
  onChange,
}: {
  value: WindowValue;
  onChange: (next: WindowValue) => void;
}) {
  const toggleDay = (dayIdx: number): void => {
    if (!value) return;
    const nextDays = value.days.includes(dayIdx)
      ? value.days.filter((d) => d !== dayIdx)
      : [...value.days, dayIdx].sort((a, b) => a - b);
    onChange({ ...value, days: nextDays });
  };

  return (
    <div className="autonomy-box">
      <div className="row wrap row-between gap-2">
        <span className="s13 b">Testing window (UTC)</span>
        <div className="tabs" role="group" aria-label="Testing window mode">
          <button
            type="button"
            className={`tab${value === null ? " on" : ""}`}
            aria-pressed={value === null}
            onClick={() => onChange(null)}
          >
            Always open
          </button>
          <button
            type="button"
            className={`tab${value !== null ? " on" : ""}`}
            aria-pressed={value !== null}
            onClick={() => onChange(value ?? defaultWindow())}
          >
            Custom schedule
          </button>
        </div>
      </div>

      {value && (
        <div className="stack-sm">
          <div className="row wrap gap-2" role="group" aria-label="Active days">
            {DAY_ITEMS.map((d) => (
              <label key={d.idx} className="row s13 gap-1-5 pointer">
                <input
                  type="checkbox"
                  aria-label={d.label}
                  checked={value.days.includes(d.idx)}
                  onChange={() => toggleDay(d.idx)}
                />
                <span>{d.short}</span>
              </label>
            ))}
          </div>
          <div className="row wrap gap-3">
            <label className="field">
              <span className="field-lbl">Start (UTC)</span>
              <input
                className="in mono w-120"
                type="time"
                aria-label="Window start (UTC)"
                value={value.start}
                onChange={(e) => onChange({ ...value, start: e.target.value })}
              />
            </label>
            <label className="field">
              <span className="field-lbl">End (UTC)</span>
              <input
                className="in mono w-120"
                type="time"
                aria-label="Window end (UTC)"
                value={value.end}
                onChange={(e) => onChange({ ...value, end: e.target.value })}
              />
            </label>
            <label className="field">
              <span className="field-lbl">Timezone</span>
              <input
                className="in mono w-120"
                aria-label="Window timezone"
                value={value.tz}
                onChange={(e) => onChange({ ...value, tz: e.target.value })}
              />
            </label>
          </div>
          <p className="s12 t3">End time earlier than start time runs past midnight on the starting day.</p>
        </div>
      )}
    </div>
  );
}
