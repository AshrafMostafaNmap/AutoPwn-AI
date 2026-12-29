// Recorded HTTP traffic history (P11) with filtering, safe curl export, A/B diffing, and replay prefill.

import { memo, useEffect, useMemo, useRef, useState } from "react";

import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { Dropdown } from "../../shared/ui/Dropdown";
import { Spinner } from "../../shared/ui/Spinner";
import { diffFlows, filterFlows, flowToCurl } from "./flow-diff";

type Flow = components["schemas"]["Flow"];
type FlowDetail = components["schemas"]["FlowDetail"];

function formatInitiator(meta: Record<string, unknown>): string {
  const init = meta.initiator;
  if (!init || typeof init !== "object") return "";
  const rec = init as Record<string, unknown>;
  const parts: string[] = [];
  if (typeof rec.type === "string" && rec.type) parts.push(rec.type);
  if (typeof rec.url === "string" && rec.url) {
    const line = typeof rec.lineNumber === "number" ? `:${rec.lineNumber}` : "";
    parts.push(`${rec.url}${line}`);
  }
  return parts.join(" · ");
}

function signed(n: number, unit: string): string {
  return `${n >= 0 ? "+" : ""}${n} ${unit}`;
}

function FlowDiffCard({ a, b, onClear }: { a: FlowDetail; b: FlowDetail; onClear: () => void }) {
  const diff = useMemo(() => diffFlows(a, b), [a, b]);
  const hasHeaders = diff.addedHeaders.length > 0 || diff.removedHeaders.length > 0 || diff.changedHeaders.length > 0;
  const hasJson = diff.jsonKeys && (
    diff.jsonKeys.added.length > 0 || diff.jsonKeys.removed.length > 0 || diff.jsonKeys.changed.length > 0
  );
  return (
    <section className="card col" style={{ padding: 10, gap: 8, fontSize: 12 }} aria-label="Flow comparison">
      <div className="row">
        <span className="b mono">Diff #{a.id} → #{b.id}</span>
        <span className="sp" />
        <Button variant="g" onClick={onClear}>Clear</Button>
      </div>
      <div className="kv">
        <span>Status</span><span className="mono num">{a.status ?? "—"} → {b.status ?? "—"}</span>
        <span>Size delta</span><span className="mono num">{signed(diff.sizeDeltaBytes, "B")}</span>
        {diff.durationDeltaMs !== null && (
          <><span>Duration</span><span className="mono num">{signed(diff.durationDeltaMs, "ms")}</span></>
        )}
        {diff.verdictChanged && (
          <><span>Verdict</span><span>{a.verdict} → {b.verdict}</span></>
        )}
      </div>
      {hasHeaders && (
        <div className="col" style={{ gap: 3 }}>
          <span className="s12 t3">Header changes</span>
          <pre className="raw mono">
            {[
              ...diff.changedHeaders.map(([k, va, vb]) => `~ ${k}: ${va} → ${vb}`),
              ...diff.addedHeaders.map(([k, v]) => `+ ${k}: ${v}`),
              ...diff.removedHeaders.map(([k, v]) => `- ${k}: ${v}`),
            ].join("\n")}
          </pre>
        </div>
      )}
      {hasJson && diff.jsonKeys && (
        <div className="col" style={{ gap: 3 }}>
          <span className="s12 t3">JSON keys</span>
          <pre className="raw mono">
            {[
              ...diff.jsonKeys.changed.map((k) => `~ ${k}`),
              ...diff.jsonKeys.added.map((k) => `+ ${k}`),
              ...diff.jsonKeys.removed.map((k) => `- ${k}`),
            ].join("\n")}
          </pre>
        </div>
      )}
      {diff.bodyDiffLines.length > 0 && (
        <div className="col" style={{ gap: 3 }}>
          <span className="s12 t3">Body diff</span>
          <pre className="raw mono">
            {diff.bodyDiffLines.map((l) => `${l.kind === "add" ? "+" : "-"} ${l.text}`).join("\n")}
          </pre>
        </div>
      )}
    </section>
  );
}

export const HttpFlowList = memo(function HttpFlowList({
  flows,
  selected,
  onSelect,
  onPrefill,
}: {
  flows: Flow[] | null;
  selected: FlowDetail | null;
  onSelect: (id: number) => void;
  onPrefill?: (text: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [method, setMethod] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [pairA, setPairA] = useState<FlowDetail | null>(null);
  const [pairB, setPairB] = useState<FlowDetail | null>(null);
  const copyTimer = useRef<number | undefined>(undefined);

  useEffect(() => () => {
    if (copyTimer.current !== undefined) window.clearTimeout(copyTimer.current);
  }, []);

  const methods = useMemo(() => {
    if (!flows) return [];
    return [...new Set(flows.map((f) => f.method.toUpperCase()))].sort();
  }, [flows]);

  const visible = useMemo(() => {
    if (!flows) return [];
    return filterFlows(flows, query, method, statusFilter);
  }, [flows, query, method, statusFilter]);

  if (flows === null) {
    return <div style={{ padding: "8px 10px" }}><Spinner>Loading flows…</Spinner></div>;
  }
  if (flows.length === 0) {
    return <p className="s13 t3" style={{ padding: "8px 10px" }}>No HTTP traffic recorded for this session yet. Traffic from scoped HTTP and browser tools appears here.</p>;
  }

  const pickForDiff = (slot: "A" | "B", flow: FlowDetail): void => {
    if (slot === "A") setPairA(flow);
    else setPairB(flow);
  };

  const copyCurl = (flow: FlowDetail): void => {
    void navigator.clipboard?.writeText(flowToCurl(flow)).then(() => {
      setCopiedId(flow.id);
      if (copyTimer.current !== undefined) window.clearTimeout(copyTimer.current);
      copyTimer.current = window.setTimeout(() => {
        copyTimer.current = undefined;
        setCopiedId((cur) => (cur === flow.id ? null : cur));
      }, 1500);
    }).catch(() => undefined);
  };

  return (
    <div className="col" style={{ gap: 10 }}>
      <div className="col" style={{ gap: 6 }}>
        <input
          className="in mono s12"
          style={{ height: 30 }}
          aria-label="Filter flows"
          placeholder="Filter URL or host…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <div className="row" style={{ gap: 6 }}>
          <Dropdown
            ariaLabel="Filter by method"
            value={method}
            options={[["ALL", "All methods"], ...methods.map((m) => [m, m] as const)]}
            onChange={setMethod}
            className="dd"
          />
          <Dropdown
            ariaLabel="Filter by status"
            value={statusFilter}
            options={[
              ["ALL", "All status"],
              ["allowed", "Allowed"],
              ["denied", "Denied"],
              ["errors", "4xx / 5xx"],
            ]}
            onChange={setStatusFilter}
            className="dd"
          />
        </div>
      </div>

      {pairA && pairB ? (
        <FlowDiffCard a={pairA} b={pairB} onClear={() => { setPairA(null); setPairB(null); }} />
      ) : (pairA || pairB) ? (
        <div className="row s12 t3" style={{ padding: "0 2px" }}>
          <span className="sp mono">
            {pairA ? `Compare A: #${pairA.id} — select B to diff` : `Compare B: #${pairB?.id} — select A to diff`}
          </span>
          <Button variant="g" onClick={() => { setPairA(null); setPairB(null); }}>Clear</Button>
        </div>
      ) : null}

      {visible.length === 0 ? (
        <p className="s13 t3" style={{ padding: "8px 10px" }}>No recorded flows match the current filter.</p>
      ) : (
        <ol>
          {visible.map((f) => {
            const open = selected?.id === f.id;
            const initiator = open && selected ? formatInitiator(selected.meta) : "";
            return (
              <li key={f.id} style={{ padding: "2px 0" }}>
                <button type="button" className="tkb" style={{ alignItems: "center", gap: 8, fontSize: 13 }}
                  onClick={() => onSelect(f.id)} aria-expanded={open}>
                  <span className={`sq ${f.verdict === "denied" ? "bad" : "done"}`} role="img" aria-label={f.verdict} style={{ margin: 0 }} />
                  <span className="mono s12 b">{f.method}</span>
                  <span className="el sp mono s12">{f.url}</span>
                  <span className="s12 t3 num">{f.status ?? "—"}</span>
                  {f.verdict === "denied" && <span className="s12" style={{ color: "var(--bad)" }}>denied</span>}
                </button>
                {open && selected && (
                  <div className="col" style={{ gap: 8, padding: "6px 8px 12px 24px", fontSize: 12 }}>
                    <div className="row" style={{ flexWrap: "wrap", gap: 4 }}>
                      <Button variant="g" onClick={() => copyCurl(selected)}>
                        {copiedId === selected.id ? "Copied" : "Copy curl"}
                      </Button>
                      <Button variant={pairA?.id === selected.id ? "p" : "g"} onClick={() => pickForDiff("A", selected)}>
                        Compare A
                      </Button>
                      <Button variant={pairB?.id === selected.id ? "p" : "g"} onClick={() => pickForDiff("B", selected)}>
                        Compare B
                      </Button>
                      {onPrefill && (
                        <>
                          <Button variant="g" onClick={() => onPrefill(`Replay recorded flow #${selected.id} using @http_replay `)}>
                            Replay
                          </Button>
                          <Button variant="g" onClick={() => onPrefill(`Review recorded flow #${selected.id} and propose a controlled mutation using @http_replay_mutate `)}>
                            Mutate
                          </Button>
                        </>
                      )}
                    </div>
                    <div className="kv">
                      <span>IP</span><span className="mono">{selected.ip || "—"}</span>
                      <span>Verdict</span><span>{selected.verdict}{selected.reason ? ` (${selected.reason})` : ""}</span>
                      <span>Duration</span><span className="num">{selected.duration_ms != null ? `${selected.duration_ms} ms` : "—"}</span>
                      {initiator && (<><span>Initiator</span><span className="mono el" title={initiator}>{initiator}</span></>)}
                    </div>
                    {Object.keys(selected.req_headers).length > 0 && (
                      <div className="col" style={{ gap: 3 }}>
                        <span className="s12 t3">Request headers</span>
                        <pre className="raw mono flow-raw">
                          {Object.entries(selected.req_headers).map(([k, v]) => `${k}: ${String(v)}`).join("\n")}
                        </pre>
                      </div>
                    )}
                    {Object.keys(selected.resp_headers).length > 0 && (
                      <div className="col" style={{ gap: 3 }}>
                        <span className="s12 t3">Response headers</span>
                        <pre className="raw mono flow-raw">
                          {Object.entries(selected.resp_headers).map(([k, v]) => `${k}: ${String(v)}`).join("\n")}
                        </pre>
                      </div>
                    )}
                    {selected.req_body_preview && (
                      <div className="col" style={{ gap: 3 }}>
                        <span className="s12 t3">Request body</span>
                        <pre className="raw mono flow-raw">{selected.req_body_preview}</pre>
                      </div>
                    )}
                    {selected.resp_body_preview && (
                      <div className="col" style={{ gap: 3 }}>
                        <span className="s12 t3">Response body</span>
                        <pre className="raw mono flow-raw">{selected.resp_body_preview}</pre>
                      </div>
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
});
