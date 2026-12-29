// Lazy-loaded DevTools browser panel inside Inspector: Application, Sources, Console, Network,
// and chronological ShotsFilmstrip with authenticated lightbox navigation.

import { useMemo, useState } from "react";

import type { components } from "../../../shared/api/schema";
import { ApplicationView } from "./ApplicationView";
import { ConsoleView } from "./ConsoleView";
import {
  buildShotItems,
  formatCapturedAt,
  formatSafeText,
  type DevToolsEnvelope,
} from "./envelopes";
import { ShotsFilmstrip } from "./ShotsFilmstrip";
import { SourcesView } from "./SourcesView";

type ToolRun = components["schemas"]["AgentToolRun"];
type SubTab = "application" | "sources" | "console" | "network";

function NetworkView({
  envelopes,
  runs,
  onJumpToFlow,
}: {
  envelopes: DevToolsEnvelope[];
  runs: ToolRun[];
  onJumpToFlow?: (flowId: number) => void;
}) {
  const flowRuns = runs.filter((r) => r.flow_id != null);
  if (envelopes.length === 0 && flowRuns.length === 0) {
    return <p className="devtools-empty">No browser network captures linked yet. Run browser_inspect_network or browse an in-scope target.</p>;
  }

  return (
    <div className="col devtools-body">
      {flowRuns.length > 0 && (
        <section className="card col devtools-card">
          <span className="s12 t3">Linked HTTP flows</span>
          <ol className="col" style={{ gap: 6 }}>
            {flowRuns.map((r) => (
              <li key={r.id} className="row" style={{ gap: 8 }}>
                <span className="mono s12 b el sp">{r.tool}</span>
                {r.duration_ms != null && <span className="mono s12 t3 num">{Math.round(r.duration_ms)} ms</span>}
                {r.flow_id != null && onJumpToFlow && (
                  <button
                    type="button"
                    className="btn g s12 devtools-jump"
                    onClick={() => onJumpToFlow(r.flow_id!)}
                  >
                    Flow #{r.flow_id}
                  </button>
                )}
              </li>
            ))}
          </ol>
        </section>
      )}
      {envelopes.map((env, idx) => (
        <section key={`${env.origin}-${env.captured_at}-${idx}`} className="card col devtools-card">
          <div className="row devtools-meta">
            <span className="b mono s12">{env.subkind || "network"}</span>
            {env.origin && <span className="mono s12 t3 el sp">{env.origin}</span>}
            {!env.origin && <span className="sp" />}
            {env.truncated && <span className="chip s12">truncated</span>}
            {env.captured_at && <span className="s12 t3 mono">{formatCapturedAt(env.captured_at)}</span>}
            {env.flow_id != null && onJumpToFlow && (
              <button
                type="button"
                className="btn g s12 devtools-jump"
                onClick={() => onJumpToFlow(env.flow_id!)}
              >
                Flow #{env.flow_id}
              </button>
            )}
          </div>
          <pre className="raw mono">{formatSafeText(env.data)}</pre>
        </section>
      ))}
    </div>
  );
}

export default function BrowserPanel({
  sessionId,
  runs,
  envelopes = [],
  onJumpToFlow,
}: {
  sessionId: string;
  runs: ToolRun[];
  envelopes?: DevToolsEnvelope[];
  onJumpToFlow?: (flowId: number) => void;
}) {
  const [subTab, setSubTab] = useState<SubTab>("application");

  const appEnvs = useMemo(() => envelopes.filter((e) => e.kind === "devtools.application"), [envelopes]);
  const srcEnvs = useMemo(() => envelopes.filter((e) => e.kind === "devtools.sources"), [envelopes]);
  const conEnvs = useMemo(() => envelopes.filter((e) => e.kind === "devtools.console"), [envelopes]);
  const netEnvs = useMemo(() => envelopes.filter((e) => e.kind === "devtools.network"), [envelopes]);
  const shots = useMemo(() => buildShotItems(runs, envelopes), [runs, envelopes]);

  const tabBtn = (id: SubTab, label: string, count: number) => (
    <button
      key={id}
      type="button"
      role="tab"
      aria-selected={subTab === id}
      className={`devtools-tab${subTab === id ? " on" : ""}`}
      onClick={() => setSubTab(id)}
    >
      <span>{label}</span>
      {count > 0 && <span className="s12 t3 num">{count}</span>}
    </button>
  );

  const flowRunCount = runs.filter((r) => r.flow_id != null).length;

  return (
    <div className="col" style={{ minHeight: 0 }}>
      <div className="devtools-tabs" role="tablist" aria-label="Browser DevTools tabs">
        {tabBtn("application", "Application", appEnvs.length)}
        {tabBtn("sources", "Sources", srcEnvs.length)}
        {tabBtn("console", "Console", conEnvs.length)}
        {tabBtn("network", "Network", netEnvs.length + flowRunCount)}
      </div>
      <div className="devtools-pane">
        {subTab === "application" && <ApplicationView envelopes={appEnvs} onJumpToFlow={onJumpToFlow} />}
        {subTab === "sources" && <SourcesView envelopes={srcEnvs} onJumpToFlow={onJumpToFlow} />}
        {subTab === "console" && <ConsoleView envelopes={conEnvs} onJumpToFlow={onJumpToFlow} />}
        {subTab === "network" && <NetworkView envelopes={netEnvs} runs={runs} onJumpToFlow={onJumpToFlow} />}
      </div>
      <ShotsFilmstrip sessionId={sessionId} shots={shots} />
    </div>
  );
}
