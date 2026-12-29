// Right-side chat inspector with native .tab/.tab.on buttons: Tasks, Browser (lazy DevTools),
// HTTP (P11), and Context (Feature C: autonomy mode, permitted tools.* capabilities, active tools).

import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";

import { cachedFetch } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { ArtifactImage } from "./ArtifactImage";
import {
  buildShotItems,
  collectBrowserEnvelopeShas,
  parseDevToolsEnvelope,
  type DevToolsEnvelope,
} from "./devtools/envelopes";
import { HttpFlowList } from "./HttpFlowList";
import { PlanDiffNote } from "./PlanCard";
import { type Store, tasksOf, useSlice } from "./session-store";
import { MODE_LABEL } from "./status";
import { TaskRow } from "./TaskRow";

const BrowserPanel = lazy(() => import("./devtools/BrowserPanel"));

type ToolRun = components["schemas"]["AgentToolRun"];
type Flow = components["schemas"]["Flow"];
type FlowDetail = components["schemas"]["FlowDetail"];
type AgentToolInfo = components["schemas"]["AgentToolInfo"];
type AvailableModel = components["schemas"]["AvailableModel"];
export type InspectorTab = "plan" | "browser" | "http" | "context";

function autonomyLabel(mode: string): string {
  return mode === "cyber_range_auto" ? "Cyber-range autonomous" : "Supervised";
}

export function Inspector({
  store,
  sessionId,
  labId = null,
  labName,
  autonomyMode,
  autoApproveIntrusive = false,
  effectivePermissions,
  envelopes = [],
  activeTab,
  onTabChange,
  canApprove = false,
  onApprove,
  onChangePlan,
  onRequestPlanChange,
  onClose,
  onCompact,
  onPrefill,
}: {
  store: Store;
  sessionId: string;
  labId?: string | null;
  labName?: string;
  autonomyMode?: string;
  autoApproveIntrusive?: boolean;
  effectivePermissions?: Record<string, string>;
  envelopes?: DevToolsEnvelope[];
  activeTab?: InspectorTab;
  onTabChange?: (tab: InspectorTab) => void;
  canApprove?: boolean;
  onApprove?: (rev: number) => void;
  onChangePlan?: () => void;
  onRequestPlanChange?: (note: string) => void;
  onClose: () => void;
  onCompact?: () => Promise<void>;
  onPrefill?: (text: string) => void;
}) {
  const plan = useSlice(store, (s) => s.plan);
  const planRev = useSlice(store, (s) => s.planRev);
  const approvedRev = useSlice(store, (s) => s.approvedRev);
  const sessionStatus = useSlice(store, (s) => s.status);
  const mode = useSlice(store, (s) => s.mode);
  const modelId = useSlice(store, (s) => s.modelId);
  const storeAutonomy = useSlice(store, (s) => s.autonomyMode);
  const memory = useSlice(store, (s) => s.memory);
  const steps = useSlice(store, (s) => s.steps);
  const context = useSlice(store, (s) => s.context);

  const [internalTab, setInternalTab] = useState<InspectorTab>("plan");
  const tab = activeTab ?? internalTab;
  const setTab = useCallback((next: InspectorTab): void => {
    setInternalTab(next);
    onTabChange?.(next);
  }, [onTabChange]);
  const [editingPlan, setEditingPlan] = useState(false);
  const [revNote, setRevNote] = useState("");
  const revInputRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (editingPlan) revInputRef.current?.focus();
  }, [editingPlan]);
  const [runs, setRuns] = useState<ToolRun[]>([]);
  const [flows, setFlows] = useState<Flow[] | null>(null);
  const [catalogTools, setCatalogTools] = useState<AgentToolInfo[]>([]);
  const [models, setModels] = useState<AvailableModel[]>([]);
  const [fetchedEnvs, setFetchedEnvs] = useState<{ sessionId: string; items: DevToolsEnvelope[] }>({ sessionId, items: [] });
  const envCacheRef = useRef<Map<string, DevToolsEnvelope | null>>(new Map());
  const [open, setOpen] = useState<string | null>(null);
  const [selectedFlow, setSelectedFlow] = useState<FlowDetail | null>(null);
  const [compacting, setCompacting] = useState(false);
  const stepsKey = steps.map((s) => `${s.id}:${s.status}`).join(",");
  const envelopeShasKey = useMemo(() => collectBrowserEnvelopeShas(runs).join(","), [runs]);

  const loadRuns = useCallback((): void => {
    void client.GET("/api/agent/sessions/{session_id}/tool-runs", {
      params: { path: { session_id: sessionId }, query: { limit: 200 } },
    })
      .then(({ data }) => { if (data) setRuns(data.items); })
      .catch(() => undefined);
  }, [sessionId]);
  useEffect(loadRuns, [loadRuns, stepsKey]);

  const loadFlows = useCallback((): void => {
    if (tab !== "http" && tab !== "browser") return;
    void client.GET("/api/agent/sessions/{session_id}/flows", { params: { path: { session_id: sessionId } } })
      .then(({ data }) => { setFlows(data ? data.items : []); })
      .catch(() => { setFlows([]); });
  }, [sessionId, tab]);
  useEffect(loadFlows, [loadFlows, stepsKey]);

  useEffect(() => {
    if (tab !== "browser" || !envelopeShasKey) return;
    const shas = envelopeShasKey.split(",");
    const cache = envCacheRef.current;
    const collect = (): DevToolsEnvelope[] => {
      const items: DevToolsEnvelope[] = [];
      for (const sha of shas) {
        const hit = cache.get(`${sessionId}:${sha}`);
        if (hit) items.push(hit);
      }
      return items;
    };
    const cached = collect();
    setFetchedEnvs((prev) => (
      prev.sessionId === sessionId
        && prev.items.length === cached.length
        && prev.items.every((item, i) => item === cached[i])
        ? prev
        : { sessionId, items: cached }
    ));
    const toFetch = shas.filter((sha) => !cache.has(`${sessionId}:${sha}`));
    if (toFetch.length === 0) return;

    let alive = true;
    const controller = new AbortController();
    void Promise.all(
      toFetch.map(async (sha) => {
        const key = `${sessionId}:${sha}`;
        try {
          const res = await client.GET("/api/agent/sessions/{session_id}/artifacts/{sha}/json", {
            params: { path: { session_id: sessionId, sha } },
            signal: controller.signal,
          });
          if (!alive || controller.signal.aborted) return;
          if (res.error) {
            const status = res.response?.status;
            if (status === undefined || status === 400 || status === 404) cache.set(key, null);
            return;
          }
          cache.set(key, parseDevToolsEnvelope(res.data));
        } catch {
          // Abort or transient failure: skip caching so reopening retries.
        }
      }),
    ).then(() => {
      if (!alive || controller.signal.aborted) return;
      setFetchedEnvs({ sessionId, items: collect() });
    });
    return () => {
      alive = false;
      controller.abort();
    };
  }, [sessionId, tab, envelopeShasKey]);

  useEffect(() => {
    if (tab !== "context") return;
    let alive = true;
    void cachedFetch("agent:tools", () => client.GET("/api/agent/tools").then((r) => r.data))
      .then((data) => { if (alive && Array.isArray(data)) setCatalogTools(data); })
      .catch(() => undefined);
    if (labId) {
      void cachedFetch(
        `llm:avail:${labId}`,
        () => client.GET("/api/llm/available", { params: { query: { lab_id: labId } } }).then((r) => r.data),
      )
        .then((data) => { if (alive && Array.isArray(data)) setModels(data); })
        .catch(() => undefined);
    }
    return () => { alive = false; };
  }, [tab, labId]);

  const inspectFlow = useCallback((flowId: number): void => {
    if (selectedFlow?.id === flowId) { setSelectedFlow(null); return; }
    void client.GET("/api/agent/flows/{flow_id}", { params: { path: { flow_id: flowId } } })
      .then(({ data }) => { if (data) setSelectedFlow(data); })
      .catch(() => undefined);
  }, [selectedFlow?.id]);

  const jumpToFlow = useCallback((flowId: number): void => {
    setTab("http");
    void client.GET("/api/agent/flows/{flow_id}", { params: { path: { flow_id: flowId } } })
      .then(({ data }) => { if (data) setSelectedFlow(data); })
      .catch(() => undefined);
  }, [setTab]);

  const mergedEnvelopes = useMemo(() => {
    const extra = fetchedEnvs.sessionId === sessionId ? fetchedEnvs.items : [];
    if (envelopes.length === 0) return extra;
    if (extra.length === 0) return envelopes;
    return [...envelopes, ...extra];
  }, [envelopes, fetchedEnvs, sessionId]);

  const shots = useMemo(() => buildShotItems(runs, mergedEnvelopes), [runs, mergedEnvelopes]);

  const modelContextTokens = useMemo(() => {
    if (!modelId) return null;
    const match = models.find((m) => m.id === modelId);
    return match && typeof match.context === "number" && match.context > 0 ? match.context : null;
  }, [models, modelId]);

  const permittedCaps = useMemo(() => {
    if (!effectivePermissions) return [];
    return Object.entries(effectivePermissions)
      .filter(([k, v]) => k.startsWith("tools.") && v !== "none")
      .sort(([a], [b]) => a.localeCompare(b));
  }, [effectivePermissions]);

  const activeTools = useMemo(() => {
    const names = new Set<string>();
    for (const key of ["active_tools", "activated_tools"]) {
      const list = memory[key];
      if (Array.isArray(list)) {
        for (const name of list) if (typeof name === "string" && name) names.add(name);
      }
    }
    for (const r of runs) if (r.tool) names.add(r.tool);
    if (names.size === 0 && catalogTools.length > 0 && effectivePermissions) {
      for (const t of catalogTools) {
        if (!t.modes.includes(mode)) continue;
        if (t.capability && effectivePermissions[t.capability] === "none") continue;
        names.add(t.name);
      }
    }
    return [...names].sort();
  }, [memory, runs, catalogTools, effectivePermissions, mode]);

  const effectiveAutonomy = autonomyMode ?? storeAutonomy ?? "supervised";
  const allTasks = tasksOf(plan);
  const doneTasks = allTasks.filter((t) => t.status === "done" || t.status === "skipped").length;
  const awaitingPlan = !!plan && planRev > (approvedRev ?? 0);

  const submitRevision = (e: FormEvent): void => {
    e.preventDefault();
    const text = revNote.trim();
    if (!text) return;
    setRevNote("");
    setEditingPlan(false);
    if (onRequestPlanChange) onRequestPlanChange(text);
    else onChangePlan?.();
  };

  const tabBtn = (id: InspectorTab, label: string) => (
    <button key={id} type="button" role="tab" aria-selected={tab === id} onClick={() => setTab(id)}
      className={`tab${tab === id ? " on" : ""}`}>{label}</button>
  );

  return (
    <aside className="insp" aria-label="Inspector">
      <div className="row insp-head">
        <div role="tablist" aria-label="Inspector tabs" className="row insp-tabs">
          {tabBtn("plan", "Plan")}
          {tabBtn("browser", "Browser")}
          {tabBtn("http", "HTTP")}
          {tabBtn("context", "Context")}
        </div>
        <span className="sp" />
        <button type="button" className="ib" aria-label="Close inspector panel" onClick={onClose}><Icon path={ICONS_EXTRA.x} /></button>
      </div>
      <div className="scroll" style={{ flex: 1, padding: "8px 12px 20px" }}>
        {tab === "plan" && (!plan || allTasks.length === 0
          ? <p className="s13 t3" style={{ padding: "8px 10px" }}>The plan appears here once the agent proposes one.</p>
          : (
            <>
              <div className="col insp-plan-head">
                <div className="row wrap gap-2" style={{ alignItems: "center" }}>
                  <span className="sb s13">Plan</span>
                  {planRev > 0 && <span className="chip mono s12">Rev {planRev}</span>}
                  <span className={`chip s12 num${awaitingPlan ? " warn" : " ac"}`}>
                    {awaitingPlan ? "Needs approval" : `Approved · ${doneTasks}/${allTasks.length}`}
                  </span>
                </div>
                {plan.goal && <p className="s13 t2">{plan.goal}</p>}
                <PlanDiffNote store={store} />
                {canApprove && editingPlan && (
                  <form onSubmit={submitRevision} className="col" style={{ gap: 6, marginTop: 2 }}>
                    <input
                      ref={revInputRef}
                      className="in s13"
                      aria-label="Plan revision details"
                      placeholder="Describe what to change (targets, tools, depth)…"
                      value={revNote}
                      onChange={(e) => setRevNote(e.target.value)}
                    />
                    <div className="row" style={{ gap: 6 }}>
                      <Button variant="p" type="submit" disabled={!revNote.trim() || sessionStatus === "running"}>
                        Send revision
                      </Button>
                      <Button variant="g" type="button" onClick={() => { setEditingPlan(false); setRevNote(""); }}>
                        Cancel
                      </Button>
                    </div>
                  </form>
                )}
                {awaitingPlan && canApprove && !editingPlan && onApprove && (
                  <div className="row wrap" style={{ gap: 6, marginTop: 2 }}>
                    <Button variant="p" type="button" disabled={sessionStatus === "running"} onClick={() => onApprove(planRev)}>
                      Approve plan
                    </Button>
                    <Button
                      variant="g"
                      type="button"
                      onClick={() => { if (onRequestPlanChange) setEditingPlan(true); else onChangePlan?.(); }}
                    >
                      Change plan
                    </Button>
                  </div>
                )}
                {!awaitingPlan && canApprove && !editingPlan && onRequestPlanChange && (
                  <div className="row" style={{ gap: 6, marginTop: 2 }}>
                    <Button variant="g" type="button" onClick={() => setEditingPlan(true)}>Revise plan</Button>
                  </div>
                )}
              </div>
              {plan.phases.map((ph) => (
                <section key={ph.title} className="ph">
                  <h3 className="s12 t3" style={{ fontWeight: 500, padding: "0 10px 4px" }}>{ph.title}</h3>
                  <ol>
                    {ph.tasks.map((t) => (
                      <TaskRow key={t.id} task={t} runs={runs.filter((r) => r.task_ref === t.id)} sessionId={sessionId}
                        open={open === t.id} onToggle={() => setOpen(open === t.id ? null : t.id)} />
                    ))}
                  </ol>
                </section>
              ))}
            </>
          ))}
        {tab === "browser" && (
          <Suspense fallback={<div className="s13 t3" style={{ padding: "12px 10px" }}>Loading browser panel…</div>}>
            <BrowserPanel
              sessionId={sessionId}
              runs={runs}
              envelopes={mergedEnvelopes}
              onJumpToFlow={jumpToFlow}
            />
          </Suspense>
        )}
        {tab === "http" && (
          <div className="col" style={{ gap: 14 }}>
            {runs.some((r) => r.screenshot_ref) && (
              <section className="col" style={{ gap: 8, padding: "4px 2px 10px", borderBottom: "1px solid var(--line)" }}>
                <h3 className="s12 t3" style={{ fontWeight: 500, padding: "0 8px" }}>Browser screenshots</h3>
                <div className="col" style={{ gap: 8 }}>
                  {runs.filter((r) => r.screenshot_ref).slice(-6).reverse().map((r) => (
                    <ArtifactImage key={r.id} sessionId={sessionId} sha={r.screenshot_ref!} label={r.tool} shots={shots} compact />
                  ))}
                </div>
              </section>
            )}
            <HttpFlowList
              flows={flows}
              selected={selectedFlow}
              onSelect={inspectFlow}
              onPrefill={onPrefill}
            />
          </div>
        )}
        {tab === "context" && (
          <div className="col" style={{ gap: 14, padding: "8px 10px" }}>
            <div className="kv">
              <span>Lab</span><span className="el">{labName || "—"}</span>
              <span>Mode</span><span>{MODE_LABEL[mode] ?? mode}</span>
              <span>Autonomy</span>
              <span className="col" style={{ gap: 2 }}>
                <span>{autonomyLabel(effectiveAutonomy)}</span>
                {autoApproveIntrusive && (
                  <span className="chip s12">auto-approve intrusive</span>
                )}
              </span>
              <span>Model</span><span className="mono el" title={modelId || "Default"}>{modelId || "Default"}</span>
              <span>Tool runs</span><span className="num">{runs.length}</span>
            </div>

            <div className="col ctx-section">
              <span className="s12 t3">Permitted capabilities</span>
              {permittedCaps.length === 0 ? (
                <span className="s12 t3">No explicit tool capabilities loaded.</span>
              ) : (
                <div className="cap-grid">
                  {permittedCaps.map(([cap, level]) => (
                    <span key={cap} className="chip mono cap-chip" title={`${cap}: ${level}`}>
                      {cap}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="col ctx-section">
              <span className="s12 t3">Active tools</span>
              {activeTools.length === 0 ? (
                <span className="s12 t3">No active or executed tools yet.</span>
              ) : (
                <div className="cap-grid">
                  {activeTools.map((toolName) => (
                    <span key={toolName} className="chip mono cap-chip">
                      {toolName}
                    </span>
                  ))}
                </div>
              )}
            </div>

            {context && (
              <div className="col ctx-section">
                <div className="row">
                  <span className="s12 t3">Compaction budget</span>
                  <span className="sp" />
                  <span className="s12 mono num t2">
                    {context.pct}% · {(context.used_tokens / 1000).toFixed(1)}k / {(context.limit_tokens / 1000).toFixed(0)}k
                  </span>
                </div>
                <div
                  className="ctx-bar"
                  role="progressbar"
                  aria-label="Compaction budget"
                  aria-valuenow={context.pct}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  <span className={`ctx-fill${context.pct >= 85 ? " bad" : context.pct >= 65 ? " warn" : ""}`}
                    style={{ width: `${Math.min(100, Math.max(2, context.pct))}%` }} />
                </div>
                <span className="s12 t3">
                  {modelContextTokens
                    ? `Model context window: ${Math.round(modelContextTokens / 1000)}k tokens (auto-compacts at this budget).`
                    : "Auto-compacts at this budget (separate from the full model context window)."}
                </span>
                <div className="row" style={{ gap: 6, marginTop: 2 }}>
                  <span className="s12 t3 sp">
                    {context.has_summary ? `Smart summary active (${context.compacted_messages} turns folded)` : "No compaction needed yet"}
                  </span>
                  {onCompact && (
                    <Button variant="g" disabled={compacting} onClick={() => {
                      setCompacting(true);
                      void onCompact().finally(() => setCompacting(false));
                    }}>{compacting ? "Compacting…" : "Compact"}</Button>
                  )}
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
