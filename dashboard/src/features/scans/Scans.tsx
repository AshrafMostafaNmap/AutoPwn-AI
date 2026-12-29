// Scans (F2/F5): scan list, new scan wizard, extracted SchedulesPanel, and stage timeline.
// Viewers are strictly read-only; students see their permitted techniques.

import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabEvents } from "../../app/LabEventsProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole, isStaff } from "../../app/nav";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { lines, when } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { Dropdown } from "../../shared/ui/Dropdown";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";
import { SchedulesPanel } from "./SchedulesPanel";

type Scan = components["schemas"]["Scan"];
type ScanDetail = components["schemas"]["ScanDetail"];
type Permissions = components["schemas"]["Permissions"];
type Technique = components["schemas"]["NewScan"]["techniques"][number];
type Rate = components["schemas"]["NewScan"]["rate_profile"];

const TECHNIQUES: { id: Technique; label: string }[] = [
  { id: "discovery", label: "Discovery" },
  { id: "port_scan", label: "Port scan" },
  { id: "vuln_scan", label: "Vuln scan" },
  { id: "web", label: "Web" },
  { id: "validation", label: "Validation" },
];
const SCAN_EVENTS = new Set([
  "scan.started", "scan.waiting", "scan.finished",
  "stage.started", "stage.finished", "scanner.retry", "scope.refused",
]);
const RATES: Rate[] = ["quiet", "balanced", "aggressive"];
const SQ: Record<string, string> = {
  completed: "done", running: "run", queued: "wait", awaiting_approval: "wait", partial: "part", failed: "bad",
};
const human = (s: string): string => s.replace(/_/g, " ");

function techniqueAllowed(id: Technique, perms: Permissions | null): boolean {
  if (!perms) return true;
  if (id === "validation") return perms.validation !== "off";
  return !!perms[id];
}

export default function Scans() {
  const { me } = useAuth();
  const { current } = useLabs();
  if (!current) {
    return (
      <PageShell title="Scans">
        <EmptyShield
          title={me?.role === "student" ? "You are not in a lab yet" : "No lab selected"}
          description={me?.role === "student"
            ? "Request access to an authorized lab to run and monitor scans."
            : "Select a lab from the sidebar to view and launch scans."}
          actions={me?.role === "student" ? <Link className="btn p" to="/mylabs">Browse labs</Link> : undefined}
        />
      </PageShell>
    );
  }
  const labRole = me ? effectiveRole(me.role, current.role) : null;
  return <ScansLab key={current.id} labId={current.id} labRole={labRole} />;
}

function ScansLab({ labId, labRole }: { labId: string; labRole: ReturnType<typeof effectiveRole> | null }) {
  const staff = !!labRole && isStaff(labRole);
  const canScan = !!labRole && labRole !== "viewer";
  const canSeeSchedules = !!labRole && labRole !== "student";
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [perms, setPerms] = useState<Permissions | null>(null);
  const [scopeChips, setScopeChips] = useState<string[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [showNew, setShowNew] = useState(false);
  const [error, setError] = useState("");
  const [rev, setRev] = useState(0);
  const timerRef = useRef<number | undefined>(undefined);

  useEffect(() => {
    let alive = true;
    void client.GET("/api/labs/{lab_id}", { params: { path: { lab_id: labId } } })
      .then(({ data }) => {
        if (!alive || !data) return;
        if (labRole === "student") setPerms(data.permissions);
        setScopeChips(data.slice?.length ? data.slice : data.scope?.in_scope ?? []);
      });
    return () => { alive = false; };
  }, [labId, labRole]);

  const load = useCallback((): void => {
    void client.GET("/api/labs/{lab_id}/scans", { params: { path: { lab_id: labId } } })
      .then(({ data, error: e }) => {
        if (e) { setError(problemText(e)); return; }
        const list = data?.items ?? [];
        setScans(list);
        setSelected((s) => (s && list.some((x) => x.id === s) ? s : list[0]?.id ?? null));
      });
  }, [labId]);
  useEffect(load, [load]);

  const scheduleRefresh = useCallback((): void => {
    if (timerRef.current !== undefined) return;
    timerRef.current = window.setTimeout(() => {
      timerRef.current = undefined;
      load();
      setRev((r) => r + 1);
    }, 200);
  }, [load]);

  useEffect(() => () => {
    if (timerRef.current !== undefined) {
      window.clearTimeout(timerRef.current);
      timerRef.current = undefined;
    }
  }, []);

  const live = useLabEvents(labId, {
    onEvent: (e) => {
      if (SCAN_EVENTS.has(e.kind)) scheduleRefresh();
    },
    onReady: () => { load(); setRev((r) => r + 1); },
    onResync: () => { load(); setRev((r) => r + 1); },
  });

  return (
    <PageShell
      title="Scans"
      subtitle={
        <span className="row wrap gap-2">
          <span>{canScan ? "Continuous scanning of this lab’s scope." : "Read-only for your role. Scan history and timelines are viewable below."}</span>
          {live && (
            <span className="row s12 t3 gap-1" role="status">
              <span className="dot run" aria-hidden="true" />Live
            </span>
          )}
        </span>
      }
      actions={canScan ? (
        <Button variant="p" onClick={() => setShowNew((v) => !v)}>{showNew ? "Close" : "New scan"}</Button>
      ) : undefined}
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      {showNew && <NewScan labId={labId} perms={perms} scopeChips={scopeChips} onDone={() => { setShowNew(false); load(); }} />}

      <div className="split-scans">
        <Card className="col">
          {scans === null && <div className="p-card"><Skeleton lines={3} label="Loading scans…" /></div>}
          {scans?.length === 0 && (
            <div className="p-card-sm">
              <EmptyShield
                title="No scans yet"
                description="Start a scoped scan to map hosts, inspect web surfaces, and collect verified evidence."
              />
            </div>
          )}
          {scans?.map((s) => (
            <button key={s.id} type="button" className={`tr tr-scan${s.id === selected ? " on" : ""}`} onClick={() => setSelected(s.id)}>
              <span className={`sq m-0 ${SQ[s.status] ?? ""}`.trim()} />
              <span className="min-0">
                <span className="b el blk">{s.targets_requested.join(", ") || "Full scope"}</span>
                <span className="s13 t3 el blk">Scan {s.id.slice(0, 8)} · {when(s.created_at)}</span>
              </span>
              <span className="chip">{human(s.status)}</span>
            </button>
          ))}
        </Card>
        {selected && <ScanTimeline key={selected} scanId={selected} rev={rev} canCancel={canScan} onChanged={load} />}
      </div>

      {canSeeSchedules && <SchedulesPanel labId={labId} staff={staff} />}
    </PageShell>
  );
}

const QUICK_PRESETS: { id: string; title: string; meta: string; techniques: Technique[]; rate: Rate }[] = [
  { id: "web-quick", title: "Web quick scan", meta: "discovery · port · web", techniques: ["discovery", "port_scan", "web"], rate: "balanced" },
  { id: "full-sweep", title: "Full sweep", meta: "all allowed techniques", techniques: [], rate: "balanced" },
  { id: "quiet-recon", title: "Quiet recon", meta: "discovery · port · quiet", techniques: ["discovery", "port_scan"], rate: "quiet" },
];

function NewScan({
  labId,
  perms,
  scopeChips,
  onDone,
}: {
  labId: string;
  perms: Permissions | null;
  scopeChips: string[];
  onDone: () => void;
}) {
  const [targets, setTargets] = useState("");
  const [techniques, setTechniques] = useState<Technique[]>([]);
  const [rate, setRate] = useState<Rate>("balanced");
  const [preset, setPreset] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const toggle = (t: Technique): void => {
    setPreset("");
    setTechniques((cur) => cur.includes(t) ? cur.filter((x) => x !== t) : [...cur, t]);
  };
  const applyPreset = (p: (typeof QUICK_PRESETS)[number]): void => {
    setPreset(p.id);
    setRate(p.rate);
    setTechniques(p.techniques.filter((t) => techniqueAllowed(t, perms)));
  };
  const addChip = (chip: string): void => {
    setTargets((cur) => {
      const existing = lines(cur);
      if (existing.includes(chip)) return cur;
      return [...existing, chip].join("\n");
    });
  };
  const submit = (): void => {
    const list = lines(targets);
    if (list.length === 0) { setError("Enter at least one target from your scope."); return; }
    setBusy(true);
    setError("");
    void client.POST("/api/scans", { body: { lab_id: labId, targets: list, techniques, rate_profile: rate } })
      .then(({ error: e }) => { setBusy(false); if (e) setError(problemText(e)); else onDone(); });
  };

  return (
    <div className="split-auto">
      <Card className="panel col">
        <div className="stack-md">
          <h2 className="sb h2-md">New scan</h2>
          <label className="field">
            <span className="field-lbl">Targets (one per line or comma-separated, from your scope)</span>
            <textarea className="in mono" rows={2} value={targets} onChange={(e) => setTargets(e.target.value)} placeholder="172.30.66.20" />
          </label>
          <div className="stack-xs">
            <span className="field-lbl">Techniques (none selected = everything you may use)</span>
            <div className="row wrap gap-1-5">
              {TECHNIQUES.map((t) => {
                const allowed = techniqueAllowed(t.id, perms);
                return (
                  <button key={t.id} type="button" className={`tab${techniques.includes(t.id) ? " on" : ""}`}
                    aria-pressed={techniques.includes(t.id)} disabled={!allowed}
                    title={allowed ? undefined : "Not permitted in this lab"}
                    onClick={() => toggle(t.id)}>{t.label}</button>
                );
              })}
            </div>
          </div>
          <Dropdown
            label="Rate profile"
            value={rate}
            options={RATES.map((r) => [r, r] as const)}
            onChange={(val) => setRate(val)}
          />
          {error && <p className="s13 status-error" role="alert">{error}</p>}
          <div className="row"><Button variant="p" disabled={busy} onClick={submit}>{busy ? "Starting…" : "Start scan"}</Button></div>
        </div>
      </Card>

      <div className="stack-md">
        <Card className="panel col">
          <h2 className="sb h2-sm mb-2">Approved scope</h2>
          {scopeChips.length === 0 ? (
            <p className="cap s13">No scope entries returned.</p>
          ) : (
            <div className="row wrap gap-1-5">
              {scopeChips.slice(0, 12).map((chip) => (
                <button key={chip} type="button" className="scope-chip" onClick={() => addChip(chip)}>{chip}</button>
              ))}
            </div>
          )}
        </Card>
        <Card className="panel col">
          <h2 className="sb h2-sm mb-2">Quick start</h2>
          <div className="quick-list">
            {QUICK_PRESETS.map((p) => (
              <button key={p.id} type="button" className="quick-tile" aria-pressed={preset === p.id} onClick={() => applyPreset(p)}>
                <span className="b s13">{p.title}</span>
                <span className="s12 cap">{p.meta}</span>
              </button>
            ))}
          </div>
          <p className="s12 cap mt-2">Fills the form. Nothing runs until you press Start scan.</p>
        </Card>
      </div>
    </div>
  );
}

function ScanTimeline({ scanId, rev, canCancel, onChanged }: { scanId: string; rev: number; canCancel: boolean; onChanged: () => void }) {
  const [d, setD] = useState<ScanDetail | null>(null);
  const [error, setError] = useState("");
  const load = useCallback((): void => {
    void client.GET("/api/scans/{scan_id}", { params: { path: { scan_id: scanId } } })
      .then(({ data, error: e }) => { if (e) setError(problemText(e)); else if (data) setD(data); });
  }, [scanId]);
  useEffect(load, [load, rev]);

  const cancel = (): void => {
    setError("");
    void client.POST("/api/scans/{scan_id}/cancel", { params: { path: { scan_id: scanId } } })
      .then(({ error: e }) => { if (e) setError(problemText(e)); else { load(); onChanged(); } });
  };
  const active = d && (d.status === "running" || d.status === "queued" || d.status === "awaiting_approval");

  if (!d) return error ? <p className="s13 status-error" role="alert">{error}</p> : <Skeleton lines={4} label="Loading scan timeline…" />;
  return (
    <Card className="panel col">
      <div className="row mb-3">
        <h2 className="sb sp h2-sm">Scan {d.id.slice(0, 8)} — {human(d.status)}</h2>
        {canCancel && active && <Button variant="danger" onClick={cancel}>Cancel</Button>}
      </div>
      {d.stages.length > 0 && (
        <div className="phases" aria-hidden="true">
          {d.stages.map((g) => {
            const cls = g.status === "completed" ? "past" : g.status === "running" ? "now" : g.status === "failed" ? "bad" : g.status === "awaiting_approval" || g.status === "queued" ? "wait" : "";
            return <span key={g.stage} className={`phase ${cls}`.trim()}>{human(g.stage)}</span>;
          })}
        </div>
      )}
      {error && <p className="s13 status-error mb-2" role="alert">{error}</p>}
      {d.error && <p className="s13 status-error mb-2">{d.error}</p>}
      <ol>
        {d.stages.map((g) => (
          <li key={g.stage} className="stg">
            <span className={`sq ${SQ[g.status] ?? ""}`.trim()} />
            <span>
              <span className="b">{human(g.stage)}</span><br />
              <span className="s13 t3">{human(g.status)}{g.items ? ` · ${g.items} items` : ""}{g.note ? ` · ${g.note}` : ""}{g.error ? ` · ${g.error}` : ""}</span>
            </span>
            <span className="s13 t3 num">{g.started_at && g.finished_at ? `${Math.round(g.finished_at - g.started_at)}s` : ""}</span>
          </li>
        ))}
        {d.stages.length === 0 && <p className="s13 t3">No stages have run yet.</p>}
      </ol>
    </Card>
  );
}
