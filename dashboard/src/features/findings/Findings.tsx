// Findings (F3 + Track 2.2 Blue Team Defensive Validation): filterable cursor-paged table,
// SidePanel details, shared ActionMenu triage menu (fixes jsx-a11y/interactive-supports-focus),
// useDownload for evidence blobs, and explicit viewer read-only cue.

import { Fragment, useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole, isStaff } from "../../app/nav";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { datetime, SEVERITIES, when } from "../../shared/lib/format";
import { useCursorList } from "../../shared/lib/useCursorList";
import { useDownload } from "../../shared/lib/useDownload";
import { ActionMenu } from "../../shared/ui/ActionMenu";
import { Button } from "../../shared/ui/Button";
import { Dropdown } from "../../shared/ui/Dropdown";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { Sev } from "../../shared/ui/Sev";
import { SidePanel } from "../../shared/ui/SidePanel";
import { Skeleton } from "../../shared/ui/Skeleton";
import { Spinner } from "../../shared/ui/Spinner";
import { Markdown } from "../chat/markdown";
import { DefensiveForm, DefensiveValidation, type AssessmentForm } from "./DefensiveValidation";

type Finding = components["schemas"]["Finding"];
type FindingDetail = components["schemas"]["FindingDetail"];
type Band = Finding["band"];
type Status = Finding["status"];

const human = (s: string): string => s.replace(/_/g, " ");
const TABS: { label: string; band: Band | "" }[] = [
  { label: "All", band: "" },
  ...SEVERITIES.map((b) => ({ label: b[0]!.toUpperCase() + b.slice(1), band: b as Band })),
];
const STATUSES: { value: Status | ""; label: string }[] = [
  { value: "", label: "All states" },
  { value: "detected", label: "Detected" },
  { value: "validated", label: "Validated" },
  { value: "false_positive", label: "False positive" },
  { value: "risk_accepted", label: "Risk accepted" },
  { value: "fixed", label: "Fixed" },
  { value: "not_observed", label: "Not observed" },
];

function isBand(v: string | null): v is Band {
  return v !== null && (SEVERITIES as readonly string[]).includes(v);
}

interface ExplainState {
  status: "loading" | "pending" | "ready" | "error";
  text: string;
  model?: string;
  fields?: Array<{ key: string; value: string }>;
}

function parseExplainOutput(output: Record<string, unknown>): ExplainState {
  const text = typeof output.text === "string" ? output.text : "";
  const model = typeof output.model === "string" ? output.model : undefined;
  const fields: Array<{ key: string; value: string }> = [];
  for (const [k, v] of Object.entries(output)) {
    if (k === "text" || k === "model" || v === null || v === undefined || v === "") continue;
    const label = human(k).replace(/^\w/, (c) => c.toUpperCase());
    const val = Array.isArray(v)
      ? v.map(String).join(", ")
      : typeof v === "object"
        ? Object.entries(v as Record<string, unknown>).map(([ik, iv]) => `${human(ik)}: ${String(iv)}`).join("; ")
        : String(v);
    fields.push({ key: label, value: val });
  }
  return { status: "ready", text, model, fields };
}

export default function Findings() {
  const { me } = useAuth();
  const { current } = useLabs();
  if (!current) {
    return (
      <div className="scroll sp min-0">
        <div className="page">
          <h1 className="ttl">Findings</h1>
          <EmptyShield
            title={me?.role === "student" ? "You are not in a lab yet" : "No lab selected"}
            description={me?.role === "student"
              ? "Request access to an authorized lab to review discovered findings."
              : "Select a lab from the sidebar to review its findings."}
            actions={me?.role === "student" ? <Link className="btn p" to="/mylabs">Browse labs</Link> : undefined}
          />
        </div>
      </div>
    );
  }
  return <FindingsLab key={current.id} labId={current.id} />;
}

function FindingsLab({ labId }: { labId: string }) {
  const { me } = useAuth();
  const { current } = useLabs();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  const [params, setParams] = useSearchParams();
  const initialBand = isBand(params.get("band")) ? params.get("band") as Band : "";
  const [band, setBand] = useState<Band | "">(initialBand);
  const [statusFilter, setStatusFilter] = useState<Status | "">("");
  const [search, setSearch] = useState("");
  const [address, setAddress] = useState("");
  const [selected, setSelected] = useState<string | null>(null);

  const chooseBand = (b: Band | ""): void => {
    setBand(b);
    if (b) setParams({ band: b }, { replace: true });
    else setParams({}, { replace: true });
  };

  useEffect(() => {
    const t = window.setTimeout(() => setAddress(search.trim()), 300);
    return () => window.clearTimeout(t);
  }, [search]);

  const source = useCallback((after: string | null, signal: AbortSignal) => client.GET("/api/labs/{lab_id}/findings", {
    params: { path: { lab_id: labId }, query: {
      band: band || undefined, status: statusFilter || undefined, address: address || undefined, after: after ?? undefined,
    } },
    signal,
  }), [labId, band, statusFilter, address]);
  const { items, next, error, loading, loadNext, updateItems } = useCursorList(source, "id", "Could not load findings.");

  const onChanged = useCallback((updated: Finding): void => {
    updateItems((rows) => rows.map((row) => row.id === updated.id ? updated : row));
  }, [updateItems]);
  const visible = items?.filter((row) => !statusFilter || row.status === statusFilter);

  return (
    <div className="findings-shell">
      <div className="scroll sp min-0">
        <div className="page">
          <div>
            <h1 className="ttl">Findings</h1>
            <p className="t3 s13 mt-1">
              {labRole === "viewer"
                ? "Read-only for your role. Triage, retest, and defensive updates are disabled."
                : "Sorted by risk in this lab"}
            </p>
          </div>
          <div className="row wrap gap-wrap-tight">
            {TABS.map((t) => (
              <button key={t.label} type="button" className={`tab${t.band === band ? " on" : ""}`} aria-pressed={t.band === band}
                onClick={() => chooseBand(t.band)}>{t.label}</button>
            ))}
            <span className="sp" />
            <div className="w-170">
              <Dropdown
                ariaLabel="Filter findings by state"
                prefix="State"
                value={statusFilter}
                options={STATUSES.map((s) => [s.value, s.label] as const)}
                onChange={(val) => setStatusFilter(val)}
              />
            </div>
            <div className="w-220">
              <div className="search">
                <Icon path={ICONS_EXTRA.search} size={16} />
                <input className="in" aria-label="Search findings by asset" placeholder="Filter by asset (IP)"
                  value={search} onChange={(e) => setSearch(e.target.value)} />
              </div>
            </div>
          </div>

          {error && <p className="s13 status-error" role="alert">{error}</p>}

          {items === null && !error && (
            <div className="p-list-empty"><Skeleton lines={5} label="Loading findings…" /></div>
          )}

          {visible && visible.length === 0 && !next && !error && (
            <EmptyShield
              title="No findings match"
              description="Clear the search filter or select another severity band to see recorded issues."
              actions={(band || statusFilter || search) ? (
                <Button onClick={() => { chooseBand(""); setStatusFilter(""); setSearch(""); }}>Clear filters</Button>
              ) : undefined}
            />
          )}

          {visible && visible.length > 0 && (
            <div className="tbl-wrap">
              <table className="findings cards">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Target</th>
                    <th>Risk</th>
                    <th>State</th>
                  </tr>
                </thead>
                <tbody key={`${band}:${statusFilter}:${address}`}>
                  {visible.map((f) => (
                    <tr
                      key={f.id}
                      className={`row-${f.band} enter-row${f.id === selected ? " on" : ""}`}
                      onClick={() => setSelected(f.id)}
                    >
                      <td data-label="Severity">
                        <span className="score-cell">
                          <span className={`sevdot s-${f.band}`} aria-hidden="true" />
                          {f.cvss.toFixed(1)}
                        </span>
                      </td>
                      <td data-label="Finding">
                        <button
                          type="button"
                          className="link b"
                          aria-label={`${f.title} (${human(f.status)})`}
                          onClick={(e) => { e.stopPropagation(); setSelected(f.id); }}
                        >
                          {f.title}
                        </button>
                        {(f.cve ?? []).slice(0, 2).map((c) => <span key={c} className={`tag s-${f.band}`}>{c}</span>)}
                      </td>
                      <td data-label="Target" className="mono s12 cap">
                        {f.address}{f.port ? `:${f.port}` : ""}
                      </td>
                      <td data-label="Risk" className="num sb">{f.risk_score.toFixed(1)}</td>
                      <td data-label="State">
                        <span className={`chip${f.status === "fixed" || f.status === "validated" ? " ac" : f.status === "false_positive" ? "" : " warn"}`}>
                          {human(f.status)}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {(next || error) && (
            <div>
              <Button disabled={loading} onClick={loadNext}>
                {loading ? "Loading…" : error ? "Retry findings" : "Load more"}
              </Button>
            </div>
          )}
        </div>
      </div>
      {selected && <Detail key={selected} id={selected} onClose={() => setSelected(null)} onChanged={onChanged} />}
    </div>
  );
}

function Detail({ id, onClose, onChanged }: { id: string; onClose: () => void; onChanged: (finding: Finding) => void }) {
  const { me } = useAuth();
  const { current } = useLabs();
  const downloadBlob = useDownload();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  const staff = !!labRole && isStaff(labRole);
  const canOperate = !!labRole && labRole !== "viewer";
  const [d, setD] = useState<FindingDetail | null>(null);
  const [loadErr, setLoadErr] = useState("");
  const [form, setForm] = useState<null | { kind: "false_positive" | "risk_accepted" | "signoff" | "remediation"; label: string; btn: string }>(null);
  const [text, setText] = useState("");
  const [expiry, setExpiry] = useState("");
  const [formBusy, setFormBusy] = useState(false);
  const [defForm, setDefForm] = useState<AssessmentForm | null>(null);
  const [note, setNote] = useState("");
  const [actionErr, setActionErr] = useState("");
  const [explain, setExplain] = useState<ExplainState | null>(null);
  const reqId = useRef(0);

  const load = useCallback((changed = false): void => {
    const my = ++reqId.current;
    void client.GET("/api/findings/{finding_id}", { params: { path: { finding_id: id } } })
      .then(({ data, error }) => {
        if (my !== reqId.current) return;
        if (error) setLoadErr(problemText(error));
        else if (data) {
          setLoadErr("");
          setD(data);
          if (changed) onChanged(data);
        }
      }).catch((error: unknown) => {
        if (my === reqId.current) setLoadErr(problemText(error, "Could not load the finding."));
      });
  }, [id, onChanged]);
  useEffect(() => {
    load();
    return () => { reqId.current += 1; };
  }, [load]);

  const succeed = (msg: string): void => {
    setActionErr("");
    setNote(msg);
    setForm(null);
    setDefForm(null);
    setText("");
    setExpiry("");
    load(true);
  };

  const fail = (err: unknown): void => {
    setNote("");
    setActionErr(problemText(err));
  };

  const saveForm = async (): Promise<void> => {
    if (!form || formBusy) return;
    setActionErr("");
    setFormBusy(true);
    const params = { path: { finding_id: id } };
    try {
      if (form.kind === "remediation") {
        const { error } = await client.POST("/api/findings/{finding_id}/remediation", { params, body: { note: text } });
        if (error) { fail(error); return; }
        succeed("Remediation note saved.");
        return;
      }
      if (form.kind === "signoff") {
        const { error } = await client.POST("/api/findings/{finding_id}/signoff", { params, body: { reason: text } });
        if (error) { fail(error); return; }
        succeed("Signed off.");
        return;
      }
      const until = form.kind === "risk_accepted" ? new Date(expiry).getTime() / 1000 : undefined;
      if (until !== undefined && (!Number.isFinite(until) || until <= Date.now() / 1000)) {
        setActionErr("Choose a future end date and time.");
        return;
      }
      const { error } = await client.POST("/api/findings/{finding_id}/status",
        { params, body: { status: form.kind, reason: text.trim(), until } });
      if (error) { fail(error); return; }
      succeed("Status updated.");
    } catch (error) {
      fail(error);
    } finally {
      setFormBusy(false);
    }
  };

  const retest = async (): Promise<void> => {
    setActionErr("");
    const { error } = await client.POST("/api/findings/{finding_id}/retest", { params: { path: { finding_id: id } } });
    if (error) { fail(error); return; }
    succeed("Retest scheduled.");
  };

  const doExplain = async (): Promise<void> => {
    setExplain({ status: "loading", text: "Preparing an explanation…" });
    const { data, error } = await client.POST("/api/findings/{finding_id}/explain", { params: { path: { finding_id: id } } });
    if (error) { setExplain({ status: "error", text: problemText(error) }); return; }
    if (data?.ready && data.output) {
      setExplain(parseExplainOutput(data.output));
      return;
    }
    setExplain({ status: "pending", text: "The agent is preparing an explanation — check back shortly." });
  };

  const downloadEvidence = async (sha256: string): Promise<void> => {
    setActionErr("");
    const { data, error } = await client.GET("/api/findings/{finding_id}/evidence/{sha256}",
      { params: { path: { finding_id: id, sha256 } }, parseAs: "blob" });
    if (error) { fail(error); return; }
    if (data) downloadBlob(data, `${sha256.slice(0, 16)}.txt`);
  };

  const openForm = (kind: "false_positive" | "risk_accepted" | "signoff" | "remediation"): void => {
    const labels = {
      false_positive: ["Why is this a false positive?", "Mark false positive"],
      risk_accepted: ["Why accept this risk?", "Accept risk"],
      signoff: ["Sign-off note (optional)", "Sign off"],
      remediation: ["Remediation note", "Save note"],
    } as const;
    setDefForm(null);
    setExpiry("");
    setText(kind === "remediation" ? d?.remediation_note ?? "" : "");
    setNote("");
    setActionErr("");
    setForm({ kind, label: labels[kind][0], btn: labels[kind][1] });
  };

  const openDefensive = (assessment: AssessmentForm): void => {
    setForm(null);
    setNote("");
    setActionErr("");
    setDefForm(assessment);
  };

  return (
    <SidePanel
      role="complementary"
      label="Finding details"
      onClose={onClose}
      header={
        d ? (
          <>
            <Sev band={d.band} />
            <span className="mono sb">CVSS {d.cvss.toFixed(1)}</span>
          </>
        ) : (
          <span className="s13 cap mono el">{id}</span>
        )
      }
      footer={
        d && !form && !defForm && canOperate ? (
          <>
            <Button variant="p" onClick={() => void retest()}>Retest</Button>
            <Button onClick={() => void doExplain()}>Explain</Button>
            {staff && (
              <div className="ml-auto">
                <ActionMenu
                  label="Triage"
                  menuWidth={196}
                  items={[
                    { id: "defensive", label: "Record new cycle", onSelect: () => openDefensive("new") },
                    { id: "false_positive", label: "False positive", onSelect: () => openForm("false_positive") },
                    { id: "risk_accepted", label: "Accept risk", onSelect: () => openForm("risk_accepted") },
                    { id: "remediation", label: "Remediation", onSelect: () => openForm("remediation") },
                    { id: "signoff", label: "Sign off", onSelect: () => openForm("signoff") },
                  ]}
                />
              </div>
            )}
          </>
        ) : undefined
      }
    >
      {loadErr ? (
        <p className="s13 status-error" role="alert">{loadErr}</p>
      ) : !d ? <Skeleton lines={5} label="Loading finding details…" /> : (
        <div className="stack-md">
          <div className="stack-xs">
            <h2 className="h2-lg">{d.title}</h2>
            {d.cve.length > 0 && (
              <div className="row wrap gap-1">
                {d.cve.map((c) => <span key={c} className={`tag findings-tag s-${d.band}`}>{c}</span>)}
              </div>
            )}
          </div>
          <div className="row findings-scores">
            <div><div className="s12 cap">CVSS</div><div className="num findings-metric">{d.cvss.toFixed(1)}</div></div>
            <div><div className="s12 cap">Risk in this lab</div><div className="num findings-metric">{d.risk_score.toFixed(1)}</div></div>
          </div>
          <div className="kv">
            <span>State</span><span className="b">{human(d.status)}</span>
            {d.status === "risk_accepted" && d.accepted_until != null && <><span>Accepted until</span><span>{datetime(d.accepted_until)}</span></>}
            <span>Asset</span><span>{d.address}{d.hostname ? ` (${d.hostname})` : ""}{d.port ? `, port ${d.port}` : ""}</span>
            <span>Found by</span><span>{d.source}, {when(d.created_at)}</span>
            {d.cwe && (<><span>CWE</span><span>{d.cwe}</span></>)}
          </div>

          {d.remediation_note && (
            <div className="stack-xs"><span className="s13 b">Remediation</span><p className="s13 t2">{d.remediation_note}</p></div>
          )}

          <DefensiveValidation entries={d.defensive_outcomes ?? []} delta={d.resilience_delta ?? null}
            onRevise={staff && !form && !defForm ? openDefensive : undefined} />
          {staff && defForm && <DefensiveForm id={id} assessment={defForm} onCancel={() => setDefForm(null)} onSaved={succeed} />}

          {d.evidence.length > 0 && (
            <div className="stack-sm">
              <span className="s13 b">Evidence</span>
              {d.evidence.map((ev) => (
                <div key={`${ev.kind}:${ev.sha256}`} className="row gap-2 s13">
                  <span className="sp"><span className="b">{ev.kind}</span> <span className="t3 mono">{ev.sha256.slice(0, 12)}… · {ev.size} B</span></span>
                  {d.raw_allowed && <button type="button" className="btn" onClick={() => void downloadEvidence(ev.sha256)}>Download raw</button>}
                </div>
              ))}
            </div>
          )}

          {d.history.length > 0 && (
            <div className="stack-xs">
              <span className="s13 b">Status history</span>
              {d.history.map((h, i) => (
                <div key={i} className="s13 t3">{human(h.from_status)} → <span className="t2">{human(h.to_status)}</span> · {h.actor} · {when(h.at)}{h.reason ? ` — ${h.reason}` : ""}</div>
              ))}
            </div>
          )}

          {explain !== null && (
            <div className="stack-xs">
              <span className="s13 b">Explanation</span>
              {explain.status === "error" ? (
                <p className="s13 status-error" role="alert">{explain.text}</p>
              ) : explain.status === "loading" ? (
                <Spinner>{explain.text}</Spinner>
              ) : explain.status === "pending" ? (
                <p className="s13 t3">{explain.text}</p>
              ) : (
                <div className="raw col findings-explain">
                  {explain.text && <Markdown text={explain.text} />}
                  {explain.fields && explain.fields.length > 0 && (
                    <div className="kv">
                      {explain.fields.map((f) => (
                        <Fragment key={f.key}>
                          <span>{f.key}</span><span>{f.value}</span>
                        </Fragment>
                      ))}
                    </div>
                  )}
                  {explain.model && <span className="s12 t3 mono">Model: {explain.model}</span>}
                </div>
              )}
            </div>
          )}

          {form && (
            <form className="stack-sm rise" onSubmit={(event) => { event.preventDefault(); void saveForm(); }}>
              <label className="s13 b" htmlFor="why">{form.label}</label>
              <input className="in" id="why" value={text} onChange={(e) => setText(e.target.value)}
                maxLength={form.kind === "remediation" ? 4000 : 1000} placeholder="Reason" />
              {form.kind === "risk_accepted" && (
                <>
                  <label className="s13 b" htmlFor="risk-expiry">End date and time (local)</label>
                  <input className="in" id="risk-expiry" type="datetime-local" value={expiry} required
                    onChange={(event) => setExpiry(event.target.value)} />
                </>
              )}
              <div className="row gap-1-5">
                <Button type="submit" variant="p" disabled={formBusy || (form.kind !== "signoff" && form.kind !== "remediation" && !text.trim())
                  || (form.kind === "risk_accepted" && !expiry)}>{form.btn}</Button>
                <Button type="button" variant="g" disabled={formBusy} onClick={() => { setForm(null); setActionErr(""); }}>Cancel</Button>
              </div>
            </form>
          )}

          {actionErr && <p className="s13 b rise status-error" role="alert">{actionErr}</p>}
          {note && <p className="s13 b rise status-ok" role="status">{note}</p>}
        </div>
      )}
    </SidePanel>
  );
}
