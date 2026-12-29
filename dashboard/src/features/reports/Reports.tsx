// Reports: URL-synced ?tab= (reports | exports | iocs), ActionMenu generate popover,
// useClipboard SHA-256 copy, useDownload delayed revoke, Purple Team exports, and live IOC handoff.

import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole } from "../../app/nav";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { datetime, when } from "../../shared/lib/format";
import { useClipboard } from "../../shared/lib/useClipboard";
import { useCursorList } from "../../shared/lib/useCursorList";
import { useDownload } from "../../shared/lib/useDownload";
import { ActionMenu } from "../../shared/ui/ActionMenu";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { Skeleton } from "../../shared/ui/Skeleton";
import { useToast } from "../../shared/ui/Toast";

type Report = components["schemas"]["Report"];
type IocEntry = components["schemas"]["IocEntryOut"];
type Permissions = components["schemas"]["Permissions"];
type Kind = Report["kind"];
type TabId = "reports" | "exports" | "iocs";

const KIND_LABEL: Record<Kind, string> = { executive: "Executive summary", technical: "Technical report" };

function parseTab(value: string | null): TabId {
  if (value === "exports" || value === "iocs") return value;
  return "reports";
}

export default function Reports() {
  const { me } = useAuth();
  const { current } = useLabs();
  if (!current) {
    return (
      <div className="scroll sp">
        <div className="page">
          <h1 className="ttl">Reports</h1>
          <EmptyShield
            title={me?.role === "student" ? "You are not in a lab yet" : "No lab selected"}
            description={me?.role === "student"
              ? "Request access to an authorized lab to view reports, exports, and IOC feeds."
              : "Select a lab from the sidebar to inspect its reports and exports."}
            actions={me?.role === "student" ? <Link className="btn p" to="/mylabs">Browse labs</Link> : undefined}
          />
        </div>
      </div>
    );
  }
  const labRole = me ? effectiveRole(me.role, current.role) : null;
  return <ReportsLab key={current.id} labId={current.id} labRole={labRole} />;
}

function ReportsLab({ labId, labRole }: { labId: string; labRole: ReturnType<typeof effectiveRole> | null }) {
  const toast = useToast();
  const { copy } = useClipboard();
  const download = useDownload();
  const [params, setParams] = useSearchParams();
  const tab = parseTab(params.get("tab"));
  const setTab = (nextTab: TabId): void => {
    setParams(nextTab === "reports" ? {} : { tab: nextTab }, { replace: true });
  };

  const [perms, setPerms] = useState<Permissions | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [iocs, setIocs] = useState<IocEntry[] | null>(null);
  const [iocError, setIocError] = useState("");
  const iocRequest = useRef<AbortController | null>(null);

  const exportAllowed = labRole !== "student" || perms?.report_export === true;
  const canGenerate = !!labRole && labRole !== "viewer" && exportAllowed;
  const activeTab: TabId = tab === "exports" && !exportAllowed ? "reports" : tab;

  useEffect(() => {
    if (labRole !== "student") return;
    let alive = true;
    void client.GET("/api/labs/{lab_id}", { params: { path: { lab_id: labId } } })
      .then(({ data, error: e }) => {
        if (!alive) return;
        if (data) setPerms(data.permissions);
        else setError(problemText(e, "Could not load report permissions."));
      }).catch((e: unknown) => { if (alive) setError(problemText(e, "Could not load report permissions.")); });
    return () => { alive = false; };
  }, [labId, labRole]);

  const source = useCallback((after: string | null, signal: AbortSignal) => client.GET("/api/labs/{lab_id}/reports", {
    params: { path: { lab_id: labId }, query: { after: after ?? undefined } }, signal,
  }), [labId]);
  const { items: rows, next, error: listError, loading, loadNext, updateItems } = useCursorList(source, "id", "Could not load reports.");

  const loadIocs = useCallback(async (): Promise<void> => {
    if (iocRequest.current) return;
    const request = new AbortController();
    iocRequest.current = request;
    try {
      const { data, error: e } = await client.GET("/api/labs/{lab_id}/iocs", {
        params: { path: { lab_id: labId }, query: { limit: 100 } }, signal: request.signal,
      });
      if (request.signal.aborted) return;
      if (e) { setIocError(problemText(e)); return; }
      setIocError("");
      setIocs(data?.items ?? []);
    } catch (e) {
      if (!request.signal.aborted) setIocError(problemText(e, "Could not refresh the IOC feed."));
    } finally {
      if (iocRequest.current === request) iocRequest.current = null;
    }
  }, [labId]);

  useEffect(() => {
    if (activeTab !== "iocs") return;
    const kick = window.setTimeout(() => { void loadIocs(); }, 0);
    const poll = window.setInterval(() => { void loadIocs(); }, 30_000);
    return () => {
      window.clearTimeout(kick);
      window.clearInterval(poll);
      iocRequest.current?.abort();
      iocRequest.current = null;
    };
  }, [loadIocs, activeTab]);

  const generate = (kind: Kind): void => {
    setBusy(kind);
    setError("");
    void client.POST("/api/labs/{lab_id}/reports", { params: { path: { lab_id: labId } }, body: { kind } })
      .then(({ data, error: e }) => {
        if (e) setError(problemText(e));
        else if (data) {
          updateItems((old) => [data, ...old.filter((report) => report.id !== data.id)]);
          setTab("reports");
          toast.push(`${KIND_LABEL[kind]} generated`);
        }
      }).catch((e: unknown) => setError(problemText(e, "Could not generate the report.")))
      .finally(() => setBusy(null));
  };

  const copyHash = (sha: string): void => {
    void copy(sha).then((ok) => { if (ok) toast.push("SHA-256 copied"); });
  };

  const downloadReport = (r: Report): void => {
    setError("");
    void client.GET("/api/reports/{report_id}/download", { params: { path: { report_id: r.id } }, parseAs: "blob" })
      .then(({ data, error: e }) => {
        if (e) setError(problemText(e));
        else if (data) download(data, `${r.kind}-${r.sha256.slice(0, 8)}.md`);
      })
      .catch((e: unknown) => setError(problemText(e, "Could not download the report.")));
  };

  const downloadExport = async (kind: "attack" | "sarif" | "ioc-json" | "ioc-csv"): Promise<void> => {
    setBusy(kind);
    setError("");
    try {
      if (kind === "attack") {
        const { data, error: e } = await client.GET("/api/labs/{lab_id}/exports/attack-layer", {
          params: { path: { lab_id: labId } }, parseAs: "blob",
        });
        if (e) setError(problemText(e));
        else if (data) download(data, `attack-layer-${labId}.json`);
        return;
      }
      if (kind === "sarif") {
        const { data, error: e } = await client.GET("/api/labs/{lab_id}/exports/sarif", {
          params: { path: { lab_id: labId } }, parseAs: "blob",
        });
        if (e) setError(problemText(e));
        else if (data) download(data, `findings-${labId}.sarif.json`);
        return;
      }
      const fmt = kind === "ioc-csv" ? "csv" : "json";
      const { data, error: e } = await client.GET("/api/labs/{lab_id}/exports/iocs", {
        params: { path: { lab_id: labId }, query: { fmt } }, parseAs: "blob",
      });
      if (e) setError(problemText(e));
      else if (data) download(data, `iocs-${labId}.${fmt}`);
    } catch (e) {
      setError(problemText(e, "Could not download export."));
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="scroll sp reports-scroll">
      <div className="page">
        <div className="row reports-header">
          <div className="sp">
            <h1 className="ttl">Reports</h1>
            <p className="cap s13">
              {labRole === "viewer"
                ? "Read-only for your role. Existing reports, exports, and live IOCs remain viewable."
                : "Integrity-verified Markdown reports, Purple Team exports, and live IOC handoff."}
            </p>
          </div>
          {canGenerate && (
            <ActionMenu
              label={busy === "executive" || busy === "technical" ? "Generating…" : "Generate report"}
              variant="p"
              disabled={busy !== null}
              items={[
                { id: "executive", label: "Executive summary", description: "Risk overview & priorities", onSelect: () => generate("executive") },
                { id: "technical", label: "Technical report", description: "Evidence & remediation steps", onSelect: () => generate("technical") },
              ]}
            />
          )}
        </div>

        <div role="tablist" aria-label="Reports sections" className="row wrap gap-1-5">
          <button type="button" role="tab" aria-selected={activeTab === "reports"}
            className={`tab${activeTab === "reports" ? " on" : ""}`} onClick={() => setTab("reports")}>
            Reports{rows ? ` (${rows.length})` : ""}
          </button>
          {exportAllowed && (
            <button type="button" role="tab" aria-selected={activeTab === "exports"}
              className={`tab${activeTab === "exports" ? " on" : ""}`} onClick={() => setTab("exports")}>
              Exports
            </button>
          )}
          <button type="button" role="tab" aria-selected={activeTab === "iocs"}
            className={`tab${activeTab === "iocs" ? " on" : ""}`} onClick={() => setTab("iocs")}>
            Live IOC Feed
          </button>
        </div>

        {labRole === "student" && perms && !exportAllowed && (
          <p className="s13 cap">Report generation and exports are disabled for your account in this lab.</p>
        )}
        {error && <p className="status-error s13" role="alert">{error}</p>}

        {activeTab === "reports" && (
          <section className="col reports-section">
            {listError && <p className="status-error s13" role="alert">{listError}</p>}
            {rows === null && !listError && <Skeleton lines={3} label="Loading reports…" />}
            {rows?.length === 0 && !listError && (
              <EmptyShield
                title="No reports generated yet"
                description="Create an executive summary or a detailed technical Markdown report with SHA-256 verification."
              />
            )}
            {rows && rows.length > 0 && (
              <Card className="col">
                {rows.map((r) => (
                  <div key={r.id} className="tr report-entry">
                    <span className="col min">
                      <span className="b el">{KIND_LABEL[r.kind]}</span>
                      <span className="s12 cap el mono">{r.sha256.slice(0, 16)}… · {r.created_by} · {when(r.created_at)}</span>
                    </span>
                    <div className="row gap-1-5">
                      <Button variant="g" onClick={() => copyHash(r.sha256)} aria-label="Copy SHA-256">
                        <Icon path={ICONS_EXTRA.copy} size={15} /> SHA-256
                      </Button>
                      <Button onClick={() => downloadReport(r)}>Download .md</Button>
                    </div>
                  </div>
                ))}
              </Card>
            )}
            {(next || listError) && (
              <div>
                <Button disabled={loading} onClick={loadNext}>
                  {loading ? "Loading…" : listError ? "Retry reports" : "Load more"}
                </Button>
              </div>
            )}
          </section>
        )}

        {activeTab === "exports" && exportAllowed && (
          <div className="exports-grid">
            {[
              { id: "attack" as const, title: "ATT&CK Navigator Layer", desc: "MITRE ATT&CK v4.5 JSON mapping observed techniques across lab findings.", cta: "Download JSON" },
              { id: "sarif" as const, title: "SARIF 2.1.0", desc: "Standard static/dynamic security format ready for CI/CD and SIEM ingestion.", cta: "Download SARIF" },
              { id: "ioc-json" as const, title: "IOC Bundle (JSON)", desc: "Structured, redacted indicators with SHA-256 evidence references.", cta: "Download JSON" },
              { id: "ioc-csv" as const, title: "IOC Bundle (CSV)", desc: "Flat spreadsheet export for Blue Team threat-hunting queries.", cta: "Download CSV" },
            ].map((item) => (
              <Card key={item.id} className="panel col">
                <h2 className="sb h2-sm">{item.title}</h2>
                <p className="s13 cap sp mt-2 mb-4">{item.desc}</p>
                <div>
                  <Button disabled={busy !== null} onClick={() => void downloadExport(item.id)}>
                    {busy === item.id ? "Exporting…" : item.cta}
                  </Button>
                </div>
              </Card>
            ))}
          </div>
        )}

        {activeTab === "iocs" && (
          <section className="col reports-section">
            <div className="row">
              <span className="s13 cap sp">Auto-refreshes every 30 seconds while this tab is open.</span>
              <Button onClick={() => void loadIocs()}>Refresh</Button>
            </div>
            <div className="card reports-iocs">
              {iocError && <p className="status-error s13" role="alert">{iocError}</p>}
              {iocs === null ? (
                !iocError && <div className="reports-ioc-message"><Skeleton lines={3} label="Loading IOC feed…" /></div>
              ) : iocs.length === 0 ? (
                <p className="s13 cap reports-ioc-message">No exercise indicators recorded yet.</p>
              ) : (
                <div className="reports-ioc-table">
                  <div className="tr th reports-ioc-row">
                    <span>When (UTC)</span><span>Source</span><span>Target</span><span>Indicator &amp; ATT&amp;CK</span><span>Defense</span>
                  </div>
                  {iocs.map((ioc, idx) => (
                    <div key={`${ioc.kind}-${ioc.ts}-${idx}`} className="tr reports-ioc-row">
                      <span className="s12 cap num">{datetime(ioc.ts, "UTC")}</span>
                      <span className="chip mono">{ioc.kind}</span>
                      <span className="s12 mono el">{ioc.target}{ioc.port ? `:${ioc.port}` : ""}</span>
                      <span className="col min">
                        <span className="s13 el">{ioc.indicator}</span>
                        <span className="row reports-ioc-tags">
                          {ioc.attack_techniques.map((tid) => <span key={tid} className="chip mono">{tid}</span>)}
                          {ioc.evidence_sha256 && <span className="s12 cap mono">sha256:{ioc.evidence_sha256.slice(0, 10)}</span>}
                        </span>
                      </span>
                      <span className="s12 t2">{ioc.defensive_outcome ?? "—"}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
