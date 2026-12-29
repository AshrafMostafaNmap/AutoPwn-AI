// Audit (F8): append-only hash-chained log for this lab using useDownload for NDJSON export.

import { useCallback, useState } from "react";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole } from "../../app/nav";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { datetime } from "../../shared/lib/format";
import { useCursorList } from "../../shared/lib/useCursorList";
import { useDownload } from "../../shared/lib/useDownload";
import { Button } from "../../shared/ui/Button";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";

type Verified = components["schemas"]["Verified"];

export default function Audit() {
  const { me } = useAuth();
  const { current } = useLabs();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  if (!current) {
    return (
      <PageShell title="Audit">
        <p className="t3">Pick a lab to see its audit log.</p>
      </PageShell>
    );
  }
  return <AuditLab key={current.id} labId={current.id} canVerify={!!labRole && labRole !== "student"} />;
}

function AuditLab({ labId, canVerify }: { labId: string; canVerify: boolean }) {
  const download = useDownload();
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [query, setQuery] = useState({ action: "", actor: "" });
  const [verified, setVerified] = useState<Verified | null>(null);
  const [error, setError] = useState("");

  const source = useCallback((after: string | null, signal: AbortSignal) => client.GET("/api/labs/{lab_id}/audit", {
    params: { path: { lab_id: labId }, query: { action: query.action || undefined, actor: query.actor || undefined, after: after ?? undefined } },
    signal,
  }), [labId, query]);
  const { items, next, error: loadError, loadNext, loading } = useCursorList(source, "seq", "Could not load the audit log.");

  const verify = (): void => {
    void client.GET("/api/audit/verify").then(({ data, error: e }) => {
      if (e) setError(problemText(e));
      else if (data) setVerified(data);
    });
  };

  const exportLog = (): void => {
    setError("");
    void client.GET("/api/audit/export", { params: { query: { lab_id: labId } }, parseAs: "blob" })
      .then(({ data, error: e }) => {
        if (e) { setError(problemText(e)); return; }
        if (data) download(data, "audit.jsonl");
      });
  };

  return (
    <PageShell
      title="Audit"
      actions={
        <>
          {canVerify && <Button onClick={verify}>Verify chain</Button>}
          <Button onClick={exportLog}>Export NDJSON</Button>
        </>
      }
    >
      {verified && (
        <p className={`s13 b ${verified.intact ? "status-ok" : "status-error"}`} role="status">
          {verified.intact ? `Chain intact · ${verified.entries} entries.` : `Chain broken at entry ${verified.broken_at}.`}
        </p>
      )}
      {error && <p className="s13 status-error" role="alert">{error}</p>}

      <div className="row wrap gap-2">
        <input className="in w-180" aria-label="Filter by action" placeholder="Filter by action" value={action} onChange={(e) => setAction(e.target.value)} />
        <input className="in w-180" aria-label="Filter by actor" placeholder="Filter by actor" value={actor} onChange={(e) => setActor(e.target.value)} />
        <Button onClick={() => setQuery({ action: action.trim(), actor: actor.trim() })}>Apply</Button>
      </div>

      <div className="overflow-x">
        <div className="tbl-min-620">
          <div className="tr th th-plain tr-audit">
            <span>Seq</span><span>When</span><span>Action · actor</span><span>IP</span>
          </div>
          {loadError && <p className="status-error s13" role="alert">{loadError}</p>}
          {items === null && !loadError && <Skeleton lines={4} label="Loading audit log…" />}
          {items?.length === 0 && !loadError && <p className="t3 list-empty-pad">No entries match.</p>}
          {items?.map((e) => (
            <div key={e.seq} className="tr tr-audit">
              <span className="num s13 t3">{e.seq}</span>
              <span className="s13 t3">{datetime(e.ts)}</span>
              <span className="min-0">
                <span className="b el mono blk">{e.action}</span>
                <span className="s13 t3 el blk">{e.actor} ({e.actor_type})</span>
              </span>
              <span className="s13 t3 mono">{e.ip}</span>
            </div>
          ))}
          {(next || loadError) && (
            <div className="py-4">
              <Button disabled={loading} onClick={loadNext}>
                {loading ? "Loading…" : loadError ? "Retry audit log" : "Load more"}
              </Button>
            </div>
          )}
        </div>
      </div>
    </PageShell>
  );
}
