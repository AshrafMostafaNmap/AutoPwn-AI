// Alerts: high findings, regressions, failed scans, skipped schedules, and waiting approvals.
// Staff acknowledge them; viewers get a clear read-only cue.

import { useCallback, useEffect, useState } from "react";

import { useAuth } from "../../app/AuthProvider";
import { useLabEvents } from "../../app/LabEventsProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole, isStaff } from "../../app/nav";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { when } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { PageShell } from "../../shared/ui/PageShell";
import { Sev } from "../../shared/ui/Sev";
import { Skeleton } from "../../shared/ui/Skeleton";

type Alert = components["schemas"]["Alert"];

const KIND_LABEL: Record<Alert["kind"], string> = {
  finding_high: "High finding",
  regression: "Regression",
  scan_failed: "Scan failed",
  schedule_skipped: "Schedule skipped",
  approval_requested: "Approval requested",
};

export default function Alerts() {
  const { me } = useAuth();
  const { current } = useLabs();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  if (!current) {
    return (
      <PageShell title="Alerts">
        <p className="t3">Pick a lab to see its alerts.</p>
      </PageShell>
    );
  }
  return <AlertsLab key={current.id} labId={current.id} staff={!!labRole && isStaff(labRole)} />;
}

function AlertsLab({ labId, staff }: { labId: string; staff: boolean }) {
  const [rows, setRows] = useState<Alert[] | null>(null);
  const [openOnly, setOpenOnly] = useState(true);
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");

  const load = useCallback((): void => {
    void client.GET("/api/labs/{lab_id}/alerts", { params: { path: { lab_id: labId }, query: { open: openOnly } } })
      .then(({ data, error: e }) => {
        if (e) { setLoadError(problemText(e)); setRows([]); return; }
        setLoadError("");
        setRows(data?.items ?? []);
      })
      .catch((e: unknown) => {
        setLoadError(problemText(e, "Could not load alerts."));
        setRows([]);
      });
  }, [labId, openOnly]);
  useEffect(load, [load]);

  useLabEvents(labId, {
    onEvent: (e) => { if (e.kind === "alerts.changed") load(); },
    onResync: load,
  });

  const ack = (id: number): void => {
    setActionError("");
    void client.POST("/api/alerts/{alert_id}/ack", { params: { path: { alert_id: id } } })
      .then(({ error: e }) => { if (e) setActionError(problemText(e)); else load(); });
  };

  const error = actionError || loadError;

  return (
    <PageShell
      title="Alerts"
      subtitle={staff ? "Operational events that require attention in this lab." : "Read-only for your role."}
      actions={
        <div className="row gap-1">
          <button type="button" className={`tab${openOnly ? " on" : ""}`} aria-pressed={openOnly} onClick={() => setOpenOnly(true)}>Open</button>
          <button type="button" className={`tab${!openOnly ? " on" : ""}`} aria-pressed={!openOnly} onClick={() => setOpenOnly(false)}>All</button>
        </div>
      }
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      <div className="stack-sm max-w-820">
        {rows === null && !loadError && <Skeleton lines={4} label="Loading alerts…" />}
        {!loadError && rows?.length === 0 && (
          <EmptyShield
            title={openOnly ? "No open alerts" : "No alerts recorded"}
            description={openOnly ? "Everything looks quiet in this lab. Switch to All to review acknowledged alerts." : "High findings, regressions, scan failures, and approval requests appear here."}
          />
        )}
        {rows?.map((a) => (
          <article key={a.id} className={`card row gap-3 p-card-row${a.acked_by ? "" : " unread"}`}>
            <Sev band={a.severity} />
            <span className="sp min-0">
              <span className="b el blk">{KIND_LABEL[a.kind] ?? a.kind}</span>
              <span className="s13 cap blk">{a.message} · {when(a.created_at)}</span>
            </span>
            {a.acked_by ? (
              <span className="s12 cap">acked by {a.acked_by}</span>
            ) : (
              staff && <Button onClick={() => ack(a.id)}>Acknowledge</Button>
            )}
          </article>
        ))}
      </div>
    </PageShell>
  );
}
