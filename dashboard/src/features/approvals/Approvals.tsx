// Approvals (F4): intrusive checks waiting for a human decision. Staff approve or deny via inline
// reason form; students see their own requests via /approvals/mine; viewers are read-only.
// Shows explicit error alerts instead of misleading empty states on API failure.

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
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";

type Approval = components["schemas"]["Approval"];

const STATUS_WORD: Record<string, string> = { approved: "Approved", denied: "Denied", expired: "Expired" };

export default function Approvals() {
  const { me } = useAuth();
  const { current } = useLabs();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  if (!current) {
    return (
      <PageShell title="Approvals">
        <p className="t3">Pick a lab to see its approvals.</p>
      </PageShell>
    );
  }
  return <ApprovalsLab key={current.id} labId={current.id} labRole={labRole} />;
}

function ApprovalsLab({ labId, labRole }: { labId: string; labRole: ReturnType<typeof effectiveRole> | null }) {
  const staff = !!labRole && isStaff(labRole);
  const isStudent = labRole === "student";
  const [rows, setRows] = useState<Approval[] | null>(null);
  const [denyingId, setDenyingId] = useState<string | null>(null);
  const [denyReason, setDenyReason] = useState("");
  const [busyId, setBusyId] = useState<string | null>(null);
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");

  const load = useCallback((): void => {
    const req = isStudent
      ? client.GET("/api/labs/{lab_id}/approvals/mine", { params: { path: { lab_id: labId } } })
      : client.GET("/api/labs/{lab_id}/approvals", { params: { path: { lab_id: labId } } });
    void req.then(({ data, error: e }) => {
      if (e) {
        setLoadError(problemText(e, "Could not load approvals."));
        setRows([]);
        return;
      }
      setLoadError("");
      setRows(data?.items ?? []);
    }).catch((e: unknown) => {
      setLoadError(problemText(e, "Could not load approvals."));
      setRows([]);
    });
  }, [labId, isStudent]);
  useEffect(load, [load]);

  useLabEvents(labId, {
    onEvent: (e) => { if (e.kind === "approvals.changed") load(); },
    onResync: load,
  });

  const decide = async (id: string, approve: boolean, reason = ""): Promise<void> => {
    setBusyId(id);
    setActionError("");
    const { error: e } = await client.POST("/api/approvals/{approval_id}/decide", {
      params: { path: { approval_id: id } },
      body: { approve, reason: reason.trim() },
    });
    setBusyId(null);
    if (e) { setActionError(problemText(e)); return; }
    setDenyingId(null);
    setDenyReason("");
    load();
  };

  const title = isStudent ? "My requests" : "Approvals";
  const subtitle = isStudent
    ? "Intrusive checks you requested in this lab and their decision status."
    : staff
      ? "Intrusive checks wait here until you decide."
      : "Intrusive checks wait here for staff approval. Read-only for your role.";
  const error = actionError || loadError;

  if (rows === null) {
    return (
      <PageShell title={title} subtitle={subtitle}>
        <Skeleton lines={3} label="Loading approvals…" />
      </PageShell>
    );
  }

  return (
    <PageShell title={title} subtitle={subtitle}>
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      <div className="stack-md max-w-760">
        {!loadError && rows.length === 0 && (
          <p className="t3">{isStudent ? "You have no approval requests in this lab." : "Nothing is waiting for a decision."}</p>
        )}
        {rows.map((a) => (
          <article key={a.id} className="card stack-md p-card-lg">
            <div className="row row-top gap-3">
              <div className="sp min-0">
                <h2 className="sb h2-sm">{a.finding || a.technique}</h2>
                <p className="s13 t3 mt-1">Requested by {a.requested_by} · {when(a.created_at)}</p>
              </div>
              <span className="scope mono">{a.target}</span>
            </div>
            {a.finding && a.finding !== a.technique && <div className="raw mono">{a.technique}</div>}
            {a.status === "pending" ? (
              staff ? (
                denyingId === a.id ? (
                  <div className="stack-sm rise">
                    <label className="s13 b" htmlFor={`deny-${a.id}`}>Reason for denying this check</label>
                    <input id={`deny-${a.id}`} className="in" placeholder="Optional reason for the operator"
                      value={denyReason} onChange={(e) => setDenyReason(e.target.value)} />
                    <div className="row gap-1-5">
                      <Button variant="p" disabled={busyId === a.id} onClick={() => void decide(a.id, false, denyReason)}>
                        {busyId === a.id ? "Denying…" : "Confirm deny"}
                      </Button>
                      <Button variant="g" onClick={() => { setDenyingId(null); setDenyReason(""); }}>Cancel</Button>
                    </div>
                  </div>
                ) : (
                  <div className="row gap-1-5">
                    <Button variant="p" disabled={busyId === a.id} onClick={() => void decide(a.id, true)}>
                      {busyId === a.id ? "Approving…" : "Approve check"}
                    </Button>
                    <Button variant="g" disabled={busyId === a.id}
                      onClick={() => { setDenyingId(a.id); setDenyReason(""); }}>Deny</Button>
                  </div>
                )
              ) : (
                <p className="s13 t3">Pending staff decision.</p>
              )
            ) : (
              <p className={`b ${a.status === "approved" ? "status-ok" : "status-tx2"}`}>
                {STATUS_WORD[a.status] ?? a.status}{a.decided_by ? ` by ${a.decided_by}` : ""}
                {a.reason ? ` — ${a.reason}` : ""}
              </p>
            )}
          </article>
        ))}
      </div>
    </PageShell>
  );
}
