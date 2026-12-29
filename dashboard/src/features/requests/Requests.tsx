// Requests (admin, G92): students asking to join a lab.
// Distinguishes API failure (role="alert") from genuine empty queue.

import { useCallback, useEffect, useState } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { when } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";

type JoinRequest = components["schemas"]["JoinRequest"];

export default function Requests() {
  const [rows, setRows] = useState<JoinRequest[] | null>(null);
  const [busy, setBusy] = useState("");
  const [loadError, setLoadError] = useState("");
  const [actionError, setActionError] = useState("");

  const load = useCallback((): void => {
    void client.GET("/api/requests", { params: { query: { status: "pending" } } })
      .then(({ data, error: e }) => {
        if (e) {
          setLoadError(problemText(e, "Could not load join requests."));
          setRows([]);
          return;
        }
        setLoadError("");
        setRows(data ?? []);
      })
      .catch((e: unknown) => {
        setLoadError(problemText(e, "Could not load join requests."));
        setRows([]);
      });
  }, []);
  useEffect(load, [load]);

  const decide = async (r: JoinRequest, approve: boolean): Promise<void> => {
    const id = r.lab_id + r.user;
    setBusy(id);
    setActionError("");
    const params = { path: { lab_id: r.lab_id, user_id: r.user } };
    const { error: e } = approve
      ? await client.POST("/api/requests/{lab_id}/{user_id}/approve", { params })
      : await client.POST("/api/requests/{lab_id}/{user_id}/reject", { params });
    setBusy("");
    if (e) { setActionError(problemText(e)); return; }
    load();
  };

  const error = actionError || loadError;

  if (rows === null) {
    return (
      <PageShell
        title="Requests"
        subtitle="Students asking to join a lab. Approving adds them with the lab’s scope."
      >
        <Skeleton lines={3} label="Loading requests…" />
      </PageShell>
    );
  }

  return (
    <PageShell
      title="Requests"
      subtitle="Students asking to join a lab. Approving adds them with the lab’s scope."
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      <div className="stack-sm max-w-680">
        {!loadError && rows.length === 0 && <p className="t3">No pending requests.</p>}
        {rows.map((r) => {
          const id = r.lab_id + r.user;
          return (
            <article key={id} className="card stack-sm p-card">
              <div className="sp">
                <h2 className="sb h2-sm">{r.username} → {r.lab_name}</h2>
                <p className="s13 t3 mt-1">Requested {when(r.requested_at)}</p>
                {r.note && <p className="s13 mt-2">“{r.note}”</p>}
              </div>
              <div className="row gap-1-5">
                <Button variant="p" disabled={busy === id} onClick={() => void decide(r, true)}>
                  {busy === id ? "Working…" : "Approve"}
                </Button>
                <Button variant="g" disabled={busy === id} onClick={() => void decide(r, false)}>Reject</Button>
              </div>
            </article>
          );
        })}
      </div>
    </PageShell>
  );
}
