// My labs (student, F7/L3): joined labs plus catalog of labs they can request to join (G92).

import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useLabs } from "../../app/LabProvider";
import { invalidateLabCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { Button } from "../../shared/ui/Button";
import { PageShell } from "../../shared/ui/PageShell";

type CatalogLab = components["schemas"]["CatalogLab"];

export default function MyLabs() {
  const { labs, setLabId, refresh } = useLabs();
  const nav = useNavigate();
  const [available, setAvailable] = useState<CatalogLab[] | null>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  const loadCatalog = useCallback((): void => {
    void client.GET("/api/catalog").then(({ data, error: e }) => {
      if (e) setError(problemText(e));
      else setAvailable((data ?? []).filter((c) => c.status !== "member"));
    });
  }, []);

  useEffect(() => {
    loadCatalog();
    void refresh();
  }, [loadCatalog, refresh]);

  const open = (id: string): void => {
    setLabId(id);
    nav("/chat");
  };

  const request = async (lab_id: string): Promise<void> => {
    setBusy(lab_id);
    setError("");
    const { error: e } = await client.POST("/api/catalog/{lab_id}/request", {
      params: { path: { lab_id } },
      body: { note: (notes[lab_id] ?? "").trim() },
    });
    setBusy("");
    if (e) setError(problemText(e));
    else {
      invalidateLabCache(lab_id);
      setNotes((prev) => ({ ...prev, [lab_id]: "" }));
      loadCatalog();
    }
  };

  return (
    <PageShell title="My labs">
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      {labs.length === 0 ? (
        <p className="t3">You’re not in any lab yet. Request to join one below.</p>
      ) : (
        <div className="stack-xs max-w-640">
          {labs.map((l) => (
            <div key={l.id} className="tr tr-2">
              <span className="min-0">
                <span className="b el blk">{l.name}</span>
                <span className="s13 t3 blk">
                  you are {l.role}{l.authorized ? "" : " · not authorized"}{l.locked ? " · locked" : ""}
                </span>
              </span>
              <Button variant="p" onClick={() => open(l.id)}>Open</Button>
            </div>
          ))}
        </div>
      )}

      {available && available.length > 0 && (
        <section className="mt-4 max-w-640">
          <h2 className="sb h2-sm mb-2">Available labs</h2>
          <div className="stack-xs">
            {available.map((c) => (
              <div key={c.lab_id} className="col bt-line py-3 gap-2">
                <div className="row wrap gap-2">
                  <span className="sp min-0">
                    <span className="row wrap gap-2">
                      <span className="b el">{c.name}</span>
                      {c.status === "rejected" && <span className="chip bad">Rejected</span>}
                      {c.status === "pending" && <span className="chip warn">Requested</span>}
                    </span>
                    <span className="s13 t3 blk">
                      {c.supervisor ? `supervisor ${c.supervisor}` : "no supervisor yet"}
                      {c.status === "rejected" ? " · Previous request rejected" : ""}
                    </span>
                  </span>
                  {c.status !== "pending" && (
                    <Button variant="g" disabled={busy === c.lab_id} onClick={() => void request(c.lab_id)}>
                      {busy === c.lab_id ? "…" : c.status === "rejected" ? "Request again" : "Request access"}
                    </Button>
                  )}
                </div>
                {c.status !== "pending" && (
                  <input
                    className="in s13"
                    aria-label={`Optional note for ${c.name}`}
                    placeholder="Optional note for admin (e.g. course section or reason)"
                    maxLength={280}
                    value={notes[c.lab_id] ?? ""}
                    onChange={(e) => setNotes((prev) => ({ ...prev, [c.lab_id]: e.target.value }))}
                  />
                )}
              </div>
            ))}
          </div>
        </section>
      )}
    </PageShell>
  );
}
