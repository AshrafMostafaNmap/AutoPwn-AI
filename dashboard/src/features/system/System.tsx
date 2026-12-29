// System (admin): version, DB/queue health, scans in flight, storage use, and service heartbeats.

import { useEffect, useState } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { humanBytes } from "../../shared/lib/format";
import { Card } from "../../shared/ui/Card";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";

type Stats = components["schemas"]["Stats"];

export default function System() {
  const [d, setD] = useState<Stats | null>(null);
  const [error, setError] = useState("");

  useEffect(() => {
    void client.GET("/api/stats").then(({ data, error: e }) => {
      if (e) setError(problemText(e));
      else if (data) setD(data);
    });
  }, []);

  if (error) {
    return (
      <PageShell title="System">
        <p className="s13 status-error" role="alert">{error}</p>
      </PageShell>
    );
  }
  if (!d) {
    return (
      <PageShell title="System">
        <Skeleton lines={4} variant="card" label="Loading system status…" />
      </PageShell>
    );
  }

  return (
    <PageShell
      title="System"
      subtitle="Runtime health, storage footprint, and background workers."
    >
      <dl className="stats">
        <div><dt>Scans running</dt><dd>{d.scans_running}</dd></div>
        <div><dt>Scans waiting</dt><dd>{d.scans_waiting}</dd></div>
        <div><dt>Evidence</dt><dd>{humanBytes(d.evidence_bytes)}</dd></div>
        <div><dt>Disk free</dt><dd>{humanBytes(d.disk_free_bytes)}</dd></div>
      </dl>

      <div className="split-auto">
        <Card className="panel col">
          <h2 className="sb h2-md mb-3">Core platform</h2>
          <div className="hl">
            <div className="row py-3">
              <span className="cap sp">Version</span><span className="mono b">{d.version}</span>
            </div>
            <div className="row py-3">
              <span className="cap sp">Database</span>
              <span className="row gap-1-5">
                <span className={`sq m-0 ${d.database ? "up" : "down"}`} aria-hidden="true" />
                <span>{d.database ? "connected" : "down"}</span>
              </span>
            </div>
            <div className="row py-3">
              <span className="cap sp">Queue (Redis)</span>
              <span className="row gap-1-5">
                <span className={`sq m-0 ${d.queue ? "up" : "down"}`} aria-hidden="true" />
                <span>{d.queue ? "connected" : "down"}</span>
              </span>
            </div>
            <div className="row py-3">
              <span className="cap sp">Database size</span><span className="mono num">{humanBytes(d.database_bytes)}</span>
            </div>
          </div>
        </Card>

        <Card className="panel col">
          <h2 className="sb h2-md mb-3">Services</h2>
          {Object.keys(d.services).length === 0 ? (
            <p className="cap s13">No services reporting.</p>
          ) : (
            <div className="hl">
              {Object.entries(d.services).map(([name, secs]) => (
                <div key={name} className="row py-3 gap-2-5">
                  <span className={`sq m-0 ${secs < 120 ? "up" : secs < 600 ? "wait" : "down"}`} aria-hidden="true" />
                  <span className="sp b">{name}</span>
                  <span className="s12 cap num">seen {Math.round(secs)}s ago</span>
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </PageShell>
  );
}
