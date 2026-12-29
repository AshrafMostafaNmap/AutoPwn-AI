// Overview adopting stats strip, SVG Donut + Bar charts, pending decisions,
// student empty-lab CTA -> /mylabs, empty-slice warning, and permission-aware quick starters.

import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { useMyPermissions } from "../../app/permissions";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { plural, SEVERITIES } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { BarChart, Donut } from "../../shared/ui/Charts";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";

type OverviewData = components["schemas"]["Overview"];

export default function Overview() {
  const { me } = useAuth();
  const { current } = useLabs();
  const nav = useNavigate();

  if (!current) {
    return (
      <PageShell title="Overview">
        {me?.role === "student" ? (
          <EmptyShield
            title="You are not in a lab yet"
            description="Request access to an authorized cyber-range lab to begin recon, scanning, and guided exercises."
            actions={<Button variant="p" onClick={() => nav("/mylabs")}>Browse My labs</Button>}
          />
        ) : (
          <p className="cap">Pick a lab to see its overview.</p>
        )}
      </PageShell>
    );
  }

  return <OverviewLab key={current.id} labId={current.id} labName={current.name} userId={me?.id} role={me?.role ?? "viewer"} />;
}

function OverviewLab({
  labId,
  labName,
  userId,
  role,
}: {
  labId: string;
  labName: string;
  userId: string | undefined;
  role: string;
}) {
  const nav = useNavigate();
  const perms = useMyPermissions(userId, labId);
  const [d, setD] = useState<OverviewData | null>(null);
  const [emptySlice, setEmptySlice] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback((): void => {
    void client.GET("/api/labs/{lab_id}/overview", { params: { path: { lab_id: labId } } })
      .then(({ data, error: e }) => { if (e) setError(problemText(e)); else if (data) setD(data); })
      .catch((e: unknown) => setError(problemText(e, "Could not load overview.")));
  }, [labId]);
  useEffect(load, [load]);

  useEffect(() => {
    if (role !== "student") return;
    let alive = true;
    void client.GET("/api/labs/{lab_id}", { params: { path: { lab_id: labId } } })
      .then(({ data }) => {
        if (!alive || !data) return;
        setEmptySlice(Array.isArray(data.slice) && data.slice.length === 0);
      })
      .catch(() => undefined);
    return () => { alive = false; };
  }, [labId, role]);

  if (error) {
    return (
      <PageShell title="Overview" subtitle={labName}>
        <p className="s13 status-error" role="alert">{error}</p>
      </PageShell>
    );
  }
  if (!d) {
    return (
      <PageShell title="Overview" subtitle={labName}>
        <Skeleton lines={4} variant="card" label="Loading overview…" />
      </PageShell>
    );
  }

  const totalOpen = SEVERITIES.reduce((sum, b) => sum + (d.open[b] ?? 0), 0);
  const counts: Record<string, number> = {};
  for (const b of SEVERITIES) counts[b] = d.open[b] ?? 0;

  const barPoints = d.trend.map((p, i) => {
    const n = (p.bands.critical ?? 0) + (p.bands.high ?? 0);
    return { key: p.scan_id, label: `#${i + 1}`, tip: `Scan ${i + 1}: ${n} critical/high`, value: n };
  });

  const todo = [
    { n: d.approvals, label: "approval", to: "/approvals" },
    { n: d.alerts, label: "open alert", to: "/alerts" },
    { n: d.expiring, label: "expiring risk acceptance", to: "/findings" },
  ].filter((t) => t.n > 0);

  const canUse = (action: string, fallback: boolean): boolean =>
    perms ? perms.effective[action] !== "none" : fallback;

  const starters = [
    { show: canUse("agent.chat", role !== "viewer"), label: "Open Agent chat", meta: "Plan & execute in scope", to: "/chat" },
    { show: canUse("scans.start", role !== "viewer"), label: "Start a scan", meta: "Discovery, ports & web", to: "/scans" },
    { show: canUse("results.read", true), label: "Review findings", meta: "CVSS & risk priority", to: "/findings" },
    { show: canUse("reports.read", true), label: "Reports & IOCs", meta: "Exports & live feed", to: "/reports" },
  ].filter((item) => item.show);

  return (
    <PageShell
      title="Overview"
      subtitle={`${labName} · ${plural(totalOpen, "open finding")}`}
    >
      {emptySlice && (
        <div className="readonly-banner" role="status">
          No targets assigned in your slice yet — ask your supervisor to add targets before starting scans.
        </div>
      )}

      <dl className="stats">
        <div><dt>Open findings</dt><dd>{totalOpen}</dd></div>
        <div><dt>Validated</dt><dd>{d.validated}</dd></div>
        <div><dt>Total risk</dt><dd>{d.risk.toFixed(1)}</dd></div>
        <div><dt>Needs decision</dt><dd>{todo.reduce((s, t) => s + t.n, 0)}</dd></div>
      </dl>

      <div className="charts-grid">
        <Card className="panel col">
          <h2 className="sb h2-md mb-4">By severity</h2>
          <Donut counts={counts} order={SEVERITIES} onToggle={(band) => nav(`/findings?band=${band}`)} />
        </Card>

        <Card className="panel col">
          <h2 className="sb h2-md mb-3">Critical &amp; high per scan</h2>
          <BarChart points={barPoints} name="Critical and high findings per scan" yLabel="Findings" xLabel="Scan" />
        </Card>
      </div>

      {starters.length > 0 && (
        <Card className="panel stack-sm">
          <h2 className="sb h2-md">Quick start</h2>
          <div className="overview-starters">
            {starters.map((item) => (
              <button key={item.to} type="button" className="quick-tile" onClick={() => nav(item.to)}>
                <span className="b s13">{item.label}</span>
                <span className="s12 cap">{item.meta}</span>
              </button>
            ))}
          </div>
        </Card>
      )}

      <Card className="panel col">
        <h2 className="sb h2-md mb-2">Needs a decision</h2>
        {todo.length === 0 ? (
          <p className="cap s13">Nothing waiting right now. {plural(d.validated, "validated finding")} recorded.</p>
        ) : (
          <div className="hl">
            {todo.map((t) => (
              <button key={t.to} type="button" className="row overview-todo-btn" onClick={() => nav(t.to)}>
                <span className="b sp">{plural(t.n, t.label)}</span>
                <span className="cap">View →</span>
              </button>
            ))}
          </div>
        )}
      </Card>
    </PageShell>
  );
}
