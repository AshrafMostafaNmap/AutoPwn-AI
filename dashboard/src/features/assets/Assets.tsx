// Assets: host cards grid + SidePanel host details drawer.
// Staff can edit criticality; viewers see a clear read-only cue.

import { useCallback, useMemo, useState } from "react";
import { Link } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole, isStaff } from "../../app/nav";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { plural, when } from "../../shared/lib/format";
import { useCursorList } from "../../shared/lib/useCursorList";
import { Button } from "../../shared/ui/Button";
import { Dropdown } from "../../shared/ui/Dropdown";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { PageShell } from "../../shared/ui/PageShell";
import { SidePanel } from "../../shared/ui/SidePanel";
import { Skeleton } from "../../shared/ui/Skeleton";
import { useToast } from "../../shared/ui/Toast";

type Asset = components["schemas"]["Asset"];
type Criticality = components["schemas"]["CriticalityChange"]["criticality"];

const CRIT_OPTIONS = [
  ["", "Unset"],
  ["low", "Low"],
  ["medium", "Medium"],
  ["high", "High"],
] as const;

export default function Assets() {
  const { me } = useAuth();
  const { current } = useLabs();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  if (!current) {
    return (
      <PageShell title="Assets">
        <EmptyShield
          title={me?.role === "student" ? "You are not in a lab yet" : "No lab selected"}
          description={me?.role === "student"
            ? "Request access to an authorized lab to explore discovered hosts and services."
            : "Select a lab from the sidebar to inspect its discovered assets."}
          actions={me?.role === "student" ? <Link className="btn p" to="/mylabs">Browse labs</Link> : undefined}
        />
      </PageShell>
    );
  }
  return <AssetsLab key={current.id} labId={current.id} canEdit={!!labRole && isStaff(labRole)} />;
}

function AssetsLab({ labId, canEdit }: { labId: string; canEdit: boolean }) {
  const toast = useToast();
  const [query, setQuery] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [actionError, setActionError] = useState("");

  const source = useCallback((after: string | null, signal: AbortSignal) => client.GET("/api/labs/{lab_id}/assets", {
    params: { path: { lab_id: labId }, query: { after: after ?? undefined } }, signal,
  }), [labId]);
  const { items, next, error: loadError, loading, loadNext, updateItems } = useCursorList(source, "id", "Could not load assets.");

  const filtered = useMemo(() => {
    if (!items) return null;
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter((a) => (
      a.address.toLowerCase().includes(q)
      || a.hostname.toLowerCase().includes(q)
      || a.services.some((s) => `${s.port}/${s.name}`.toLowerCase().includes(q))
    ));
  }, [items, query]);

  const selected: Asset | null = items?.find((a) => a.id === selectedId) ?? null;

  const setCrit = (id: string, criticality: Criticality): void => {
    setActionError("");
    void client.PATCH("/api/assets/{asset_id}", { params: { path: { asset_id: id } }, body: { criticality } })
      .then(({ error: e }) => {
        if (e) setActionError(problemText(e));
        else {
          updateItems((prev) => prev.map((a) => a.id === id ? { ...a, criticality } : a));
          toast.push("Asset criticality updated");
        }
      })
      .catch((e: unknown) => setActionError(problemText(e, "Could not update criticality.")));
  };

  const subtitle = items
    ? `${plural(items.length, "discovered host")}${canEdit ? "" : " · Read-only for your role."}`
    : canEdit ? "Hosts and open services in this lab’s scope." : "Read-only for your role.";

  return (
    <PageShell
      title="Assets"
      subtitle={subtitle}
      actions={items && items.length > 0 ? (
        <div className="assets-search">
          <div className="search">
            <Icon path={ICONS_EXTRA.search} size={16} />
            <input className="in" aria-label="Search hosts, ports, or services" placeholder="Search hosts or ports…"
              value={query} onChange={(e) => setQuery(e.target.value)} />
          </div>
        </div>
      ) : undefined}
    >
      {loadError && <p className="status-error s13" role="alert">{loadError}</p>}
      {actionError && <p className="status-error s13" role="alert">{actionError}</p>}
      {items === null && !loadError && <Skeleton lines={4} variant="card" label="Loading assets…" />}

      {filtered && filtered.length === 0 && (
        <EmptyShield
          title={query ? "No matching hosts" : "No assets discovered yet"}
          description={query ? "Try another IP address, hostname, or port number." : "Run a discovery or port scan from Scans to map hosts inside this lab."}
        />
      )}

      {filtered && filtered.length > 0 && (
        <div className="hosts">
          {filtered.map((a) => {
            const sevClass = a.criticality === "high" ? "sev-high" : a.criticality === "medium" ? "sev-medium" : a.criticality === "low" ? "sev-low" : "";
            const ports = a.services.slice(0, 8).map((s) => s.port).join(", ") + (a.services.length > 8 ? "…" : "");
            return (
              <button key={a.id} type="button" className={`host-card ${sevClass}`.trim()} onClick={() => setSelectedId(a.id)}>
                <div className="row gap-2 w-full">
                  <span className="sb mono el sp">{a.hostname || a.address}</span>
                  {a.criticality && <span className="chip">{a.criticality}</span>}
                </div>
                {a.hostname && <span className="s12 mono cap">{a.address}</span>}
                <span className="s13 cap">{plural(a.services.length, "open port")} · {plural(a.findings, "finding")}</span>
                <span className="s12 mono t2">{ports || "no open ports"}</span>
              </button>
            );
          })}
        </div>
      )}

      {(next || loadError) && (
        <div>
          <Button disabled={loading} onClick={loadNext}>
            {loading ? "Loading…" : loadError ? "Retry assets" : "Load more"}
          </Button>
        </div>
      )}

      {selected && (
        <SidePanel
          label={`Asset ${selected.address}`}
          header={
            <>
              <span className="sb mono el">{selected.hostname || selected.address}</span>
              {selected.criticality && <span className="chip">{selected.criticality}</span>}
            </>
          }
          onClose={() => setSelectedId(null)}
        >
          <div className="kv">
            <span>Address</span><span className="mono">{selected.address}</span>
            <span>Hostname</span><span className="mono">{selected.hostname || "—"}</span>
            <span>Last seen</span><span>{when(selected.last_seen_at)}</span>
            <span>Findings</span><span className="num">{selected.findings}</span>
          </div>
          <div className="field">
            <span className="field-lbl">Criticality</span>
            {canEdit ? (
              <Dropdown
                ariaLabel="Criticality"
                value={(selected.criticality ?? "") as "" | "low" | "medium" | "high"}
                options={CRIT_OPTIONS}
                onChange={(val) => setCrit(selected.id, (val || null) as Criticality)}
              />
            ) : (
              <span className="s13">{selected.criticality ?? "unset"} <span className="cap">(read-only)</span></span>
            )}
          </div>
          <div className="stack-sm">
            <h3 className="sb h2-sm">Open services ({selected.services.length})</h3>
            {selected.services.length === 0 ? (
              <p className="cap s13">No open ports recorded.</p>
            ) : (
              <div className="tbl-wrap">
                <table className="findings">
                  <thead>
                    <tr><th>Port</th><th>Service</th><th>Product / Version</th></tr>
                  </thead>
                  <tbody>
                    {selected.services.map((sv) => (
                      <tr key={`${sv.protocol}:${sv.port}`}>
                        <td className="mono">{sv.port}/{sv.protocol}</td>
                        <td>{sv.name || "—"}</td>
                        <td className="cap">{[sv.product, sv.version].filter(Boolean).join(" ") || "—"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </SidePanel>
      )}
    </PageShell>
  );
}
