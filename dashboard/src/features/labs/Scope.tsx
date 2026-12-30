// Scope & Rules: read-only reference for supervisor/student/viewer; full inline editing for admin
// (scope, exposure, domains/hosts, RoE, autonomy mode, time window, and authorization).

import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { invalidateLabCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { datetime, lines } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { Dropdown } from "../../shared/ui/Dropdown";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";
import {
  EXPOSURE_SCOPE_OPTIONS,
  HostListEditor,
  RoeEditor,
  TimeWindowEditor,
  autonomyLabel,
  entryInAnyRange,
  formatWindow,
  hostEntriesToMap,
  isValidDocSha256,
  mapToHostEntries,
  studentSlicePolicyLabel,
  validateScopeEntries,
  windowValidationError,
  type AutonomyMode,
  type ExposureChoice,
  type HostEntry,
  type Rate,
  type StudentSlicePolicy,
  type Technique,
  type WindowValue,
} from "./lab-fields";

type LabDetail = components["schemas"]["LabDetail"];
type Member = components["schemas"]["Member"];
type EditSection = "scope" | "roe" | "auth" | "hosts" | null;

export default function Scope() {
  const { me } = useAuth();
  const { current, refresh } = useLabs();
  if (!current) {
    return (
      <PageShell title="Scope & Rules">
        <p className="t3">Pick a lab to see its scope.</p>
      </PageShell>
    );
  }
  return <ScopeLab key={current.id} labId={current.id} isAdmin={me?.role === "admin"} refresh={refresh} />;
}

function ScopeLab({ labId, isAdmin, refresh }: { labId: string; isAdmin: boolean; refresh: () => Promise<void> }) {
  const nav = useNavigate();
  const [d, setD] = useState<LabDetail | null>(null);
  const [members, setMembers] = useState<Member[]>([]);
  const [editing, setEditing] = useState<EditSection>(null);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const load = useCallback((): void => {
    void client.GET("/api/labs/{lab_id}", { params: { path: { lab_id: labId } } })
      .then(({ data, error: e }) => { if (e) setError(problemText(e)); else if (data) setD(data); });
  }, [labId]);
  useEffect(load, [load]);

  useEffect(() => {
    if (!isAdmin) return;
    let alive = true;
    void client.GET("/api/labs/{lab_id}/members", { params: { path: { lab_id: labId } } })
      .then(({ data }) => { if (alive && Array.isArray(data)) setMembers(data); })
      .catch(() => undefined);
    return () => { alive = false; };
  }, [isAdmin, labId]);

  if (error && !d) {
    return (
      <PageShell title="Scope & Rules">
        <p className="s13 status-error" role="alert">{error}</p>
      </PageShell>
    );
  }
  if (!d) {
    return (
      <PageShell title="Scope & Rules">
        <Skeleton lines={5} label="Loading scope…" />
      </PageShell>
    );
  }

  const hosts = Object.entries(d.hosts);
  const onSaved = (next: LabDetail): void => {
    invalidateLabCache(labId);
    setD(next);
    setEditing(null);
    setError("");
    void refresh();
  };

  const toggleLock = (): void => {
    setError("");
    setBusy(true);
    const req = d.locked
      ? client.POST("/api/labs/{lab_id}/unlock", { params: { path: { lab_id: labId } } })
      : client.PATCH("/api/labs/{lab_id}", { params: { path: { lab_id: labId } }, body: { locked: true } });
    void req
      .then(({ data, error: e }) => { if (e) setError(problemText(e)); else if (data) onSaved(data); })
      .finally(() => setBusy(false));
  };

  const revokeAuth = (): void => {
    setError("");
    setBusy(true);
    void client.DELETE("/api/labs/{lab_id}/authorization", { params: { path: { lab_id: labId } } })
      .then(({ error: e }) => {
        if (e) { setError(problemText(e)); return; }
        invalidateLabCache(labId);
        setD((prev) => (prev ? { ...prev, authorized: false, authorization: null } : prev));
        setEditing(null);
        void refresh();
      })
      .finally(() => { setBusy(false); setConfirmRevoke(false); });
  };

  const deleteLab = (): void => {
    setError("");
    setBusy(true);
    void client.DELETE("/api/labs/{lab_id}", { params: { path: { lab_id: labId } } })
      .then(({ error: e }) => {
        if (e) { setError(problemText(e)); return; }
        invalidateLabCache(labId);
        void refresh();
        nav("/labs");
      })
      .finally(() => { setBusy(false); setConfirmDelete(false); });
  };

  return (
    <PageShell
      title="Scope & Rules"
      subtitle={isAdmin ? `Authorized target boundary and autonomy rules for ${d.name}.` : "Read-only for your role. Contact an admin to modify lab scope or rules."}
      actions={
        <div className="row wrap gap-1-5">
          <span className="scope mono">{d.name}</span>
          {d.locked && <span className="chip bad">Locked</span>}
          {isAdmin && (
            <>
              <Button disabled={busy} onClick={toggleLock}>{d.locked ? "Unlock lab" : "Lock lab"}</Button>
              <Button variant="danger" disabled={busy} onClick={() => setConfirmDelete(true)}>Delete lab</Button>
            </>
          )}
        </div>
      }
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}

      <section className="stack-sm max-w-680">
        <div className="row">
          <h2 className="sb sp h2-sm">Scope</h2>
          {isAdmin && editing !== "scope" && <Button variant="g" onClick={() => setEditing("scope")}>Edit scope</Button>}
        </div>
        {editing === "scope" ? (
          <ScopeForm detail={d} members={members} onSave={onSaved} onCancel={() => setEditing(null)} />
        ) : (
          <dl className="kv kv-wide">
            <dt>Lab name</dt><dd>{d.name}</dd>
            <dt>In scope</dt><dd className="mono">{d.scope.in_scope.join(", ") || "—"}</dd>
            <dt>Out of scope</dt><dd className="mono">{d.scope.out_of_scope.join(", ") || "—"}</dd>
            <dt>Exposure</dt><dd>{d.exposure ?? "Unspecified"}</dd>
          </dl>
        )}
      </section>

      <section className="stack-sm max-w-680">
        <div className="row">
          <h2 className="sb sp h2-sm">Rules of engagement</h2>
          {isAdmin && editing !== "roe" && <Button variant="g" onClick={() => setEditing("roe")}>Edit rules</Button>}
        </div>
        {editing === "roe" ? (
          <RoeForm detail={d} onSave={onSaved} onCancel={() => setEditing(null)} />
        ) : (
          <dl className="kv kv-wide">
            <dt>Allowed</dt><dd>{d.roe.allowed.join(", ") || "—"}</dd>
            <dt>Rate</dt><dd>{d.roe.rate}</dd>
            <dt>Autonomy mode</dt><dd>{autonomyLabel(d.roe.autonomy_mode)}</dd>
            <dt>Auto-approve intrusive</dt><dd>{d.roe.auto_approve_intrusive ? "Enabled" : "Off"}</dd>
            <dt>New student slice</dt><dd>{studentSlicePolicyLabel(d.roe.student_slice_policy)}</dd>
            <dt>Testing window</dt><dd className="mono">{formatWindow(d.window)}</dd>
            {d.roe.notes && (<><dt>Notes</dt><dd>{d.roe.notes}</dd></>)}
          </dl>
        )}
      </section>

      <section className="stack-sm max-w-680">
        <div className="row wrap gap-2">
          <h2 className="sb sp h2-sm">Authorization</h2>
          {isAdmin && editing !== "auth" && (
            <div className="row gap-1-5">
              <Button variant="g" onClick={() => setEditing("auth")}>{d.authorization ? "Edit authorization" : "Authorize"}</Button>
              {d.authorization && (
                <Button variant="danger" disabled={busy} onClick={() => setConfirmRevoke(true)}>Revoke authorization</Button>
              )}
            </div>
          )}
        </div>
        {editing === "auth" ? (
          <AuthForm detail={d} onSave={onSaved} onCancel={() => setEditing(null)} />
        ) : d.authorization ? (
          <dl className="kv kv-wide">
            <dt>Authorized by</dt><dd>{d.authorization.authorized_by}</dd>
            <dt>Reference</dt><dd>{d.authorization.ref}</dd>
            {d.authorization.doc_sha256 && (
              <><dt>Document SHA-256</dt><dd className="mono break-all">{d.authorization.doc_sha256}</dd></>
            )}
            {d.authorization.authorized_at && (<><dt>At</dt><dd>{datetime(d.authorization.authorized_at)}</dd></>)}
          </dl>
        ) : (
          <p className="t3 s13">Not authorized. Scanning is blocked until an admin records authorization.</p>
        )}
      </section>

      {(hosts.length > 0 || isAdmin) && (
        <section className="stack-sm max-w-680">
          <div className="row">
            <h2 className="sb sp h2-sm">Known hosts</h2>
            {isAdmin && editing !== "hosts" && <Button variant="g" onClick={() => setEditing("hosts")}>Edit hosts</Button>}
          </div>
          {editing === "hosts" ? (
            <HostsForm detail={d} onSave={onSaved} onCancel={() => setEditing(null)} />
          ) : hosts.length > 0 ? (
            <dl className="kv kv-wide">
              {hosts.map(([n, a]) => (
                <span key={n} className="contents"><dt>{n}</dt><dd className="mono">{a}</dd></span>
              ))}
            </dl>
          ) : (
            <p className="t3 s13">No static host mappings configured.</p>
          )}
        </section>
      )}

      {d.role === "student" && (
        <section className="stack-xs max-w-680">
          <h2 className="sb h2-sm">Your slice</h2>
          {d.slice && d.slice.length > 0 ? (
            <p className="mono s13">{d.slice.join(", ")}</p>
          ) : (
            <p className="s13 t3" role="status">
              No target slice assigned yet — access is read-only until a supervisor or admin assigns targets.
            </p>
          )}
        </section>
      )}

      <ConfirmDialog
        open={confirmRevoke}
        title="Revoke authorization?"
        message={`Clear authorization for "${d.name}"? Scanning and agent execution will be blocked until re-authorized.`}
        confirmLabel="Revoke"
        danger
        busy={busy}
        onCancel={() => setConfirmRevoke(false)}
        onConfirm={revokeAuth}
      />

      <ConfirmDialog
        open={confirmDelete}
        title="Delete lab?"
        message={`Delete "${d.name}" and everything in it (scans, findings, evidence, and memberships)? This cannot be undone.`}
        confirmLabel="Confirm delete"
        danger
        busy={busy}
        onCancel={() => setConfirmDelete(false)}
        onConfirm={deleteLab}
      />
    </PageShell>
  );
}

function ScopeForm({ detail, members, onSave, onCancel }: {
  detail: LabDetail;
  members: Member[];
  onSave: (d: LabDetail) => void;
  onCancel: () => void;
}) {
  const [name, setName] = useState(detail.name);
  const [inScope, setInScope] = useState(detail.scope.in_scope.join("\n"));
  const [outScope, setOutScope] = useState(detail.scope.out_of_scope.join("\n"));
  const [exposure, setExposure] = useState<ExposureChoice>(detail.exposure ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const inEntries = lines(inScope);
  const affectedSlices = members
    .filter((m) => m.access === "student" && m.slice.length > 0)
    .map((m) => ({
      username: m.user.username,
      outside: m.slice.filter((s) => !entryInAnyRange(s, inEntries)),
    }))
    .filter((m) => m.outside.length > 0);

  const save = (): void => {
    const trimmedName = name.trim();
    if (!trimmedName || trimmedName.length > 120) {
      setErr("Lab name must be between 1 and 120 characters.");
      return;
    }
    const outEntries = lines(outScope);
    const inErr = validateScopeEntries(inEntries, { requireNonEmpty: true });
    if (inErr) { setErr(inErr); return; }
    const outErr = validateScopeEntries(outEntries);
    if (outErr) { setErr(outErr); return; }
    setErr("");
    setBusy(true);
    void client.PATCH("/api/labs/{lab_id}", {
      params: { path: { lab_id: detail.id } },
      body: {
        name: trimmedName,
        scope: { in_scope: inEntries, out_of_scope: outEntries },
        roe: {
          allowed: detail.roe.allowed,
          rate: detail.roe.rate,
          notes: detail.roe.notes ?? "",
          autonomy_mode: detail.roe.autonomy_mode ?? "supervised",
          auto_approve_intrusive: detail.roe.auto_approve_intrusive ?? false,
          student_slice_policy: detail.roe.student_slice_policy ?? "isolated",
        },
        exposure: exposure === "" ? null : exposure,
        window: detail.window,
        locked: detail.locked,
      },
    }).then(({ data, error: e }) => {
      setBusy(false);
      if (e) setErr(problemText(e));
      else if (data) onSave(data);
    });
  };

  return (
    <Card>
      <div className="stack-sm p-card-sm">
        <label className="field">
          <span className="field-lbl">Lab name</span>
          <input className="in" aria-label="Lab name" maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-lbl">In scope (one per line)</span>
          <textarea className="in mono" aria-label="Edit in scope" rows={3} value={inScope} onChange={(e) => setInScope(e.target.value)} />
        </label>
        {affectedSlices.length > 0 && (
          <p className="autonomy-warn" role="status">
            Warning: the following student slice entries fall outside the updated scope:{" "}
            {affectedSlices.map((m) => `@${m.username} (${m.outside.join(", ")})`).join("; ")}.
          </p>
        )}
        <label className="field">
          <span className="field-lbl">Out of scope (optional)</span>
          <textarea className="in mono" aria-label="Edit out of scope" rows={2} value={outScope} onChange={(e) => setOutScope(e.target.value)} />
        </label>
        <div className="max-w-220">
          <Dropdown
            label="Exposure"
            ariaLabel="Edit exposure"
            value={exposure}
            options={EXPOSURE_SCOPE_OPTIONS}
            onChange={setExposure}
          />
        </div>
        {err && <p className="s13 status-error" role="alert">{err}</p>}
        <div className="row gap-2">
          <Button variant="p" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save scope"}</Button>
          <Button variant="g" onClick={onCancel}>Cancel</Button>
        </div>
      </div>
    </Card>
  );
}

function RoeForm({ detail, onSave, onCancel }: { detail: LabDetail; onSave: (d: LabDetail) => void; onCancel: () => void }) {
  const [allowed, setAllowed] = useState<Technique[]>([...detail.roe.allowed]);
  const [rate, setRate] = useState<Rate>(detail.roe.rate);
  const [notes, setNotes] = useState(detail.roe.notes ?? "");
  const [autonomyMode, setAutonomyMode] = useState<AutonomyMode>(detail.roe.autonomy_mode ?? "supervised");
  const [autoApproveIntrusive, setAutoApproveIntrusive] = useState<boolean>(detail.roe.auto_approve_intrusive ?? false);
  const [studentSlicePolicy, setStudentSlicePolicy] = useState<StudentSlicePolicy>(detail.roe.student_slice_policy ?? "isolated");
  const [win, setWin] = useState<WindowValue>(detail.window ? { ...detail.window, days: [...detail.window.days] } : null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const save = (): void => {
    const winErr = windowValidationError(win);
    if (winErr) { setErr(winErr); return; }
    setErr("");
    setBusy(true);
    void client.PATCH("/api/labs/{lab_id}", {
      params: { path: { lab_id: detail.id } },
      body: {
        name: detail.name,
        scope: detail.scope,
        roe: {
          allowed,
          rate,
          notes: notes.trim(),
          autonomy_mode: autonomyMode,
          auto_approve_intrusive: autoApproveIntrusive,
          student_slice_policy: studentSlicePolicy,
        },
        exposure: detail.exposure,
        window: win,
        locked: detail.locked,
      },
    }).then(({ data, error: e }) => {
      setBusy(false);
      if (e) setErr(problemText(e));
      else if (data) onSave(data);
    });
  };

  return (
    <Card>
      <div className="stack-sm p-card-sm">
        <RoeEditor
          allowed={allowed}
          rate={rate}
          notes={notes}
          autonomyMode={autonomyMode}
          autoApproveIntrusive={autoApproveIntrusive}
          studentSlicePolicy={studentSlicePolicy}
          onAllowed={setAllowed}
          onRate={setRate}
          onNotes={setNotes}
          onAutonomyMode={setAutonomyMode}
          onAutoApproveIntrusive={setAutoApproveIntrusive}
          onStudentSlicePolicy={setStudentSlicePolicy}
        />
        <TimeWindowEditor value={win} onChange={setWin} />
        {err && <p className="s13 status-error" role="alert">{err}</p>}
        <div className="row gap-2">
          <Button variant="p" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save rules"}</Button>
          <Button variant="g" onClick={onCancel}>Cancel</Button>
        </div>
      </div>
    </Card>
  );
}

function HostsForm({ detail, onSave, onCancel }: { detail: LabDetail; onSave: (d: LabDetail) => void; onCancel: () => void }) {
  const [entries, setEntries] = useState<HostEntry[]>(() => mapToHostEntries(detail.hosts));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const save = (): void => {
    const { map, error: hostErr } = hostEntriesToMap(entries);
    if (hostErr) { setErr(hostErr); return; }
    setErr("");
    setBusy(true);
    void client.PUT("/api/labs/{lab_id}/hosts", {
      params: { path: { lab_id: detail.id } },
      body: map,
    }).then(({ data, error: e }) => {
      setBusy(false);
      if (e) setErr(problemText(e));
      else if (data) onSave(data);
    });
  };

  return (
    <Card>
      <div className="stack-sm p-card-sm">
        <HostListEditor entries={entries} onChange={setEntries} />
        <p className="s12 t3">Out-of-scope IPs may be stored here for DNS mapping, while scanning them is blocked by policy.</p>
        {err && <p className="s13 status-error" role="alert">{err}</p>}
        <div className="row gap-2">
          <Button variant="p" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save hosts"}</Button>
          <Button variant="g" onClick={onCancel}>Cancel</Button>
        </div>
      </div>
    </Card>
  );
}

function AuthForm({ detail, onSave, onCancel }: { detail: LabDetail; onSave: (d: LabDetail) => void; onCancel: () => void }) {
  const [by, setBy] = useState(detail.authorization?.authorized_by ?? "");
  const [ref, setRef] = useState(detail.authorization?.ref ?? "");
  const [sha, setSha] = useState(detail.authorization?.doc_sha256 ?? "");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const save = (): void => {
    if (!by.trim() || !ref.trim()) { setErr("Authorized by and Reference are required."); return; }
    if (!isValidDocSha256(sha)) { setErr("Document SHA-256 must be 64 hexadecimal characters."); return; }
    setErr("");
    setBusy(true);
    void client.PUT("/api/labs/{lab_id}/authorization", {
      params: { path: { lab_id: detail.id } },
      body: {
        authorized_by: by.trim(),
        ref: ref.trim(),
        doc_sha256: sha.trim().toLowerCase(),
        authorized_at: null,
      },
    }).then(({ data, error: e }) => {
      setBusy(false);
      if (e) setErr(problemText(e));
      else if (data) onSave(data);
    });
  };

  return (
    <Card>
      <div className="stack-sm p-card-sm">
        <div className="row wrap gap-2-5">
          <label className="field sp min-w-180">
            <span className="field-lbl">Authorized by</span>
            <input className="in" aria-label="Edit authorized by" value={by} onChange={(e) => setBy(e.target.value)} />
          </label>
          <label className="field sp min-w-180">
            <span className="field-lbl">Reference</span>
            <input className="in" aria-label="Edit authorization reference" value={ref} onChange={(e) => setRef(e.target.value)} />
          </label>
        </div>
        <label className="field">
          <span className="field-lbl">Document SHA-256 (optional)</span>
          <input
            className="in mono"
            aria-label="Document SHA-256"
            placeholder="64 lowercase hex characters"
            value={sha}
            onChange={(e) => setSha(e.target.value)}
          />
        </label>
        {err && <p className="s13 status-error" role="alert">{err}</p>}
        <div className="row gap-2">
          <Button variant="p" disabled={busy} onClick={save}>{busy ? "Saving…" : "Save authorization"}</Button>
          <Button variant="g" onClick={onCancel}>Cancel</Button>
        </div>
      </div>
    </Card>
  );
}
