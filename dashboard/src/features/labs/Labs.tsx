// Labs (admin, F1): create labs with scope, hosts (domains -> IP), RoE, autonomy mode, presets,
// and optional immediate authorization; ConfirmDialog for destructive deletes; invalidateLabCache on mutations.

import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";

import { useLabs } from "../../app/LabProvider";
import { invalidateLabCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { lines } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { Dropdown } from "../../shared/ui/Dropdown";
import { EmptyShield } from "../../shared/ui/EmptyShield";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";
import {
  EXPOSURE_OPTIONS,
  HostListEditor,
  RoeEditor,
  TECHNIQUES,
  TimeWindowEditor,
  hostEntriesToMap,
  isValidDocSha256,
  validateScopeEntries,
  windowValidationError,
  type AutonomyMode,
  type Exposure,
  type HostEntry,
  type Rate,
  type StudentSlicePolicy,
  type Technique,
  type WindowValue,
} from "./lab-fields";

type Lab = components["schemas"]["Lab"];

export default function Labs() {
  const { refresh, setLabId } = useLabs();
  const nav = useNavigate();
  const [rows, setRows] = useState<Lab[] | null>(null);
  const [show, setShow] = useState(false);
  const [error, setError] = useState("");
  const [confirmDelete, setConfirmDelete] = useState<Lab | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback((): void => {
    void client.GET("/api/labs").then(({ data, error: e }) => {
      if (e) setError(problemText(e));
      else setRows(data ?? []);
    });
  }, []);
  useEffect(load, [load]);

  const after = (labId?: string): void => {
    invalidateLabCache(labId);
    setError("");
    load();
    void refresh();
  };

  const lock = (id: string): void => {
    setError("");
    void client.PATCH("/api/labs/{lab_id}", {
      params: { path: { lab_id: id } },
      body: { locked: true },
    }).then(({ error: e }) => { if (e) setError(problemText(e)); else after(id); });
  };

  const unlock = (id: string): void => {
    setError("");
    void client.POST("/api/labs/{lab_id}/unlock", { params: { path: { lab_id: id } } })
      .then(({ error: e }) => { if (e) setError(problemText(e)); else after(id); });
  };

  const remove = (id: string): void => {
    setError("");
    setBusy(true);
    void client.DELETE("/api/labs/{lab_id}", { params: { path: { lab_id: id } } })
      .then(({ error: e }) => { if (e) setError(problemText(e)); else after(id); })
      .finally(() => { setBusy(false); setConfirmDelete(null); });
  };

  const configure = (id: string): void => {
    setLabId(id);
    nav("/scope");
  };

  return (
    <PageShell
      title="Labs"
      actions={
        <Button variant="p" onClick={() => setShow((v) => !v)}>
          {show ? "Close" : "New lab"}
        </Button>
      }
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      {show && <NewLab onDone={() => { setShow(false); after(); }} />}
      <div>
        {rows === null && <Skeleton lines={4} label="Loading labs…" />}
        {rows?.length === 0 && (
          <EmptyShield
            title="No labs yet"
            description="Create a lab with target scope, rules of engagement, and authorization to get started."
          />
        )}
        {rows?.map((l) => (
          <div key={l.id} className="tr tr-2">
            <span className="min-0">
              <span className="b el blk">{l.name}</span>
              <span className="s13 t3 blk">
                {l.authorized ? "authorized" : "not authorized"}
                {l.locked ? " · locked" : ""} · you are {l.role}
              </span>
            </span>
            <span className="row wrap gap-1-5 row-right">
              <Button onClick={() => configure(l.id)}>Configure</Button>
              {l.locked ? <Button onClick={() => unlock(l.id)}>Unlock</Button> : <Button onClick={() => lock(l.id)}>Lock</Button>}
              <AuthoriseButton lab={l} onDone={() => after(l.id)} onError={setError} />
              <Button variant="g" onClick={() => setConfirmDelete(l)}>Delete</Button>
            </span>
          </div>
        ))}
      </div>

      <ConfirmDialog
        open={confirmDelete !== null}
        title="Delete lab?"
        message={confirmDelete ? `Delete "${confirmDelete.name}" and everything in it (scans, findings, evidence, and memberships)? This cannot be undone.` : ""}
        confirmLabel="Delete lab"
        danger
        busy={busy}
        onCancel={() => setConfirmDelete(null)}
        onConfirm={() => { if (confirmDelete) remove(confirmDelete.id); }}
      />
    </PageShell>
  );
}

function AuthoriseButton({ lab, onDone, onError }: { lab: Lab; onDone: () => void; onError: (msg: string) => void }) {
  const [open, setOpen] = useState(false);
  const [by, setBy] = useState("");
  const [ref, setRef] = useState("");
  const [busy, setBusy] = useState(false);
  if (!open) return <Button onClick={() => setOpen(true)}>{lab.authorized ? "Re-authorize" : "Authorize"}</Button>;
  const canSave = !busy && !!by.trim() && !!ref.trim();
  const save = (): void => {
    if (!canSave) return;
    setBusy(true);
    onError("");
    void client.PUT("/api/labs/{lab_id}/authorization", {
      params: { path: { lab_id: lab.id } },
      body: { authorized_by: by.trim(), ref: ref.trim(), doc_sha256: "", authorized_at: null },
    }).then(({ error: e }) => {
      if (e) onError(problemText(e));
      else { setOpen(false); setBy(""); setRef(""); onDone(); }
    }).finally(() => setBusy(false));
  };
  const onEnter = (e: React.KeyboardEvent<HTMLInputElement>): void => {
    if (e.key === "Enter") {
      e.preventDefault();
      save();
    }
  };
  return (
    <form className="row wrap gap-1-5" onSubmit={(e) => { e.preventDefault(); save(); }}>
      <input
        className="in w-120"
        aria-label={`Authorized by for ${lab.name}`}
        placeholder="Authorized by"
        value={by}
        disabled={busy}
        onChange={(e) => setBy(e.target.value)}
        onKeyDown={onEnter}
      />
      <input
        className="in w-120"
        aria-label={`Authorization reference for ${lab.name}`}
        placeholder="Reference"
        value={ref}
        disabled={busy}
        onChange={(e) => setRef(e.target.value)}
        onKeyDown={onEnter}
      />
      <Button type="submit" variant="p" disabled={!canSave}>{busy ? "Saving…" : "Save"}</Button>
      <Button type="button" variant="g" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
    </form>
  );
}

function NewLab({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState("");
  const [inScope, setInScope] = useState("172.30.66.0/24");
  const [outScope, setOutScope] = useState("");
  const [exposure, setExposure] = useState<Exposure>("internal");
  const [hosts, setHosts] = useState<HostEntry[]>([]);
  const [allowed, setAllowed] = useState<Technique[]>([...TECHNIQUES]);
  const [rate, setRate] = useState<Rate>("balanced");
  const [notes, setNotes] = useState("");
  const [autonomyMode, setAutonomyMode] = useState<AutonomyMode>("supervised");
  const [autoApproveIntrusive, setAutoApproveIntrusive] = useState(false);
  const [studentSlicePolicy, setStudentSlicePolicy] = useState<StudentSlicePolicy>("isolated");
  const [win, setWin] = useState<WindowValue>(null);
  const [authNow, setAuthNow] = useState(false);
  const [authBy, setAuthBy] = useState("");
  const [authRef, setAuthRef] = useState("");
  const [authSha, setAuthSha] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const applyRangePreset = (): void => {
    setInScope("172.30.66.0/24");
    setOutScope("");
    setExposure("internal");
    setHosts([{ id: 1, host: "dvwa.range", ip: "172.30.66.10" }]);
  };

  const applyCustomPreset = (): void => {
    setInScope("10.0.0.0/24");
    setOutScope("");
    setExposure("internal");
    setHosts([]);
  };

  const submit = (): void => {
    if (!name.trim()) { setError("A lab name is required."); return; }
    const inEntries = lines(inScope);
    const outEntries = lines(outScope);
    const inErr = validateScopeEntries(inEntries, { requireNonEmpty: true });
    if (inErr) { setError(inErr); return; }
    const outErr = validateScopeEntries(outEntries);
    if (outErr) { setError(outErr); return; }
    const { map, error: hostErr } = hostEntriesToMap(hosts);
    if (hostErr) { setError(hostErr); return; }
    const winErr = windowValidationError(win);
    if (winErr) { setError(winErr); return; }
    if (authNow && (!authBy.trim() || !authRef.trim())) {
      setError("Provide both Authorized by and Reference to authorize immediately.");
      return;
    }
    if (authNow && !isValidDocSha256(authSha)) {
      setError("Document SHA-256 must be 64 hexadecimal characters.");
      return;
    }
    setError("");
    setBusy(true);
    void client.POST("/api/labs", {
      body: {
        name: name.trim(),
        scope: { in_scope: inEntries, out_of_scope: outEntries },
        exposure,
        roe: {
          allowed,
          rate,
          notes: notes.trim(),
          autonomy_mode: autonomyMode,
          auto_approve_intrusive: autoApproveIntrusive,
          student_slice_policy: studentSlicePolicy,
        },
        window: win,
        hosts: map,
        authorization: authNow
          ? { authorized_by: authBy.trim(), ref: authRef.trim(), doc_sha256: authSha.trim().toLowerCase(), authorized_at: null }
          : null,
      },
    }).then(({ error: e }) => {
      setBusy(false);
      if (e) setError(problemText(e));
      else onDone();
    });
  };

  return (
    <Card>
      <div className="stack-md p-card max-w-640">
        <div className="row wrap gap-2">
          <span className="s12 t3">Presets:</span>
          <Button variant="g" onClick={applyRangePreset}>Built-in Range</Button>
          <Button variant="g" onClick={applyCustomPreset}>Custom Internal</Button>
        </div>

        <label className="field">
          <span className="field-lbl">Name</span>
          <input className="in" aria-label="Lab name" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Web Security Lab" />
        </label>

        <div className="row wrap row-top gap-3">
          <label className="field sp min-w-220">
            <span className="field-lbl">In scope (one CIDR or IP per line)</span>
            <textarea className="in mono" aria-label="In scope" rows={2} value={inScope} onChange={(e) => setInScope(e.target.value)} />
          </label>
          <label className="field sp min-w-220">
            <span className="field-lbl">Out of scope (optional)</span>
            <textarea className="in mono" aria-label="Out of scope" rows={2} value={outScope} onChange={(e) => setOutScope(e.target.value)} />
          </label>
        </div>

        <div className="max-w-220">
          <Dropdown
            label="Exposure"
            ariaLabel="Exposure"
            value={exposure}
            options={EXPOSURE_OPTIONS}
            onChange={setExposure}
          />
        </div>

        <HostListEditor entries={hosts} onChange={setHosts} />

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

        <div className="stack-sm pt-1 bt-line">
          <label className="row s13 gap-2 pointer">
            <input type="checkbox" checked={authNow} onChange={(e) => setAuthNow(e.target.checked)} />
            <span>Authorize immediately</span>
          </label>
          {authNow && (
            <div className="stack-sm">
              <div className="row wrap gap-2-5">
                <input className="in sp" aria-label="Authorized by" placeholder="Authorized by" value={authBy} onChange={(e) => setAuthBy(e.target.value)} />
                <input className="in sp" aria-label="Authorization reference" placeholder="Reference (e.g. ROE-2026-01)" value={authRef} onChange={(e) => setAuthRef(e.target.value)} />
              </div>
              <input className="in mono" aria-label="Document SHA-256" placeholder="Optional document SHA-256 (64 hex chars)" value={authSha} onChange={(e) => setAuthSha(e.target.value)} />
            </div>
          )}
        </div>

        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <div className="row"><Button variant="p" disabled={busy} onClick={submit}>{busy ? "Creating…" : "Create lab"}</Button></div>
      </div>
    </Card>
  );
}
