// Members (supervisor/admin, F1 + Q4): lab roster, CsvRosterImporter, Dropdown selectors,
// ConfirmDialog with Q4 historical retention copy on removal, and invalidateLabCache on mutations.

import { useCallback, useEffect, useId, useState } from "react";

import { useAuth } from "../../app/AuthProvider";
import { useLabs } from "../../app/LabProvider";
import { effectiveRole, isStaff } from "../../app/nav";
import { invalidateLabCache } from "../../shared/api/cache";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { lines, plural } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { CsvRosterImporter } from "../../shared/ui/CsvRosterImporter";
import { Dropdown } from "../../shared/ui/Dropdown";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";
import { SliceCsvImporter } from "./SliceCsvImporter";

type Member = components["schemas"]["Member"];
type Account = components["schemas"]["Account"];
type Perms = components["schemas"]["PermissionsChange"];
type ValidationMode = NonNullable<Perms["validation"]>;
type MemberAccess = components["schemas"]["NewMember"]["access"];
type StaffLabAccess = "supervisor" | "viewer";

const PERM_FLAGS: (keyof Perms)[] = ["discovery", "port_scan", "vuln_scan", "web", "report_export", "ai"];
const VALIDATION_OPTIONS = [
  ["off", "off"],
  ["approval", "approval"],
  ["allowed", "allowed"],
] as const;
const ADMIN_ACCESS_OPTIONS = [
  ["student", "student"],
  ["viewer", "viewer"],
  ["supervisor", "supervisor"],
] as const;
const STAFF_ACCESS_OPTIONS = [
  ["supervisor", "supervisor"],
  ["viewer", "viewer"],
] as const;

function permsEqual(a: Perms, b: Perms): boolean {
  for (const f of PERM_FLAGS) {
    if (Boolean(a[f]) !== Boolean(b[f])) return false;
  }
  return (a.validation ?? "off") === (b.validation ?? "off") && (a.token_budget ?? 0) === (b.token_budget ?? 0);
}

function slicesEqual(a: string[], b: string[]): boolean {
  return a.length === b.length && a.every((v, i) => v === b[i]);
}

export default function Members() {
  const { me } = useAuth();
  const { current } = useLabs();
  const labRole = me ? effectiveRole(me.role, current?.role) : null;
  if (!current) {
    return (
      <PageShell title="Members">
        <p className="t3">Pick a lab to manage its members.</p>
      </PageShell>
    );
  }
  return <MembersLab key={current.id} labId={current.id} labRole={labRole} />;
}

function MembersLab({ labId, labRole }: { labId: string; labRole: ReturnType<typeof effectiveRole> | null }) {
  const isAdmin = labRole === "admin";
  const canManage = !!labRole && isStaff(labRole);

  const [rows, setRows] = useState<Member[] | null>(null);
  const [panel, setPanel] = useState<"" | "add" | "import" | "slices">("");
  const [secret, setSecret] = useState("");
  const [notice, setNotice] = useState("");
  const [error, setError] = useState("");
  const [confirmRemove, setConfirmRemove] = useState<Member | null>(null);
  const [confirmReset, setConfirmReset] = useState<Member | null>(null);
  const [confirmSwitch, setConfirmSwitch] = useState<{ member: Member; nextRole: StaffLabAccess } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback((): void => {
    void client.GET("/api/labs/{lab_id}/members", { params: { path: { lab_id: labId } } })
      .then(({ data, error: e }) => { if (e) setError(problemText(e)); else { setError(""); setRows(data ?? []); } });
  }, [labId]);
  useEffect(load, [load]);

  const remove = (uid: string): void => {
    setError("");
    setBusy(true);
    void client.DELETE("/api/labs/{lab_id}/members/{user_id}", { params: { path: { lab_id: labId, user_id: uid } } })
      .then(({ error: e }) => {
        if (e) setError(problemText(e));
        else { invalidateLabCache(labId); load(); }
      })
      .finally(() => { setBusy(false); setConfirmRemove(null); });
  };

  const resetPassword = (m: Member): void => {
    setError("");
    setBusy(true);
    void client.POST("/api/users/{user_id}/reset-password", { params: { path: { user_id: m.user.id } } })
      .then(({ data, error: e }) => {
        if (e) setError(problemText(e));
        else if (data) setSecret(`New temporary password for ${m.user.username}: ${data.password}`);
      })
      .finally(() => { setBusy(false); setConfirmReset(null); });
  };

  const switchStaffRole = async (m: Member, nextRole: StaffLabAccess): Promise<void> => {
    setError("");
    setBusy(true);
    try {
      const del = await client.DELETE("/api/labs/{lab_id}/members/{user_id}", {
        params: { path: { lab_id: labId, user_id: m.user.id } },
      });
      if (del.error) { setError(problemText(del.error)); return; }
      const add = await client.POST("/api/labs/{lab_id}/members", {
        params: { path: { lab_id: labId } },
        body: { username: m.user.username, student: null, access: nextRole, permissions: null, slice: null },
      });
      if (add.error) {
        setError(`Removed @${m.user.username}, but re-adding as ${nextRole} failed: ${problemText(add.error)}. Add them back manually.`);
        invalidateLabCache(labId);
        load();
        return;
      }
      invalidateLabCache(labId);
      load();
    } catch (e) {
      setError(problemText(e, "Could not switch staff role."));
    } finally {
      setBusy(false);
      setConfirmSwitch(null);
    }
  };

  return (
    <PageShell
      title="Members"
      subtitle={canManage
        ? "Manage lab roster, per-lab student permissions, and target slices (fail-closed when empty)."
        : "Read-only for your role in this lab."}
      actions={canManage ? (
        <>
          <Button onClick={() => setPanel((p) => (p === "slices" ? "" : "slices"))}>
            {panel === "slices" ? "Close" : "Bulk slices CSV"}
          </Button>
          <Button onClick={() => setPanel((p) => (p === "import" ? "" : "import"))}>
            {panel === "import" ? "Close" : "Import CSV"}
          </Button>
          <Button variant="p" onClick={() => setPanel((p) => (p === "add" ? "" : "add"))}>
            {panel === "add" ? "Close" : "Add member"}
          </Button>
        </>
      ) : undefined}
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      {notice && <p className="s13 status-ok" role="status">{notice}</p>}
      {secret && <div className="raw mono break-all" role="status">{secret}</div>}
      {canManage && panel === "slices" && (
        <SliceCsvImporter
          labId={labId}
          onApplied={(msg) => {
            invalidateLabCache(labId);
            setPanel("");
            setNotice(msg);
            load();
          }}
          onCancel={() => setPanel("")}
        />
      )}
      {canManage && panel === "add" && (
        <AddMember
          labId={labId}
          isAdmin={isAdmin}
          onDone={(pw) => {
            invalidateLabCache(labId);
            setPanel("");
            if (pw) setSecret(pw);
            load();
          }}
        />
      )}
      {canManage && panel === "import" && (
        <CsvRosterImporter
          label="Student roster CSV — username, name, email, student number, group"
          onImport={(csv) => client.POST("/api/labs/{lab_id}/members/import", { params: { path: { lab_id: labId } }, body: { csv } })}
          onDone={() => {
            invalidateLabCache(labId);
            setPanel("");
            load();
          }}
        />
      )}

      <div className="stack-xs">
        {rows === null && !error && <Skeleton lines={4} label="Loading members…" />}
        {rows?.length === 0 && <p className="t3">No members yet.</p>}
        {rows?.map((m) => (
          <MemberRow
            key={m.user.id}
            labId={labId}
            m={m}
            isAdmin={isAdmin}
            canManage={canManage}
            onChanged={() => { invalidateLabCache(labId); load(); }}
            onRemove={() => setConfirmRemove(m)}
            onResetPassword={() => setConfirmReset(m)}
            onSwitchRole={(nextRole) => setConfirmSwitch({ member: m, nextRole })}
          />
        ))}
      </div>

      <ConfirmDialog
        open={confirmRemove !== null}
        title="Remove member?"
        message={confirmRemove ? (
          <div className="stack-sm">
            <p>Remove @{confirmRemove.user.username} from this lab?</p>
            <p className="cap">They will lose access to live lab targets, scans, and findings, while retaining owner-only read-only access to their historical agent sessions and artifacts.</p>
          </div>
        ) : ""}
        confirmLabel="Remove member"
        danger
        busy={busy}
        onCancel={() => setConfirmRemove(null)}
        onConfirm={() => { if (confirmRemove) remove(confirmRemove.user.id); }}
      />

      <ConfirmDialog
        open={confirmReset !== null}
        title="Reset password?"
        message={confirmReset ? `Reset password for @${confirmReset.user.username}? This signs them out of all active devices.` : ""}
        confirmLabel="Reset password"
        danger
        busy={busy}
        onCancel={() => setConfirmReset(null)}
        onConfirm={() => { if (confirmReset) resetPassword(confirmReset); }}
      />

      <ConfirmDialog
        open={confirmSwitch !== null}
        title="Change lab role?"
        message={confirmSwitch ? (
          <div className="stack-sm">
            <p>Switch @{confirmSwitch.member.user.username} from <span className="b">{confirmSwitch.member.access}</span> to <span className="b">{confirmSwitch.nextRole}</span>?</p>
            <p className="cap">Because there is no atomic role-change endpoint, this removes and re-adds them, cancelling any active agent sessions or tool runs in this lab and expiring pending approvals.</p>
          </div>
        ) : ""}
        confirmLabel="Switch role"
        danger
        busy={busy}
        onCancel={() => setConfirmSwitch(null)}
        onConfirm={() => { if (confirmSwitch) void switchStaffRole(confirmSwitch.member, confirmSwitch.nextRole); }}
      />
    </PageShell>
  );
}

function MemberRow({ labId, m, isAdmin, canManage, onChanged, onRemove, onResetPassword, onSwitchRole }: {
  labId: string;
  m: Member;
  isAdmin: boolean;
  canManage: boolean;
  onChanged: () => void;
  onRemove: () => void;
  onResetPassword: () => void;
  onSwitchRole: (nextRole: StaffLabAccess) => void;
}) {
  const [open, setOpen] = useState(false);
  const [draftBasePerms, setDraftBasePerms] = useState<Perms | null>(null);
  const [draftBaseSlice, setDraftBaseSlice] = useState<string[] | null>(null);
  const [draftPerms, setDraftPerms] = useState<Perms | null>(null);
  const [draftSlice, setDraftSlice] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [rowErr, setRowErr] = useState("");
  const [savedMsg, setSavedMsg] = useState("");

  const basePerms = draftBasePerms ?? m.permissions;
  const baseSlice = draftBaseSlice ?? m.slice;
  const perms = draftPerms ?? m.permissions;
  const slice = draftSlice ?? m.slice.join("\n");

  const sliceList = lines(slice);
  const permsDirty = draftPerms !== null && !permsEqual(perms, basePerms);
  const sliceDirty = draftSlice !== null && !slicesEqual(sliceList, baseSlice);
  const dirty = permsDirty || sliceDirty;
  const staleWarning =
    (permsDirty && !permsEqual(m.permissions, basePerms)) ||
    (sliceDirty && !slicesEqual(m.slice, baseSlice));

  const updatePerms = (updater: (prev: Perms) => Perms): void => {
    setSavedMsg("");
    if (draftBasePerms === null) setDraftBasePerms({ ...m.permissions });
    setDraftPerms((prev) => updater(prev ?? { ...m.permissions }));
  };

  const updateSlice = (next: string): void => {
    setSavedMsg("");
    if (draftBaseSlice === null) setDraftBaseSlice([...m.slice]);
    setDraftSlice(next);
  };

  const reloadDraft = (): void => {
    setDraftBasePerms(null);
    setDraftBaseSlice(null);
    setDraftPerms(null);
    setDraftSlice(null);
    setRowErr("");
    setSavedMsg("");
  };

  const saveChanges = async (): Promise<void> => {
    if (!dirty || saving) return;
    setSaving(true);
    setRowErr("");
    setSavedMsg("");
    let changed = false;
    try {
      if (permsDirty) {
        const res = await client.PUT("/api/labs/{lab_id}/members/{user_id}/permissions", {
          params: { path: { lab_id: labId, user_id: m.user.id } },
          body: perms,
        });
        if (res.error) { setRowErr(problemText(res.error)); return; }
        setDraftBasePerms({ ...perms });
        setDraftPerms(null);
        changed = true;
      }
      if (sliceDirty) {
        const res = await client.PUT("/api/labs/{lab_id}/members/{user_id}/slice", {
          params: { path: { lab_id: labId, user_id: m.user.id } },
          body: { slice: sliceList, expected_slice: baseSlice },
        });
        if (res.error) { setRowErr(problemText(res.error)); return; }
        setDraftBaseSlice(null);
        setDraftSlice(null);
        changed = true;
      }
      if (changed) {
        setSavedMsg("Saved changes.");
        onChanged();
      }
    } catch (e) {
      setRowErr(problemText(e, "Could not save member changes."));
    } finally {
      setSaving(false);
    }
  };

  const isStudent = m.access === "student";
  const canEditStudent = canManage && isStudent;
  const canSwitchStaff = isAdmin && !isStudent && m.user.role === "supervisor";
  const canRemove = canManage && (isAdmin || isStudent);

  return (
    <div className="col bt-line py-3">
      <div className="row wrap gap-2">
        <span className="sp min-0">
          <span className="b el blk">{m.user.display_name || m.user.username} <span className="t3 s13">(Lab role: {m.access})</span></span>
          <span className="s13 t3 el blk">@{m.user.username} · account {m.user.role} · {plural(m.scans, "scan")} · {plural(m.findings, "finding")}</span>
        </span>
        {canSwitchStaff && (
          <div className="w-170">
            <Dropdown
              ariaLabel={`Lab role for ${m.user.username}`}
              value={m.access === "viewer" ? "viewer" : "supervisor"}
              options={STAFF_ACCESS_OPTIONS}
              onChange={(nextRole) => {
                if (nextRole !== m.access) onSwitchRole(nextRole);
              }}
            />
          </div>
        )}
        {canEditStudent && (
          <Button onClick={() => {
            if (!open) reloadDraft();
            setOpen((v) => !v);
          }}>{open ? "Close" : "Permissions"}</Button>
        )}
        {canEditStudent && <Button variant="g" onClick={onResetPassword}>Reset password</Button>}
        {canRemove && <Button variant="g" onClick={onRemove}>Remove</Button>}
      </div>
      {open && canEditStudent && (
        <div className="stack-sm rise pt-2">
          <span className="s12 cap">Per-lab student permissions</span>
          <div className="row wrap gap-2">
            {PERM_FLAGS.map((f) => (
              <button key={f} type="button" className={`tab${perms[f] ? " on" : ""}`} aria-pressed={!!perms[f]}
                onClick={() => updatePerms((p) => ({ ...p, [f]: !p[f] }))}>{f.replace(/_/g, " ")}</button>
            ))}
          </div>
          <div className="row wrap gap-3">
            <div className="w-170">
              <Dropdown
                label="Validation"
                ariaLabel="Validation mode"
                value={(perms.validation ?? "off") as ValidationMode}
                options={VALIDATION_OPTIONS}
                onChange={(val) => updatePerms((p) => ({ ...p, validation: val }))}
              />
            </div>
            <label className="field">
              <span className="field-lbl">Token budget</span>
              <input className="in num w-120" type="number" min={0} value={perms.token_budget ?? 0}
                onChange={(e) => updatePerms((p) => ({ ...p, token_budget: Math.max(0, Number(e.target.value) || 0) }))} />
            </label>
          </div>
          <label className="field">
            <span className="field-lbl">Target slice (IPs/CIDRs, one per line)</span>
            <textarea className="in mono" rows={2} value={slice}
              placeholder="No targets assigned — student cannot scan until you add targets"
              onChange={(e) => updateSlice(e.target.value)} />
            {sliceList.length === 0 && (
              <span className="s12 t3">No targets assigned — student cannot scan until you add targets (read-only).</span>
            )}
          </label>
          {staleWarning && (
            <div className="row wrap gap-2" role="alert">
              <span className="s13 status-error">
                This student&apos;s slice or permissions changed elsewhere. Reload to avoid overwriting newer edits.
              </span>
              <Button variant="g" onClick={reloadDraft}>Reload latest</Button>
            </div>
          )}
          {rowErr && <p className="s13 status-error" role="alert">{rowErr}</p>}
          {savedMsg && <p className="s13 status-ok" role="status">{savedMsg}</p>}
          <div className="row wrap gap-1-5">
            <Button variant="p" disabled={saving || !dirty} onClick={() => void saveChanges()}>
              {saving ? "Saving…" : "Save changes"}
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}

function AddMember({ labId, isAdmin, onDone }: { labId: string; isAdmin: boolean; onDone: (pw: string) => void }) {
  const listId = useId();
  const [mode, setMode] = useState<"existing" | "student">("existing");
  const [username, setUsername] = useState("");
  const [name, setName] = useState("");
  const [access, setAccess] = useState<MemberAccess>("student");
  const [userChoices, setUserChoices] = useState<Account[]>([]);
  const [initSlice, setInitSlice] = useState("");
  const [initPerms, setInitPerms] = useState<Perms>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!isAdmin) return;
    let alive = true;
    void client.GET("/api/users", { params: { query: { limit: 100 } } })
      .then(({ data }) => {
        if (alive && data && Array.isArray(data.items)) setUserChoices(data.items);
      })
      .catch(() => undefined);
    return () => { alive = false; };
  }, [isAdmin]);

  const effectiveAccess: MemberAccess = isAdmin ? access : "student";

  const submit = (): void => {
    if (!username.trim()) { setError("A username is required."); return; }
    setBusy(true);
    setError("");
    const parsedSlice = lines(initSlice);
    const hasCustomPerms = Object.keys(initPerms).length > 0;
    const body = {
      username: mode === "existing" ? username.trim() : "",
      student: mode === "student" ? { username: username.trim(), display_name: name, email: "", student_number: "", group_name: "" } : null,
      access: effectiveAccess,
      permissions: effectiveAccess === "student" && hasCustomPerms ? initPerms : null,
      slice: effectiveAccess === "student" && parsedSlice.length > 0 ? parsedSlice : null,
    };
    void client.POST("/api/labs/{lab_id}/members", { params: { path: { lab_id: labId } }, body })
      .then(({ data, error: e }) => {
        setBusy(false);
        if (e) { setError(problemText(e)); return; }
        onDone(data?.password ? `Temporary password for ${username.trim()}: ${data.password}` : "");
      });
  };

  return (
    <Card>
      <div className="stack-sm p-card max-w-sm">
        <div className="row gap-1">
          <button type="button" className={`tab${mode === "existing" ? " on" : ""}`} onClick={() => setMode("existing")}>Existing account</button>
          <button type="button" className={`tab${mode === "student" ? " on" : ""}`} onClick={() => setMode("student")}>New student</button>
        </div>
        <label className="field">
          <span className="field-lbl">Username</span>
          <input
            className="in"
            list={mode === "existing" && userChoices.length > 0 ? listId : undefined}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            placeholder={mode === "existing" && userChoices.length > 0 ? "Type or pick an account…" : undefined}
          />
          {mode === "existing" && userChoices.length > 0 && (
            <datalist id={listId}>
              {userChoices.map((u) => (
                <option key={u.id} value={u.username}>
                  {u.display_name ? `${u.display_name} (${u.role})` : u.role}
                </option>
              ))}
            </datalist>
          )}
        </label>
        {mode === "student" && (
          <label className="field">
            <span className="field-lbl">Display name</span>
            <input className="in" value={name} onChange={(e) => setName(e.target.value)} />
          </label>
        )}
        {isAdmin ? (
          <Dropdown
            label="Access in this lab"
            ariaLabel="Access in this lab"
            value={access}
            options={ADMIN_ACCESS_OPTIONS}
            onChange={setAccess}
          />
        ) : (
          <div className="s13 t3">Access in this lab: <span className="b">student</span></div>
        )}
        {effectiveAccess === "student" && (
          <>
            <label className="field">
              <span className="field-lbl">Initial target slice (optional — follows lab policy, empty by default)</span>
              <textarea
                className="in mono"
                rows={2}
                placeholder="172.30.66.10"
                value={initSlice}
                onChange={(e) => setInitSlice(e.target.value)}
              />
            </label>
            <div className="stack-xs">
              <span className="field-lbl">Initial permissions (optional)</span>
              <div className="row wrap gap-1-5">
                {PERM_FLAGS.map((f) => {
                  const active = Boolean(initPerms[f]);
                  return (
                    <button
                      key={f}
                      type="button"
                      className={`tab${active ? " on" : ""}`}
                      aria-pressed={active}
                      onClick={() => setInitPerms((prev) => ({ ...prev, [f]: !prev[f] }))}
                    >
                      {f.replace(/_/g, " ")}
                    </button>
                  );
                })}
              </div>
            </div>
          </>
        )}
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <div className="row"><Button variant="p" disabled={busy} onClick={submit}>{busy ? "Adding…" : "Add member"}</Button></div>
      </div>
    </Card>
  );
}
