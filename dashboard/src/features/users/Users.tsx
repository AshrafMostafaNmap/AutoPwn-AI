// Users (admin, F1 + Q5): accounts, create user, roster CSV import (CsvRosterImporter),
// cursor paging (useCursorList), ConfirmDialog for password resets/deactivation,
// Dropdown role selectors, and UserPermissionsDrawer.

import { useCallback, useState } from "react";

import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { when } from "../../shared/lib/format";
import { useCursorList } from "../../shared/lib/useCursorList";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { CsvRosterImporter } from "../../shared/ui/CsvRosterImporter";
import { Dropdown } from "../../shared/ui/Dropdown";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";
import { UserPermissionsDrawer } from "./UserPermissionsDrawer";

type Account = components["schemas"]["Account"];
type StaffRole = components["schemas"]["RoleChange"]["role"];
type NewRole = components["schemas"]["NewAccount"]["role"];

const STAFF_ROLE_OPTIONS = [
  ["admin", "admin"],
  ["supervisor", "supervisor"],
  ["viewer", "viewer"],
] as const;

const NEW_ROLE_OPTIONS = [
  ["student", "student"],
  ["viewer", "viewer"],
  ["supervisor", "supervisor"],
  ["admin", "admin"],
] as const;

export default function Users() {
  const [reloadTick, setReloadTick] = useState(0);
  const [show, setShow] = useState<"" | "new" | "import">("");
  const [secret, setSecret] = useState("");
  const [actionError, setActionError] = useState("");
  const [permUser, setPermUser] = useState<Account | null>(null);
  const [confirmReset, setConfirmReset] = useState<Account | null>(null);
  const [confirmDeactivate, setConfirmDeactivate] = useState<Account | null>(null);
  const [busy, setBusy] = useState(false);

  const source = useCallback((after: string | null, signal: AbortSignal) => {
    void reloadTick;
    return client.GET("/api/users", {
      params: { query: { after: after || undefined } },
      signal,
    });
  }, [reloadTick]);

  const { items, next, error: loadError, loading, loadNext, updateItems } = useCursorList(
    source,
    "id",
    "Could not load users.",
  );

  const setActive = (u: Account, active: boolean): void => {
    setActionError("");
    setBusy(true);
    void client.POST("/api/users/{user_id}/active", { params: { path: { user_id: u.id } }, body: { active } })
      .then(({ error: e }) => {
        if (e) setActionError(problemText(e));
        else updateItems((rows) => rows.map((row) => row.id === u.id ? { ...row, active } : row));
      })
      .catch((e: unknown) => setActionError(problemText(e, "Could not update user status.")))
      .finally(() => { setBusy(false); setConfirmDeactivate(null); });
  };

  const setRole = (u: Account, role: StaffRole): void => {
    setActionError("");
    void client.POST("/api/users/{user_id}/role", { params: { path: { user_id: u.id } }, body: { role } })
      .then(({ error: e }) => {
        if (e) setActionError(problemText(e));
        else updateItems((rows) => rows.map((row) => row.id === u.id ? { ...row, role } : row));
      })
      .catch((e: unknown) => setActionError(problemText(e, "Could not change user role.")));
  };

  const resetPassword = (u: Account): void => {
    setActionError("");
    setBusy(true);
    void client.POST("/api/users/{user_id}/reset-password", { params: { path: { user_id: u.id } } })
      .then(({ data, error: e }) => {
        if (e) setActionError(problemText(e));
        else if (data) setSecret(`New temporary password for ${u.username}: ${data.password}`);
      })
      .catch((e: unknown) => setActionError(problemText(e, "Could not reset password.")))
      .finally(() => { setBusy(false); setConfirmReset(null); });
  };

  const error = actionError || loadError;

  return (
    <PageShell
      title="Users"
      actions={
        <>
          <Button onClick={() => setShow(show === "new" ? "" : "new")}>{show === "new" ? "Close" : "New user"}</Button>
          <Button onClick={() => setShow(show === "import" ? "" : "import")}>{show === "import" ? "Close" : "Import CSV"}</Button>
        </>
      }
    >
      {error && <p className="s13 status-error" role="alert">{error}</p>}
      {secret && <div className="raw mono break-all" role="status">{secret}</div>}
      {show === "new" && <NewUser onDone={() => { setShow(""); setReloadTick((n) => n + 1); }} onSecret={setSecret} />}
      {show === "import" && (
        <CsvRosterImporter
          onImport={(csv) => client.POST("/api/users/import", { body: { csv } })}
          onDone={() => { setShow(""); setReloadTick((n) => n + 1); }}
        />
      )}

      <div className="overflow-x">
        <div className="tbl-min-640 users-table">
          <div className="tr th th-plain tr-users">
            <span>User</span><span className="th-role">Role</span><span>Active</span><span className="th-actions">Actions</span>
          </div>
          {items === null && !loadError && <Skeleton lines={4} label="Loading users…" />}
          {items?.map((u) => (
            <div key={u.id} className="tr tr-users">
              <span className="min-0">
                <span className="b el blk">{u.display_name || u.username}</span>
                <span className="s13 t3 el blk">@{u.username} · joined {when(u.created_at)}</span>
              </span>
              <span className="users-role">
                {u.role === "student" ? (
                  <span className="s13 t2 role-static blk">student</span>
                ) : (
                  <Dropdown
                    ariaLabel={`Role for ${u.username}`}
                    value={u.role}
                    options={STAFF_ROLE_OPTIONS}
                    onChange={(nextRole) => setRole(u, nextRole)}
                  />
                )}
              </span>
              <span className="users-active">
                <button
                  type="button"
                  className={`sw${u.active ? " on" : ""}`}
                  role="switch"
                  aria-checked={u.active}
                  aria-label={u.active ? `Deactivate ${u.username}` : `Activate ${u.username}`}
                  onClick={() => (u.active ? setConfirmDeactivate(u) : setActive(u, true))}
                />
              </span>
              <span className="row wrap gap-1-5 row-right users-actions">
                <Button onClick={() => setPermUser(u)}>Permissions</Button>
                <Button variant="g" onClick={() => setConfirmReset(u)}>Reset password</Button>
              </span>
            </div>
          ))}
          {(next || loadError) && (
            <div className="py-4">
              <Button disabled={loading} onClick={loadNext}>
                {loading ? "Loading…" : loadError ? "Retry users" : "Load more"}
              </Button>
            </div>
          )}
        </div>
      </div>

      {permUser && <UserPermissionsDrawer user={permUser} onClose={() => setPermUser(null)} />}

      <ConfirmDialog
        open={confirmReset !== null}
        title="Reset password?"
        message={confirmReset ? `Reset password for @${confirmReset.username}? This signs them out of all active devices and shows a new temporary password once.` : ""}
        confirmLabel="Reset password"
        danger
        busy={busy}
        onCancel={() => setConfirmReset(null)}
        onConfirm={() => { if (confirmReset) resetPassword(confirmReset); }}
      />

      <ConfirmDialog
        open={confirmDeactivate !== null}
        title="Deactivate account?"
        message={confirmDeactivate ? `Deactivate @${confirmDeactivate.username}? They will be blocked from signing in and running jobs until reactivated.` : ""}
        confirmLabel="Deactivate"
        danger
        busy={busy}
        onCancel={() => setConfirmDeactivate(null)}
        onConfirm={() => { if (confirmDeactivate) setActive(confirmDeactivate, false); }}
      />
    </PageShell>
  );
}

function NewUser({ onDone, onSecret }: { onDone: () => void; onSecret: (s: string) => void }) {
  const [username, setUsername] = useState("");
  const [role, setRole] = useState<NewRole>("student");
  const [displayName, setDisplayName] = useState("");
  const [email, setEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  const submit = (): void => {
    if (!username.trim()) { setError("A username is required."); return; }
    setBusy(true);
    setError("");
    void client.POST("/api/users", {
      body: { username: username.trim(), role, display_name: displayName, email, group_name: "", student_number: "" },
    }).then(({ data, error: e }) => {
      if (e) { setError(problemText(e)); return; }
      if (data) onSecret(`Temporary password for ${data.user.username}: ${data.password}`);
      onDone();
    }).catch((e: unknown) => setError(problemText(e, "Could not create user.")))
      .finally(() => setBusy(false));
  };

  return (
    <Card>
      <div className="stack-md p-card max-w-sm">
        <label className="field">
          <span className="field-lbl">Username</span>
          <input className="in" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <Dropdown
          label="Role"
          value={role}
          options={NEW_ROLE_OPTIONS}
          onChange={setRole}
        />
        <label className="field">
          <span className="field-lbl">Display name</span>
          <input className="in" value={displayName} onChange={(e) => setDisplayName(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-lbl">Email</span>
          <input className="in" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </label>
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <div className="row"><Button variant="p" disabled={busy} onClick={submit}>{busy ? "Creating…" : "Create user"}</Button></div>
      </div>
    </Card>
  );
}
