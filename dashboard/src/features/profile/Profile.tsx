// Profile (F7 + Q5): account details, password change, personal API tokens (visible for admin,
// supervisor, and student; hidden for viewer) with one-click copy (useClipboard) and ConfirmDialog
// revoke, and Signed-in devices.

import { useEffect, useState, type FormEvent } from "react";

import { useAuth } from "../../app/AuthProvider";
import { useMyPermissions } from "../../app/permissions";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import type { components } from "../../shared/api/schema";
import { datetime, passwordProblem, when } from "../../shared/lib/format";
import { useClipboard } from "../../shared/lib/useClipboard";
import { Button } from "../../shared/ui/Button";
import { Card } from "../../shared/ui/Card";
import { ConfirmDialog } from "../../shared/ui/ConfirmDialog";
import { PageShell } from "../../shared/ui/PageShell";
import { Skeleton } from "../../shared/ui/Skeleton";

type Account = components["schemas"]["Account"];
type Token = components["schemas"]["Token"];
type SignIn = components["schemas"]["SignIn"];

export default function Profile() {
  const { reloadMe } = useAuth();
  const [account, setAccount] = useState<Account | null>(null);
  const [loadError, setLoadError] = useState("");
  const perms = useMyPermissions(account?.id, null);

  useEffect(() => {
    void client.GET("/api/me")
      .then(({ data, error }) => {
        if (error) setLoadError(problemText(error, "Could not load your profile."));
        else if (data) setAccount(data);
      })
      .catch((e: unknown) => setLoadError(problemText(e, "Could not load your profile.")));
  }, []);

  if (loadError) {
    return (
      <PageShell title="Profile" maxWidth={720}>
        <p className="s13 status-error" role="alert">{loadError}</p>
      </PageShell>
    );
  }
  if (!account) {
    return (
      <PageShell title="Profile" maxWidth={720}>
        <Skeleton lines={4} label="Loading profile…" />
      </PageShell>
    );
  }

  const canManageTokens = perms ? perms.effective["tokens.manage"] !== "none" : account.role !== "viewer";

  return (
    <PageShell title="Profile" maxWidth={720}>
      <Details account={account} onSaved={(a) => { setAccount(a); void reloadMe(); }} />
      <PasswordSection />
      {canManageTokens && <TokensSection />}
      <SessionsSection />
    </PageShell>
  );
}

function Details({ account, onSaved }: { account: Account; onSaved: (a: Account) => void }) {
  const [displayName, setDisplayName] = useState(account.display_name);
  const [email, setEmail] = useState(account.email);
  const [msg, setMsg] = useState("");
  const [bad, setBad] = useState(false);
  const dirty = displayName !== account.display_name || email !== account.email;

  const save = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const { data, error } = await client.PATCH("/api/me", { body: { display_name: displayName, email } });
    setBad(!!error);
    setMsg(error ? problemText(error) : "Saved.");
    if (data) onSaved(data);
  };

  return (
    <Card className="col">
      <form className="stack-sm p-card" onSubmit={save}>
        <div className="kv">
          <span>Username</span><span className="mono">{account.username}</span>
          <span>Role</span><span>{account.role}</span>
          {account.group_name && (<><span>Group</span><span>{account.group_name}</span></>)}
          <span>Joined</span><span>{datetime(account.created_at)}</span>
        </div>
        <label className="field">
          <span className="field-lbl">Display name</span>
          <input className="in" value={displayName} maxLength={120} onChange={(e) => setDisplayName(e.target.value)} />
        </label>
        <label className="field">
          <span className="field-lbl">Email</span>
          <input className="in" type="email" value={email} maxLength={254} onChange={(e) => setEmail(e.target.value)} />
        </label>
        <div className="row">
          <Button variant="p" type="submit" disabled={!dirty}>Save changes</Button>
          {msg && <span className={`s13 ${bad ? "status-error" : "status-tx2"}`} role={bad ? "alert" : "status"}>{msg}</span>}
        </div>
      </form>
    </Card>
  );
}

function PasswordSection() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [msg, setMsg] = useState("");
  const [bad, setBad] = useState(false);

  const save = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const local = passwordProblem(next, confirm);
    if (local) { setBad(true); return setMsg(local); }
    const { error } = await client.POST("/api/me/password", { body: { current, new: next } });
    setBad(!!error);
    setMsg(error ? problemText(error) : "Password changed.");
    if (!error) { setCurrent(""); setNext(""); setConfirm(""); }
  };

  return (
    <Card>
      <form className="stack-sm p-card" onSubmit={save}>
        <h2 className="sb h2-sm">Password</h2>
        <input className="in" type="password" aria-label="Current password" placeholder="Current" autoComplete="current-password"
          value={current} onChange={(e) => setCurrent(e.target.value)} />
        <input className="in" type="password" aria-label="New password" placeholder="New (12+ characters)" autoComplete="new-password"
          value={next} onChange={(e) => setNext(e.target.value)} />
        <input className="in" type="password" aria-label="Confirm new password" placeholder="Confirm new" autoComplete="new-password"
          value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        <div className="row">
          <Button variant="p" type="submit" disabled={!current || !next || !confirm}>Change password</Button>
          {msg && <span className={`s13 ${bad ? "status-error" : "status-tx2"}`} role={bad ? "alert" : "status"}>{msg}</span>}
        </div>
      </form>
    </Card>
  );
}

function TokensSection() {
  const { copied, copy } = useClipboard();
  const [tokens, setTokens] = useState<Token[]>([]);
  const [name, setName] = useState("");
  const [created, setCreated] = useState<{ name: string; value: string } | null>(null);
  const [error, setError] = useState("");
  const [confirmRevoke, setConfirmRevoke] = useState<Token | null>(null);
  const [busy, setBusy] = useState(false);

  const load = (): void => {
    void client.GET("/api/me/tokens").then(({ data, error: e }) => {
      if (e) setError(problemText(e));
      else if (data) setTokens(data);
    });
  };
  useEffect(load, []);

  const create = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    if (!name.trim()) return;
    setError("");
    const { data, error: err } = await client.POST("/api/me/tokens", { body: { name: name.trim() } });
    if (err) { setError(problemText(err)); return; }
    if (data) { setCreated({ name: data.name, value: data.value }); setName(""); load(); }
  };

  const revoke = async (id: string): Promise<void> => {
    setError("");
    setBusy(true);
    const { error: err } = await client.DELETE("/api/me/tokens/{token_id}", { params: { path: { token_id: id } } });
    setBusy(false);
    setConfirmRevoke(null);
    if (err) { setError(problemText(err)); return; }
    load();
  };

  return (
    <Card>
      <div className="stack-sm p-card">
        <h2 className="sb h2-sm">API tokens</h2>
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        {created && (
          <div className="raw stack-sm" role="status">
            <span>New token “{created.name}” — copy it now, it is shown only once:</span>
            <div className="row wrap gap-2">
              <code className="mono sp break-all">{created.value}</code>
              <Button onClick={() => void copy(created.value)}>{copied ? "Copied" : "Copy token"}</Button>
            </div>
          </div>
        )}
        <div className="col hl">
          {tokens.length === 0 && <p className="s13 t3">No tokens yet.</p>}
          {tokens.map((t) => (
            <div key={t.id} className="row py-2">
              <span className="sp b">{t.name}</span>
              <span className="s12 t3">{t.last_used_at ? `used ${when(t.last_used_at)}` : "never used"}</span>
              <Button variant="g" onClick={() => setConfirmRevoke(t)}>Revoke</Button>
            </div>
          ))}
        </div>
        <form className="row gap-2" onSubmit={create}>
          <input className="in" aria-label="New API token name" placeholder="New token name" maxLength={80} value={name} onChange={(e) => setName(e.target.value)} />
          <Button variant="p" type="submit" disabled={!name.trim()}>Create</Button>
        </form>
      </div>

      <ConfirmDialog
        open={confirmRevoke !== null}
        title="Revoke API token?"
        message={confirmRevoke ? `Revoke "${confirmRevoke.name}"? Any MCP clients or scripts using this token will stop working immediately.` : ""}
        confirmLabel="Revoke token"
        danger
        busy={busy}
        onCancel={() => setConfirmRevoke(null)}
        onConfirm={() => { if (confirmRevoke) void revoke(confirmRevoke.id); }}
      />
    </Card>
  );
}

function SessionsSection() {
  const [rows, setRows] = useState<SignIn[]>([]);
  const [error, setError] = useState("");
  const load = (): void => {
    void client.GET("/api/me/sessions").then(({ data, error: e }) => {
      if (e) setError(problemText(e));
      else if (data) setRows(data);
    });
  };
  useEffect(load, []);

  const end = async (id: string): Promise<void> => {
    setError("");
    const { error: err } = await client.DELETE("/api/me/sessions/{session_id}", { params: { path: { session_id: id } } });
    if (err) { setError(problemText(err)); return; }
    load();
  };

  return (
    <Card>
      <div className="stack-sm p-card">
        <h2 className="sb h2-sm">Signed-in devices</h2>
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <div className="col hl">
          {rows.map((s) => (
            <div key={s.id} className="row py-2">
              <span className="col sp min-0">
                <span className="b el">{s.user_agent || "unknown device"}{s.current ? " · this device" : ""}</span>
                <span className="s12 t3 mono">{s.ip} · last seen {when(s.last_seen_at)}</span>
              </span>
              {!s.current && <Button variant="g" onClick={() => void end(s.id)}>Sign out</Button>}
            </div>
          ))}
        </div>
      </div>
    </Card>
  );
}
