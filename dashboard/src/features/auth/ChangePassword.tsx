// Forced change of a temporary password (F7). RequireAuth sends must_change users here and nowhere
// else until it is done.

import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { homePath } from "../../app/guard";
import { client } from "../../shared/api/client";
import { problemText } from "../../shared/api/problem";
import { passwordProblem } from "../../shared/lib/format";
import { Button } from "../../shared/ui/Button";

export default function ChangePassword() {
  const { me, reloadMe } = useAuth();
  const nav = useNavigate();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    const local = passwordProblem(next, confirm);
    if (local) return setError(local);
    setBusy(true);
    setError("");
    const { error: err } = await client.POST("/api/me/password", { body: { current, new: next } });
    setBusy(false);
    if (err) return setError(problemText(err, "could not change the password"));
    await reloadMe();
    nav(me ? homePath(me.role) : "/", { replace: true });
  };

  return (
    <div className="scroll col pw-center">
      <form className="card col pw-card" onSubmit={submit}>
        <div className="stack-xs">
          <h1 className="ttl h2-lg">Choose a new password</h1>
          <p className="s13 t2">Your current password is temporary. Set your own to continue.</p>
        </div>
        <input className="in" type="password" aria-label="Current password" placeholder="Current password" autoComplete="current-password"
          value={current} onChange={(e) => setCurrent(e.target.value)} />
        <input className="in" type="password" aria-label="New password" placeholder="New password (12+ characters)" autoComplete="new-password"
          value={next} onChange={(e) => setNext(e.target.value)} />
        <input className="in" type="password" aria-label="Confirm new password" placeholder="Confirm new password" autoComplete="new-password"
          value={confirm} onChange={(e) => setConfirm(e.target.value)} />
        {error && <p className="s13 status-error" role="alert">{error}</p>}
        <Button variant="p" type="submit" disabled={busy || !current || !next || !confirm}>
          {busy ? "Saving…" : "Save password"}
        </Button>
      </form>
    </div>
  );
}
