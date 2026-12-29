// Two-pane sign-in screen (focus via ref + effect instead of autoFocus for jsx-a11y).

import { useEffect, useRef, useState, type FormEvent } from "react";
import { useLocation, useNavigate } from "react-router-dom";

import { useAuth } from "../../app/AuthProvider";
import { homePath } from "../../app/guard";
import { Icon } from "../../shared/ui/Icon";
import { ICONS_EXTRA } from "../../shared/ui/icons";
import { LogoLockup } from "../../shared/ui/Logo";
import { ThemeMenu } from "../../shared/ui/ThemeMenu";

const HIGHLIGHTS = [
  { icon: ICONS_EXTRA.search, text: "Recon, vulnerability scanning, validation, and CVSS risk scoring in one pipeline" },
  { icon: ICONS_EXTRA.check, text: "Verified findings only, backed by content-addressed request/response evidence" },
  { icon: ICONS_EXTRA.shield, text: "Scope-gated and non-destructive: enforced strictly on resolved lab IPs" },
  { icon: ICONS_EXTRA.report, text: "Audit-chained reports, SARIF, ATT&CK layers, and live IOC handoff" },
];

export default function Login() {
  const { signIn } = useAuth();
  const nav = useNavigate();
  const loc = useLocation() as { state?: { from?: string } };
  const userRef = useRef<HTMLInputElement>(null);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    userRef.current?.focus();
  }, []);

  const submit = async (e: FormEvent): Promise<void> => {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const me = await signIn(username, password);
      nav(loc.state?.from ?? homePath(me.role), { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "sign-in failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="app login-app">
      <div className="signin-theme"><ThemeMenu /></div>
      <div className="signin">
        <main className="signin-left">
          <div className="signin-box">
            <LogoLockup height={40} />
            <div>
              <h1 className="ttl login-ttl">Sign in</h1>
              <p className="cap s13 mt-1">Access your authorized cyber-range workspace.</p>
            </div>
            <form className="stack-md" onSubmit={submit}>
              <label className="field">
                <span className="field-lbl">Username</span>
                <input ref={userRef} id="u" className="in login-in" value={username} autoComplete="username"
                  onChange={(e) => setUsername(e.target.value)} />
              </label>
              <label className="field">
                <span className="field-lbl">Password</span>
                <input id="p" className="in login-in" type="password" value={password} autoComplete="current-password"
                  onChange={(e) => setPassword(e.target.value)} />
              </label>
              {error && <p className="s13 status-error" role="alert">{error}</p>}
              <button type="submit" className="btn p login-btn" disabled={busy || !username || !password}>
                {busy ? "Signing in…" : "Sign in"}
              </button>
            </form>
            <p className="s12 cap">For authorized lab targets only.</p>
          </div>
        </main>

        <section className="signin-right" aria-label="About AutoPwn">
          <div className="about-box">
            <LogoLockup height={44} />
            <h2>AI-assisted, scope-gated, non-destructive penetration-testing console</h2>
            <ul className="about-list">
              {HIGHLIGHTS.map((h) => (
                <li key={h.text} className="about-item">
                  <span className="about-ic"><Icon path={h.icon} size={18} /></span>
                  <span>{h.text}</span>
                </li>
              ))}
            </ul>
          </div>
        </section>
      </div>
    </div>
  );
}
