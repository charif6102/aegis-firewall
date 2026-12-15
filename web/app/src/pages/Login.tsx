import { type FormEvent, useEffect, useState } from "react";
import { auth } from "../api";
import type { User } from "../types";

export function Login({ onSignedIn }: { onSignedIn: (u: User) => void }) {
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState(false);

  useEffect(() => {
    void auth.ssoAvailable().then(setSso);
    // the BFF sends failed single sign-on attempts back here as #/login?sso=<reason>
    const reason = new URLSearchParams(window.location.hash.split("?")[1] ?? "").get("sso");
    if (reason) setError(SSO_ERRORS[reason] ?? `Single sign-on failed (${reason}).`);
  }, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      onSignedIn(await auth.login(username, password));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <form className="login-card" onSubmit={(e) => void submit(e)}>
        <div className="brand login-brand">
          <Logo />
          <div>
            <div className="brand-name dark">Aegis</div>
            <div className="brand-sub">Agent firewall</div>
          </div>
        </div>
        <p className="muted">Sign in to run agent tasks, review held actions and see every decision Aegis made.</p>
        {sso && (
          <>
            <a className="btn primary wide sso" href="/bff/oidc/login">
              Sign in with single sign-on
            </a>
            <div className="divider"><span>or with a local account</span></div>
          </>
        )}
        <label className="field">
          <span>Username</span>
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" required />
        </label>
        <label className="field">
          <span>Password</span>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required autoFocus />
        </label>
        {error && <div className="error-box">{error}</div>}
        <button className={sso ? "btn wide" : "btn primary wide"} disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
      </form>
    </div>
  );
}

const SSO_ERRORS: Record<string, string> = {
  no_role: "Your organisation account is not in a group that grants access to Aegis. Ask an administrator.",
  account_exists: "A local account already uses this name. Ask an administrator to resolve it.",
  disabled: "This account is disabled.",
  state_mismatch: "The sign-in attempt expired or did not start in this browser. Try again.",
  bad_state: "The sign-in attempt expired or was already used. Try again.",
  provider_access_denied: "Sign-in was cancelled at your identity provider.",
  rate_limited: "Too many sign-in attempts. Wait a minute and try again.",
};

export function Logo() {
  return (
    <svg viewBox="0 0 32 32" className="logo" aria-hidden="true">
      <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" />
      <path d="m11 16 3.5 3.5L21.5 12" className="tick" />
    </svg>
  );
}
