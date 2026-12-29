import { useEffect, useState } from "react";
import { api, auth, setSignedOutHandler } from "./api";
import { Spinner, useData } from "./components/ui";
import { Admin } from "./pages/Admin";
import { Approvals } from "./pages/Approvals";
import { AttackLab } from "./pages/AttackLab";
import { Benchmark } from "./pages/Benchmark";
import { Login, Logo } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { Playground } from "./pages/Playground";
import { Policy } from "./pages/Policy";
import { RunDetail, Runs } from "./pages/Runs";
import { Posture } from "./pages/Posture";
import { Shield } from "./pages/Shield";
import { Tools } from "./pages/Tools";
import type { Approval, User } from "./types";

const PAGES = [
  { id: "overview", title: "Overview" },
  { id: "playground", title: "Playground" },
  { id: "attack", title: "Attack lab" },
  { id: "approvals", title: "Approvals" },
  { id: "runs", title: "Runs" },
  { id: "policy", title: "Policy" },
  { id: "shield", title: "Shield" },
  { id: "posture", title: "Posture" },
  { id: "tools", title: "Tools" },
  { id: "benchmark", title: "Benchmark" },
  { id: "admin", title: "Users & audit", admin: true },
] as const;

function useHashRoute(): string[] {
  const read = () => (location.hash.replace(/^#\/?/, "") || "overview").split("/");
  const [route, setRoute] = useState(read);
  useEffect(() => {
    const on = () => setRoute(read());
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return route;
}

export function App() {
  const [user, setUser] = useState<User | null | undefined>(undefined);
  useEffect(() => {
    setSignedOutHandler(() => setUser(null));
    void auth.current().then(setUser);
  }, []);

  if (user === undefined) return <div className="center"><Spinner /></div>;
  if (user === null) return <Login onSignedIn={setUser} />;
  // signing out returns to the start page, so the next user doesn't land on the previous user's page
  return <Shell user={user} onSignOut={() => void auth.logout().then(() => { window.location.hash = ""; setUser(null); })} />;
}

function Shell({ user, onSignOut }: { user: User; onSignOut: () => void }) {
  const [page, ...rest] = useHashRoute();
  const isAdmin = user.role === "ADMIN";
  const canAct = user.role !== "VIEWER";
  // refresh on every navigation as well as on the 5 s poll, so the badge never lags what a page shows
  const approvals = useData(() => api.get<{ approvals: Approval[] }>("/api/approvals"), [page, rest.join("/")], 5000);
  const pending = approvals.data?.approvals.length ?? 0;
  const current = PAGES.find((p) => p.id === page) ?? PAGES[0];
  const title = page === "runs" && rest[0] ? "Run" : current.title;

  let body;
  switch (current.id) {
    case "playground": body = <Playground canAct={canAct} />; break;
    case "attack": body = <AttackLab canAct={canAct} />; break;
    case "approvals": body = <Approvals canAct={canAct} onChange={() => void approvals.reload()} />; break;
    case "runs": body = rest[0] ? <RunDetail id={rest[0]} canAct={canAct} /> : <Runs />; break;
    case "policy": body = <Policy isAdmin={isAdmin} />; break;
    case "shield": body = <Shield />; break;
    case "posture": body = <Posture isAdmin={isAdmin} />; break;
    case "tools": body = <Tools />; break;
    case "benchmark": body = <Benchmark />; break;
    case "admin": body = isAdmin ? <Admin me={user.username} /> : <div className="error-box">Admins only.</div>; break;
    default: body = <Overview />;
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <Logo />
          <div><div className="brand-name">Aegis</div><div className="brand-sub">Agent firewall</div></div>
        </div>
        <nav>
          {PAGES.filter((p) => !("admin" in p) || isAdmin).map((p) => (
            <a key={p.id} href={`#/${p.id}`} className={p.id === current.id ? "active" : ""}>
              {p.title}
              {p.id === "approvals" && pending > 0 && <span className="count">{pending}</span>}
            </a>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="who">
            <div className="avatar">{user.username.slice(0, 1).toUpperCase()}</div>
            <div>
              <div className="who-name">{user.username}</div>
              <div className="brand-sub">{user.role.toLowerCase()} · {user.tenant}</div>
            </div>
          </div>
          <button className="btn ghost" onClick={onSignOut}>Sign out</button>
        </div>
      </aside>
      <main>
        <header className="topbar"><h1>{title}</h1></header>
        <section className="view">{body}</section>
      </main>
    </div>
  );
}
