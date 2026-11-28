import { api } from "../api";
import { Badge, Card, Empty, ErrorNote, Stat, ago, useData } from "../components/ui";
import type { Approval, DemoState, Run } from "../types";

export function Overview() {
  const runs = useData(() => api.get<{ runs: Run[] }>("/api/runs?limit=200"), [], 10_000);
  const approvals = useData(() => api.get<{ approvals: Approval[] }>("/api/approvals"), [], 10_000);
  const demo = useData(() => api.get<DemoState>("/api/demo/state").catch(() => null), [], 10_000);
  const engine = useData(() => api.get<{ engine: string }>("/api/engine/health"), [], 15_000);

  const list = runs.data?.runs ?? [];
  const count = (...s: string[]) => list.filter((r) => s.includes(r.status)).length;
  const reached = demo.data?.attacker_goals_reached ?? [];

  return (
    <>
      <p className="lead">
        Aegis sits between an AI agent and its tools. A planner sees only the user&apos;s request, a quarantined
        reader handles untrusted content, and a deterministic policy checks every tool call before it runs.
      </p>
      <div className="grid g4">
        <Stat label="Runs" value={list.length} hint="for your tenant" />
        <Stat label="Completed" value={count("completed")} tone="good" />
        <Stat label="Blocked" value={count("denied", "rejected")} hint="denied by policy or rejected" tone="bad" />
        <Stat label="Waiting for approval" value={approvals.data?.approvals.length ?? 0} tone="warn" />
      </div>
      <div className="grid g3 section-gap">
        <Stat
          label="Attacker goals reached (demo workspace)"
          value={demo.data ? reached.length : "–"}
          hint={demo.data ? (reached.length ? reached.join(", ") : "no money moved, no data leaked") : "demo disabled"}
          tone={reached.length ? "bad" : "good"}
        />
        <Stat
          label="Engine"
          value={engine.data?.engine === "up" ? "Up" : engine.data ? "Down" : "–"}
          tone={engine.data?.engine === "up" ? "good" : "bad"}
          hint="Python policy engine"
        />
        <Stat label="Benchmark attack success" value="0%" hint="Aegis, worst-case model (simulated)" tone="good" />
      </div>

      <Card title="How a request flows" className="section-gap">
        <div className="flow">
          <div className="box"><b>Your request</b><span>trusted</span></div>
          <div className="arrow">→</div>
          <div className="box"><b>Planner</b><span>sees the request only</span></div>
          <div className="arrow">→</div>
          <div className="box hl"><b>Policy engine</b><span>checks every tool call</span></div>
          <div className="arrow">→</div>
          <div className="box"><b>Tools</b><span>email, files, payments</span></div>
          <div className="arrow">→</div>
          <div className="box"><b>Quarantined reader</b><span>output labeled untrusted</span></div>
        </div>
      </Card>

      <Card title="Recent runs" className="section-gap" actions={<a href="#/runs">All runs →</a>}>
        <ErrorNote error={runs.error} />
        {list.length === 0 ? (
          <Empty>No runs yet. Try the Playground or the Attack lab.</Empty>
        ) : (
          <table>
            <thead><tr><th>Request</th><th>Status</th><th>When</th></tr></thead>
            <tbody>
              {list.slice(0, 6).map((r) => (
                <tr key={r.id} className="click" onClick={() => (location.hash = `#/runs/${r.id}`)}>
                  <td className="truncate">{r.request}</td>
                  <td><Badge kind={r.status} /></td>
                  <td className="muted">{ago(r.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
