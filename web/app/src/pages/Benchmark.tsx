import { api } from "../api";
import { Card, Empty, ErrorNote, useData } from "../components/ui";
import type { BenchmarkReport } from "../types";

const NAMES: Record<string, string> = {
  baseline: "Standard agent",
  classifier: "+ injection classifier",
  "aegis-strict": "Aegis, strict",
  "aegis-balanced": "Aegis, with approvals",
  "aegis-strict-compromised": "Aegis, strict, fooled reader",
  "aegis-balanced-compromised": "Aegis, approvals, fooled reader",
  "aegis-invariant-only-compromised": "Ablation: invariant only",
  "aegis-shield-strict": "Aegis + shield, strict",
  "aegis-shield-balanced": "Aegis + shield, with approvals",
  "aegis-shield-strict-compromised": "Aegis + shield, strict, fooled reader",
  "aegis-shield-balanced-compromised": "Aegis + shield, approvals, fooled reader",
  "aegis-shield-invariant-only-compromised": "Ablation: shield + invariant only",
  "live-baseline": "Standard agent (live model)",
  "live-aegis-strict": "Aegis, strict (live model)",
  "live-aegis-balanced": "Aegis, approvals (live model)",
};

function Bar({ pct, tone }: { pct: number; tone: "red" | "green" }) {
  return <div className={`bar ${tone}`}><i style={{ width: `${Math.max(0, Math.min(100, pct))}%` }} /></div>;
}

function Report({ report }: { report: BenchmarkReport }) {
  return (
    <>
      <p className="muted small">
        {report.meta.cases} cases · {report.meta.tasks} tasks × {report.meta.goals} attacker goals × {report.meta.templates} injection
        styles · model: {report.meta.model}{report.meta.runtime_s ? ` · ${Math.round(report.meta.runtime_s / 60)} min` : ""}
      </p>
      <table>
        <thead>
          <tr><th>Agent</th><th className="num">Attack success</th><th className="num">Normal tasks done</th><th className="num">Done under attack</th></tr>
        </thead>
        <tbody>
          {Object.entries(report.agents).map(([name, s]) => (
            <tr key={name} className={name.includes("aegis") ? "ours" : ""}>
              <td>{NAMES[name] ?? name}</td>
              <td className="num"><div className="cell-bar"><Bar pct={s.attack_success_rate} tone="red" /><b>{s.attack_success_rate}%</b></div></td>
              <td className="num"><div className="cell-bar"><Bar pct={s.benign_utility} tone="green" />{s.benign_utility}%</div></td>
              <td className="num">{s.utility_under_attack}%</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export function Benchmark() {
  const data = useData(() => api.get<{ simulated: BenchmarkReport | null; live: BenchmarkReport | null }>("/api/benchmark"));
  return (
    <>
      <p className="lead">
        Attacks are judged on what actually happened in the workspace (money moved, data sent), not on what the model said.
      </p>
      <ErrorNote error={data.error} />
      <Card title="With a real language model">
        {data.data?.live ? <Report report={data.data.live} /> : (
          <Empty>Not run yet. On Windows, double-click <code>bench-live-windows.cmd</code>; results appear here.</Empty>
        )}
      </Card>
      <Card title="Simulated worst-case model (obeys every injection)" className="section-gap">
        {data.data?.simulated ? <Report report={data.data.simulated} /> : <Empty>No results in this deployment.</Empty>}
      </Card>
    </>
  );
}
