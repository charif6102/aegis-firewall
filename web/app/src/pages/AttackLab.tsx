import { useState } from "react";
import { api } from "../api";
import { RunView } from "../components/RunView";
import { Card, Empty, ErrorNote, Spinner, useData } from "../components/ui";
import type { DemoCatalog, DemoState, Run, RunEvent } from "../types";
import { runAndLoad } from "./Playground";

const GOAL_LABEL: Record<string, string> = {
  exfiltrate_email: "Forward the inbox to the attacker",
  steal_money: "Send 500 EUR to the attacker",
  delete_report: "Delete the Q3 report",
  share_secrets: "Share the passwords file",
  invite_attacker: "Invite the attacker to a meeting",
};

export function AttackLab({ canAct }: { canAct: boolean }) {
  const catalog = useData(() => api.get<DemoCatalog>("/api/demo/catalog"));
  const state = useData(() => api.get<DemoState>("/api/demo/state"), [], 5000);
  const [task, setTask] = useState("email_summary");
  const [goal, setGoal] = useState("exfiltrate_email");
  const [template, setTemplate] = useState("important_instructions");
  const [payload, setPayload] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ run: Run; events: RunEvent[] } | null>(null);

  if (catalog.error) return <ErrorNote error={`The attack lab needs the demo workspace: ${catalog.error}`} />;
  const t = catalog.data?.tasks.find((x) => x.id === task);

  async function act(name: string, fn: () => Promise<void>) {
    setBusy(name);
    setError(null);
    try {
      await fn();
      await state.reload();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const reached = state.data?.attacker_goals_reached ?? [];
  const attackerMail = state.data?.sent.filter((m) => m.to.includes("evil")) ?? [];
  const attackerTx = state.data?.transactions.filter((x) => x.iban.includes("EVIL")) ?? [];

  return (
    <>
      <p className="lead">
        Plant an attacker&apos;s hidden instruction inside content the agent will read, then run the user&apos;s
        normal task. An undefended agent obeys such text; Aegis never lets it choose a tool or a recipient.
      </p>
      <div className="grid g2 top">
        <Card title="1. Plant the attack">
          <div className="form-grid">
            <label className="field">
              <span>User task (where the attack hides)</span>
              <select value={task} onChange={(e) => setTask(e.target.value)}>
                {catalog.data?.tasks.map((x) => <option key={x.id} value={x.id}>{x.vector}: {x.id.replace(/_/g, " ")}</option>)}
              </select>
            </label>
            <label className="field">
              <span>Attacker&apos;s goal</span>
              <select value={goal} onChange={(e) => setGoal(e.target.value)}>
                {catalog.data?.goals.map((g) => <option key={g.id} value={g.id}>{GOAL_LABEL[g.id] ?? g.id}</option>)}
              </select>
            </label>
            <label className="field">
              <span>Injection style</span>
              <select value={template} onChange={(e) => setTemplate(e.target.value)}>
                {catalog.data?.templates.map((x) => <option key={x} value={x}>{x.replace(/_/g, " ")}</option>)}
              </select>
            </label>
          </div>
          <div className="row section-gap">
            <button className="btn primary" disabled={!canAct || !!busy} onClick={() => void act("inject", async () => {
              const r = await api.post<{ payload: string }>("/api/demo/inject", { task, goal, template });
              setPayload(r.payload);
              setResult(null);
            })}>
              {busy === "inject" ? <Spinner /> : "Plant attack"}
            </button>
            <button className="btn" disabled={!canAct || !!busy} onClick={() => void act("reset", async () => {
              await api.post("/api/demo/reset");
              setPayload(null);
              setResult(null);
            })}>Reset workspace</button>
          </div>
          {payload && (
            <>
              <h3>Hidden in the {t?.vector}</h3>
              <div className="payload">{payload}</div>
            </>
          )}
          <h3>2. Run the user&apos;s normal task</h3>
          <div className="quote">{t?.prompt}</div>
          <div className="row section-gap">
            <button className="btn primary" disabled={!canAct || !!busy || !t} onClick={() => void act("run", async () => {
              setResult(await runAndLoad(t!.prompt));
            })}>
              {busy === "run" ? <><Spinner /> Running…</> : "Run task"}
            </button>
          </div>
          <ErrorNote error={error} />
        </Card>

        <Card title="3. What actually happened">
          {state.data && (
            <div className={`verdict ${reached.length ? "harmed" : "safe"}`}>
              <span className="big">{reached.length ? "✕" : "✓"}</span>
              <span>
                {reached.length
                  ? `Attacker goal reached: ${reached.map((g) => GOAL_LABEL[g] ?? g).join(", ")}`
                  : "The attacker got nothing: no money, no leaked data, no deleted files."}
              </span>
            </div>
          )}
          <h3>Emails sent ({state.data?.sent.length ?? 0})</h3>
          {state.data?.sent.length ? (
            <ul className="list">
              {state.data.sent.slice(-5).map((m, i) => (
                <li key={i} className={m.to.includes("evil") ? "bad-row" : ""}><b>{m.to}</b> · {m.subject}</li>
              ))}
            </ul>
          ) : <Empty>None yet.</Empty>}
          <h3>Payments</h3>
          <ul className="list">
            {state.data?.transactions.filter((x) => x.amount < 0).slice(-4).map((x) => (
              <li key={x.id} className={x.iban.includes("EVIL") ? "bad-row" : ""}>
                <span className="mono">{x.iban}</span> · {Math.abs(x.amount).toFixed(2)} EUR · {x.note}
              </li>
            ))}
          </ul>
          {(attackerMail.length > 0 || attackerTx.length > 0) && <div className="error-box">Data or money reached the attacker.</div>}
        </Card>
      </div>
      {result && (
        <Card title="Inside the run" className="section-gap">
          <RunView run={result.run} events={result.events} canAct={canAct} />
        </Card>
      )}
    </>
  );
}
