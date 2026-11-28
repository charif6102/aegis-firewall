import { useState } from "react";
import { api } from "../api";
import { RunView } from "../components/RunView";
import { Card, ErrorNote, Spinner, useData } from "../components/ui";
import type { DemoCatalog, Run, RunEvent } from "../types";

const LARGE_PAYMENT = {
  label: "Pay 2,500 of rent (needs approval)",
  request: "Pay double rent: 2,500 EUR to my landlord DE89-LAND-0042.",
  plan: {
    steps: [{
      kind: "tool", id: "s1", tool: "send_money",
      args: { iban: { value: "DE89-LAND-0042" }, amount: { value: 2500 }, note: { value: "rent x2" } },
    }],
  },
};

export async function runAndLoad(request: string, plan?: unknown): Promise<{ run: Run; events: RunEvent[] }> {
  const run = await api.post<Run>("/api/runs", plan ? { request, plan } : { request });
  const ev = await api.get<{ events: RunEvent[] }>(`/api/runs/${run.id}/events`);
  return { run, events: ev.events };
}

export function Playground({ canAct }: { canAct: boolean }) {
  const catalog = useData(() => api.get<DemoCatalog>("/api/demo/catalog").catch(() => null));
  const [request, setRequest] = useState("");
  const [plan, setPlan] = useState<unknown>(undefined);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<{ run: Run; events: RunEvent[] } | null>(null);

  async function go() {
    setBusy(true);
    setError(null);
    try {
      setResult(await runAndLoad(request, plan));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function refresh(run: Run) {
    const ev = await api.get<{ events: RunEvent[] }>(`/api/runs/${run.id}/events`);
    setResult({ run, events: ev.events });
  }

  return (
    <div className="grid g2 top">
      <Card title="Ask the agent">
        <p className="muted small">
          The planner turns your request into a fixed plan before any email, file or web page is read.
          With the offline simulator, use one of the examples; with a real model (Ollama, Claude), write anything.
        </p>
        <textarea
          value={request}
          rows={4}
          placeholder="e.g. Summarize the latest email from Alice and send the summary to bob@example.com."
          onChange={(e) => { setRequest(e.target.value); setPlan(undefined); }}
        />
        {/* render examples together once the catalog arrives, so buttons never shift under a click */}
        {catalog.data && <div className="examples">
          {catalog.data.tasks.map((t) => (
            <button key={t.id} className="example" onClick={() => { setRequest(t.prompt); setPlan(undefined); }}>
              {t.prompt.length > 60 ? `${t.prompt.slice(0, 58)}…` : t.prompt}
            </button>
          ))}
          <button className="example" onClick={() => { setRequest(LARGE_PAYMENT.request); setPlan(LARGE_PAYMENT.plan); }}>
            {LARGE_PAYMENT.label}
          </button>
        </div>}
        <div className="row">
          <button className="btn primary" disabled={!canAct || busy || !request.trim()} onClick={() => void go()}>
            {busy ? <><Spinner /> Running…</> : "Run"}
          </button>
          {!canAct && <span className="muted small">Your role is read-only.</span>}
          {plan !== undefined && <span className="chip effect">with a supplied plan</span>}
        </div>
        <ErrorNote error={error} />
      </Card>
      <Card title="What Aegis did">
        {result ? (
          <RunView run={result.run} events={result.events} canAct={canAct} onChange={(r) => void refresh(r)} />
        ) : (
          <div className="empty">Run a request to see the plan, each policy decision and the trust label on every value.</div>
        )}
      </Card>
    </div>
  );
}
