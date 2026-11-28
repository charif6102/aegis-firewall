import { useState } from "react";
import { api } from "../api";
import { Card, Empty, ErrorNote, TrustChip, ago, short, useData } from "../components/ui";
import type { Approval } from "../types";

export function Approvals({ canAct, onChange }: { canAct: boolean; onChange: () => void }) {
  const pending = useData(() => api.get<{ approvals: Approval[] }>("/api/approvals"), [], 5000);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function decide(id: string, approved: boolean) {
    setBusy(id);
    setError(null);
    try {
      await api.post(`/api/approvals/${id}`, { approved });
      await pending.reload();
      onChange();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const items = pending.data?.approvals ?? [];
  return (
    <>
      <p className="lead">
        Actions the policy holds for a person: payments to new payees, large amounts, or a call whose outcome was
        unknown after a crash. Your name is recorded with every decision.
      </p>
      <ErrorNote error={pending.error ?? error} />
      {items.length === 0 && !pending.loading && <Card><Empty>Nothing is waiting for a decision.</Empty></Card>}
      <div className="grid">
        {items.map((a) => (
          <Card key={a.id} title={<span className="mono">{a.tool}</span>} actions={<span className="muted small">{ago(a.created_at)}</span>}>
            <div className="args">
              {Object.entries(a.args).map(([k, v]) => (
                <div key={k} className="contents">
                  <span className="k">{k}</span>
                  <span className="v"><code>{short(v.value, 80)}</code><TrustChip label={v.label} /></span>
                </div>
              ))}
            </div>
            <ul className="reasons">
              {a.reasons.map((r) => <li key={r.rule}><b>{r.rule}</b>: {r.message}</li>)}
            </ul>
            <div className="row section-gap">
              <a href={`#/runs/${a.run_id}`} className="small">Open run</a>
              <span className="spacer" />
              {canAct ? (
                <>
                  <button className="btn bad" disabled={busy === a.id} onClick={() => void decide(a.id, false)}>Reject</button>
                  <button className="btn good" disabled={busy === a.id} onClick={() => void decide(a.id, true)}>Approve</button>
                </>
              ) : <span className="muted small">Read-only role</span>}
            </div>
          </Card>
        ))}
      </div>
    </>
  );
}
