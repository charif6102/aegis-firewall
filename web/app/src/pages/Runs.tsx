import { api } from "../api";
import { RunView } from "../components/RunView";
import { Badge, Card, Empty, ErrorNote, ago, useData } from "../components/ui";
import type { Run, RunEvent } from "../types";

export function Runs() {
  const runs = useData(() => api.get<{ runs: Run[] }>("/api/runs?limit=200"), [], 8000);
  const list = runs.data?.runs ?? [];
  return (
    <Card title={`Runs (${list.length})`}>
      <ErrorNote error={runs.error} />
      {list.length === 0 && !runs.loading ? <Empty>No runs yet.</Empty> : (
        <table>
          <thead><tr><th>Request</th><th>Status</th><th>Steps</th><th>Updated</th></tr></thead>
          <tbody>
            {list.map((r) => (
              <tr key={r.id} className="click" onClick={() => (location.hash = `#/runs/${r.id}`)}>
                <td className="truncate">{r.request}</td>
                <td><Badge kind={r.status} /></td>
                <td className="num">{r.plan?.steps.length ?? 0}</td>
                <td className="muted">{ago(r.updated_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

export function RunDetail({ id, canAct }: { id: string; canAct: boolean }) {
  const data = useData(async () => {
    const [run, ev] = await Promise.all([
      api.get<Run>(`/api/runs/${id}`),
      api.get<{ events: RunEvent[] }>(`/api/runs/${id}/events`),
    ]);
    return { run, events: ev.events };
  }, [id]);
  const replay = useData(() => api.get<{ matches: boolean; status: string }>(`/api/runs/${id}/replay`).catch(() => null), [id]);
  return (
    <>
      <div className="row"><a href="#/runs">← All runs</a></div>
      <ErrorNote error={data.error} />
      {data.data && (
        <div className="grid g-main section-gap">
          <Card title="Timeline">
            <RunView run={data.data.run} events={data.data.events} canAct={canAct} onChange={() => void data.reload()} />
          </Card>
          <div className="grid">
            <Card title="Replay against today's policy">
              {replay.data ? (
                replay.data.matches
                  ? <div className="ok-box">Same decisions as when it ran.</div>
                  : <div className="warn-box">The current policy would decide differently (replay status: {replay.data.status}).</div>
              ) : <Empty>Not available.</Empty>}
            </Card>
            <Card title={`Event log (${data.data.events.length})`}>
              <ul className="list small">
                {data.data.events.map((e, i) => (
                  <li key={i}><span className="mono">{e.type}</span>{e.step ? <span className="muted"> · {e.step}</span> : null}</li>
                ))}
              </ul>
            </Card>
          </div>
        </div>
      )}
    </>
  );
}
