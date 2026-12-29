import { useEffect, useMemo, useState } from "react";
import { api } from "../api";
import { Badge, Card, ErrorNote, useData } from "../components/ui";
import type { Decision, PolicyDoc, SimulationReport, Tool } from "../types";

const EXAMPLE_POLICY = `version: 1
rules:
  - id: cap-payments
    match: { effect: [financial] }
    when: { sum_gt: { arg: amount, value: 2000 } }
    action: approve
`;

/** Replay recent runs against a candidate policy before deploying it. */
function Simulator() {
  const [text, setText] = useState(EXAMPLE_POLICY);
  const [rep, setRep] = useState<SimulationReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  async function go() {
    setError(null);
    try {
      setRep(await api.post<SimulationReport>("/api/policy/simulate", { policy: text, runs: 200 }));
    } catch (e) {
      setError((e as Error).message);
    }
  }
  return (
    <Card title="Simulate a policy change" className="section-gap">
      <p className="muted small">
        Paste a candidate policy. Every tool call from your last 200 runs is re-decided with its recorded arguments and
        their provenance, so you see what would now be blocked, sent to a person or let through, before you deploy it.
        Rules can also ship with <code>mode: monitor</code> to watch real traffic without enforcing.
      </p>
      <label className="field"><span>Candidate policy (YAML)</span>
        <textarea rows={8} className="mono" value={text} onChange={(e) => setText(e.target.value)} />
      </label>
      <button className="btn primary" onClick={() => void go()}>Simulate</button>
      <ErrorNote error={error} />
      {rep && (
        <div className="section-gap">
          <div className="row">
            <b>{rep.evaluated}</b>&nbsp;calls from {rep.runs} runs ·&nbsp;
            <Badge kind="deny">{rep.stricter} stricter</Badge>&nbsp;<Badge kind="allow">{rep.looser} looser</Badge>&nbsp;
            <span className="muted">{rep.unchanged} unchanged{rep.skipped ? `, ${rep.skipped} skipped` : ""}</span>
          </div>
          {rep.lint.map((l) => <div key={l} className="warn-box small">{l}</div>)}
          {rep.changes.length > 0 && (
            <table className="section-gap">
              <thead><tr><th>Run</th><th>Tool</th><th>Before → after</th><th>Because</th></tr></thead>
              <tbody>
                {rep.changes.map((c, i) => (
                  <tr key={i}>
                    <td className="mono small">{c.run_id}</td>
                    <td><code>{c.tool}</code></td>
                    <td><Badge kind={c.before} /> → <Badge kind={c.after} /></td>
                    <td className="small mono">{c.because.join(", ") || "-"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </Card>
  );
}

function describeWhen(when: Record<string, unknown>): string {
  const parts = Object.entries(when).filter(([, v]) => v !== null && v !== undefined).map(([k, v]) => {
    if (typeof v === "string" || Array.isArray(v)) return `${k.replace(/_/g, " ")} ${Array.isArray(v) ? v.join(", ") : v}`;
    const o = v as Record<string, unknown>;
    return `${k.replace(/_/g, " ")} ${o.arg ?? ""} ${o.value ?? o.list ?? o.pattern ?? ""}`.trim();
  });
  return parts.join(" and ") || "always";
}

export function Policy({ isAdmin }: { isAdmin: boolean }) {
  const policy = useData(() => api.get<{ policy: PolicyDoc; lint: string[] }>("/api/policy"));
  const tools = useData(() => api.get<{ tools: Tool[] }>("/api/tools"));
  const [tool, setTool] = useState("send_money");
  const spec = useMemo(() => tools.data?.tools.find((t) => t.name === tool), [tools.data, tool]);
  const [args, setArgs] = useState<Record<string, { value: string; trusted: boolean; private: boolean }>>({});
  const [decision, setDecision] = useState<Decision | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reloaded, setReloaded] = useState<string | null>(null);

  useEffect(() => {
    const props = Object.keys(spec?.parameters.properties ?? {});
    setArgs(Object.fromEntries(props.map((p) => [p, { value: "", trusted: true, private: false }])));
    setDecision(null);
  }, [spec]);

  async function evaluate() {
    setError(null);
    try {
      const body = {
        tool,
        args: Object.fromEntries(Object.entries(args).map(([k, a]) => {
          const t = spec?.parameters.properties?.[k]?.type;
          const value = t === "number" || t === "integer" ? Number(a.value) : t === "array" ? a.value.split(",").map((x) => x.trim()) : a.value;
          return [k, { value, trusted: a.trusted, private: a.private }];
        })),
      };
      setDecision(await api.post<Decision>("/api/policy/evaluate", body));
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const doc = policy.data?.policy;
  return (
    <>
      <ErrorNote error={policy.error} />
      <div className="grid g-main top">
        <Card
          title={doc ? `Policy “${doc.name}”` : "Policy"}
          actions={isAdmin && (
            <button className="btn" onClick={() => void api.post<{ rules: number }>("/api/policy/reload")
              .then((r) => setReloaded(`Reloaded: ${r.rules} rules`)).catch((e: Error) => setReloaded(e.message))}>
              Reload from disk
            </button>
          )}
        >
          {reloaded && <div className="ok-box">{reloaded}</div>}
          {doc && (
            <>
              <div className="invariant">
                <b>Built-in invariant</b> · untrusted data in a tool&apos;s sensitive arguments →{" "}
                <Badge kind={doc.invariants.untrusted_sensitive}>{doc.invariants.untrusted_sensitive}</Badge>
              </div>
              <div className="invariant">
                <b>Built-in invariant</b> · content the shield flagged as an attack in a tool&apos;s outbound arguments →{" "}
                <Badge kind={doc.invariants.flagged_outbound ?? "approve"}>{doc.invariants.flagged_outbound ?? "approve"}</Badge>
              </div>
              <table className="section-gap">
                <thead><tr><th>Rule</th><th>Applies to</th><th>When</th><th>Action</th></tr></thead>
                <tbody>
                  {doc.rules.map((r) => (
                    <tr key={r.id}>
                      <td><div className="mono small"><b>{r.id}</b></div><div className="muted small">{r.description}</div></td>
                      <td className="small">{r.match.tool ? <code>{String(r.match.tool)}</code> : (r.match.effect ?? []).join(", ") || "all tools"}</td>
                      <td className="small">{describeWhen(r.when)}</td>
                      <td><Badge kind={r.action} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="muted small">The strictest matching rule wins: deny, then approve, then allow. A person can release an
                “approve”, never a “deny”.</p>
            </>
          )}
        </Card>

        <Card title="Try a decision">
          <label className="field">
            <span>Tool</span>
            <select value={tool} onChange={(e) => setTool(e.target.value)}>
              {tools.data?.tools.map((t) => <option key={t.name} value={t.name}>{t.name} ({t.effect})</option>)}
            </select>
          </label>
          <div className="section-gap">
            {Object.entries(args).map(([k, a]) => (
              <div key={k} className="argrow">
                <span className="name">{k}{spec?.sensitive_args.includes(k) && <span className="chip untrusted">sensitive</span>}</span>
                <input value={a.value} onChange={(e) => setArgs({ ...args, [k]: { ...a, value: e.target.value } })} placeholder="value" />
<div className="checks">
                <label className="check"><input type="checkbox" checked={a.trusted} onChange={(e) => setArgs({ ...args, [k]: { ...a, trusted: e.target.checked } })} />trusted</label>
                <label className="check"><input type="checkbox" checked={a.private} onChange={(e) => setArgs({ ...args, [k]: { ...a, private: e.target.checked } })} />private</label>
                </div>
              </div>
            ))}
          </div>
          <button className="btn primary" onClick={() => void evaluate()}>Evaluate</button>
          <ErrorNote error={error} />
          {decision && (
            <div className="section-gap">
              <Badge kind={decision.action}>{decision.action.toUpperCase()}</Badge>
              <ul className="reasons">{decision.reasons.map((r) => <li key={r.rule}><b>{r.rule}</b>: {r.message}</li>)}</ul>
            </div>
          )}
        </Card>
      </div>
      <Simulator />
    </>
  );
}
