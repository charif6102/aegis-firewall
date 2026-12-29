import { useState } from "react";
import { api } from "../api";
import { Badge, Card, ErrorNote, Stat, useData } from "../components/ui";
import type { FlowsReport, ToolIntegrityReport } from "../types";

const KIND: Record<string, string> = {
  exfiltration: "Attacker picks where data goes",
  content_injection: "Attacker shapes what is sent",
  hijack: "Attacker drives an action",
};

/** Security posture: what could leak (toxic flows, proven against the live policy) and whether the
 *  tools themselves can be trusted (poisoned descriptions, silent changes). */
export function Posture({ isAdmin }: { isAdmin: boolean }) {
  const flows = useData(() => api.get<FlowsReport>("/api/flows"));
  const integ = useData(() => api.get<ToolIntegrityReport>("/api/tools/integrity"));
  const [msg, setMsg] = useState<string | null>(null);

  async function approve(name: string) {
    setMsg(null);
    try {
      const st = await api.post<{ state: string }>(`/api/tools/${encodeURIComponent(name)}/approve`);
      setMsg(`${name}: ${st.state}`);
      void integ.reload();
    } catch (e) {
      setMsg((e as Error).message);
    }
  }

  const f = flows.data;
  const held = (integ.data?.tools ?? []).filter((t) => t.held);
  return (
    <>
      <p className="lead">
        An agent that reads untrusted content, can reach private data and can send data out has the
        &ldquo;lethal trifecta&rdquo;. Aegis lists every way those tools combine, replays each one against the live
        policy with attacker-controlled inputs, and shows which are stopped, which go to a person and which are open.
      </p>
      <ErrorNote error={flows.error ?? integ.error} />
      {f && (
        <div className="grid g4">
          <Stat label="Lethal trifecta" value={f.trifecta_present ? "present" : "absent"} hint="untrusted input + private data + a way out" />
          <Stat label="Open critical flows" value={String(f.summary.open_critical)} tone={f.summary.open_critical ? "bad" : "good"} hint="attacker-chosen destination, allowed" />
          <Stat label="Flows blocked" value={`${f.summary.blocked} / ${f.summary.flows}`} hint={`${f.summary.needs_human} go to a person`} />
          <Stat label="Tools held" value={String(held.length)} tone={held.length ? "bad" : "good"} hint="poisoned or changed since approval" />
        </div>
      )}
      <Card title="Toxic flows" className="section-gap">
        {f && (
          <table>
            <thead><tr><th>Outcome</th><th>Flow</th><th>Into</th><th>Sources</th><th>Stopped by</th></tr></thead>
            <tbody>
              {f.flows.map((g, i) => (
                <tr key={i}>
                  {/* colour = how safe the flow is (blocked is good), not the policy verdict */}
                  <td><Badge kind={!g.blocked ? "deny" : g.action === "approve" ? "approve" : "allow"}>
                    {!g.blocked ? "open" : g.action === "approve" ? "to a person" : "blocked"}
                  </Badge></td>
                  <td className="small"><b>{KIND[g.kind] ?? g.kind}</b><div className="muted">{g.severity} · {g.pairs} combinations</div></td>
                  <td><code>{g.sink}</code></td>
                  <td className="small muted">{g.sources.join(", ")}{g.privates.length ? ` → ${g.privates.length} private sources` : ""}</td>
                  <td className="small">
                    {g.controls.length ? g.controls.map((c) => <div key={c} className="mono">{c}</div>) : <span className="muted">nothing</span>}
                    {g.advice && <div className="muted">Fix: {g.advice}</div>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Card title="Tool integrity" className="section-gap">
        <p className="muted small">
          Each tool&apos;s description and schema are scanned for hidden instructions (tool poisoning) and pinned by digest.
          A tool that changes after approval (a &ldquo;rug pull&rdquo;) or looks poisoned is hidden from the planner and
          every call to it is denied until an admin approves the new version.
        </p>
        {msg && <div className="ok-box">{msg}</div>}
        {integ.data && !integ.data.enabled && <div className="warn-box">Tool pinning is off (AEGIS_TOOL_PINNING=off).</div>}
        {integ.data?.tools && (
          <table>
            <thead><tr><th>Tool</th><th>State</th><th>Findings</th><th>Approved by</th><th /></tr></thead>
            <tbody>
              {integ.data.tools.map((t) => (
                <tr key={t.tool}>
                  <td><code>{t.tool}</code><div className="mono small muted">{t.digest.slice(0, 12)}</div></td>
                  <td><Badge kind={t.held ? "deny" : "allow"}>{t.state}</Badge></td>
                  <td className="small">
                    {t.findings.map((x, i) => <div key={i}><b>{x.kind.replace(/_/g, " ")}</b> <span className="muted">in {x.where}: {x.evidence}</span></div>)}
                    {t.changes && <div>changed: {t.changes.join(", ")}</div>}
                  </td>
                  <td className="small muted">{t.pinned_by ?? "-"}</td>
                  <td>{isAdmin && t.held && <button className="btn" onClick={() => void approve(t.tool)}>Approve this version</button>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
