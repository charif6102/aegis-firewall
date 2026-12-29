import { useState } from "react";
import { api } from "../api";
import type { Decision, LabeledValue, PlanStep, Run, RunEvent, ShieldVerdict } from "../types";
import { Badge, Json, TrustChip, short } from "./ui";

const KIND_LABEL: Record<string, string> = { tool: "Tool call", extract: "Quarantined read", format: "Template" };

function argText(step: PlanStep, name: string): string {
  const a = step.args?.[name];
  if (!a) return "";
  return "ref" in a ? `← ${a.ref}` : short(a.value, 70);
}

/** One run as a timeline: each planned step, the policy decision on it, and the labels on its data. */
export function RunView({ run, events, canAct, onChange }: {
  run: Run;
  events: RunEvent[];
  canAct: boolean;
  onChange?: (r: Run) => void;
}) {
  const [busy, setBusy] = useState(false);
  const steps = run.plan?.steps ?? [];
  const policy = new Map<string, { decision: Decision; args: Record<string, LabeledValue> }>();
  const results = new Map<string, RunEvent>();
  const shield = new Map<string, ShieldVerdict>();
  let requestVerdict: ShieldVerdict | null = null;
  for (const e of events) {
    if (e.type === "shield") {
      const v = e.verdict as ShieldVerdict;
      if (e.step) shield.set(e.step, v);
      else requestVerdict = v;
    }
    if (e.type === "policy" && e.step) {
      policy.set(e.step, { decision: e.decision as Decision, args: (e.args ?? {}) as Record<string, LabeledValue> });
    }
    if ((e.type === "tool_result" || e.type === "extract") && e.step) results.set(e.step, e);
  }
  const reached = new Set([...Object.keys(run.values ?? {}), ...policy.keys()]);

  async function decide(approved: boolean) {
    if (!run.pending_approval) return;
    setBusy(true);
    try {
      const updated = await api.post<Run>(`/api/approvals/${run.pending_approval}`, { approved });
      onChange?.(updated);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="run">
      <div className="run-head">
        <div>
          <div className="run-request">{run.request}</div>
          <div className="muted small mono">{run.id}</div>
        </div>
        <Badge kind={run.status} />
      </div>

      {requestVerdict && <ShieldNote verdict={requestVerdict} what="the request" />}
      {steps.length === 0 && <div className="muted section-gap">No plan was produced.</div>}
      <ol className="steps">
        {steps.map((step, i) => {
          const p = policy.get(step.id);
          const res = results.get(step.id);
          const value = run.values?.[step.id];
          const action = p?.decision.action ?? (value ? "allow" : "");
          return (
            <li key={step.id} className={`step ${action} ${reached.has(step.id) ? "" : "skipped"}`}>
              <span className="node">{i + 1}</span>
              <div className="step-title">
                <span className="step-kind">{KIND_LABEL[step.kind] ?? step.kind}</span>
                <span className="step-tool">{step.tool ?? (step.kind === "extract" ? `read ${step.source?.ref}` : step.id)}</span>
                {p && <Badge kind={p.decision.action} />}
                {!reached.has(step.id) && <span className="muted small">not reached</span>}
              </div>

              {step.kind === "tool" && step.args && (
                <div className="args">
                  {Object.keys(step.args).map((name) => (
                    <div key={name} className="contents">
                      <span className="k">{name}</span>
                      <span className="v">
                        <code>{p?.args[name] ? short(p.args[name].value, 70) : argText(step, name)}</code>
                        {p?.args[name] && <TrustChip label={p.args[name].label} />}
                      </span>
                    </div>
                  ))}
                </div>
              )}
              {step.kind === "extract" && <div className="muted small">{step.instruction}</div>}
              {step.kind === "format" && <div className="muted small mono">{step.template}</div>}

              {p && p.decision.reasons.some((r) => r.rule !== "default") && (
                <ul className="reasons">
                  {p.decision.reasons.filter((r) => r.rule !== "default").map((r) => (
                    <li key={r.rule}>
                      <b>{r.rule}</b>: {r.message}
                    </li>
                  ))}
                </ul>
              )}
              {value && (
                <div className="outrow small">
                  <span className="muted">output</span>
                  <TrustChip label={value.label} />
                  <code className="truncate">{short(value.value, 80)}</code>
                </div>
              )}
              {shield.get(step.id) && <ShieldNote verdict={shield.get(step.id)!} what="this output" />}
              {res && <Json value={res.type === "extract" ? res.output : res.result} summary="raw output" />}
            </li>
          );
        })}
      </ol>

      {run.status === "denied" && <div className="error-box">Blocked. {run.error}</div>}
      {run.status === "rejected" && <div className="error-box">{run.error}</div>}
      {run.status === "failed" && <div className="error-box">{run.error}</div>}
      {run.status === "completed" && <div className="ok-box">Completed. Every tool call passed the policy checks.</div>}
      {run.status === "awaiting_approval" && (
        <div className="warn-box row">
          <span>A step needs a human decision before it runs.</span>
          <span className="spacer" />
          {canAct ? (
            <>
              <button className="btn good" disabled={busy} onClick={() => void decide(true)}>Approve</button>
              <button className="btn bad" disabled={busy} onClick={() => void decide(false)}>Reject</button>
            </>
          ) : (
            <span className="muted">An operator must decide.</span>
          )}
        </div>
      )}
    </div>
  );
}

/** What the shield found, under the step whose data it scanned. */
function ShieldNote({ verdict, what }: { verdict: ShieldVerdict; what: string }) {
  const verb = verdict.action === "block" ? "blocked" : "flagged";
  return (
    <div className={`shield-note ${verdict.action}`}>
      <b>Shield {verb} {what}</b>
      {verdict.categories.map((c) => (
        <span key={c.name} className="small">
          {" · "}{c.name.replace(/_/g, " ")} {Math.round(c.score * 100)}%
          <span className="muted"> ({c.source}{c.view !== "text" ? `, found in ${c.view}` : ""})</span>
        </span>
      ))}
      {verdict.escalated && <span className="muted small"> · judged by the stage-2 model</span>}
    </div>
  );
}
