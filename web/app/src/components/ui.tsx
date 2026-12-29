import { type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import type { LabelInfo } from "../types";

export function Badge({ kind, children }: { kind: string; children?: ReactNode }) {
  return <span className={`badge b-${kind}`}>{children ?? kind.replace(/_/g, " ")}</span>;
}

export function Card({ title, actions, children, className = "" }: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <div className="card-head">
          {title && <h2>{title}</h2>}
          {actions && <div className="row">{actions}</div>}
        </div>
      )}
      {children}
    </section>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: ReactNode; hint?: string; tone?: string }) {
  return (
    <div className={`card stat ${tone ?? ""}`}>
      <div className="label">{label}</div>
      <div className="value">{value}</div>
      {hint && <div className="hint">{hint}</div>}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty">{children}</div>;
}

export function Spinner() {
  return <span className="spinner" aria-label="loading" />;
}

export function TrustChip({ label }: { label: LabelInfo }) {
  const trusted = label.trust === "trusted";
  const from = label.sources.join(", ");
  return (
    <>
      <span className={`chip ${trusted ? "trusted" : "untrusted"}`} title={`from ${from}`}>
        {trusted ? "trusted" : "untrusted"}
      </span>
      {label.sensitivity === "private" && <span className="chip private">private</span>}
      {(label.flags ?? []).map((f) => (
        <span key={f} className="chip flagged" title="the shield found this in the value or its sources">
          ⚑ {f.replace(/_/g, " ")}
        </span>
      ))}
    </>
  );
}

export function Json({ value, open = false, summary = "details" }: { value: unknown; open?: boolean; summary?: string }) {
  return (
    <details open={open}>
      <summary>{summary}</summary>
      <pre>{typeof value === "string" ? value : JSON.stringify(value, null, 2)}</pre>
    </details>
  );
}

export function short(value: unknown, max = 90): string {
  const s = typeof value === "string" ? value : JSON.stringify(value);
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

export function ago(ts: number | string): string {
  const t = typeof ts === "number" ? ts * 1000 : Date.parse(ts);
  const s = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(t).toLocaleDateString();
}

/** Load data, optionally re-poll, expose reload. Errors are kept, not thrown. */
export function useData<T>(load: () => Promise<T>, deps: unknown[] = [], pollMs = 0) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const loadRef = useRef(load);
  loadRef.current = load;
  const reload = useCallback(async () => {
    try {
      setData(await loadRef.current());
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => {
    setLoading(true);
    void reload();
    if (!pollMs) return;
    const t = setInterval(() => void reload(), pollMs);
    return () => clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  return { data, error, loading, reload };
}

export function ErrorNote({ error }: { error: string | null }) {
  return error ? <div className="error-box">{error}</div> : null;
}
