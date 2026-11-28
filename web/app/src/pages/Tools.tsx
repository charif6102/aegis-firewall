import { api } from "../api";
import { Card, ErrorNote, useData } from "../components/ui";
import type { Tool } from "../types";

export function Tools() {
  const tools = useData(() => api.get<{ tools: Tool[] }>("/api/tools"));
  return (
    <>
      <p className="lead">Every tool declares its effect and which arguments untrusted data must never control.</p>
      <ErrorNote error={tools.error} />
      <div className="grid g3">
        {tools.data?.tools.map((t) => (
          <Card key={t.name} title={<span className="mono">{t.name}</span>} actions={<span className={`chip effect effect-${t.effect}`}>{t.effect}</span>}>
            <p className="muted small">{t.description}</p>
            <div className="row small">
              {Object.keys(t.parameters.properties ?? {}).map((p) => (
                <span key={p} className={`chip ${t.sensitive_args.includes(p) ? "untrusted" : "effect"}`}>
                  {p}{t.sensitive_args.includes(p) ? " · sensitive" : ""}
                </span>
              ))}
            </div>
          </Card>
        ))}
      </div>
    </>
  );
}
