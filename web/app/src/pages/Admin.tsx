import { type FormEvent, useState } from "react";
import { api } from "../api";
import { Badge, Card, ErrorNote, ago, useData } from "../components/ui";
import type { AuditEntry, Role, UserRow } from "../types";

export function Admin({ me }: { me: string }) {
  const users = useData(() => api.get<UserRow[]>("/api/users"));
  const audit = useData(() => api.get<AuditEntry[]>("/api/audit?limit=100"), [], 10_000);
  const [form, setForm] = useState({ username: "", password: "", role: "OPERATOR" as Role });
  const [error, setError] = useState<string | null>(null);

  async function create(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.post("/api/users", form);
      setForm({ username: "", password: "", role: "OPERATOR" });
      await users.reload();
      await audit.reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function update(id: number, body: { role?: Role; enabled?: boolean }) {
    setError(null);
    try {
      await api.patch(`/api/users/${id}`, body);
      await users.reload();
      await audit.reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="grid g-main top">
      <div className="grid">
        <Card title="Users">
          <ErrorNote error={users.error ?? error} />
        <table>
            <thead><tr><th>User</th><th>Role</th><th>Status</th><th /></tr></thead>
            <tbody>
              {users.data?.map((u) => (
                <tr key={u.id}>
                  <td><b>{u.username}</b>{u.username === me && <span className="muted small"> (you)</span>}</td>
                  <td>
                    <select value={u.role} disabled={u.username === me} onChange={(e) => void update(u.id, { role: e.target.value as Role })}>
                      <option>ADMIN</option><option>OPERATOR</option><option>VIEWER</option>
                    </select>
                  </td>
                  <td><Badge kind={u.enabled ? "approved" : "rejected"}>{u.enabled ? "active" : "disabled"}</Badge></td>
                  <td>
                    {u.username !== me && (
                      <button className="btn small-btn" onClick={() => void update(u.id, { enabled: !u.enabled })}>
                        {u.enabled ? "Disable" : "Enable"}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Add a user">
          <form className="stack" onSubmit={(e) => void create(e)}>
            <label className="field"><span>Username</span>
              <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required minLength={3} pattern="[a-zA-Z0-9._\-]+" />
            </label>
            <label className="field"><span>Password (10+ characters)</span>
              <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} required minLength={10} autoComplete="new-password" />
            </label>
            <label className="field"><span>Role</span>
              <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
                <option value="OPERATOR">Operator: run tasks, decide approvals</option>
                <option value="VIEWER">Viewer: read only</option>
                <option value="ADMIN">Admin: everything, plus users and policy</option>
              </select>
            </label>
            <button className="btn primary">Create user</button>
          </form>
        </Card>
      </div>
      <Card title="Audit log">
        <ErrorNote error={audit.error} />
        <div className="table-wrap">
        <table>
          <thead><tr><th>When</th><th>Who</th><th>Action</th><th>Outcome</th></tr></thead>
          <tbody>
            {audit.data?.map((a) => (
              <tr key={a.id}>
                <td className="muted small">{ago(a.ts)}</td>
                <td>{a.actor}</td>
                <td><span className="mono small">{a.action}</span>{a.target && <div className="muted small mono">{a.target}</div>}</td>
                <td><Badge kind={a.outcome === "success" || a.outcome === "completed" ? "completed" : a.outcome === "failure" ? "failed" : a.outcome} /></td>
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      </Card>
    </div>
  );
}
