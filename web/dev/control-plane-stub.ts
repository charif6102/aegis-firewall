/**
 * Development stand-in for the Spring Boot control plane: same routes, roles and JSON shapes, kept in
 * memory, forwarding to the real Python engine. For running and testing the web app without Java.
 * Production uses control-plane/ (Spring Boot).
 *
 *   ENGINE_URL=http://localhost:8080 ENGINE_KEY=... node --experimental-strip-types web/dev/control-plane-stub.ts
 */
import { randomBytes } from "node:crypto";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";

type Role = "ADMIN" | "OPERATOR" | "VIEWER";
interface Account { id: number; username: string; password: string; role: Role; enabled: boolean; createdAt: string }

const PORT = Number(process.env.PORT ?? 8081);
const ENGINE = (process.env.ENGINE_URL ?? "http://localhost:8080").replace(/\/$/, "");
const ENGINE_KEY = process.env.ENGINE_KEY ?? "";
const TENANT = process.env.TENANT ?? "acme";
const ID = /^(run|apr|replay)_[a-f0-9]{6,40}$/;

const users: Account[] = [
  { id: 1, username: "admin", password: process.env.ADMIN_PASSWORD ?? "admin-password", role: "ADMIN", enabled: true, createdAt: new Date().toISOString() },
];
const tokens = new Map<string, Account>();
const audit: Record<string, unknown>[] = [];
const record = (actor: string, action: string, target: string | null, outcome: string, detail: string | null = null) =>
  audit.unshift({ id: audit.length + 1, ts: new Date().toISOString(), actor, tenant: TENANT, action, target, outcome, detail });

function json(res: ServerResponse, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}
const err = (res: ServerResponse, status: number, code: string, message: string) => json(res, status, { error: { code, message } });

async function body(req: IncomingMessage): Promise<Record<string, unknown>> {
  let raw = "";
  for await (const c of req) raw += c;
  try { return raw ? JSON.parse(raw) : {}; } catch { return {}; }
}

async function engine(method: string, path: string, payload?: unknown) {
  const r = await fetch(`${ENGINE}${path}`, {
    method,
    headers: { "x-api-key": ENGINE_KEY, ...(payload ? { "content-type": "application/json" } : {}) },
    body: payload ? JSON.stringify(payload) : undefined,
  });
  return { status: r.status, data: await r.json().catch(() => ({})) };
}

createServer(async (req, res) => {
  const url = new URL(req.url ?? "/", "http://x");
  const p = url.pathname;
  const m = req.method ?? "GET";
  try {
    if (p === "/actuator/health") return json(res, 200, { status: "UP" });
    if (p === "/api/auth/login" && m === "POST") {
      const b = await body(req);
      const u = users.find((x) => x.username === b.username && x.password === b.password && x.enabled);
      if (!u) { record(String(b.username), "auth.login", null, "failure"); return err(res, 401, "invalid_credentials", "wrong username or password"); }
      const token = randomBytes(24).toString("hex");
      tokens.set(token, u);
      record(u.username, "auth.login", null, "success");
      return json(res, 200, { token, expiresAt: new Date(Date.now() + 8 * 3600_000).toISOString(), user: { username: u.username, role: u.role, tenant: TENANT } });
    }
    const me = tokens.get((req.headers.authorization ?? "").replace(/^Bearer /, ""));
    if (!me) return err(res, 401, "unauthorized", "sign in");
    const can = (...roles: Role[]) => roles.includes(me.role);
    const forbid = () => err(res, 403, "forbidden", "your role does not allow this action");

    if (p === "/api/me") return json(res, 200, { username: me.username, role: me.role, tenant: TENANT });
    if (p === "/api/audit") return can("ADMIN") ? json(res, 200, audit.slice(0, 100)) : forbid();
    if (p === "/api/users" && m === "GET") return can("ADMIN") ? json(res, 200, users.map(({ password: _, ...u }) => u)) : forbid();
    if (p === "/api/users" && m === "POST") {
      if (!can("ADMIN")) return forbid();
      const b = await body(req);
      if (typeof b.username !== "string" || typeof b.password !== "string" || b.password.length < 10) return err(res, 400, "bad_request", "invalid user");
      if (users.some((u) => u.username === b.username)) return err(res, 409, "exists", "that username is taken");
      const u: Account = { id: users.length + 1, username: b.username, password: b.password, role: b.role as Role, enabled: true, createdAt: new Date().toISOString() };
      users.push(u);
      record(me.username, "user.create", u.username, "success", `role=${u.role}`);
      const { password: _, ...view } = u;
      return json(res, 200, view);
    }
    const userMatch = p.match(/^\/api\/users\/(\d+)$/);
    if (userMatch && m === "PATCH") {
      if (!can("ADMIN")) return forbid();
      const u = users.find((x) => x.id === Number(userMatch[1]));
      if (!u) return err(res, 404, "not_found", "user not found");
      if (u.username === me.username) return err(res, 409, "self", "you cannot change your own role or access");
      const b = await body(req);
      if (b.role) u.role = b.role as Role;
      if (typeof b.enabled === "boolean") u.enabled = b.enabled;
      record(me.username, "user.update", u.username, "success");
      const { password: _, ...view } = u;
      return json(res, 200, view);
    }
    if (p === "/api/engine/health") {
      const r = await fetch(`${ENGINE}/readyz`).then((x) => x.json()).catch(() => ({ ready: false }));
      return json(res, 200, { engine: (r as { ready?: boolean }).ready ? "up" : "down" });
    }

    // engine routes, mirroring the Spring Boot EngineController
    const writeRoles: Role[] = ["ADMIN", "OPERATOR"];
    const idMatch = p.match(/^\/api\/(runs|approvals)\/([^/]+)(\/events|\/replay|\/verify)?$/);
    const toolApprove = p.match(/^\/api\/tools\/([A-Za-z0-9_.-]{1,128})\/approve$/);
    if (idMatch && !ID.test(idMatch[2])) return err(res, 400, "bad_id", "malformed id");
    let out: { status: number; data: unknown } | undefined;
    if (p === "/api/runs" && m === "POST") {
      if (!can(...writeRoles)) return forbid();
      const b = await body(req);
      out = await engine("POST", "/v1/runs", { request: b.request, plan: b.plan ?? undefined, wait: true });
      const d = out.data as { id?: string; status?: string };
      record(me.username, "run.create", d.id ?? null, d.status ?? "unknown", String(b.request));
    } else if (idMatch?.[1] === "approvals" && m === "POST") {
      if (!can(...writeRoles)) return forbid();
      const b = await body(req);
      out = await engine("POST", `/v1/approvals/${idMatch[2]}`, { approved: b.approved === true, actor: me.username });
      record(me.username, b.approved ? "approval.approve" : "approval.reject", idMatch[2], (out.data as { status?: string }).status ?? "unknown");
    } else if (["/api/demo/inject", "/api/demo/reset", "/api/policy/reload"].includes(p) && m === "POST") {
      if (!can(...(p === "/api/policy/reload" ? (["ADMIN"] as Role[]) : writeRoles))) return forbid();
      out = await engine("POST", p.replace("/api/", "/v1/"), await body(req));
      record(me.username, p.split("/").slice(2).join("."), null, "success");
    } else if (p === "/api/policy/evaluate" && m === "POST") {
      out = await engine("POST", "/v1/policy/evaluate", await body(req));
    } else if (p === "/api/shield/scan" && m === "POST") {
      out = await engine("POST", "/v1/shield/scan", await body(req));
    } else if (p === "/api/policy/simulate" && m === "POST") {
      if (!can(...writeRoles)) return forbid();
      out = await engine("POST", "/v1/policy/simulate", await body(req));
    } else if (toolApprove && m === "POST") {
      if (!can("ADMIN")) return forbid();
      out = await engine("POST", `/v1/tools/${toolApprove[1]}/approve`, { actor: me.username });
      record(me.username, "tool.approve", toolApprove[1], (out.data as { state?: string }).state ?? "unknown");
    } else if (m === "GET" && /^\/api\/(runs|approvals|tools|policy|benchmark|shield|flows|demo\/state|demo\/catalog)/.test(p)) {
      out = await engine("GET", p.replace(/^\/api\//, "/v1/") + url.search);
    }
    if (!out) return err(res, 404, "not_found", "not found");
    return json(res, out.status === 401 ? 502 : out.status, out.data);
  } catch (e) {
    return err(res, 502, "engine_unavailable", String(e));
  }
}).listen(PORT, () => console.log(`control-plane stub on :${PORT} -> engine ${ENGINE}`));
