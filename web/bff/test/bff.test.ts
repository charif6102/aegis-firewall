import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { createApp } from "../src/server.ts";

// --- a fake Spring Boot control plane -----------------------------------------------------------
const seen: { method: string; path: string; auth?: string; body: string }[] = [];
let revoke = false;
const fakeCp = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    seen.push({ method: req.method!, path: req.url!, auth: req.headers.authorization, body });
    const json = (status: number, b: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(b));
    };
    if (req.url === "/api/auth/login") {
      const c = JSON.parse(body);
      if (c.password !== "right-password") return json(401, { error: { code: "invalid_credentials", message: "wrong" } });
      return json(200, {
        token: "jwt-for-" + c.username,
        expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
        user: { username: c.username, role: "OPERATOR", tenant: "acme" },
      });
    }
    if (req.url === "/actuator/health") return json(200, { status: "UP" });
    if (revoke) return json(401, { error: { code: "unauthorized" } });
    if (req.url?.startsWith("/api/tools")) return json(200, { tools: [{ name: "send_money" }] });
    if (req.url === "/api/runs" && req.method === "POST") return json(200, { id: "run_1", status: "completed" });
    return json(404, { error: { code: "not_found", message: "nope" } });
  });
});

let base = "";
let app: ReturnType<typeof createApp>;

before(async () => {
  await new Promise<void>((r) => fakeCp.listen(0, "127.0.0.1", () => r()));
  const cpPort = (fakeCp.address() as AddressInfo).port;
  const dist = await mkdtemp(join(tmpdir(), "aegis-dist-"));
  await mkdir(join(dist, "assets"));
  await writeFile(join(dist, "index.html"), "<!doctype html><div id=root></div>");
  await writeFile(join(dist, "assets", "app-abc.js"), "console.log(1)");
  app = createApp({
    port: 0,
    controlPlaneUrl: `http://127.0.0.1:${cpPort}`,
    staticDir: dist,
    sessionTtlMs: 3_600_000,
    secureCookies: false,
    maxBodyBytes: 1000,
    proxyTimeoutMs: 5000,
    redisUrl: "",
    sessionSecret: "",
    trustProxyHops: 0,
  });
  await new Promise<void>((r) => app.server.listen(0, "127.0.0.1", () => r()));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
});

after(async () => {
  await app.close();
  fakeCp.close();
});

async function login(password = "right-password") {
  const r = await fetch(`${base}/bff/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "otto", password }),
  });
  return { r, body: await r.json(), cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}

describe("login and sessions", () => {
  it("refuses a wrong password without creating a session", async () => {
    const { r, body } = await login("wrong");
    assert.equal(r.status, 401);
    assert.equal(body.error.code, "invalid_credentials");
    assert.equal(r.headers.get("set-cookie"), null);
  });

  it("keeps the JWT on the server and gives the browser an HttpOnly cookie plus a CSRF token", async () => {
    const { r, body } = await login();
    assert.equal(r.status, 200);
    const setCookie = r.headers.get("set-cookie")!;
    assert.match(setCookie, /HttpOnly/);
    assert.match(setCookie, /SameSite=Strict/);
    assert.equal(body.user.username, "otto");
    assert.ok(body.csrf.length > 20);
    assert.ok(!JSON.stringify(body).includes("jwt-for-otto"), "token must not reach the browser");
  });

  it("reports the session and signs out", async () => {
    const { cookie, body } = await login();
    const s = await fetch(`${base}/bff/session`, { headers: { cookie } });
    assert.equal((await s.json()).user.role, "OPERATOR");
    const noCsrf = await fetch(`${base}/bff/logout`, { method: "POST", headers: { cookie } });
    assert.equal(noCsrf.status, 403);
    const out = await fetch(`${base}/bff/logout`, { method: "POST", headers: { cookie, "x-csrf-token": body.csrf } });
    assert.equal(out.status, 200);
    assert.equal((await (await fetch(`${base}/bff/session`, { headers: { cookie } })).json()).user, null);
  });
});

describe("API proxy", () => {
  it("needs a session", async () => {
    const r = await fetch(`${base}/api/tools`);
    assert.equal(r.status, 401);
  });

  it("forwards reads with the bearer token", async () => {
    const { cookie } = await login();
    const r = await fetch(`${base}/api/tools?x=1`, { headers: { cookie } });
    assert.equal(r.status, 200);
    assert.equal((await r.json()).tools[0].name, "send_money");
    const call = seen.findLast((c) => c.path === "/api/tools?x=1")!;
    assert.equal(call.auth, "Bearer jwt-for-otto");
  });

  it("requires the CSRF token for writes", async () => {
    const { cookie, body } = await login();
    const bad = await fetch(`${base}/api/runs`, { method: "POST", headers: { cookie }, body: "{}" });
    assert.equal(bad.status, 403);
    const wrong = await fetch(`${base}/api/runs`, { method: "POST", headers: { cookie, "x-csrf-token": "x" }, body: "{}" });
    assert.equal(wrong.status, 403);
    const ok = await fetch(`${base}/api/runs`, {
      method: "POST",
      headers: { cookie, "x-csrf-token": body.csrf, "content-type": "application/json" },
      body: JSON.stringify({ request: "hi" }),
    });
    assert.equal(ok.status, 200);
    assert.equal(seen.findLast((c) => c.path === "/api/runs")!.body, JSON.stringify({ request: "hi" }));
  });

  it("refuses oversized bodies", async () => {
    const { cookie, body } = await login();
    const r = await fetch(`${base}/api/runs`, {
      method: "POST",
      headers: { cookie, "x-csrf-token": body.csrf },
      body: "x".repeat(2000),
    });
    assert.equal(r.status, 413);
  });

  it("ends the session when the control plane revokes the token", async () => {
    const { cookie } = await login();
    revoke = true;
    const r = await fetch(`${base}/api/tools`, { headers: { cookie } });
    revoke = false;
    assert.equal(r.status, 401);
    assert.equal((await r.json()).error.code, "session_expired");
    assert.equal((await (await fetch(`${base}/bff/session`, { headers: { cookie } })).json()).user, null);
  });
});

describe("static app and headers", () => {
  it("serves the SPA with strict security headers", async () => {
    const r = await fetch(`${base}/runs/some-page`);
    assert.equal(r.status, 200);
    assert.match(await r.text(), /id=root/);
    assert.match(r.headers.get("content-security-policy")!, /script-src 'self'/);
    assert.equal(r.headers.get("x-frame-options"), "DENY");
    assert.equal(r.headers.get("x-content-type-options"), "nosniff");
  });

  it("caches hashed assets and 404s missing ones", async () => {
    const a = await fetch(`${base}/assets/app-abc.js`);
    assert.match(a.headers.get("cache-control")!, /immutable/);
    assert.equal((await fetch(`${base}/assets/missing.js`)).status, 404);
  });

  it("blocks path traversal", async () => {
    for (const p of ["/..%2f..%2fetc%2fpasswd", "/%2e%2e/%2e%2e/etc/passwd", "/assets/..%2f..%2f..%2fetc%2fpasswd"]) {
      const r = await fetch(`${base}${p}`);
      const text = await r.text();
      assert.ok(!text.includes("root:"), `traversal leaked for ${p}`);
    }
  });

  it("has health and readiness probes", async () => {
    assert.equal((await fetch(`${base}/healthz`)).status, 200);
    assert.equal((await (await fetch(`${base}/readyz`)).json()).ready, true);
  });
});

describe("client address behind proxies", () => {
  it("trusts only the declared number of proxy hops", async () => {
    const { clientIp } = await import("../src/server.ts");
    const req = (xff: string) =>
      ({ headers: { "x-forwarded-for": xff }, socket: { remoteAddress: "10.0.0.9" } }) as unknown as IncomingMessage;
    assert.equal(clientIp(req("1.1.1.1, 203.0.113.7"), 0), "10.0.0.9"); // no proxies declared: socket
    assert.equal(clientIp(req("1.1.1.1, 203.0.113.7"), 1), "203.0.113.7"); // one ingress: last entry
    assert.equal(clientIp(req("spoofed, 1.1.1.1, 203.0.113.7"), 1), "203.0.113.7"); // spoofed left part ignored
    assert.equal(clientIp(req(""), 1), "10.0.0.9");
  });
});
