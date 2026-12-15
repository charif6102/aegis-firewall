// Shared sessions across BFF replicas (needs a Redis: TEST_REDIS_URL, e.g. redis://127.0.0.1:6379/0).
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import { RedisClient } from "../src/redis.ts";
import { createApp } from "../src/server.ts";

const REDIS = process.env.TEST_REDIS_URL ?? "";
const SECRET = "test-session-secret-with-at-least-32-chars";

const cp = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    res.writeHead(200, { "content-type": "application/json" });
    if (req.url === "/api/auth/login") {
      const c = JSON.parse(body);
      res.end(
        JSON.stringify({
          token: "jwt-SECRET-for-" + c.username,
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          user: { username: c.username, role: "ADMIN", tenant: "acme" },
        }),
      );
      return;
    }
    res.end(JSON.stringify({ path: req.url, auth: req.headers.authorization }));
  });
});

type App = ReturnType<typeof createApp>;
let cpUrl = "";
const apps: App[] = [];
async function replica(redisUrl = REDIS): Promise<{ app: App; url: string }> {
  const app = createApp({
    port: 0,
    controlPlaneUrl: cpUrl,
    staticDir: "/nonexistent",
    sessionTtlMs: 3_600_000,
    secureCookies: false,
    maxBodyBytes: 10_000,
    proxyTimeoutMs: 5000,
    redisUrl,
    sessionSecret: SECRET,
    trustProxyHops: 0,
  });
  apps.push(app);
  await new Promise<void>((r) => app.server.listen(0, "127.0.0.1", () => r()));
  return { app, url: `http://127.0.0.1:${(app.server.address() as AddressInfo).port}` };
}
async function signIn(url: string, user = "ana") {
  const r = await fetch(`${url}/bff/login`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-forwarded-for": user },
    body: JSON.stringify({ username: user, password: "pw" }),
  });
  const body = await r.json();
  return { status: r.status, csrf: body.csrf as string, cookie: (r.headers.get("set-cookie") ?? "").split(";")[0] };
}

describe("shared sessions in Redis", { skip: REDIS ? false : "set TEST_REDIS_URL" }, () => {
  before(async () => {
    await new Promise<void>((r) => cp.listen(0, "127.0.0.1", () => r()));
    cpUrl = `http://127.0.0.1:${(cp.address() as AddressInfo).port}`;
  });
  after(async () => {
    for (const a of apps) await a.close();
    cp.close();
  });

  it("speaks RESP: strings, integers, nulls, arrays, errors", async () => {
    const r = new RedisClient(REDIS);
    assert.equal(await r.command("SET", "aegis:test:k", "héllo"), "OK");
    assert.equal(await r.command("GET", "aegis:test:k"), "héllo");
    assert.equal(await r.command("GET", "aegis:test:missing"), null);
    assert.equal(await r.command("DEL", "aegis:test:k"), 1);
    assert.deepEqual(await r.command("EVAL", "return {1,'a',{2}}", 0), [1, "a", [2]]);
    await assert.rejects(r.command("NOT_A_COMMAND"), /unknown command/i);
    // pipelined: many in flight on one connection, answered in order
    const got = await Promise.all(Array.from({ length: 200 }, (_, i) => r.command("ECHO", `m${i}`)));
    assert.deepEqual(got, Array.from({ length: 200 }, (_, i) => `m${i}`));
    r.close();
  });

  it("a session made on one replica works on another, and survives a replica restart", async () => {
    const a = await replica();
    const b = await replica();
    const s = await signIn(a.url);
    assert.equal(s.status, 200);
    const me = await fetch(`${b.url}/api/me`, { headers: { cookie: s.cookie } });
    assert.equal(me.status, 200);
    assert.equal((await me.json()).auth, "Bearer jwt-SECRET-for-ana");
    await a.app.close(); // deploy: replica A goes away
    const c = await replica();
    assert.equal((await fetch(`${c.url}/api/me`, { headers: { cookie: s.cookie } })).status, 200);
    // CSRF from the login on A is honoured on C
    const w = await fetch(`${c.url}/api/runs`, {
      method: "POST",
      headers: { cookie: s.cookie, "x-csrf-token": s.csrf, "content-type": "application/json" },
      body: "{}",
    });
    assert.equal(w.status, 200);
    // logout on C ends it everywhere
    await fetch(`${c.url}/bff/logout`, { method: "POST", headers: { cookie: s.cookie, "x-csrf-token": s.csrf } });
    assert.equal((await fetch(`${b.url}/api/me`, { headers: { cookie: s.cookie } })).status, 401);
  });

  it("stores neither the cookie value nor the token in clear", async () => {
    const a = await replica();
    const s = await signIn(a.url, "bob");
    const sid = s.cookie.split("=")[1];
    const r = new RedisClient(REDIS);
    assert.equal(await r.command("EXISTS", `aegis:sess:${sid}`), 0);
    const key = `aegis:sess:${createHash("sha256").update(sid).digest("base64url")}`;
    const raw = String(await r.command("GET", key));
    assert.ok(raw.length > 40 && !raw.includes("jwt-SECRET") && !raw.includes("bob"));
    const ttl = Number(await r.command("PTTL", key));
    assert.ok(ttl > 3_500_000 && ttl <= 3_600_000);
    r.close();
  });

  it("a Redis outage is a 503, not a silent sign-out", async () => {
    const dead = await replica("redis://127.0.0.1:1/0");
    const r = await fetch(`${dead.url}/api/me`, { headers: { cookie: "aegis_sid=whatever" } });
    assert.equal(r.status, 503);
    assert.equal((await fetch(`${dead.url}/readyz`)).status, 503);
  });

  it("login attempts are limited across replicas", async () => {
    const r = new RedisClient(REDIS);
    await r.command("DEL", "aegis:login:127.0.0.1"); // the test client's address
    r.close();
    const a = await replica();
    const b = await replica();
    const codes: number[] = [];
    for (let i = 0; i < 12; i++) codes.push((await signIn(i % 2 ? a.url : b.url, "limit-me")).status);
    assert.deepEqual(codes.slice(0, 10), Array(10).fill(200));
    assert.deepEqual(codes.slice(10), [429, 429]);
  });
});
