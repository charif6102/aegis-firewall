// Single sign-on through the BFF: a fake OpenID provider (discovery, authorize, token with PKCE
// check) and a fake control plane that accepts the ID token only with the right nonce.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { type IncomingMessage, type ServerResponse, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, describe, it } from "node:test";
import { createApp } from "../src/server.ts";

const codes = new Map<string, { challenge: string; nonce: string; redirect: string }>();
let idpUrl = "";
const idp = createServer((req: IncomingMessage, res: ServerResponse) => {
  const url = new URL(req.url ?? "/", "http://x");
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const json = (status: number, b: unknown) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(b));
    };
    if (url.pathname === "/.well-known/openid-configuration") {
      return json(200, { issuer: idpUrl, authorization_endpoint: `${idpUrl}/authorize`, token_endpoint: `${idpUrl}/token` });
    }
    if (url.pathname === "/authorize") {
      // the user signs in at the provider; it redirects back with a one-time code
      assert.equal(url.searchParams.get("code_challenge_method"), "S256");
      const code = randomBytes(8).toString("hex");
      codes.set(code, {
        challenge: url.searchParams.get("code_challenge")!,
        nonce: url.searchParams.get("nonce")!,
        redirect: url.searchParams.get("redirect_uri")!,
      });
      res.writeHead(302, { location: `${url.searchParams.get("redirect_uri")}?code=${code}&state=${url.searchParams.get("state")}` });
      return res.end();
    }
    if (url.pathname === "/token" && req.method === "POST") {
      const f = new URLSearchParams(body);
      const c = codes.get(f.get("code") ?? "");
      codes.delete(f.get("code") ?? "");
      const pkceOk = c && createHash("sha256").update(f.get("code_verifier") ?? "").digest("base64url") === c.challenge;
      if (!c || !pkceOk || f.get("redirect_uri") !== c.redirect) return json(400, { error: "invalid_grant" });
      return json(200, { id_token: `idtoken.nonce=${c.nonce}`, token_type: "Bearer" });
    }
    json(404, {});
  });
});

const cp = createServer((req: IncomingMessage, res: ServerResponse) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    if (req.url === "/api/auth/oidc") {
      const { idToken, nonce } = JSON.parse(body);
      if (idToken !== `idtoken.nonce=${nonce}`) {
        res.writeHead(401, { "content-type": "application/json" });
        return res.end(JSON.stringify({ error: { code: "invalid_token" } }));
      }
      res.writeHead(200, { "content-type": "application/json" });
      return res.end(
        JSON.stringify({
          token: "cp-jwt-sso",
          expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
          user: { username: "alice@corp", role: "OPERATOR", tenant: "acme" },
        }),
      );
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ auth: req.headers.authorization }));
  });
});

let bff = "";
let app: ReturnType<typeof createApp>;
const oidcCfg = { issuer: "", clientId: "aegis-console", clientSecret: "s3cret", redirectUri: "", scopes: "openid email" };

before(async () => {
  await new Promise<void>((r) => idp.listen(0, "127.0.0.1", () => r()));
  await new Promise<void>((r) => cp.listen(0, "127.0.0.1", () => r()));
  idpUrl = `http://127.0.0.1:${(idp.address() as AddressInfo).port}`;
  oidcCfg.issuer = idpUrl;
  app = createApp({
    port: 0,
    controlPlaneUrl: `http://127.0.0.1:${(cp.address() as AddressInfo).port}`,
    staticDir: "/nonexistent",
    sessionTtlMs: 3_600_000,
    secureCookies: false,
    maxBodyBytes: 10_000,
    proxyTimeoutMs: 5000,
    redisUrl: "",
    sessionSecret: "",
    trustProxyHops: 0,
    oidc: oidcCfg,
  });
  await new Promise<void>((r) => app.server.listen(0, "127.0.0.1", () => r()));
  bff = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  oidcCfg.redirectUri = `${bff}/bff/oidc/callback`; // registered at the provider in real life
});

after(async () => {
  await app.close();
  idp.close();
  cp.close();
});

const cookieOf = (r: Response, name: string) =>
  (r.headers.getSetCookie?.() ?? []).map((c) => c.split(";")[0]).find((c) => c.startsWith(`${name}=`)) ?? "";

/** Browser: start at the BFF, follow the provider, come back to the callback. */
async function browserSignIn(opts: { tamperState?: boolean; dropCookie?: boolean } = {}) {
  const start = await fetch(`${bff}/bff/oidc/login`, { redirect: "manual" });
  assert.equal(start.status, 302);
  const bound = cookieOf(start, "aegis_oidc");
  assert.match(start.headers.get("set-cookie") ?? "", /HttpOnly; SameSite=Lax/);
  const authorize = new URL(start.headers.get("location")!);
  assert.equal(authorize.origin, idpUrl);
  assert.equal(authorize.searchParams.get("client_id"), "aegis-console");
  assert.equal(authorize.searchParams.get("redirect_uri"), `${bff}/bff/oidc/callback`);
  const back = await fetch(authorize, { redirect: "manual" });
  let callback = back.headers.get("location")!;
  if (opts.tamperState) callback = callback.replace(/state=[^&]+/, "state=attacker-state");
  return { callback, bound: opts.dropCookie ? "" : bound, state: authorize.searchParams.get("state")! };
}

describe("single sign-on", () => {
  it("reports SSO availability to the login page", async () => {
    const r = await (await fetch(`${bff}/bff/session`)).json();
    assert.deepEqual(r, { user: null, sso: true });
  });

  it("completes code + PKCE + nonce and opens a normal session", async () => {
    const { callback, bound } = await browserSignIn();
    const done = await fetch(callback, { redirect: "manual", headers: { cookie: bound } });
    assert.equal(done.status, 302);
    assert.equal(done.headers.get("location"), "/");
    const sid = cookieOf(done, "aegis_sid");
    assert.ok(sid.length > 20);
    const me = await fetch(`${bff}/api/me`, { headers: { cookie: sid } });
    assert.equal((await me.json()).auth, "Bearer cp-jwt-sso");
    const s = await (await fetch(`${bff}/bff/session`, { headers: { cookie: sid } })).json();
    assert.equal(s.user.username, "alice@corp");
  });

  it("refuses a callback without the browser-bound state cookie (login CSRF)", async () => {
    const { callback } = await browserSignIn({ dropCookie: true });
    const r = await fetch(callback, { redirect: "manual" });
    assert.equal(r.headers.get("location"), "/#/login?sso=state_mismatch");
    assert.equal(cookieOf(r, "aegis_sid"), "");
  });

  it("refuses a tampered state", async () => {
    const { callback, bound } = await browserSignIn({ tamperState: true });
    const r = await fetch(callback, { redirect: "manual", headers: { cookie: bound } });
    assert.equal(r.headers.get("location"), "/#/login?sso=state_mismatch");
  });

  it("a callback URL works once: replaying it fails", async () => {
    const { callback, bound } = await browserSignIn();
    const first = await fetch(callback, { redirect: "manual", headers: { cookie: bound } });
    assert.equal(first.headers.get("location"), "/");
    const replay = await fetch(callback, { redirect: "manual", headers: { cookie: bound } });
    assert.equal(replay.headers.get("location"), "/#/login?sso=bad_state");
  });

  it("an error from the provider goes back to the login page", async () => {
    const start = await fetch(`${bff}/bff/oidc/login`, { redirect: "manual" });
    const bound = cookieOf(start, "aegis_oidc");
    const r = await fetch(`${bff}/bff/oidc/callback?error=access_denied&state=x`, { redirect: "manual", headers: { cookie: bound } });
    assert.equal(r.headers.get("location"), "/#/login?sso=provider_access_denied");
  });
});
