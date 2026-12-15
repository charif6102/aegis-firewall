/**
 * Aegis web BFF (backend-for-frontend).
 *
 * - Login goes through here: the control-plane JWT is kept in a server-side session; the browser
 *   only gets an HttpOnly, SameSite=Strict cookie plus a CSRF token for state-changing calls.
 * - /api/* is proxied to the Spring Boot control plane with the session's bearer token.
 * - Everything else serves the built React app (SPA fallback to index.html).
 * Zero runtime dependencies: Node's own http, fetch and crypto.
 */
import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { type IncomingMessage, type Server, type ServerResponse, createServer } from "node:http";
import { extname, join, normalize, resolve, sep } from "node:path";
import { Readable } from "node:stream";
import type { Config } from "./config.ts";
import { MemoryStateStore, OidcClient, OidcError, RedisStateStore, STATE_TTL_MS } from "./oidc.ts";
import { RedisClient } from "./redis.ts";
import {
  MemoryRateLimiter,
  MemorySessionStore,
  type RateLimiter,
  RedisRateLimiter,
  RedisSessionStore,
  type Session,
  type SessionStore,
  SessionStoreUnavailable,
  type User,
  safeEqual,
} from "./sessions.ts";

const COOKIE = "aegis_sid";
const MIME: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".txt": "text/plain; charset=utf-8",
  ".map": "application/json; charset=utf-8",
};

const CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "base-uri 'none'",
  "form-action 'self'",
].join("; ");

class HttpError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function log(level: string, msg: string, fields: Record<string, unknown> = {}): void {
  process.stdout.write(JSON.stringify({ ts: new Date().toISOString(), level, logger: "aegis.bff", msg, ...fields }) + "\n");
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

/**
 * The client address for rate limiting. With trustProxyHops = N (N load balancers / ingresses in
 * front of the BFF), the Nth entry from the right of X-Forwarded-For is the client: entries further
 * left are client-supplied and never trusted. With 0, the socket address is used.
 */
export function clientIp(req: IncomingMessage, trustProxyHops = 0): string {
  const socketIp = req.socket.remoteAddress ?? "unknown";
  if (trustProxyHops <= 0) return socketIp;
  const xff = String(req.headers["x-forwarded-for"] ?? "")
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
  return xff[xff.length - trustProxyHops] ?? socketIp;
}

async function readBody(req: IncomingMessage, limit: number): Promise<Buffer> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > limit) throw new HttpError(413, "too_large", "request body too large");
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

function securityHeaders(res: ServerResponse, secure: boolean): void {
  res.setHeader("content-security-policy", CSP);
  res.setHeader("x-content-type-options", "nosniff");
  res.setHeader("referrer-policy", "no-referrer");
  res.setHeader("x-frame-options", "DENY");
  res.setHeader("permissions-policy", "camera=(), microphone=(), geolocation=()");
  res.setHeader("cross-origin-opener-policy", "same-origin");
  if (secure) res.setHeader("strict-transport-security", "max-age=31536000; includeSubDomains");
}

function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string | string[]> = {}): void {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers });
  res.end(data);
}

function sendError(res: ServerResponse, e: HttpError): void {
  sendJson(res, e.status, { error: { code: e.code, message: e.message } });
}

export interface App {
  server: Server;
  sessions: SessionStore;
  close(): Promise<void>;
}

export function createApp(cfg: Config): App {
  let sessions: SessionStore;
  let loginLimiter: RateLimiter;
  const redis = cfg.redisUrl ? new RedisClient(cfg.redisUrl) : undefined;
  if (redis) {
    sessions = new RedisSessionStore(redis, cfg.sessionTtlMs, cfg.sessionSecret);
    loginLimiter = new RedisRateLimiter(redis, 10, 60_000);
  } else {
    sessions = new MemorySessionStore(cfg.sessionTtlMs);
    loginLimiter = new MemoryRateLimiter(10, 60_000);
  }
  const oidc = cfg.oidc
    ? new OidcClient(cfg.oidc, redis ? new RedisStateStore(redis) : new MemoryStateStore())
    : undefined;
  const OIDC_COOKIE = "aegis_oidc";
  const staticRoot = resolve(cfg.staticDir);

  const cookie = (value: string, maxAgeS: number): string =>
    `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeS}${cfg.secureCookies ? "; Secure" : ""}`;

  async function sessionOf(req: IncomingMessage): Promise<Session | undefined> {
    try {
      return await sessions.get(parseCookies(req.headers.cookie)[COOKIE]);
    } catch (e) {
      if (e instanceof SessionStoreUnavailable) {
        log("error", "session store unavailable", { error: e.message });
        throw new HttpError(503, "session_store_unavailable", "sign-in service temporarily unavailable");
      }
      throw e;
    }
  }

  function requireCsrf(req: IncomingMessage, s: Session): void {
    const sent = req.headers["x-csrf-token"];
    if (typeof sent !== "string" || !safeEqual(sent, s.csrf)) {
      throw new HttpError(403, "csrf", "missing or invalid CSRF token");
    }
  }

  async function login(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!(await loginLimiter.allow(clientIp(req, cfg.trustProxyHops)))) throw new HttpError(429, "rate_limited", "too many login attempts");
    const raw = await readBody(req, 10_000);
    let creds: { username?: unknown; password?: unknown };
    try {
      creds = JSON.parse(raw.toString("utf8"));
    } catch {
      throw new HttpError(400, "bad_request", "body must be JSON");
    }
    if (typeof creds.username !== "string" || typeof creds.password !== "string") {
      throw new HttpError(400, "bad_request", "username and password are required");
    }
    const r = await fetch(`${cfg.controlPlaneUrl}/api/auth/login`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username: creds.username, password: creds.password }),
      signal: AbortSignal.timeout(15_000),
    });
    const body = (await r.json().catch(() => ({}))) as {
      token?: string;
      expiresAt?: string;
      user?: User;
      error?: { code: string; message: string };
    };
    if (!r.ok || !body.token || !body.user) {
      const status = r.status === 401 || r.status === 429 ? r.status : 502;
      throw new HttpError(status, body.error?.code ?? "login_failed", body.error?.message ?? "login failed");
    }
    const s = await sessions.create(body.token, body.user, body.expiresAt ? Date.parse(body.expiresAt) : 0);
    log("info", "login", { user: body.user.username, tenant: body.user.tenant });
    sendJson(res, 200, { user: s.user, csrf: s.csrf, expiresAt: new Date(s.expiresAt).toISOString() }, {
      "set-cookie": cookie(s.id, Math.floor((s.expiresAt - Date.now()) / 1000)),
    });
  }

  // ---- single sign-on (OIDC). The provider redirects back cross-site, so this short-lived cookie
  // is SameSite=Lax (sent on that top-level redirect) and scoped to the callback path.
  const oidcCookie = (value: string, maxAgeS: number): string =>
    `${OIDC_COOKIE}=${value}; Path=/bff/oidc; HttpOnly; SameSite=Lax; Max-Age=${maxAgeS}${cfg.secureCookies ? "; Secure" : ""}`;

  async function ssoStart(res: ServerResponse): Promise<void> {
    if (!oidc) throw new HttpError(404, "sso_disabled", "single sign-on is not configured");
    const { url, state } = await oidc.start();
    res.writeHead(302, { location: url, "cache-control": "no-store", "set-cookie": oidcCookie(state, STATE_TTL_MS / 1000) });
    res.end();
  }

  async function ssoCallback(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
    const fail = (code: string) => {
      log("warn", "sso failed", { code });
      res.writeHead(302, { location: `/#/login?sso=${encodeURIComponent(code)}`, "set-cookie": oidcCookie("", 0) });
      res.end();
    };
    if (!oidc) return fail("sso_disabled");
    if (!(await loginLimiter.allow(clientIp(req, cfg.trustProxyHops)))) return fail("rate_limited");
    const state = url.searchParams.get("state") ?? "";
    const code = url.searchParams.get("code") ?? "";
    if (url.searchParams.get("error")) return fail("provider_" + url.searchParams.get("error"));
    const bound = parseCookies(req.headers.cookie)[OIDC_COOKIE] ?? "";
    if (!state || !code || !bound || !safeEqual(bound, state)) return fail("state_mismatch");
    let idToken: string;
    let nonce: string;
    try {
      ({ idToken, nonce } = await oidc.finish(code, state));
    } catch (e) {
      return fail(e instanceof OidcError ? e.code : "sso_error");
    }
    const r = await fetch(`${cfg.controlPlaneUrl}/api/auth/oidc`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ idToken, nonce }),
      signal: AbortSignal.timeout(15_000),
    }).catch(() => undefined);
    const body = (await r?.json().catch(() => ({}))) as { token?: string; expiresAt?: string; user?: User; error?: { code: string } };
    if (!r?.ok || !body.token || !body.user) return fail(body.error?.code ?? "control_plane_rejected");
    const s = await sessions.create(body.token, body.user, body.expiresAt ? Date.parse(body.expiresAt) : 0);
    log("info", "login", { user: body.user.username, tenant: body.user.tenant, via: "sso" });
    res.writeHead(302, {
      location: "/",
      "cache-control": "no-store",
      "set-cookie": [cookie(s.id, Math.floor((s.expiresAt - Date.now()) / 1000)), oidcCookie("", 0)],
    });
    res.end();
  }

  async function proxy(req: IncomingMessage, res: ServerResponse, s: Session, url: URL): Promise<void> {
    const method = req.method ?? "GET";
    if (method !== "GET" && method !== "HEAD") requireCsrf(req, s);
    const body = method === "GET" || method === "HEAD" ? undefined : await readBody(req, cfg.maxBodyBytes);
    let upstream: Response;
    try {
      upstream = await fetch(`${cfg.controlPlaneUrl}${url.pathname}${url.search}`, {
        method,
        headers: {
          authorization: `Bearer ${s.token}`,
          accept: "application/json",
          ...(body ? { "content-type": "application/json" } : {}),
        },
        body: body ? new Uint8Array(body) : undefined,
        signal: AbortSignal.timeout(cfg.proxyTimeoutMs),
      });
    } catch (e) {
      log("warn", "control plane unreachable", { error: String(e) });
      throw new HttpError(502, "control_plane_unavailable", "the control plane is not reachable");
    }
    if (upstream.status === 401) {
      await sessions.delete(s.id); // token expired or revoked: force a new login
      throw new HttpError(401, "session_expired", "your session has expired; sign in again");
    }
    res.writeHead(upstream.status, {
      "content-type": upstream.headers.get("content-type") ?? "application/json",
      "cache-control": "no-store",
    });
    if (upstream.body) Readable.fromWeb(upstream.body as import("node:stream/web").ReadableStream).pipe(res);
    else res.end();
  }

  async function serveStatic(req: IncomingMessage, res: ServerResponse, url: URL): Promise<void> {
    if (req.method !== "GET" && req.method !== "HEAD") throw new HttpError(405, "method_not_allowed", "method not allowed");
    let rel: string;
    try {
      rel = decodeURIComponent(url.pathname);
    } catch {
      throw new HttpError(400, "bad_path", "bad path");
    }
    let file = resolve(join(staticRoot, normalize(rel)));
    if (file !== staticRoot && !file.startsWith(staticRoot + sep)) throw new HttpError(404, "not_found", "not found");
    let info = await stat(file).catch(() => undefined);
    if (!info || info.isDirectory()) {
      if (extname(rel)) throw new HttpError(404, "not_found", "not found"); // a missing asset, not a page
      file = join(staticRoot, "index.html"); // SPA route
      info = await stat(file).catch(() => undefined);
      if (!info) throw new HttpError(503, "not_built", "the web app has not been built");
    }
    const immutable = url.pathname.startsWith("/assets/");
    res.writeHead(200, {
      "content-type": MIME[extname(file)] ?? "application/octet-stream",
      "content-length": String(info.size),
      "cache-control": immutable ? "public, max-age=31536000, immutable" : "no-cache",
    });
    if (req.method === "HEAD") res.end();
    else createReadStream(file).pipe(res);
  }

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://localhost");
    const p = url.pathname;
    if (p === "/healthz") return sendJson(res, 200, { status: "ok" });
    if (p === "/readyz") {
      const [cp, store] = await Promise.all([
        fetch(`${cfg.controlPlaneUrl}/actuator/health`, { signal: AbortSignal.timeout(3000) })
          .then((r) => r.ok)
          .catch(() => false),
        sessions.ping(),
      ]);
      const ok = cp && store;
      return sendJson(res, ok ? 200 : 503, { ready: ok, controlPlane: cp, sessionStore: store });
    }
    if (p === "/bff/login" && req.method === "POST") return login(req, res);
    if (p === "/bff/oidc/login" && req.method === "GET") return ssoStart(res);
    if (p === "/bff/oidc/callback" && req.method === "GET") return ssoCallback(req, res, url);
    if (p === "/bff/session" && req.method === "GET") {
      const s = await sessionOf(req);
      // "not signed in" is a normal answer here, not an error (keeps the browser console clean)
      if (!s) return sendJson(res, 200, { user: null, sso: Boolean(oidc) });
      return sendJson(res, 200, { user: s.user, csrf: s.csrf, expiresAt: new Date(s.expiresAt).toISOString() });
    }
    if (p === "/bff/logout" && req.method === "POST") {
      const s = await sessionOf(req);
      if (s) {
        requireCsrf(req, s);
        await sessions.delete(s.id);
      }
      return sendJson(res, 200, { ok: true }, { "set-cookie": cookie("", 0) });
    }
    if (p.startsWith("/bff/")) throw new HttpError(404, "not_found", "not found");
    if (p === "/api" || p.startsWith("/api/")) {
      const s = await sessionOf(req);
      if (!s) throw new HttpError(401, "no_session", "not signed in");
      return proxy(req, res, s, url);
    }
    return serveStatic(req, res, url);
  }

  const server = createServer((req, res) => {
    const t0 = performance.now();
    securityHeaders(res, cfg.secureCookies);
    res.on("finish", () => {
      if (!req.url?.startsWith("/assets/")) {
        log("info", "request", {
          method: req.method,
          path: req.url?.split("?")[0],
          status: res.statusCode,
          ms: Math.round(performance.now() - t0),
        });
      }
    });
    handle(req, res).catch((e: unknown) => {
      if (res.headersSent) {
        res.destroy();
        return;
      }
      if (e instanceof HttpError) return sendError(res, e);
      log("error", "unhandled", { error: String(e) });
      sendError(res, new HttpError(500, "internal", "internal error"));
    });
  });
  server.requestTimeout = cfg.proxyTimeoutMs + 10_000;
  server.headersTimeout = 30_000;

  return {
    server,
    sessions,
    close: () =>
      new Promise<void>((done) => {
        sessions.close();
        server.closeAllConnections();
        server.close(() => done());
      }),
  };
}
