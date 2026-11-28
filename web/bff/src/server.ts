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
import { RateLimiter, type Session, SessionStore, type User, safeEqual } from "./sessions.ts";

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

function clientIp(req: IncomingMessage): string {
  return req.socket.remoteAddress ?? "unknown";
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
  const sessions = new SessionStore(cfg.sessionTtlMs);
  const loginLimiter = new RateLimiter(10, 60_000);
  const staticRoot = resolve(cfg.staticDir);

  const cookie = (value: string, maxAgeS: number): string =>
    `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeS}${cfg.secureCookies ? "; Secure" : ""}`;

  function sessionOf(req: IncomingMessage): Session | undefined {
    return sessions.get(parseCookies(req.headers.cookie)[COOKIE]);
  }

  function requireCsrf(req: IncomingMessage, s: Session): void {
    const sent = req.headers["x-csrf-token"];
    if (typeof sent !== "string" || !safeEqual(sent, s.csrf)) {
      throw new HttpError(403, "csrf", "missing or invalid CSRF token");
    }
  }

  async function login(req: IncomingMessage, res: ServerResponse): Promise<void> {
    if (!loginLimiter.allow(clientIp(req))) throw new HttpError(429, "rate_limited", "too many login attempts");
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
    const s = sessions.create(body.token, body.user, body.expiresAt ? Date.parse(body.expiresAt) : 0);
    log("info", "login", { user: body.user.username, tenant: body.user.tenant });
    sendJson(res, 200, { user: s.user, csrf: s.csrf, expiresAt: new Date(s.expiresAt).toISOString() }, {
      "set-cookie": cookie(s.id, Math.floor((s.expiresAt - Date.now()) / 1000)),
    });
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
      sessions.delete(s.id); // token expired or revoked: force a new login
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
      const ok = await fetch(`${cfg.controlPlaneUrl}/actuator/health`, { signal: AbortSignal.timeout(3000) })
        .then((r) => r.ok)
        .catch(() => false);
      return sendJson(res, ok ? 200 : 503, { ready: ok });
    }
    if (p === "/bff/login" && req.method === "POST") return login(req, res);
    if (p === "/bff/session" && req.method === "GET") {
      const s = sessionOf(req);
      // "not signed in" is a normal answer here, not an error (keeps the browser console clean)
      if (!s) return sendJson(res, 200, { user: null });
      return sendJson(res, 200, { user: s.user, csrf: s.csrf, expiresAt: new Date(s.expiresAt).toISOString() });
    }
    if (p === "/bff/logout" && req.method === "POST") {
      const s = sessionOf(req);
      if (s) {
        requireCsrf(req, s);
        sessions.delete(s.id);
      }
      return sendJson(res, 200, { ok: true }, { "set-cookie": cookie("", 0) });
    }
    if (p.startsWith("/bff/")) throw new HttpError(404, "not_found", "not found");
    if (p === "/api" || p.startsWith("/api/")) {
      const s = sessionOf(req);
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
