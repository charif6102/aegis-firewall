import { createCipheriv, createDecipheriv, createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { RedisClient } from "./redis.ts";

export interface User {
  username: string;
  role: "ADMIN" | "OPERATOR" | "VIEWER";
  tenant: string;
}

export interface Session {
  id: string;
  token: string; // the control-plane JWT: stays on the server, never sent to the browser
  csrf: string;
  user: User;
  expiresAt: number;
}

/** Thrown when the shared session store cannot be reached: the request fails with 503, never "signed out". */
export class SessionStoreUnavailable extends Error {}

export interface SessionStore {
  create(token: string, user: User, tokenExpiresAt: number): Promise<Session>;
  get(id: string | undefined): Promise<Session | undefined>;
  delete(id: string | undefined): Promise<void>;
  ping(): Promise<boolean>;
  close(): void;
}

function newSession(ttlMs: number, token: string, user: User, tokenExpiresAt: number): Session {
  return {
    id: randomBytes(32).toString("base64url"),
    csrf: randomBytes(24).toString("base64url"),
    token,
    user,
    expiresAt: Math.min(Date.now() + ttlMs, tokenExpiresAt || Infinity),
  };
}

/** One process: development and single-replica installs. */
export class MemorySessionStore implements SessionStore {
  private readonly sessions = new Map<string, Session>();
  private readonly ttlMs: number;
  private readonly timer: NodeJS.Timeout;

  constructor(ttlMs: number) {
    this.ttlMs = ttlMs;
    this.timer = setInterval(() => this.sweep(), 60_000);
    this.timer.unref();
  }

  async create(token: string, user: User, tokenExpiresAt: number): Promise<Session> {
    const s = newSession(this.ttlMs, token, user, tokenExpiresAt);
    this.sessions.set(s.id, s);
    return s;
  }

  async get(id: string | undefined): Promise<Session | undefined> {
    if (!id) return undefined;
    const s = this.sessions.get(id);
    if (!s) return undefined;
    if (s.expiresAt <= Date.now()) {
      this.sessions.delete(id);
      return undefined;
    }
    return s;
  }

  async delete(id: string | undefined): Promise<void> {
    if (id) this.sessions.delete(id);
  }

  async ping(): Promise<boolean> {
    return true;
  }

  get size(): number {
    return this.sessions.size;
  }

  private sweep(): void {
    const now = Date.now();
    for (const [id, s] of this.sessions) if (s.expiresAt <= now) this.sessions.delete(id);
  }

  close(): void {
    clearInterval(this.timer);
  }
}

/**
 * Shared sessions in Redis, for any number of BFF replicas and zero-downtime deploys.
 *
 * - The Redis key is SHA-256(session id): a Redis dump or MONITOR output cannot be replayed as cookies.
 * - The value (which holds the control-plane token) is sealed with AES-256-GCM under SESSION_SECRET.
 * - Redis enforces the expiry (PX), so no sweeper is needed.
 */
export class RedisSessionStore implements SessionStore {
  private readonly redis: RedisClient;
  private readonly ttlMs: number;
  private readonly key: Buffer;

  constructor(redis: RedisClient, ttlMs: number, secret: string) {
    if (secret.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters");
    this.redis = redis;
    this.ttlMs = ttlMs;
    this.key = createHash("sha256").update(`aegis-session:${secret}`).digest();
  }

  private k(id: string): string {
    return `aegis:sess:${createHash("sha256").update(id).digest("base64url")}`;
  }

  private seal(s: Session): string {
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.key, iv);
    const body = Buffer.concat([c.update(JSON.stringify(s), "utf8"), c.final()]);
    return Buffer.concat([iv, c.getAuthTag(), body]).toString("base64");
  }

  private open(raw: string): Session | undefined {
    try {
      const b = Buffer.from(raw, "base64");
      const d = createDecipheriv("aes-256-gcm", this.key, b.subarray(0, 12));
      d.setAuthTag(b.subarray(12, 28));
      return JSON.parse(Buffer.concat([d.update(b.subarray(28)), d.final()]).toString("utf8")) as Session;
    } catch {
      return undefined; // wrong secret or tampered value: treat as no session
    }
  }

  private async call(...args: (string | number)[]) {
    try {
      return await this.redis.command(...args);
    } catch (e) {
      throw new SessionStoreUnavailable(String(e));
    }
  }

  async create(token: string, user: User, tokenExpiresAt: number): Promise<Session> {
    const s = newSession(this.ttlMs, token, user, tokenExpiresAt);
    const ttl = Math.max(1000, Math.floor(s.expiresAt - Date.now()));
    await this.call("SET", this.k(s.id), this.seal(s), "PX", ttl);
    return s;
  }

  async get(id: string | undefined): Promise<Session | undefined> {
    if (!id || id.length > 128) return undefined;
    const raw = await this.call("GET", this.k(id));
    if (typeof raw !== "string") return undefined;
    const s = this.open(raw);
    if (!s || s.id !== id || s.expiresAt <= Date.now()) return undefined;
    return s;
  }

  async delete(id: string | undefined): Promise<void> {
    if (id) await this.call("DEL", this.k(id));
  }

  ping(): Promise<boolean> {
    return this.redis.ping();
  }

  close(): void {
    this.redis.close();
  }
}

export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export interface RateLimiter {
  allow(key: string): Promise<boolean>;
}

/** Fixed-window limiter in memory, e.g. logins per client address. */
export class MemoryRateLimiter implements RateLimiter {
  private readonly hits = new Map<string, { count: number; reset: number }>();
  private readonly limit: number;
  private readonly windowMs: number;

  constructor(limit: number, windowMs: number) {
    this.limit = limit;
    this.windowMs = windowMs;
  }

  async allow(key: string): Promise<boolean> {
    const now = Date.now();
    const h = this.hits.get(key);
    if (!h || h.reset <= now) {
      this.hits.set(key, { count: 1, reset: now + this.windowMs });
      return true;
    }
    h.count += 1;
    return h.count <= this.limit;
  }
}

const FIXED_WINDOW = "local c = redis.call('INCR', KEYS[1]) if c == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end return c";

/** The same limiter shared by every replica. If Redis fails, it falls back to per-process limits. */
export class RedisRateLimiter implements RateLimiter {
  private readonly redis: RedisClient;
  private readonly limit: number;
  private readonly windowMs: number;
  private readonly fallback: MemoryRateLimiter;

  constructor(redis: RedisClient, limit: number, windowMs: number) {
    this.redis = redis;
    this.limit = limit;
    this.windowMs = windowMs;
    this.fallback = new MemoryRateLimiter(limit, windowMs);
  }

  async allow(key: string): Promise<boolean> {
    try {
      const n = await this.redis.command("EVAL", FIXED_WINDOW, 1, `aegis:login:${key}`, this.windowMs);
      return Number(n) <= this.limit;
    } catch {
      return this.fallback.allow(key);
    }
  }
}
