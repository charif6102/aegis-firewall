import { randomBytes, timingSafeEqual } from "node:crypto";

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

/** In-memory sessions. One BFF replica per sticky route; swap for Redis to scale out. */
export class SessionStore {
  private readonly sessions = new Map<string, Session>();
  private readonly ttlMs: number;
  private readonly timer: NodeJS.Timeout;

  constructor(ttlMs: number) {
    this.ttlMs = ttlMs;
    this.timer = setInterval(() => this.sweep(), 60_000);
    this.timer.unref();
  }

  create(token: string, user: User, tokenExpiresAt: number): Session {
    const s: Session = {
      id: randomBytes(32).toString("base64url"),
      csrf: randomBytes(24).toString("base64url"),
      token,
      user,
      expiresAt: Math.min(Date.now() + this.ttlMs, tokenExpiresAt || Infinity),
    };
    this.sessions.set(s.id, s);
    return s;
  }

  get(id: string | undefined): Session | undefined {
    if (!id) return undefined;
    const s = this.sessions.get(id);
    if (!s) return undefined;
    if (s.expiresAt <= Date.now()) {
      this.sessions.delete(id);
      return undefined;
    }
    return s;
  }

  delete(id: string | undefined): void {
    if (id) this.sessions.delete(id);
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

export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** Fixed-window limiter, e.g. logins per client address. */
export class RateLimiter {
  private readonly hits = new Map<string, { count: number; reset: number }>();
  private readonly limit: number;
  private readonly windowMs: number;

  constructor(limit: number, windowMs: number) {
    this.limit = limit;
    this.windowMs = windowMs;
  }

  allow(key: string): boolean {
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
