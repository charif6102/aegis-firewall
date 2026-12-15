/**
 * OpenID Connect sign-in (authorization code flow with PKCE), browser side.
 *
 * The BFF never decides who the user is: it obtains the ID token and hands it, with the nonce it
 * generated, to the control plane, which verifies signature, issuer, audience, expiry and nonce.
 *
 * - state: single use (taken and deleted on callback), and bound to the browser by a cookie, so a
 *   callback URL cannot be replayed or planted in someone else's browser (login CSRF).
 * - nonce: binds the ID token to this sign-in attempt.
 * - PKCE (S256): a stolen authorization code is useless without the verifier kept here.
 */
import { createHash, randomBytes } from "node:crypto";
import type { RedisClient } from "./redis.ts";

export interface OidcConfig {
  issuer: string;
  clientId: string;
  clientSecret: string; // empty for a public client
  redirectUri: string;
  scopes: string;
}

interface Discovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
}

export interface PendingLogin {
  nonce: string;
  verifier: string;
  createdAt: number;
}

export interface StateStore {
  put(state: string, value: PendingLogin, ttlMs: number): Promise<void>;
  take(state: string): Promise<PendingLogin | undefined>; // single use
}

export class MemoryStateStore implements StateStore {
  private readonly m = new Map<string, { v: PendingLogin; exp: number }>();
  async put(state: string, value: PendingLogin, ttlMs: number): Promise<void> {
    const now = Date.now();
    for (const [k, e] of this.m) if (e.exp <= now) this.m.delete(k);
    this.m.set(state, { v: value, exp: now + ttlMs });
  }
  async take(state: string): Promise<PendingLogin | undefined> {
    const e = this.m.get(state);
    this.m.delete(state);
    return e && e.exp > Date.now() ? e.v : undefined;
  }
}

export class RedisStateStore implements StateStore {
  private readonly redis: RedisClient;
  constructor(redis: RedisClient) {
    this.redis = redis;
  }
  async put(state: string, value: PendingLogin, ttlMs: number): Promise<void> {
    await this.redis.command("SET", `aegis:oidc:${state}`, JSON.stringify(value), "PX", ttlMs);
  }
  async take(state: string): Promise<PendingLogin | undefined> {
    const raw = await this.redis.command("GETDEL", `aegis:oidc:${state}`); // atomic: one callback wins
    return typeof raw === "string" ? (JSON.parse(raw) as PendingLogin) : undefined;
  }
}

export class OidcError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

const b64url = (b: Buffer) => b.toString("base64url");
export const STATE_TTL_MS = 10 * 60_000;

export class OidcClient {
  private readonly cfg: OidcConfig;
  private readonly store: StateStore;
  private cached: { d: Discovery; at: number } | undefined;

  constructor(cfg: OidcConfig, store: StateStore) {
    this.cfg = cfg;
    this.store = store;
  }

  async discovery(): Promise<Discovery> {
    if (this.cached && Date.now() - this.cached.at < 3_600_000) return this.cached.d;
    const url = `${this.cfg.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`;
    const r = await fetch(url, { signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new OidcError("discovery_failed", `discovery returned ${r.status}`);
    const d = (await r.json()) as Discovery;
    if (d.issuer !== this.cfg.issuer) throw new OidcError("issuer_mismatch", "discovery issuer differs from the configured one");
    this.cached = { d, at: Date.now() };
    return d;
  }

  /** Returns the provider URL to send the browser to, and the state to bind to its cookie. */
  async start(): Promise<{ url: string; state: string }> {
    const d = await this.discovery();
    const state = b64url(randomBytes(24));
    const nonce = b64url(randomBytes(24));
    const verifier = b64url(randomBytes(48));
    await this.store.put(state, { nonce, verifier, createdAt: Date.now() }, STATE_TTL_MS);
    const q = new URLSearchParams({
      response_type: "code",
      client_id: this.cfg.clientId,
      redirect_uri: this.cfg.redirectUri,
      scope: this.cfg.scopes,
      state,
      nonce,
      code_challenge: b64url(createHash("sha256").update(verifier).digest()),
      code_challenge_method: "S256",
    });
    return { url: `${d.authorization_endpoint}?${q}`, state };
  }

  /** Exchanges the authorization code; returns the ID token and the nonce it must carry. */
  async finish(code: string, state: string): Promise<{ idToken: string; nonce: string }> {
    const pending = await this.store.take(state);
    if (!pending) throw new OidcError("bad_state", "unknown, used or expired sign-in attempt");
    const d = await this.discovery();
    const form = new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: this.cfg.redirectUri,
      client_id: this.cfg.clientId,
      code_verifier: pending.verifier,
    });
    const headers: Record<string, string> = { "content-type": "application/x-www-form-urlencoded", accept: "application/json" };
    if (this.cfg.clientSecret) {
      const basic = `${encodeURIComponent(this.cfg.clientId)}:${encodeURIComponent(this.cfg.clientSecret)}`;
      headers.authorization = `Basic ${Buffer.from(basic).toString("base64")}`;
    }
    const r = await fetch(d.token_endpoint, { method: "POST", headers, body: form, signal: AbortSignal.timeout(10_000) });
    const body = (await r.json().catch(() => ({}))) as { id_token?: string; error?: string };
    if (!r.ok || !body.id_token) throw new OidcError("token_exchange_failed", body.error ?? `token endpoint returned ${r.status}`);
    return { idToken: body.id_token, nonce: pending.nonce };
  }
}
