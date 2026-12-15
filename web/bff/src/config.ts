import type { OidcConfig } from "./oidc.ts";

export interface Config {
  port: number;
  controlPlaneUrl: string;
  staticDir: string;
  sessionTtlMs: number;
  secureCookies: boolean;
  maxBodyBytes: number;
  proxyTimeoutMs: number;
  redisUrl: string; // shared sessions and login limits across replicas; empty = in memory (one replica)
  sessionSecret: string; // seals sessions stored in Redis (AES-256-GCM)
  trustProxyHops: number; // load balancers in front of the BFF whose X-Forwarded-For entries are trusted
  oidc?: OidcConfig; // single sign-on; set OIDC_ISSUER, OIDC_CLIENT_ID and OIDC_REDIRECT_URI to enable
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  return {
    port: Number(env.PORT ?? 3000),
    controlPlaneUrl: (env.CONTROL_PLANE_URL ?? "http://localhost:8081").replace(/\/$/, ""),
    staticDir: env.STATIC_DIR ?? new URL("../../app/dist", import.meta.url).pathname,
    sessionTtlMs: Number(env.SESSION_TTL_MINUTES ?? 480) * 60_000,
    secureCookies: (env.COOKIE_SECURE ?? "false") === "true",
    maxBodyBytes: Number(env.MAX_BODY_BYTES ?? 1_000_000),
    proxyTimeoutMs: Number(env.PROXY_TIMEOUT_MS ?? 340_000),
    redisUrl: env.REDIS_URL ?? "",
    sessionSecret: env.SESSION_SECRET ?? "",
    trustProxyHops: Number(env.TRUST_PROXY_HOPS ?? 0),
    oidc: env.OIDC_ISSUER
      ? {
          issuer: env.OIDC_ISSUER,
          clientId: env.OIDC_CLIENT_ID ?? "",
          clientSecret: env.OIDC_CLIENT_SECRET ?? "",
          redirectUri: env.OIDC_REDIRECT_URI ?? "",
          scopes: env.OIDC_SCOPES ?? "openid profile email",
        }
      : undefined,
  };
}
