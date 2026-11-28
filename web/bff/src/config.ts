export interface Config {
  port: number;
  controlPlaneUrl: string;
  staticDir: string;
  sessionTtlMs: number;
  secureCookies: boolean;
  maxBodyBytes: number;
  proxyTimeoutMs: number;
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
  };
}
