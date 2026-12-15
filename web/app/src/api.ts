import type { User } from "./types";

/** Talks to the BFF only. The BFF holds the real token; we hold a CSRF token for writes. */
let csrf = "";
let onSignedOut: () => void = () => {};

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function setSignedOutHandler(fn: () => void): void {
  onSignedOut = fn;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { accept: "application/json" };
  if (body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-csrf-token"] = csrf;
  const res = await fetch(path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "same-origin",
  });
  const data = (await res.json().catch(() => ({}))) as { error?: { code?: string; message?: string } };
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/bff/login")) onSignedOut();
    throw new ApiError(res.status, data.error?.code ?? "error", data.error?.message ?? `HTTP ${res.status}`);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
};

interface SessionInfo {
  user: User | null;
  csrf?: string;
  sso?: boolean;
}

export const auth = {
  /** Whether single sign-on is configured (shown as a button on the login page). */
  async ssoAvailable(): Promise<boolean> {
    try {
      return Boolean((await request<SessionInfo>("GET", "/bff/session")).sso);
    } catch {
      return false;
    }
  },
  async current(): Promise<User | null> {
    try {
      const s = await request<SessionInfo>("GET", "/bff/session");
      csrf = s.csrf ?? "";
      return s.user;
    } catch {
      return null;
    }
  },
  async login(username: string, password: string): Promise<User> {
    const s = await request<SessionInfo>("POST", "/bff/login", { username, password });
    csrf = s.csrf ?? "";
    if (!s.user) throw new ApiError(500, "login_failed", "login failed");
    return s.user;
  },
  async logout(): Promise<void> {
    await request("POST", "/bff/logout").catch(() => undefined);
    csrf = "";
  },
};
