import { t } from "@/i18n";
import { clearSession } from "@/lib/auth";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

// --- API origin ---
// Empty (the default): the API is on the console's own origin and every URL
// below stays relative. A console hosted elsewhere (web/wrangler.jsonc) is built
// with NEXT_PUBLIC_API_BASE=https://api.example.com and calls that origin.
let apiBaseCache: string | undefined;

/** Origin of the API ("https://api.example.com"), or "" when it is the console's own. */
export function apiBase(): string {
  if (apiBaseCache === undefined) {
    let raw: string | undefined;
    try {
      // Next.js compiles this expression to a string literal. A sandbox without a
      // `process` global (scripts/upload.test.mjs) throws here instead.
      raw = process.env.NEXT_PUBLIC_API_BASE;
    } catch {
      raw = undefined;
    }
    apiBaseCache = (raw ?? "").trim().replace(/\/+$/, "");
  }
  return apiBaseCache;
}

/** URL of an API path ("/api/..."): relative on the console's own origin, absolute otherwise. */
export function apiUrl(path: string): string {
  return `${apiBase()}${path}`;
}

/** ws(s):// URL of an API path, on the API origin or else on the page's host. */
export function apiWebSocketUrl(path: string): string {
  const base = apiBase();
  if (base) return `${base.replace(/^http/i, "ws")}${path}`;
  const protocol = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${protocol}//${window.location.host}${path}`;
}

// ApiError is what http() throws for a non-2xx response.
export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

// ForbiddenError is thrown for a 403.
export class ForbiddenError extends ApiError {
  constructor(message: string) {
    super(message, 403);
    this.name = "ForbiddenError";
  }
}

// Return the server's error message, or the fallback.
export async function errorMessage(r: Response, fallback: string): Promise<string> {
  try {
    const payload = (await r.json()) as { error?: unknown };
    if (typeof payload.error === "string" && payload.error.trim()) return payload.error.trim();
  } catch {
    // Keep the fallback.
  }
  return fallback;
}

// All API calls go through this function.
export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = getToken();

  // Normalize HeadersInit so Headers, tuple arrays, and plain objects work.
  const headers = new Headers(init?.headers);

  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const r = await fetch(apiUrl(`/api${path}`), {
    ...init,
    credentials: "same-origin",
    redirect: "error",
    headers,
  });

  if (r.status === 401) {
    if (path === "/auth/login") {
      throw new ApiError(await errorMessage(r, t("Unauthorized")), 401);
    }

    // Do not clear a newer session created in another tab.
    if (getToken() === token) clearSession();
    throw new ApiError(t("Unauthorized"), r.status);
  }

  if (r.status === 403) {
    throw new ForbiddenError(await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`));
  }

  return r;
}

// Sign out locally even if the server request fails or times out.
const SIGN_OUT_TIMEOUT_MS = 5000;

export async function signOut(): Promise<void> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SIGN_OUT_TIMEOUT_MS);
  try {
    await apiFetch("/auth/logout", { method: "POST", signal: ctl.signal });
  } catch {
    // Ignored: local sign-out still happens.
  } finally {
    clearTimeout(timer);
  }
  clearSession();
}
