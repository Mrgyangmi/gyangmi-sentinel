/**
 * Minimal API client for the Gyangmi Sentinel backend.
 *
 * Token handling:
 * - The access token (15 min) is kept in memory only.
 * - The refresh token is kept in sessionStorage so a page reload keeps the session within the
 *   same browser tab; it is cleared on logout and when the tab closes.
 * - A 401 triggers exactly one refresh attempt, shared by concurrent requests.
 */

export const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "/api/v1";
const REFRESH_KEY = "sentinel.refresh_token";

export interface ApiErrorBody {
  error: string;
  message: string;
  details?: { loc: (string | number)[]; msg: string; type: string }[] | null;
  request_id?: string | null;
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: ApiErrorBody["details"];

  constructor(status: number, body: ApiErrorBody) {
    super(body.message);
    this.status = status;
    this.code = body.error;
    this.details = body.details ?? null;
  }
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
}

let accessToken: string | null = null;
let refreshInFlight: Promise<boolean> | null = null;
let onSessionExpired: (() => void) | null = null;

export const tokens = {
  set(pair: TokenPair) {
    accessToken = pair.access_token;
    sessionStorage.setItem(REFRESH_KEY, pair.refresh_token);
  },
  clear() {
    accessToken = null;
    sessionStorage.removeItem(REFRESH_KEY);
  },
  hasRefresh(): boolean {
    return sessionStorage.getItem(REFRESH_KEY) !== null;
  },
  get access(): string | null {
    return accessToken;
  },
};

export function setSessionExpiredHandler(handler: (() => void) | null) {
  onSessionExpired = handler;
}

async function parseError(response: Response): Promise<ApiError> {
  let body: ApiErrorBody;
  try {
    body = (await response.json()) as ApiErrorBody;
  } catch {
    body = { error: "http_error", message: response.statusText || "Request failed" };
  }
  return new ApiError(response.status, body);
}

export async function refreshTokens(): Promise<boolean> {
  const refresh = sessionStorage.getItem(REFRESH_KEY);
  if (!refresh) return false;
  refreshInFlight ??= (async () => {
    try {
      const response = await fetch(`${API_BASE}/auth/refresh`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: refresh }),
      });
      if (!response.ok) {
        tokens.clear();
        return false;
      }
      tokens.set((await response.json()) as TokenPair);
      return true;
    } finally {
      refreshInFlight = null;
    }
  })();
  return refreshInFlight;
}

type QueryValue = string | number | boolean | null | undefined;

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "PUT" | "DELETE";
  body?: unknown;
  query?: Record<string, QueryValue | readonly QueryValue[]>;
  auth?: boolean;
}

export async function apiRequest<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, query, auth = true } = options;
  const params = new URLSearchParams();
  for (const [key, raw] of Object.entries(query ?? {})) {
    const values = Array.isArray(raw) ? raw : [raw];
    for (const value of values) {
      if (value !== undefined && value !== null && value !== "") params.append(key, String(value));
    }
  }
  const separator = path.includes("?") ? "&" : "?";
  const url = `${API_BASE}${path}${params.size ? `${separator}${params}` : ""}`;

  const send = () => {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (auth && accessToken) headers.Authorization = `Bearer ${accessToken}`;
    return fetch(url, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  };

  let response = await send();
  if (response.status === 401 && auth && (await refreshTokens())) {
    response = await send();
  }
  if (response.status === 401 && auth) {
    tokens.clear();
    onSessionExpired?.();
  }
  if (!response.ok) throw await parseError(response);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** Download a file from an authenticated endpoint and hand it to the browser as a download.
 * Returns the response headers (for example the evidence hash). */
export async function apiDownload(path: string, fallbackName: string): Promise<Headers> {
  const send = () =>
    fetch(`${API_BASE}${path}`, { headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {} });
  let response = await send();
  if (response.status === 401 && (await refreshTokens())) response = await send();
  if (!response.ok) throw await parseError(response);
  const blob = await response.blob();
  const disposition = response.headers.get("Content-Disposition") ?? "";
  const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? fallbackName;
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  return response.headers;
}
