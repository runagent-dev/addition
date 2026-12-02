// Types and calls for the /api/v1 routes the Overview page reads.

export type CheckStatus = "ok" | "warn" | "fail" | "skip";

export interface DoctorCheck {
  id: string;
  status: CheckStatus;
  code?: string;
  summary: string;
  fix?: string;
  hint?: string;
}

export interface DoctorReport {
  ok: boolean;
  version: string;
  home: string;
  checks: DoctorCheck[];
  next: string | null;
}

export interface Account {
  provider: string;
  alias: string;
  identity: string;
  method: string;
  status: string;
  default: boolean;
  expires_at?: string | null;
}

export class APIError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }

  get needsSession(): boolean {
    return this.status === 401;
  }
}

// A background request (a refresh the server's events asked for) does not count as the person being active.
async function getJSON<T>(path: string, background: boolean): Promise<T> {
  // The server refuses API requests without this header, which a cross-origin page cannot send unasked.
  const headers: Record<string, string> = { Accept: "application/json", "X-Addition-Request": "1" };
  if (background) headers["X-Addition-Background"] = "1";
  const response = await fetch(path, { headers, credentials: "same-origin" });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const error = body?.error ?? {};
    throw new APIError(response.status, error.code ?? "internal", error.message ?? `HTTP ${response.status}`);
  }
  return body as T;
}

export const getDoctor = (background = false) => getJSON<DoctorReport>("/api/v1/doctor", background);
export const getAccounts = (background = false) => getJSON<Account[]>("/api/v1/accounts", background);
export const eventsURL = "/api/v1/events";
