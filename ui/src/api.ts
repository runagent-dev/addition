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

async function getJSON<T>(path: string): Promise<T> {
  const response = await fetch(path, { headers: { Accept: "application/json" }, credentials: "same-origin" });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const error = body?.error ?? {};
    throw new APIError(response.status, error.code ?? "internal", error.message ?? `HTTP ${response.status}`);
  }
  return body as T;
}

export const getDoctor = () => getJSON<DoctorReport>("/api/v1/doctor");
export const getAccounts = () => getJSON<Account[]>("/api/v1/accounts");
export const eventsURL = "/api/v1/events";
