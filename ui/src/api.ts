// Types and calls for the /api/v1 routes the pages use.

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
  scopes?: string[];
  missing_scopes?: string[];
  scopes_ready?: boolean;
  updated_at?: string;
}

export interface Setup {
  initialized: boolean;
  can_init: boolean;
  problem: { summary: string; fix?: string } | null;
  key_file_supported: boolean;
  master_key_from_env: boolean;
  // secrets_allowed is false when this page reaches the server over plain http on the network.
  secrets_allowed: boolean;
}

export interface App {
  id: string;
  name: string;
  auth_methods: string[];
  default_method: string;
  identity_root: string;
  token: { create_url: string; instructions: string[] } | null;
}

export interface Client {
  provider: string;
  client_id: string;
}

export interface ConnectedAccount {
  provider: string;
  alias: string;
  identity: string;
  method: string;
  scopes: string[];
  created: boolean;
}

export interface Authorization {
  authorize_url: string;
  expires_at: string;
  redirect_uri: string;
  state: string;
}

export interface ConnectionStatus {
  status: "pending" | "connected" | "failed";
  account?: ConnectedAccount;
  error?: { code: string; message: string };
}

export interface Connection {
  account?: ConnectedAccount;
  authorization?: Authorization;
}

export interface AccountCheck {
  provider: string;
  alias: string;
  live?: boolean;
  live_reason?: string;
}

export interface Removal {
  provider: string;
  alias: string;
  removed: boolean;
  revoked: boolean;
  revoke?: { attempted: boolean; ok: boolean; error?: string };
  also_invalidated: string[];
}

export class APIError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    // notSent is the server's word that no provider received anything; without it, one may have.
    readonly notSent = false,
  ) {
    super(message);
  }

  get needsSession(): boolean {
    return this.status === 401;
  }
}

// A background request (a refresh the server's events asked for) does not count as the person being active.
function getJSON<T>(path: string, background: boolean): Promise<T> {
  return request<T>("GET", path, undefined, background);
}

async function request<T>(method: string, path: string, body?: unknown, background = false): Promise<T> {
  // The server refuses API requests without this header, which a cross-origin page cannot send unasked.
  const headers: Record<string, string> = { Accept: "application/json", "X-Addition-Request": "1" };
  if (background) headers["X-Addition-Background"] = "1";
  if (body !== undefined) headers["Content-Type"] = "application/json";
  const init: RequestInit = { headers, credentials: "same-origin" };
  if (method !== "GET") init.method = method;
  if (body !== undefined) init.body = JSON.stringify(body);
  const response = await fetch(path, init);
  const answer = await response.json().catch(() => null);
  if (!response.ok) {
    const error = answer?.error ?? {};
    const notSent = response.headers.get("Addition-Not-Sent") === "1";
    throw new APIError(response.status, error.code ?? "internal", error.message ?? `HTTP ${response.status}`, notSent);
  }
  if (answer === null && response.status !== 204) throw new Error("The server's answer could not be read");
  return answer as T;
}

export const getDoctor = (background = false) => getJSON<DoctorReport>("/api/v1/doctor", background);
export const getAccounts = (background = false) => getJSON<Account[]>("/api/v1/accounts", background);
export const eventsURL = "/api/v1/events";

export const getSetup = (background = false) => getJSON<Setup>("/api/v1/setup", background);
export const initVault = (keyFile: boolean) => request<object>("POST", "/api/v1/init", { key_file: keyFile });
export const getApps = () => getJSON<App[]>("/api/v1/providers", false);
export const getClients = (background = false) => getJSON<Client[]>("/api/v1/clients", background);
export const addClient = (provider: string, fileName: string, content: string) =>
  request<Client>("POST", "/api/v1/clients", { provider, file_name: fileName, content });
export const connectToken = (app: string, alias: string, token: string) =>
  request<Connection>("POST", "/api/v1/connections", { app, alias, method: "api_key", token });
export const startOAuth = (app: string, alias: string) => request<Connection>("POST", "/api/v1/connections", { app, alias, method: "oauth2" });
export const getConnectionStatus = (state: string) =>
  getJSON<ConnectionStatus>(`/api/v1/connections/${encodeURIComponent(state)}`, true);
export const completeOAuth = (url: string) => request<Connection>("POST", "/api/v1/connections/complete", { url });

const accountPath = (provider: string, alias: string) =>
  `/api/v1/accounts/${encodeURIComponent(provider)}:${encodeURIComponent(alias)}`;
export const checkAccount = (a: Account) => request<AccountCheck>("POST", `${accountPath(a.provider, a.alias)}/check`);
export const setDefault = (a: Account) =>
  request<object>("PUT", `/api/v1/accounts/${encodeURIComponent(a.provider)}/default`, { alias: a.alias });
export function removeAccount(a: Account, revoke: boolean, andSiblings: boolean) {
  const query = revoke ? (andSiblings ? "?revoke=true&and_siblings=true" : "?revoke=true") : "";
  return request<Removal>("DELETE", accountPath(a.provider, a.alias) + query);
}

export type Outcome = "finished" | "failed" | "refused" | "incomplete";

export interface CallSummary {
  call_id: string;
  started_at: string;
  outcome: Outcome;
  app: string;
  account?: string;
  operation?: string;
  method: string;
  host?: string;
  path?: string;
  status?: number;
  reason?: string;
  duration_ms: number;
  request_bytes: number;
  response_bytes: number;
  // claimed_agent is whatever ADDITION_AGENT the caller set; nothing checks it.
  claimed_agent?: string;
  start_purged?: boolean;
}

export interface LogPage {
  calls: CallSummary[];
  next: string | null;
}

export interface RecordedBody {
  text?: string;
  bytes: number;
  sha256?: string;
  truncated?: boolean;
  binary?: boolean;
  to_file?: boolean;
  // shown_bytes is set when the server returned only the first part of the logged text.
  shown_bytes?: number;
}

export type HeaderMap = Record<string, string[]>;

export interface CallDetails {
  path?: string;
  query?: string;
  request_headers?: HeaderMap;
  request_body?: RecordedBody;
  response_headers?: HeaderMap;
  response_body?: RecordedBody;
  cwd?: string;
  parent_process?: string;
  parent_pid?: number;
  reason?: string;
  error?: string;
  attempts?: number[];
}

export interface CallEvent {
  id: number;
  call_id: string;
  event: string;
  at: string;
  app?: string;
  account?: string;
  operation?: string;
  method?: string;
  host?: string;
  status?: number;
  duration_ms?: number;
  claimed_agent?: string;
  details_withheld?: boolean;
  details?: CallDetails;
}

export interface CallDetail {
  call_id: string;
  outcome: Outcome;
  events: CallEvent[];
}

export interface Verification {
  ok: boolean;
  rows: number;
  problem?: string;
}

export interface LogFilters {
  app?: string;
  account?: string;
  status?: string;
  agent?: string;
  since?: string;
  until?: string;
}

const filterKeys = ["app", "account", "status", "agent", "since", "until"] as const;

export function logPath(filters: LogFilters, cursor?: string): string {
  const query = new URLSearchParams();
  for (const key of filterKeys) {
    const value = filters[key]?.trim();
    if (value) query.set(key, value);
  }
  if (cursor) query.set("cursor", cursor);
  const text = query.toString();
  return text ? `/api/v1/log?${text}` : "/api/v1/log";
}

export const getLog = (filters: LogFilters, cursor?: string, background = false) => getJSON<LogPage>(logPath(filters, cursor), background);
export const getCall = (id: string, background = false) => getJSON<CallDetail>(`/api/v1/log/${encodeURIComponent(id)}`, background);
export const verifyLog = () => getJSON<Verification>("/api/v1/log/verify", false);

export type Effect = "read" | "write" | "destructive";

export interface SearchResult {
  op: string;
  app: string;
  summary: string;
  effect: Effect;
  method: string;
  path: string;
  required: string[];
}

export interface AppCount {
  app: string;
  operations: number;
  effects: Partial<Record<Effect, number>>;
}

export interface SearchOutput {
  query: string;
  total: number;
  results: SearchResult[];
  truncated?: boolean;
  apps?: AppCount[];
}

export interface OperationParam {
  name: string;
  in: "path" | "query";
  type: string;
  required: boolean;
  default?: string;
  enum?: string[];
  pattern?: string;
  description?: string;
}

export interface Operation {
  op: string;
  app: string;
  summary: string;
  method: string;
  path: string;
  effect: Effect;
  scopes_any_of: string[];
  params: OperationParam[];
  // The body's keys are capitalised, as `addition describe` prints them.
  body?: { Schema: string; Fields?: { Name: string; Type: string }[] };
  upload_path?: string;
  call: string;
  docs?: string;
}

export interface OperationForm {
  account: string;
  params: Record<string, string[]>;
  body?: string;
}

export interface Preview {
  op: string;
  app: string;
  account: string;
  identity: string;
  effect: Effect;
  method: string;
  url: string;
  body?: string;
  connection: string;
  digest: string;
}

export interface CallResult {
  request: { method: string; url: string };
  status: number;
  headers?: HeaderMap;
  body?: { text?: string; bytes: number; binary?: boolean; truncated?: boolean; shown_bytes?: number; partial?: boolean };
  error?: { code: string; message: string };
  notices?: string[];
}

export function searchOperations(q: string, app: string, effect: string): Promise<SearchOutput> {
  const query = new URLSearchParams();
  if (q.trim()) query.set("q", q.trim());
  if (app) query.set("app", app);
  if (effect) query.set("effect", effect);
  const text = query.toString();
  return getJSON<SearchOutput>(text ? `/api/v1/operations?${text}` : "/api/v1/operations", false);
}

const operationPath = (id: string) => `/api/v1/operations/${encodeURIComponent(id)}`;
export const getOperation = (id: string) => getJSON<Operation>(operationPath(id), false);
export const previewOperation = (id: string, form: OperationForm) => request<Preview>("POST", `${operationPath(id)}/preview`, form);
export type Confirmation = Pick<Preview, "connection" | "digest">;
export const callOperation = (id: string, form: OperationForm & Partial<Confirmation> & { confirm?: boolean }) =>
  request<CallResult>("POST", `${operationPath(id)}/call`, form);

export interface Guide {
  index: string;
  topics: { id: string; summary: string; command: string }[];
}

export const getGuide = () => getJSON<Guide>("/api/v1/guide", false);
export const getGuideTopic = (id: string) => getJSON<{ id: string; body: string }>(`/api/v1/guide/${encodeURIComponent(id)}`, false);
