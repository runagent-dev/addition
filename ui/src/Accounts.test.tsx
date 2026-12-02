import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "./App";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

class FakeEventSource {
  static readonly CLOSED = 2;
  static last: FakeEventSource | undefined;
  readyState = 1;
  private listeners = new Map<string, (() => void)[]>();
  constructor(readonly url: string) {
    FakeEventSource.last = this;
  }
  addEventListener(name: string, fn: () => void) {
    this.listeners.set(name, [...(this.listeners.get(name) ?? []), fn]);
  }
  close() {
    this.readyState = 2;
  }
  emit(name: string) {
    for (const fn of this.listeners.get(name) ?? []) fn();
  }
}

const doctor = { ok: true, version: "1.2.3", home: "/data", checks: [], next: null };
const work = {
  provider: "gmail",
  alias: "work",
  identity: "me@example.com",
  method: "oauth2",
  status: "active",
  default: true,
  scopes: ["https://www.googleapis.com/auth/gmail.modify"],
  missing_scopes: [],
  scopes_ready: true,
  updated_at: "2026-11-20T09:00:00Z",
};
const apps = [
  { id: "gmail", name: "Gmail", auth_methods: ["oauth2"], default_method: "oauth2", identity_root: "google", token: null },
  {
    id: "tokenapp",
    name: "Token App",
    auth_methods: ["api_key"],
    default_method: "api_key",
    identity_root: "tokenapp",
    token: { create_url: "https://tokenapp.example/tokens", instructions: ["Create a token."] },
  },
];

interface Sent {
  method: string;
  path: string;
  body: unknown;
  marked: boolean;
}

let initialized: boolean;
let secretsAllowed: boolean;
let accountRows: object[];
let clients: object[];
let sent: Sent[];
let answers: Map<string, () => [number, unknown]>;
let container: HTMLDivElement;
let root: Root;

function reply(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

beforeEach(() => {
  initialized = true;
  secretsAllowed = true;
  accountRows = [work];
  clients = [];
  sent = [];
  answers = new Map();
  window.location.hash = "#accounts";
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const headers = new Headers(init?.headers);
      const body = typeof init?.body === "string" ? JSON.parse(init.body) : undefined;
      sent.push({ method, path, body, marked: headers.get("X-Addition-Request") === "1" });
      const custom = answers.get(`${method} ${path}`);
      if (custom) return reply(...custom());
      switch (`${method} ${path}`) {
        case "GET /api/v1/setup":
          return reply(200, { initialized, can_init: !initialized, problem: null, key_file_supported: true, master_key_from_env: false, secrets_allowed: secretsAllowed });
        case "GET /api/v1/doctor":
          return reply(200, doctor);
        case "GET /api/v1/accounts":
          return reply(200, initialized ? accountRows : []);
        case "GET /api/v1/providers":
          return reply(200, apps);
        case "GET /api/v1/clients":
          return reply(200, clients);
      }
      return reply(404, { error: { code: "not-found", message: "no such route" } });
    }),
  );
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

async function settle() {
  for (let i = 0; i < 20; i++) await act(async () => await Promise.resolve());
}

async function render() {
  await act(async () => root.render(<App />));
  await settle();
}

function button(text: string): HTMLButtonElement {
  const found = [...container.querySelectorAll("button")].find((b) => b.textContent?.trim() === text);
  if (!found) throw new Error(`no button "${text}" in: ${container.textContent}`);
  return found;
}

function field<T extends HTMLElement>(name: string): T {
  const found = container.querySelector<T>(`[name="${name}"]`);
  if (!found) throw new Error(`no field ${name}`);
  return found;
}

// fill sets a controlled input's value the way typing does, so React sees the change.
async function fill(el: HTMLInputElement | HTMLSelectElement, value: string) {
  const proto = el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, "value")!.set!.call(el, value);
  await act(async () => el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true })));
}

async function click(el: HTMLElement) {
  await act(async () => el.click());
  await settle();
}

const writes = () => sent.filter((s) => s.method !== "GET");

test("uploads a client_secret.json and shows the stored client without its secret", async () => {
  answers.set("POST /api/v1/clients", () => {
    clients = [{ provider: "google", client_id: "123.apps.googleusercontent.com" }];
    return [200, { provider: "google", client_id: "123.apps.googleusercontent.com", replaced: false }];
  });
  await render();
  expect(container.textContent).toContain("Desktop app");

  const file = new File(['{"installed":{"client_id":"123.apps.googleusercontent.com","client_secret":"GOCSPX-shh"}}'], "client_secret.json", {
    type: "application/json",
  });
  const input = field<HTMLInputElement>("client-file");
  Object.defineProperty(input, "files", { value: [file] });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();

  const [upload] = writes();
  expect(upload.path).toBe("/api/v1/clients");
  expect(upload.marked).toBe(true);
  expect(upload.body).toEqual({ provider: "google", file_name: "client_secret.json", content: await file.text() });
  expect(container.textContent).toContain("123.apps.googleusercontent.com");
  expect(container.textContent).not.toContain("GOCSPX-shh");
});

test("connects a token app and forgets the token once it is sent", async () => {
  answers.set("POST /api/v1/connections", () => [
    200,
    { account: { provider: "tokenapp", alias: "me", identity: "octo", method: "api_key", scopes: [], created: true } },
  ]);
  await render();

  await fill(field<HTMLSelectElement>("app"), "tokenapp");
  expect(container.textContent).toContain("Create a token.");
  expect(container.querySelector('a[href="https://tokenapp.example/tokens"]')).not.toBeNull();
  await fill(field<HTMLInputElement>("alias"), "me");
  await fill(field<HTMLInputElement>("token"), "pk_live_secret");
  expect(field<HTMLInputElement>("token").type).toBe("password");
  await click(button("Connect"));

  expect(writes()).toEqual([
    { method: "POST", path: "/api/v1/connections", body: { app: "tokenapp", alias: "me", method: "api_key", token: "pk_live_secret" }, marked: true },
  ]);
  expect(field<HTMLInputElement>("token").value).toBe("");
  expect(container.textContent).toContain("Connected tokenapp:me as octo");
  expect(container.innerHTML).not.toContain("pk_live_secret");
});

test("an OAuth connect links to the sign-in in a new tab and takes a pasted redirect", async () => {
  answers.set("POST /api/v1/connections", () => [
    200,
    {
      authorization: {
        authorize_url: "https://accounts.example/auth?state=s",
        redirect_uri: "http://127.0.0.1:8787/oauth/callback",
        expires_at: "2026-11-20T09:10:00Z",
        state: "s",
      },
    },
  ]);
  answers.set("POST /api/v1/connections/complete", () => [
    200,
    { account: { provider: "gmail", alias: "home", identity: "me@home.example", method: "oauth2", scopes: [], created: true } },
  ]);
  await render();

  await fill(field<HTMLInputElement>("alias"), "home");
  await click(button("Connect"));
  expect(writes()[0].body).toEqual({ app: "gmail", alias: "home", method: "oauth2" });
  const link = container.querySelector<HTMLAnchorElement>('a[href="https://accounts.example/auth?state=s"]');
  expect(link?.target).toBe("_blank");
  expect(link?.rel).toContain("noopener");

  await fill(field<HTMLInputElement>("redirect"), "http://127.0.0.1:8787/oauth/callback?state=s&code=c");
  await click(button("Finish"));
  expect(writes()[1]).toEqual({
    method: "POST",
    path: "/api/v1/connections/complete",
    body: { url: "http://127.0.0.1:8787/oauth/callback?state=s&code=c" },
    marked: true,
  });
  expect(container.textContent).toContain("Connected gmail:home as me@home.example");
});

test("removing asks first, warns about Google siblings, and revokes them only when told", async () => {
  let attempts = 0;
  answers.set("DELETE /api/v1/accounts/gmail:work?revoke=true", () => {
    attempts++;
    return [400, { error: { code: "revoke-affects-other-apps", message: "it would break: google-drive:work" } }];
  });
  answers.set("DELETE /api/v1/accounts/gmail:work?revoke=true&and_siblings=true", () => [
    200,
    { provider: "gmail", alias: "work", removed: true, revoked: true, also_invalidated: ["google-drive:work"] },
  ]);
  await render();

  await click(button("Remove"));
  expect(writes()).toEqual([]);
  expect(container.textContent).toContain("Remove gmail:work?");
  await click(field<HTMLInputElement>("revoke"));
  expect(container.textContent).toContain("other Google apps");
  await click(button("Revoke and remove gmail:work"));
  expect(attempts).toBe(1);
  expect(container.textContent).toContain("it would break: google-drive:work");

  await click(button("Revoke for all of them"));
  expect(writes().map((w) => w.path)).toEqual([
    "/api/v1/accounts/gmail:work?revoke=true",
    "/api/v1/accounts/gmail:work?revoke=true&and_siblings=true",
  ]);
  expect(container.textContent).toContain("google-drive:work now needs reconnecting");
});

test("cancelling a removal sends nothing", async () => {
  await render();
  await click(button("Remove"));
  await click(button("Cancel"));
  expect(writes()).toEqual([]);
  expect(container.textContent).not.toContain("Remove gmail:work?");
});

test("the wizard creates the vault, then leads to adding a client", async () => {
  initialized = false;
  answers.set("POST /api/v1/init", () => {
    initialized = true;
    return [200, { home: "/data", key_source: "file", schema_version: 9, created: true }];
  });
  window.location.hash = "";
  await render();

  expect(container.textContent).toContain("Set up Addition");
  await click(field<HTMLInputElement>("key-file"));
  await click(button("Create the vault"));

  expect(writes()).toEqual([{ method: "POST", path: "/api/v1/init", body: { key_file: true }, marked: true }]);
  expect(container.textContent).not.toContain("Set up Addition");
  expect(container.textContent).toContain("Desktop app");
});

const changed = async () => {
  await act(async () => FakeEventSource.last?.emit("change"));
  await settle();
};

test("switching the app or the method forgets the token and the sign-in under way", async () => {
  const dual = { ...apps[1], id: "dualapp", name: "Dual App", auth_methods: ["api_key", "oauth2"], identity_root: "google" };
  answers.set("GET /api/v1/providers", () => [200, [...apps, dual]]);
  answers.set("POST /api/v1/connections", () => [
    200,
    { authorization: { authorize_url: "https://accounts.example/auth?state=s", redirect_uri: "http://127.0.0.1:1/oauth/callback", expires_at: "", state: "s" } },
  ]);
  await render();

  await fill(field<HTMLInputElement>("alias"), "home");
  await click(button("Connect"));
  expect(container.querySelector('a[href="https://accounts.example/auth?state=s"]')).not.toBeNull();
  await fill(field<HTMLSelectElement>("app"), "tokenapp");
  expect(container.querySelector('a[href="https://accounts.example/auth?state=s"]')).toBeNull();
  expect(container.querySelector('[name="redirect"]')).toBeNull();

  await fill(field<HTMLInputElement>("token"), "pk_live_for_tokenapp");
  await fill(field<HTMLSelectElement>("app"), "dualapp");
  expect(field<HTMLInputElement>("token").value).toBe("");
  await fill(field<HTMLInputElement>("token"), "pk_live_for_dualapp");
  const oauth = container.querySelector<HTMLInputElement>('[name="method"][value="oauth2"]')!;
  await click(oauth);
  expect(container.querySelector('[name="token"]')).toBeNull();
  await click(container.querySelector<HTMLInputElement>('[name="method"][value="api_key"]')!);
  expect(field<HTMLInputElement>("token").value).toBe("");
  await click(oauth);
  await click(button("Connect"));
  const sentBodies = JSON.stringify(writes().map((w) => w.body));
  expect(sentBodies).not.toContain("pk_live");
});

test("a server that refuses a secret over cleartext says so", async () => {
  answers.set("POST /api/v1/clients", () => [
    403,
    { error: { code: "cleartext-refused", message: "this page reaches addition over plain http on the network" } },
  ]);
  await render();
  const input = field<HTMLInputElement>("client-file");
  Object.defineProperty(input, "files", { value: [new File(["{}"], "client_secret.json")] });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
  expect(container.textContent).toContain("this page reaches addition over plain http on the network");
});

test("a removal whose revocation failed says the access may still work", async () => {
  answers.set("DELETE /api/v1/accounts/gmail:work?revoke=true", () => [
    200,
    {
      provider: "gmail",
      alias: "work",
      removed: true,
      revoked: false,
      revoke: { attempted: true, ok: false, error: "the revoke endpoint answered 503" },
      also_invalidated: [],
    },
  ]);
  await render();
  await click(button("Remove"));
  await click(field<HTMLInputElement>("revoke"));
  await click(button("Revoke and remove gmail:work"));

  const text = container.textContent ?? "";
  expect(text).toContain("the revoke endpoint answered 503");
  expect(text).toContain("may still work");
  expect(container.querySelector(".banner-ok")).toBeNull();
});

test("only the authorization's own result announces a connection", async () => {
  let status: object = { status: "pending" };
  answers.set("POST /api/v1/connections", () => [
    200,
    { authorization: { authorize_url: "https://accounts.example/auth?state=s1", redirect_uri: "http://127.0.0.1:1/oauth/callback", expires_at: "", state: "s1" } },
  ]);
  answers.set("GET /api/v1/connections/s1", () => [200, status]);
  await render();
  await fill(field<HTMLInputElement>("alias"), "work");
  await click(button("Connect"));

  accountRows = [{ ...work, status: "needs-reauth", updated_at: "2026-11-20T09:05:00Z" }];
  await changed();
  expect(container.textContent).not.toContain("Connected gmail:work");
  expect(container.querySelector('a[href="https://accounts.example/auth?state=s1"]')).not.toBeNull();

  status = { status: "connected", account: { provider: "gmail", alias: "work", identity: "me@example.com", method: "oauth2", scopes: [], created: false } };
  await changed();
  expect(container.textContent).toContain("Connected gmail:work as me@example.com");
  expect(container.querySelector('a[href="https://accounts.example/auth?state=s1"]')).toBeNull();
});

test("a vault the wizard cannot repair is explained, with doctor's fix and nothing to click", async () => {
  initialized = false;
  answers.set("GET /api/v1/setup", () => [
    200,
    {
      initialized: false,
      can_init: false,
      problem: { summary: "the master key is not available from its recorded source", fix: "restore the master key" },
      key_file_supported: true,
      master_key_from_env: false,
    },
  ]);
  window.location.hash = "";
  await render();
  expect(container.textContent).toContain("the master key is not available from its recorded source");
  expect(container.textContent).toContain("restore the master key");
  expect([...container.querySelectorAll("button")].some((b) => b.textContent === "Create the vault")).toBe(false);
});

test("unchecking revoke turns the action back into a plain remove", async () => {
  answers.set("DELETE /api/v1/accounts/gmail:work?revoke=true", () => [
    400,
    { error: { code: "revoke-affects-other-apps", message: "it would break: google-drive:work" } },
  ]);
  answers.set("DELETE /api/v1/accounts/gmail:work", () => [
    200,
    { provider: "gmail", alias: "work", removed: true, revoked: false, revoke: { attempted: false, ok: false }, also_invalidated: [] },
  ]);
  await render();
  await click(button("Remove"));
  await click(field<HTMLInputElement>("revoke"));
  await click(button("Revoke and remove gmail:work"));
  expect(container.textContent).toContain("it would break");

  await click(field<HTMLInputElement>("revoke"));
  expect(container.textContent).not.toContain("Revoke for all of them");
  expect(container.textContent).not.toContain("Revoke and remove");
  await click(button("Remove gmail:work"));
  expect(writes().map((w) => w.path)).toEqual(["/api/v1/accounts/gmail:work?revoke=true", "/api/v1/accounts/gmail:work"]);
  expect(container.textContent).toContain("Removed gmail:work.");
});

test("over plain http on the network the page sends no secret and says why", async () => {
  secretsAllowed = false;
  await render();
  const input = field<HTMLInputElement>("client-file");
  Object.defineProperty(input, "files", { value: [new File(['{"installed":{}}'], "client_secret.json")] });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
  await fill(field<HTMLSelectElement>("app"), "tokenapp");
  await fill(field<HTMLInputElement>("alias"), "me");
  await fill(field<HTMLInputElement>("token"), "pk_live_secret");
  await click(button("Connect"));

  expect(writes()).toEqual([]);
  expect(container.textContent).toContain("plain http");
});

test("a pending sign-in is polled, so an outcome after the last event still shows", async () => {
  vi.useFakeTimers();
  let status: object = { status: "pending" };
  answers.set("POST /api/v1/connections", () => [
    200,
    { authorization: { authorize_url: "https://accounts.example/auth?state=p", redirect_uri: "http://127.0.0.1:1/oauth/callback", expires_at: "", state: "p" } },
  ]);
  answers.set("GET /api/v1/connections/p", () => [200, status]);
  await render();
  await fill(field<HTMLInputElement>("alias"), "work");
  await click(button("Connect"));
  await changed();

  status = { status: "connected", account: { provider: "gmail", alias: "work", identity: "me@example.com", method: "oauth2", scopes: [], created: false } };
  await act(async () => vi.advanceTimersByTime(1000));
  await settle();
  expect(container.textContent).toContain("Connected gmail:work as me@example.com");
  const polls = sent.filter((r) => r.path === "/api/v1/connections/p").length;
  await act(async () => vi.advanceTimersByTime(30_000));
  await settle();
  expect(sent.filter((r) => r.path === "/api/v1/connections/p").length).toBe(polls);
  vi.useRealTimers();
});

test("setup is read again when the vault changes, so init from elsewhere ends the wizard", async () => {
  initialized = false;
  window.location.hash = "";
  await render();
  expect(container.textContent).toContain("Set up Addition");
  initialized = true;
  await changed();
  expect(container.textContent).not.toContain("Set up Addition");
});

test("the client form starts on Google and its instructions follow the provider chosen", async () => {
  const github = { ...apps[1], id: "github", name: "GitHub", auth_methods: ["api_key", "oauth2"], default_method: "api_key", identity_root: "github" };
  answers.set("GET /api/v1/providers", () => [200, [github, ...apps]]);
  answers.set("POST /api/v1/clients", () => [200, { provider: "google", client_id: "1", replaced: false }]);
  await render();

  expect(field<HTMLSelectElement>("client-provider").value).toBe("google");
  expect(container.textContent).toContain("Google Cloud console");
  await fill(field<HTMLSelectElement>("client-provider"), "github");
  expect(container.textContent).not.toContain("Google Cloud console");
  expect(container.textContent).toContain("GitHub");
  await fill(field<HTMLSelectElement>("client-provider"), "google");
  const input = field<HTMLInputElement>("client-file");
  Object.defineProperty(input, "files", { value: [new File(["{}"], "client_secret.json")] });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  await settle();
  expect((writes()[0].body as { provider: string }).provider).toBe("google");
});
