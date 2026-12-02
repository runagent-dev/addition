import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "./App";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

class FakeEventSource {
  static last: FakeEventSource | undefined;
  closed = false;
  private listeners = new Map<string, ((e: MessageEvent) => void)[]>();
  constructor(readonly url: string) {
    FakeEventSource.last = this;
  }
  addEventListener(name: string, fn: (e: MessageEvent) => void) {
    this.listeners.set(name, [...(this.listeners.get(name) ?? []), fn]);
  }
  close() {
    this.closed = true;
  }
  emit(name: string, data = "{}") {
    for (const fn of this.listeners.get(name) ?? []) fn(new MessageEvent(name, { data }));
  }
}

const doctor = {
  ok: false,
  version: "1.2.3",
  home: "/home/me/.local/share/addition",
  checks: [
    { id: "vault", status: "ok", summary: "the vault is initialised (schema 9)" },
    { id: "account:gmail:work", status: "warn", summary: "gmail:work needs reconnecting", fix: "addition connect gmail --as work" },
  ],
  next: "addition connect gmail --as work",
};

const work = { provider: "gmail", alias: "work", identity: "me@example.com", method: "oauth2", status: "active", default: true, scopes: [] };
const home = { ...work, alias: "home", identity: "me@home.example", default: false };

let accounts: object[];
let unauthenticated: boolean;
let failing: boolean;
let requests: { path: string; background: boolean }[];
let container: HTMLDivElement;
let root: Root;

function respond(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

beforeEach(() => {
  accounts = [work];
  unauthenticated = false;
  failing = false;
  requests = [];
  FakeEventSource.last = undefined;
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      requests.push({ path, background: headers.get("X-Addition-Background") === "1" });
      if (failing) return respond(500, { error: { code: "vault", message: "the vault database is corrupt" } });
      if (unauthenticated) return respond(401, { error: { code: "unauthenticated", message: "no session" } });
      if (path === "/api/v1/doctor") return respond(200, doctor);
      if (path === "/api/v1/accounts") return respond(200, accounts);
      return respond(404, { error: { code: "not-found", message: "no such route" } });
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
});

async function settle() {
  for (let i = 0; i < 5; i++) await act(() => new Promise((resolve) => setTimeout(resolve, 0)));
}

test("shows the doctor report and the accounts", async () => {
  await act(async () => root.render(<App />));
  await settle();

  const text = container.textContent ?? "";
  expect(text).toContain("the vault is initialised (schema 9)");
  expect(text).toContain("addition connect gmail --as work");
  expect(text).toContain("gmail:work");
  expect(text).toContain("me@example.com");
  expect(FakeEventSource.last?.url).toBe("/api/v1/events");
});

test("a change pushed by the server reloads the overview", async () => {
  await act(async () => root.render(<App />));
  await settle();
  expect(container.textContent).not.toContain("gmail:home");

  accounts = [work, home];
  await act(async () => FakeEventSource.last?.emit("change", '{"topic":"vault"}'));
  await settle();

  expect(container.textContent).toContain("gmail:home");
});

test("without a session it says how to get one, and stops listening when the session ends", async () => {
  unauthenticated = true;
  await act(async () => root.render(<App />));
  await settle();
  expect(container.textContent).toContain("addition ui");

  unauthenticated = false;
  await act(async () => root.render(<App key="again" />));
  await settle();
  await act(async () => FakeEventSource.last?.emit("session-ended"));
  await settle();
  expect(container.textContent).toContain("addition ui");
  expect(FakeEventSource.last?.closed).toBe(true);
});

test("the first ready event refreshes in the background, and so does every change", async () => {
  await act(async () => root.render(<App />));
  await settle();
  expect(requests.every((r) => !r.background)).toBe(true);
  const before = requests.length;

  await act(async () => FakeEventSource.last?.emit("ready"));
  await settle();
  await act(async () => FakeEventSource.last?.emit("change", '{"topic":"vault"}'));
  await settle();

  const refreshes = requests.slice(before);
  expect(refreshes.length).toBe(4);
  expect(refreshes.every((r) => r.background)).toBe(true);
});

test("a lost stream whose session is gone shows that the session ended", async () => {
  await act(async () => root.render(<App />));
  await settle();
  await act(async () => FakeEventSource.last?.emit("ready"));
  await settle();

  unauthenticated = true;
  await act(async () => FakeEventSource.last?.emit("error"));
  await settle();

  expect(container.textContent).toContain("Your session ended");
  expect(container.textContent).not.toContain("Reconnecting");
  expect(FakeEventSource.last?.closed).toBe(true);
});

test("a failed first load shows the error", async () => {
  failing = true;
  await act(async () => root.render(<App />));
  await settle();

  expect(container.textContent).toContain("the vault database is corrupt");
  expect(container.textContent).not.toContain("Loading");
});
