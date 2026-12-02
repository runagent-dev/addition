import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "./App";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

class FakeEventSource {
  static readonly CLOSED = 2;
  static last: FakeEventSource | undefined;
  closed = false;
  readyState = 1;
  private listeners = new Map<string, ((e: MessageEvent) => void)[]>();
  constructor(readonly url: string) {
    FakeEventSource.last = this;
  }
  addEventListener(name: string, fn: (e: MessageEvent) => void) {
    this.listeners.set(name, [...(this.listeners.get(name) ?? []), fn]);
  }
  close() {
    this.closed = true;
    this.readyState = 2;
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
let requests: { path: string; background: boolean; marked: boolean }[];
let accountsFailing: boolean;
// held collects responses that wait for the test to release them, in the order requested.
let holding: boolean;
let held: (() => void)[];
let container: HTMLDivElement;
let root: Root;

function respond(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

beforeEach(() => {
  accounts = [work];
  unauthenticated = false;
  failing = false;
  accountsFailing = false;
  holding = false;
  held = [];
  requests = [];
  FakeEventSource.last = undefined;
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      requests.push({ path, background: headers.get("X-Addition-Background") === "1", marked: headers.get("X-Addition-Request") === "1" });
      const answer = route(path);
      if (!holding || path === "/api/v1/setup") return answer();
      return new Promise<Response>((resolve) => held.push(() => resolve(answer())));
    }),
  );
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

// route answers a request with what the fake API holds when the answer is released.
function route(path: string): () => Promise<Response> {
  const snapshot = [...accounts];
  return () => {
      if (failing) return respond(500, { error: { code: "vault", message: "the vault database is corrupt" } });
      if (unauthenticated) return respond(401, { error: { code: "unauthenticated", message: "no session" } });
      if (path === "/api/v1/doctor") return respond(200, doctor);
      if (path === "/api/v1/accounts") {
        if (accountsFailing) return respond(500, { error: { code: "vault", message: "cannot read the accounts" } });
        return respond(200, snapshot);
      }
      return respond(404, { error: { code: "not-found", message: "no such route" } });
  };
}

afterEach(() => {
  vi.useRealTimers();
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
});

// settle lets pending fetches and renders finish without timers, so tests may fake the clock.
async function settle() {
  for (let i = 0; i < 20; i++) await act(async () => await Promise.resolve());
}

async function advance(ms: number) {
  await act(async () => vi.advanceTimersByTime(ms));
  await settle();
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
  unauthenticated = true;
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
  expect(refreshes.filter((r) => r.path !== "/api/v1/setup").length).toBe(4);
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

test("every API request carries the app's header", async () => {
  await act(async () => root.render(<App />));
  await settle();
  await act(async () => FakeEventSource.last?.emit("change"));
  await settle();
  expect(requests.length).toBeGreaterThan(2);
  expect(requests.every((r) => r.marked)).toBe(true);
});

test("an older refresh that answers late does not replace a newer one", async () => {
  await act(async () => root.render(<App />));
  await settle();
  holding = true;
  await act(async () => FakeEventSource.last?.emit("change"));
  accounts = [work, home];
  await act(async () => FakeEventSource.last?.emit("change"));
  const [oldDoctor, oldAccounts, newDoctor, newAccounts] = held;
  await act(async () => {
    newDoctor();
    newAccounts();
  });
  await settle();
  expect(container.textContent).toContain("gmail:home");
  await act(async () => {
    oldDoctor();
    oldAccounts();
  });
  await settle();
  expect(container.textContent).toContain("gmail:home");
});

test("nothing brings the overview back after the session ended", async () => {
  await act(async () => root.render(<App />));
  await settle();
  const stream = FakeEventSource.last;
  holding = true;
  await act(async () => stream?.emit("change"));
  unauthenticated = true;
  await act(async () => stream?.emit("session-ended"));
  await settle();
  await act(async () => held.forEach((release) => release()));
  await settle();

  expect(container.textContent).toContain("Your session ended");
  expect(FakeEventSource.last).toBe(stream);
  expect(stream?.closed).toBe(true);
});

test("an accounts error is shown as an error", async () => {
  accountsFailing = true;
  await act(async () => root.render(<App />));
  await settle();

  expect(container.textContent).toContain("cannot read the accounts");
  expect(container.textContent).not.toContain("No accounts yet");
  expect(container.textContent).toContain("the vault is initialised (schema 9)");
});

test("a session replaced in another tab keeps the page going", async () => {
  vi.useFakeTimers();
  await act(async () => root.render(<App />));
  await settle();
  const first = FakeEventSource.last;

  await act(async () => first?.emit("session-ended"));
  await settle();

  expect(container.textContent).not.toContain("Your session ended");
  expect(container.textContent).toContain("gmail:work");
  expect(first?.closed).toBe(true);
  await advance(1000);
  expect(FakeEventSource.last).not.toBe(first);
  expect(FakeEventSource.last?.closed).toBe(false);
});

test("a refresh that succeeds after the stream gave up reopens it, backing off", async () => {
  vi.useFakeTimers();
  await act(async () => root.render(<App />));
  await settle();
  const first = FakeEventSource.last!;
  await act(async () => first.emit("ready"));
  await settle();

  first.readyState = 2;
  await act(async () => first.emit("error"));
  await settle();
  expect(FakeEventSource.last).toBe(first);
  await advance(1000);
  const second = FakeEventSource.last!;
  expect(second).not.toBe(first);

  second.readyState = 2;
  await act(async () => second.emit("error"));
  await settle();
  await advance(1000);
  expect(FakeEventSource.last).toBe(second);
  await advance(1000);
  const third = FakeEventSource.last!;
  expect(third).not.toBe(second);

  await act(async () => third.emit("ready"));
  await settle();
  third.readyState = 2;
  await act(async () => third.emit("error"));
  await settle();
  await advance(1000);
  expect(FakeEventSource.last).not.toBe(third);
  await act(async () => FakeEventSource.last!.emit("ready"));
  await settle();
  expect(container.textContent).toContain("Live");
  expect(container.textContent).not.toContain("Reconnecting");
});

test("a session check the server cannot answer keeps the page and tries again", async () => {
  vi.useFakeTimers();
  await act(async () => root.render(<App />));
  await settle();
  const first = FakeEventSource.last!;

  failing = true;
  await act(async () => first.emit("session-ended"));
  await settle();
  expect(container.textContent).not.toContain("Your session ended");
  expect(container.textContent).toContain("the vault database is corrupt");
  expect(container.textContent).toContain("gmail:work");

  failing = false;
  await advance(1000);
  expect(container.textContent).not.toContain("the vault database is corrupt");
  await advance(2000);
  expect(FakeEventSource.last).not.toBe(first);
});
