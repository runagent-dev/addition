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
const setup = { initialized: true, can_init: false, problem: null, key_file_supported: true, master_key_from_env: true, secrets_allowed: true };

const call = (id: string, more: object = {}) => ({
  call_id: id,
  started_at: "2026-11-20T09:00:00Z",
  outcome: "finished",
  app: "gmail",
  account: "gmail:work",
  method: "GET",
  host: "gmail.googleapis.com",
  path: "/gmail/v1/users/me/messages",
  status: 200,
  duration_ms: 12,
  request_bytes: 0,
  response_bytes: 15,
  claimed_agent: "claude-code",
  ...more,
});

const xss = `<script>window.pwned = 1</script><img src=x onerror="window.pwned = 1">`;

const details: Record<string, object> = {
  json: {
    call_id: "json",
    outcome: "finished",
    events: [
      {
        id: 1,
        call_id: "json",
        event: "started",
        at: "2026-11-20T09:00:00Z",
        method: "GET",
        claimed_agent: "claude-code",
        details: {
          path: "/gmail/v1/users/me/messages",
          query: "q=from:boss",
          request_headers: { Accept: ["application/json"] },
          cwd: "/work/repo",
          parent_process: "claude",
          parent_pid: 4242,
        },
      },
      {
        id: 2,
        call_id: "json",
        event: "finished",
        at: "2026-11-20T09:00:01Z",
        status: 200,
        details: {
          response_headers: { "Content-Type": ["application/json"] },
          response_body: { text: '{"id":"m1","labels":["INBOX"]}', bytes: 30 },
          attempts: [401, 200],
        },
      },
    ],
  },
  binary: {
    call_id: "binary",
    outcome: "finished",
    events: [
      { id: 3, call_id: "binary", event: "started", at: "2026-11-20T09:00:00Z", details: { path: "/drive/v3/files/x" } },
      {
        id: 4,
        call_id: "binary",
        event: "finished",
        at: "2026-11-20T09:00:01Z",
        status: 200,
        details: { response_body: { bytes: 2048, sha256: "ab12cd34", binary: true, to_file: true } },
      },
    ],
  },
  xss: {
    call_id: "xss",
    outcome: "finished",
    events: [
      { id: 5, call_id: "xss", event: "started", at: "2026-11-20T09:00:00Z", details: { path: "/x" } },
      {
        id: 6,
        call_id: "xss",
        event: "finished",
        at: "2026-11-20T09:00:01Z",
        status: 200,
        details: { response_headers: { "X-Note": [xss] }, response_body: { text: xss, bytes: xss.length } },
      },
    ],
  },
};

let pages: Map<string, object>;
let verification: object;
let requests: { path: string; background: boolean }[];
// holding lists paths whose answers wait in held until the test releases them.
let holding: Set<string>;
let held: Map<string, () => void>;
let container: HTMLDivElement;
let root: Root;

function reply(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

beforeEach(() => {
  window.location.hash = "#activity";
  pages = new Map([["", { calls: [call("json"), call("binary", { outcome: "refused", status: 0, reason: "host-not-allowed" })], next: "17" }]]);
  verification = { ok: true, rows: 8 };
  requests = [];
  holding = new Set();
  held = new Map();
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      requests.push({ path, background: headers.get("X-Addition-Background") === "1" });
      if (holding.has(path)) {
        const answer = answerFor(path);
        return new Promise<Response>((resolve) => held.set(path, () => resolve(answer)));
      }
      return answerFor(path);
    }),
  );
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});

function answerFor(path: string): Promise<Response> {
  if (path === "/api/v1/doctor") return reply(200, doctor);
  if (path === "/api/v1/accounts") return reply(200, []);
  if (path === "/api/v1/setup") return reply(200, setup);
  if (path === "/api/v1/log/verify") return reply(200, verification);
  if (path.startsWith("/api/v1/log?") || path === "/api/v1/log") {
    const query = path.slice("/api/v1/log".length).replace(/^\?/, "");
    return reply(200, pages.get(query) ?? { calls: [], next: null });
  }
  const id = decodeURIComponent(path.slice("/api/v1/log/".length));
  if (path.startsWith("/api/v1/log/") && details[id]) return reply(200, details[id]);
  return reply(404, { error: { code: "not-found", message: "no such route" } });
}

async function release(path: string) {
  const answer = held.get(path);
  if (!answer) throw new Error(`nothing held for ${path}`);
  held.delete(path);
  await act(async () => answer());
  await settle();
}

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  vi.unstubAllGlobals();
  window.location.hash = "";
});

async function settle() {
  for (let i = 0; i < 20; i++) await act(async () => await Promise.resolve());
}

async function open() {
  await act(async () => root.render(<App />));
  await settle();
}

const logRequests = () => requests.filter((r) => r.path === "/api/v1/log" || r.path.startsWith("/api/v1/log?"));

function button(label: string): HTMLButtonElement {
  const found = [...container.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);
  if (!found) throw new Error(`no button ${label}`);
  return found;
}

function field(label: string): HTMLInputElement | HTMLSelectElement {
  const found = container.querySelector<HTMLInputElement | HTMLSelectElement>(`[aria-label="${label}"]`);
  if (!found) throw new Error(`no field ${label}`);
  return found;
}

async function type(el: HTMLInputElement | HTMLSelectElement, value: string) {
  const proto = el instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(el, value);
  await act(async () => el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true })));
}

async function click(el: Element) {
  await act(async () => (el as HTMLElement).click());
  await settle();
}

async function openCall(id: string) {
  const row = container.querySelector(`[data-call="${id}"]`);
  if (!row) throw new Error(`no row for ${id}`);
  await click(row);
}

test("lists calls newest first with their outcome, and the agent as claimed", async () => {
  await open();
  const rows = [...container.querySelectorAll("[data-call]")].map((r) => r.getAttribute("data-call"));
  expect(rows).toEqual(["json", "binary"]);
  const text = container.textContent ?? "";
  expect(text).toContain("finished");
  expect(text).toContain("refused");
  expect(text).toContain("host-not-allowed");
  expect(text).toContain("claimed: claude-code");
  expect(text).toContain("/gmail/v1/users/me/messages");
});

test("marks incomplete and start-purged calls", async () => {
  pages.set("", { calls: [call("open", { outcome: "incomplete", status: 0 }), call("old", { start_purged: true })], next: null });
  await open();
  const text = container.textContent ?? "";
  expect(text).toContain("incomplete");
  expect(text).toContain("start purged");
});

test("filters ask the server with the chosen values, and more pages follow the cursor", async () => {
  pages.set("app=gmail&status=refused&agent=codex&since=2026-11-19", { calls: [call("binary", { outcome: "refused" })], next: null });
  pages.set("cursor=17", { calls: [call("older")], next: null });
  await open();

  await click(button("Load more"));
  expect(logRequests().at(-1)?.path).toBe("/api/v1/log?cursor=17");
  expect(container.querySelector('[data-call="older"]')).not.toBeNull();

  await type(field("App"), "gmail");
  await type(field("Outcome"), "refused");
  await type(field("Agent"), "codex");
  await type(field("Since"), "2026-11-19");
  await click(button("Apply"));
  expect(logRequests().at(-1)?.path).toBe("/api/v1/log?app=gmail&status=refused&agent=codex&since=2026-11-19");
  const rows = [...container.querySelectorAll("[data-call]")].map((r) => r.getAttribute("data-call"));
  expect(rows).toEqual(["binary"]);
});

test("one call shows its request and response, JSON pretty-printed, and the caller as observed", async () => {
  await open();
  await openCall("json");
  const text = container.textContent ?? "";
  expect(text).toContain("q=from:boss");
  expect(text).toContain("Accept: application/json");
  expect(text).toContain("observed");
  expect(text).toContain("/work/repo");
  expect(text).toContain("claude (pid 4242)");
  expect(text).toContain("401 → 200");
  const pre = [...container.querySelectorAll("pre")].map((p) => p.textContent);
  expect(pre).toContain(JSON.stringify({ id: "m1", labels: ["INBOX"] }, null, 2));
});

test("a binary body or one written with -o shows its size and digest only", async () => {
  await open();
  await openCall("binary");
  const text = container.textContent ?? "";
  expect(text).toContain("2048 bytes");
  expect(text).toContain("ab12cd34");
  expect(text).toContain("-o");
});

test("a logged body is shown as text, never as markup", async () => {
  pages.set("", { calls: [call("xss", { path: xss, reason: xss, claimed_agent: xss })], next: null });
  await open();
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img[onerror]")).toBeNull();
  await openCall("xss");
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img[onerror]")).toBeNull();
  expect(container.textContent).toContain(xss);
  expect((window as { pwned?: number }).pwned).toBeUndefined();
});

test("live tail reloads on a new call until it is turned off", async () => {
  await open();
  const before = logRequests().length;
  pages.set("", { calls: [call("newest"), call("json")], next: null });
  await act(async () => FakeEventSource.last?.emit("call-log"));
  await settle();
  expect(logRequests().length).toBe(before + 1);
  expect(logRequests().at(-1)?.background).toBe(true);
  expect(container.querySelector('[data-call="newest"]')).not.toBeNull();

  await click(field("Live tail"));
  await act(async () => FakeEventSource.last?.emit("call-log"));
  await settle();
  expect(logRequests().length).toBe(before + 1);
});

test("verify shows whether the chain is intact", async () => {
  await open();
  await click(button("Verify"));
  expect(container.textContent).toContain("intact");
  expect(container.textContent).toContain("8 rows");

  verification = { ok: false, rows: 0, problem: "the call log was changed outside addition" };
  await click(button("Verify"));
  expect(container.textContent).toContain("the call log was changed outside addition");
});

test("a reconnected event stream refreshes the list in the background", async () => {
  await open();
  const before = logRequests().length;
  pages.set("", { calls: [call("missed"), call("json")], next: null });
  await act(async () => FakeEventSource.last?.emit("ready"));
  await settle();
  expect(logRequests().length).toBeGreaterThan(before);
  expect(logRequests().at(-1)?.background).toBe(true);
  expect(container.querySelector('[data-call="missed"]')).not.toBeNull();
});

test("new filters drop the old cursor and any answer for the old filters", async () => {
  await open();
  expect(button("Load more").disabled).toBe(false);
  pages.set("app=drive", { calls: [call("drive1", { app: "google-drive" })], next: null });
  holding.add("/api/v1/log").add("/api/v1/log?app=drive");

  await act(async () => FakeEventSource.last?.emit("call-log"));
  await type(field("App"), "drive");
  await click(button("Apply"));
  const more = [...container.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Load more");
  expect(more === undefined || more.disabled).toBe(true);

  await release("/api/v1/log?app=drive");
  await release("/api/v1/log");
  const rows = [...container.querySelectorAll("[data-call]")].map((r) => r.getAttribute("data-call"));
  expect(rows).toEqual(["drive1"]);
  expect([...container.querySelectorAll("button")].some((b) => b.textContent?.trim() === "Load more")).toBe(false);
});

test("an open call still in flight refreshes on new log events until it closes", async () => {
  const started = (details.json as { events: object[] }).events[0];
  const finished = (details.json as { events: object[] }).events[1];
  details.open = { call_id: "open", outcome: "incomplete", events: [started] };
  pages.set("", { calls: [call("open", { outcome: "incomplete", status: 0 })], next: null });
  await open();
  await openCall("open");
  expect(container.textContent).toContain("Only the start was logged");

  details.open = { call_id: "open", outcome: "finished", events: [started, finished] };
  await act(async () => FakeEventSource.last?.emit("call-log"));
  await settle();
  expect(container.textContent).not.toContain("Only the start was logged");
  expect(container.textContent).toContain("401 → 200");

  const shown = requests.filter((r) => r.path === "/api/v1/log/open").length;
  await act(async () => FakeEventSource.last?.emit("call-log"));
  await settle();
  expect(requests.filter((r) => r.path === "/api/v1/log/open").length).toBe(shown);
  delete details.open;
});

test("a live refresh drops the cursor of the list it replaces", async () => {
  await open();
  expect(button("Load more").disabled).toBe(false);
  holding.add("/api/v1/log");
  await act(async () => FakeEventSource.last?.emit("call-log"));
  await settle();
  const more = [...container.querySelectorAll("button")].find((b) => b.textContent?.trim() === "Load more");
  expect(more === undefined || more.disabled).toBe(true);
  await release("/api/v1/log");
  expect(button("Load more").disabled).toBe(false);
});

async function logged(times = 1) {
  for (let i = 0; i < times; i++) await act(async () => FakeEventSource.last?.emit("call-log"));
  await settle();
}

const shownRows = () => [...container.querySelectorAll("[data-call]")].map((r) => r.getAttribute("data-call"));

test("a burst of live events keeps one request in flight and queues one follow-up", async () => {
  await open();
  holding.add("/api/v1/log");
  const before = logRequests().length;
  pages.set("", { calls: [call("first"), call("json")], next: null });
  await logged(3);
  expect(logRequests().length).toBe(before + 1);

  pages.set("", { calls: [call("second"), call("first"), call("json")], next: null });
  await release("/api/v1/log");
  expect(shownRows()).toEqual(["first", "json"]);
  expect(logRequests().length).toBe(before + 2);

  await logged(2);
  await release("/api/v1/log");
  expect(shownRows()).toEqual(["second", "first", "json"]);
  expect(logRequests().length).toBe(before + 3);
});

test("events during the first load do not keep the list from showing", async () => {
  holding.add("/api/v1/log");
  await open();
  await logged(2);
  expect(logRequests().length).toBe(1);
  await release("/api/v1/log");
  expect(shownRows()).toEqual(["json", "binary"]);
});

test("turning live tail off drops the queued follow-up", async () => {
  await open();
  holding.add("/api/v1/log");
  const before = logRequests().length;
  await logged(2);
  await click(field("Live tail"));
  await release("/api/v1/log");
  expect(logRequests().length).toBe(before + 1);
});

test("an open call renders under a stream of events with slow answers", async () => {
  const started = (details.json as { events: object[] }).events[0];
  details.open = { call_id: "open", outcome: "incomplete", events: [started] };
  pages.set("", { calls: [call("open", { outcome: "incomplete", status: 0 })], next: null });
  await open();
  holding.add("/api/v1/log/open");
  await openCall("open");
  await logged(3);
  const asked = () => requests.filter((r) => r.path === "/api/v1/log/open").length;
  expect(asked()).toBe(1);
  await release("/api/v1/log/open");
  expect(container.textContent).toContain("Only the start was logged");
  expect(asked()).toBe(2);
  delete details.open;
});

test("a call listed again on a further page replaces the row already shown", async () => {
  pages.set("", { calls: [call("json"), call("slow", { outcome: "incomplete", status: 0 })], next: "17.20" });
  pages.set("cursor=17.20", { calls: [call("slow", { start_purged: true }), call("old")], next: null });
  await open();
  await click(button("Load more"));
  expect(shownRows()).toEqual(["json", "slow", "old"]);
  expect(container.textContent).toContain("start purged");
});

test("loading older calls pauses live tail, so they stay on screen", async () => {
  pages.set("", { calls: [call("json")], next: "17" });
  pages.set("cursor=17", { calls: [call("older")], next: null });
  await open();
  await click(button("Load more"));
  const asked = logRequests().length;
  await logged(2);
  expect((field("Live tail") as HTMLInputElement).checked).toBe(false);
  expect(logRequests().length).toBe(asked);
  expect(shownRows()).toEqual(["json", "older"]);
});

test("a call view drops its error once a later refresh succeeds", async () => {
  pages.set("", { calls: [call("late", { outcome: "incomplete", status: 0 })], next: null });
  await open();
  await openCall("late");
  expect(container.textContent).toContain("no such route");

  const started = (details.json as { events: object[] }).events[0];
  details.late = { call_id: "late", outcome: "incomplete", events: [started] };
  await logged();
  expect(container.textContent).not.toContain("no such route");
  expect(container.textContent).toContain("Only the start was logged");
  delete details.late;
});
