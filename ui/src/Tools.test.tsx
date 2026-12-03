import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "./App";
import type { Account } from "./api";
import { ToolsPage } from "./Tools";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

class FakeEventSource {
  static readonly CLOSED = 2;
  readyState = 1;
  addEventListener() {}
  close() {}
}

const doctor = { ok: true, version: "1.2.3", home: "/data", checks: [], next: null };
const setup = { initialized: true, can_init: false, problem: null, key_file_supported: true, master_key_from_env: true, secrets_allowed: true };
const account = (provider: string, alias: string, isDefault = false) => ({
  provider,
  alias,
  identity: `${alias}@example.com`,
  method: "oauth2",
  status: "active",
  default: isDefault,
});

const xss = `<script>window.pwned = 1</script><img src=x onerror="window.pwned = 1">`;

const result = (op: string, effect: string) => ({ op, app: "gmail", summary: `Does ${op}`, effect, method: "GET", path: "/x", required: [] });
const apps = { query: "", total: 0, results: [], apps: [{ app: "gmail", operations: 79, effects: { read: 30 } }] };

const listOp = {
  op: "gmail.users.messages.list",
  app: "gmail",
  summary: "Lists messages.",
  method: "GET",
  path: "/gmail/v1/users/{userId}/messages",
  effect: "read",
  scopes_any_of: [],
  params: [
    { name: "userId", in: "path", type: "string", required: true, default: "me" },
    { name: "id", in: "path", type: "string", required: true },
    { name: "q", in: "query", type: "string", required: false, description: xss },
    { name: "format", in: "query", type: "string", required: false, enum: ["full", "raw"] },
    { name: "includeSpamTrash", in: "query", type: "boolean", required: false },
    { name: "labelIds", in: "query", type: "string[]", required: false },
  ],
  call: "addition call gmail -a <alias> GET /gmail/v1/users/me/messages",
  docs: "https://developers.google.com/gmail/api",
};

const sendOp = {
  op: "gmail.users.messages.send",
  app: "gmail",
  summary: "Sends a message.",
  method: "POST",
  path: "/gmail/v1/users/{userId}/messages/send",
  effect: "write",
  scopes_any_of: [],
  params: [{ name: "userId", in: "path", type: "string", required: true, default: "me" }],
  // The keys `addition describe` prints for a body.
  body: { Schema: "Message", Fields: [{ Name: "raw", Type: "string" }] },
  call: "addition call gmail -a <alias> POST /gmail/v1/users/me/messages/send",
};

let requests: { method: string; path: string; body?: any; background: boolean }[];
let callAnswer: { status: number; body: unknown };
let held: (() => void) | undefined;
let holdCall: boolean;
let container: HTMLDivElement;
let root: Root;

function reply(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

function answerFor(method: string, path: string, body: any): Promise<Response> {
  if (path === "/api/v1/doctor") return reply(200, doctor);
  if (path === "/api/v1/accounts")
    return reply(200, [account("gmail", "home"), account("gmail", "work", true), account("google-drive", "files")]);
  if (path === "/api/v1/setup") return reply(200, setup);
  if (path === "/api/v1/operations") return reply(200, apps);
  if (path.startsWith("/api/v1/operations?"))
    return reply(200, { query: "send", total: 2, results: [result(listOp.op, "read"), result(sendOp.op, "write")] });
  if (path === `/api/v1/operations/${listOp.op}`) return reply(200, listOp);
  if (path === `/api/v1/operations/${sendOp.op}`) return reply(200, sendOp);
  if (method === "POST" && path.endsWith("/preview"))
    return reply(200, {
      op: sendOp.op,
      app: "gmail",
      account: body.account,
      connection: "connection-1",
      identity: "server-says@example.com",
      digest: "digest-1",
      effect: "write",
      method: "POST",
      url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send",
      body: body.body,
    });
  if (method === "POST" && path.endsWith("/call")) return reply(callAnswer.status, callAnswer.body);
  return reply(404, { error: { code: "not-found", message: "no such route" } });
}

beforeEach(() => {
  window.location.hash = "#tools";
  requests = [];
  holdCall = false;
  held = undefined;
  callAnswer = {
    status: 200,
    body: {
      request: { method: "GET", url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/m1" },
      status: 200,
      headers: { "Content-Type": ["application/json"] },
      body: { text: '{"id":"m1"}', bytes: 11 },
    },
  };
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      const method = init?.method ?? "GET";
      const body = init?.body ? JSON.parse(init.body as string) : undefined;
      requests.push({ method, path, body, background: new Headers(init?.headers).get("X-Addition-Background") === "1" });
      const answer = answerFor(method, path, body);
      if (holdCall && path.endsWith("/call")) return new Promise<Response>((resolve) => (held = () => resolve(answer)));
      return answer;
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

async function open() {
  await act(async () => root.render(<App />));
  await settle();
}

function button(label: string): HTMLButtonElement {
  const found = [...container.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);
  if (!found) throw new Error(`no button ${label}`);
  return found;
}

function field<T extends HTMLElement = HTMLInputElement>(label: string): T {
  const found = container.querySelector<T>(`[aria-label="${label}"]`);
  if (!found) throw new Error(`no field ${label}`);
  return found;
}

async function type(el: HTMLElement, value: string) {
  const proto = Object.getPrototypeOf(el);
  Object.getOwnPropertyDescriptor(proto, "value")?.set?.call(el, value);
  await act(async () => el.dispatchEvent(new Event(el instanceof HTMLSelectElement ? "change" : "input", { bubbles: true })));
}

async function click(el: Element) {
  await act(async () => (el as HTMLElement).click());
  await settle();
}

async function openOperation(id: string) {
  await open();
  await type(field("Search operations"), "send");
  await click(button("Search"));
  const row = container.querySelector(`[data-op="${id}"]`);
  if (!row) throw new Error(`no result ${id}`);
  await click(row);
}

const posts = () => requests.filter((r) => r.method === "POST");

test("with no query lists the apps, then searches with the app and effect filters", async () => {
  await open();
  expect(container.querySelector('[data-app="gmail"]')?.textContent).toContain("79");
  await type(field("Search operations"), "list mail");
  await type(field("App"), "gmail");
  await type(field("Effect"), "read");
  await click(button("Search"));
  expect(requests.at(-1)?.path).toBe("/api/v1/operations?q=list+mail&app=gmail&effect=read");
  expect([...container.querySelectorAll("[data-op]")].map((r) => r.getAttribute("data-op"))).toEqual([listOp.op, sendOp.op]);
});

test("the form follows the operation's schema, with only that app's accounts", async () => {
  await openOperation(listOp.op);
  const accounts = field<HTMLSelectElement>("Account");
  expect([...accounts.options].map((o) => o.value)).toEqual(["home", "work"]);
  expect(accounts.value).toBe("work");
  expect(field("id").required).toBe(true);
  expect(field("q").required).toBe(false);
  expect(field("userId").placeholder).toBe("me");
  expect(field("userId").required).toBe(false);
  expect([...field<HTMLSelectElement>("format").options].map((o) => o.value)).toEqual(["", "full", "raw"]);
  expect([...field<HTMLSelectElement>("includeSpamTrash").options].map((o) => o.value)).toEqual(["", "true", "false"]);
  expect(field("labelIds").tagName).toBe("TEXTAREA");
  expect(container.querySelector('[aria-label="Body"]')).toBeNull();
  expect(container.querySelector("script")).toBeNull();
  expect(container.querySelector("img[onerror]")).toBeNull();
  const docs = [...container.querySelectorAll("a")].find((a) => a.href.startsWith("https://developers.google.com"));
  expect(docs?.rel).toBe("noreferrer noopener");
});

test("a read is sent at once, as a person's action, and its response shown", async () => {
  await openOperation(listOp.op);
  await type(field("id"), "m1");
  await type(field("format"), "raw");
  await type(field("labelIds"), "INBOX\n\nSTARRED\n");
  await click(button("Send"));
  expect(posts()).toEqual([
    {
      method: "POST",
      path: `/api/v1/operations/${listOp.op}/call`,
      body: { account: "work", params: { id: ["m1"], format: ["raw"], labelIds: ["INBOX", "STARRED"] } },
      background: false,
    },
  ]);
  const text = container.textContent ?? "";
  expect(text).toContain("200");
  expect(text).toContain("Content-Type: application/json");
  expect([...container.querySelectorAll("pre")].map((p) => p.textContent)).toContain(JSON.stringify({ id: "m1" }, null, 2));
});

test("a write shows what will be sent and waits for confirmation", async () => {
  await openOperation(sendOp.op);
  expect(container.textContent).toContain("Body (JSON, Message)");
  expect(container.textContent).toContain("Fields: raw (string)");
  await type(field("Body"), '{"raw":"aGk"}');
  await click(button("Review"));
  expect(posts().map((r) => r.path)).toEqual([`/api/v1/operations/${sendOp.op}/preview`]);
  const confirm = container.querySelector(".confirm")?.textContent ?? "";
  expect(confirm).toContain("POST");
  expect(confirm).toContain("https://gmail.googleapis.com/gmail/v1/users/me/messages/send");
  expect(confirm).toContain("gmail:work");
  expect(confirm).toContain("server-says@example.com");
  expect(confirm).toContain('"raw"');

  await type(field("Body"), '{"raw":"other"}');
  expect(container.querySelector(".confirm")).toBeNull();

  await click(button("Review"));
  await click(button("Cancel"));
  expect(container.querySelector(".confirm")).toBeNull();
  expect(posts().some((r) => r.path.endsWith("/call"))).toBe(false);

  await click(button("Review"));
  await click(button("Confirm and send"));
  expect(posts().at(-1)).toMatchObject({
    path: `/api/v1/operations/${sendOp.op}/call`,
    body: { account: "work", params: {}, body: '{"raw":"other"}', confirm: true, connection: "connection-1", digest: "digest-1" },
  });
  expect(container.querySelector(".confirm")).toBeNull();
});

test("one call is in flight at a time", async () => {
  holdCall = true;
  await openOperation(listOp.op);
  await type(field("id"), "m1");
  await click(button("Send"));
  expect(button("Sending…").disabled).toBe(true);
  await click(button("Sending…"));
  expect(posts()).toHaveLength(1);
  await act(async () => held?.());
  await settle();
  expect(button("Send").disabled).toBe(false);
});

test("a response is shown as text, with its error, and a binary or cut body is described", async () => {
  callAnswer.body = {
    request: { method: "GET", url: "https://gmail.googleapis.com/x" },
    status: 404,
    headers: { "X-Note": [xss] },
    body: { text: xss, bytes: 300000, truncated: true, shown_bytes: 80 },
    error: { code: "upstream-error", message: "HTTP 404" },
    notices: ["log-failed"],
  };
  await openOperation(listOp.op);
  await type(field("id"), "m1");
  await click(button("Send"));
  let text = container.textContent ?? "";
  expect(text).toContain("404");
  expect(text).toContain("upstream-error");
  expect(text).toContain(xss);
  expect(text).toContain("first 80 of 300000 bytes");
  expect(text).toContain("log-failed");
  expect(container.querySelector("script")).toBeNull();
  expect((window as { pwned?: number }).pwned).toBeUndefined();

  callAnswer.body = {
    request: { method: "GET", url: "https://gmail.googleapis.com/x" },
    status: 200,
    headers: { "Content-Type": ["application/pdf"] },
    body: { bytes: 5009, binary: true },
  };
  await click(button("Send"));
  text = container.textContent ?? "";
  expect(text).toContain("application/pdf");
  expect(text).toContain("5009 bytes");
});

test("a call that got no response says why", async () => {
  callAnswer = { status: 409, body: { error: { code: "needs-reauth", message: "gmail:work must be reconnected" } } };
  await openOperation(listOp.op);
  await type(field("id"), "m1");
  await click(button("Send"));
  expect(container.textContent).toContain("gmail:work must be reconnected");
});

test("a lost connection warns that the call may still have been sent", async () => {
  await openOperation(listOp.op);
  await type(field("id"), "m1");
  vi.stubGlobal(
    "fetch",
    vi.fn(() => Promise.reject(new TypeError("Failed to fetch"))),
  );
  await click(button("Send"));
  expect(container.textContent).toContain("Failed to fetch");
  expect(container.textContent).toContain("check Activity before sending again");
});

async function confirmAgainst(answer: () => Promise<Response>) {
  await openOperation(sendOp.op);
  await click(button("Review"));
  vi.stubGlobal("fetch", vi.fn(answer));
  await click(button("Confirm and send"));
}

const failure = (status: number, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify({ error: { code: "network", message: "the connection broke" } }), { status, headers });

test.each([
  ["a provider that stopped answering", () => Promise.resolve(failure(502))],
  ["a gateway in front of the server", () => Promise.resolve(new Response("<html>timeout</html>", { status: 504 }))],
  ["an answer cut off on the way", () => Promise.resolve(new Response('{"status":', { status: 200 }))],
])("a write that failed after %s warns before it is sent again", async (_, answer) => {
  await confirmAgainst(answer);
  expect(container.textContent).toContain("check Activity before sending again");
});

test("a write known not to have been sent does not warn", async () => {
  await confirmAgainst(() => Promise.resolve(failure(409, { "Addition-Not-Sent": "1" })));
  expect(container.textContent).toContain("the connection broke");
  expect(container.textContent).not.toContain("check Activity before sending again");
});

test("a preview in progress does not claim to be sending", async () => {
  await openOperation(sendOp.op);
  vi.stubGlobal(
    "fetch",
    vi.fn(() => new Promise<Response>(() => {})),
  );
  await click(button("Review"));
  expect(button("Checking…").disabled).toBe(true);
});

test("an app with no account says so instead of offering to send", async () => {
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string) => (path === "/api/v1/accounts" ? reply(200, []) : answerFor("GET", path, undefined))),
  );
  await openOperation(listOp.op);
  expect(container.textContent).toContain("No gmail account is connected");
  expect(() => button("Send")).toThrow();
});

async function showTools(accounts: Account[]) {
  await act(async () => root.render(<ToolsPage accounts={accounts} />));
  await settle();
}

async function reviewAs(accounts: Account[]) {
  await showTools(accounts);
  await type(field("Search operations"), "send");
  await click(button("Search"));
  await click(container.querySelector(`[data-op="${sendOp.op}"]`)!);
  await click(button("Review"));
}

const work = account("gmail", "work", true);

test("a change to the accounts withdraws a confirmation, for good", async () => {
  await reviewAs([work]);
  expect(container.querySelector(".confirm")).not.toBeNull();
  await showTools([{ ...work }]);
  expect(container.querySelector(".confirm")).not.toBeNull();
  await showTools([{ ...work, identity: "someone-else@example.com" }]);
  expect(container.querySelector(".confirm")).toBeNull();
  await showTools([work]);
  expect(container.querySelector(".confirm")).toBeNull();
  await click(button("Review"));
  await showTools([]);
  await showTools([work]);
  expect(container.querySelector(".confirm")).toBeNull();
});

test("a preview that answers after the accounts changed offers no confirmation", async () => {
  await showTools([work]);
  await type(field("Search operations"), "send");
  await click(button("Search"));
  await click(container.querySelector(`[data-op="${sendOp.op}"]`)!);
  let answer: (() => void) | undefined;
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      const response = answerFor("POST", path, JSON.parse(init!.body as string));
      return new Promise<Response>((resolve) => (answer = () => resolve(response)));
    }),
  );
  await click(button("Review"));
  await showTools([{ ...work, updated_at: "2026-12-03T10:00:00Z" }]);
  await act(async () => answer?.());
  await settle();
  expect(container.querySelector(".confirm")).toBeNull();
});

test("a body that was not read to its end does not claim to know its size", async () => {
  const answered = (body: object) => ({
    request: { method: "GET", url: "https://gmail.googleapis.com/x" },
    status: 500,
    headers: { "Content-Type": ["application/octet-stream"] },
    body,
  });
  callAnswer.body = answered({ bytes: 1048614, binary: true, truncated: true, partial: true });
  await openOperation(listOp.op);
  await type(field("id"), "m1");
  await click(button("Send"));
  expect(container.textContent).toContain("at least 1048614 bytes");
  callAnswer.body = answered({ text: "aaa", bytes: 1048614, truncated: true, partial: true, shown_bytes: 3 });
  await click(button("Send"));
  expect(container.textContent).toContain("first 3 of at least 1048614 bytes");
});

const sendCall = () => ({ method: "POST", url: "https://gmail.googleapis.com/gmail/v1/users/me/messages/send" });

async function confirmSend() {
  await type(field("Body"), '{"raw":"aGk"}');
  await click(button("Review"));
  await click(button("Confirm and send"));
}

test.each([
  ["a server error", 503, { code: "upstream-error", message: "HTTP 503" }, true],
  ["a response that failed after success", 200, { code: "network", message: "read timed out" }, true],
  ["a rejection", 400, { code: "upstream-error", message: "HTTP 400" }, false],
])("a write answered with %s says whether to check Activity first", async (_, status, error, warns) => {
  callAnswer.body = { request: sendCall(), status, error };
  await openOperation(sendOp.op);
  await confirmSend();
  expect((container.textContent ?? "").includes("check Activity before sending again")).toBe(warns);
});

test("a write still being sent cannot be sent again after leaving its form", async () => {
  holdCall = true;
  await openOperation(sendOp.op);
  await confirmSend();
  await click(button("← Operations"));
  await click(container.querySelector(`[data-op="${sendOp.op}"]`)!);
  await type(field("Body"), '{"raw":"aGk"}');
  expect(button("Review").disabled).toBe(true);
  expect(container.textContent).toContain("still being sent");

  await act(async () => held?.());
  await settle();
  expect(button("Review").disabled).toBe(false);
});
