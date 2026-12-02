// @vitest-environment-options {"url": "http://box.tailnet.ts.net:8787/#accounts"}
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, test, vi } from "vitest";
import { App } from "./App";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

class QuietEventSource {
  static readonly CLOSED = 2;
  readyState = 1;
  addEventListener() {}
  close() {}
}

const answers: Record<string, unknown> = {
  "/api/v1/setup": { initialized: true, can_init: false, problem: null, key_file_supported: true, master_key_from_env: false, secrets_allowed: true },
  "/api/v1/doctor": { ok: true, version: "1", home: "/data", checks: [], next: null },
  "/api/v1/accounts": [],
  "/api/v1/clients": [],
  "/api/v1/providers": [
    { id: "gmail", name: "Gmail", auth_methods: ["oauth2"], default_method: "oauth2", identity_root: "google", token: null },
  ],
};

test("a plain-http page off loopback sends no secret even when the server would take it", async () => {
  expect(window.location.hostname).toBe("box.tailnet.ts.net");
  const writes: string[] = [];
  vi.stubGlobal("EventSource", QuietEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string, init?: RequestInit) => {
      if (init?.method && init.method !== "GET") writes.push(path);
      return Promise.resolve(new Response(JSON.stringify(answers[path] ?? {}), { status: 200 }));
    }),
  );
  const container = document.createElement("div");
  document.body.append(container);
  const root = createRoot(container);
  await act(async () => root.render(<App />));
  for (let i = 0; i < 20; i++) await act(async () => await Promise.resolve());

  const input = container.querySelector<HTMLInputElement>('[name="client-file"]')!;
  Object.defineProperty(input, "files", { value: [new File(["{}"], "client_secret.json")] });
  await act(async () => input.dispatchEvent(new Event("change", { bubbles: true })));
  for (let i = 0; i < 20; i++) await act(async () => await Promise.resolve());

  expect(writes).toEqual([]);
  expect(container.textContent).toContain("plain http");
  act(() => root.unmount());
  vi.unstubAllGlobals();
});
