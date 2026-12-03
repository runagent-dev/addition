import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { App } from "./App";
import { Markdown } from "./Markdown";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

class FakeEventSource {
  static readonly CLOSED = 2;
  readyState = 1;
  addEventListener() {}
  close() {}
}

const doctor = { ok: true, version: "1.2.3", home: "/data", checks: [], next: null };
const setup = { initialized: true, can_init: false, problem: null, key_file_supported: true, master_key_from_env: true, secrets_allowed: true };
const guide = {
  index: "Overview summary\n\n# Addition: overview\n\n## Topics\n",
  topics: [{ id: "gmail", summary: "Gmail recipes", command: "addition guide gmail" }],
};

let container: HTMLDivElement;
let root: Root;

function reply(status: number, body: unknown) {
  return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }));
}

beforeEach(() => {
  window.location.hash = "#guide";
  vi.stubGlobal("EventSource", FakeEventSource);
  vi.stubGlobal(
    "fetch",
    vi.fn((path: string) => {
      if (path === "/api/v1/doctor") return reply(200, doctor);
      if (path === "/api/v1/accounts") return reply(200, []);
      if (path === "/api/v1/setup") return reply(200, setup);
      if (path === "/api/v1/guide") return reply(200, guide);
      if (path === "/api/v1/guide/gmail") return reply(200, { id: "gmail", body: "Gmail recipes\n\n# Gmail\n" });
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

async function render(source: string) {
  await act(async () => root.render(<Markdown source={source} />));
}

const all = (selector: string) => [...container.querySelectorAll(selector)].map((e) => e.textContent);

test("lists the topics and reads one", async () => {
  await act(async () => root.render(<App />));
  await settle();
  expect(all("h3")).toContain("Addition: overview");
  const topic = container.querySelector<HTMLButtonElement>('[data-topic="gmail"]');
  expect(topic?.textContent).toBe("gmail");
  expect(topic?.title).toBe("Gmail recipes");
  await act(async () => topic?.click());
  await settle();
  expect(all(".guide-text h3")).toEqual(["Gmail"]);
});

test("renders what the guide uses", async () => {
  await render(
    [
      "# Title",
      "## Section",
      "A line with `code <x>` and **bold `inside`**,",
      "carried on.",
      "",
      "- one",
      "- two",
      "",
      "2. second",
      "3. third",
      "```bash",
      "# not a heading",
      "| not a table",
      "```",
      "| A | B |",
      "|---|---|",
      "| `x | y` | z |",
    ].join("\n"),
  );
  expect(all("h3")).toEqual(["Title"]);
  expect(all("h4")).toEqual(["Section"]);
  expect(all("p")).toEqual(["A line with code <x> and bold inside, carried on."]);
  expect(all("p strong")).toEqual(["bold inside"]);
  expect(all("ul li")).toEqual(["one", "two"]);
  expect(all("ol li")).toEqual(["second", "third"]);
  expect(container.querySelector("ol")?.getAttribute("start")).toBe("2");
  expect(all("pre")).toEqual(["# not a heading\n| not a table"]);
  expect(all("th")).toEqual(["A", "B"]);
  expect(all("td")).toEqual(["x | y", "z"]);
});

test("an empty table cell keeps its place", async () => {
  await render(["| A | B | C |", "|---|---|---|", "|  | two | |", "| one || three |"].join("\n"));
  expect(all("th")).toEqual(["A", "B", "C"]);
  expect(all("td")).toEqual(["", "two", "", "one", "", "three"]);
});

test("only https links are clickable, no image is loaded and no markup is interpreted", async () => {
  await render(
    [
      "[ok](https://example.com/a) [http](http://example.com) [js](javascript:alert(1)) [data](data:text/html,x) [rel](/api/v1/log)",
      "",
      "![remote](https://example.com/x.png)",
      "",
      `<script>window.pwned = 1</script><img src=x onerror="window.pwned = 1">`,
    ].join("\n"),
  );
  const links = [...container.querySelectorAll("a")];
  expect(links.map((a) => a.getAttribute("href"))).toEqual(["https://example.com/a"]);
  expect(links[0]?.getAttribute("rel")).toBe("noreferrer noopener");
  expect(container.querySelector("img")).toBeNull();
  expect(container.querySelector("script")).toBeNull();
  expect(container.textContent).toContain("remote");
  expect(container.textContent).toContain("<script>");
});

const shipped = import.meta.glob<string>("../../shared/guide/**/*.md", { query: "?raw", import: "default", eager: true });

test("every shipped guide page renders with no Markdown left showing", async () => {
  expect(Object.keys(shipped).length).toBeGreaterThan(10);
  for (const [file, source] of Object.entries(shipped)) {
    await render(source);
    const prose = container.cloneNode(true) as HTMLElement;
    prose.querySelectorAll("pre, code").forEach((e) => e.remove());
    expect(prose.textContent, file).not.toMatch(/```|\*\*|`|^\s*#|\|---/m);
  }
});

test("an earlier request for the same topic does not replace a later one", async () => {
  const held: ((body: string) => void)[] = [];
  const fetched = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation((path, init) => {
    if (path !== "/api/v1/guide/gmail") return fetched(path, init);
    return new Promise<Response>((resolve) => held.push((body) => void reply(200, { id: "gmail", body }).then(resolve)));
  });
  await act(async () => root.render(<App />));
  await settle();
  const press = async (selector: string) => {
    await act(async () => container.querySelector<HTMLButtonElement>(selector)?.click());
    await settle();
  };
  await press('[data-topic="gmail"]');
  await press(".topics button:first-child");
  await press('[data-topic="gmail"]');
  await act(async () => held[1]?.("# Newer"));
  await settle();
  await act(async () => held[0]?.("# Older"));
  await settle();
  expect(all(".guide-text h3")).toEqual(["Newer"]);
});

test("many unfinished links render in linear time", async () => {
  for (const source of ["[".repeat(200_000), "[](".repeat(70_000)]) {
    const started = performance.now();
    await render(source);
    expect(performance.now() - started).toBeLessThan(2000);
    expect(container.textContent).toBe(source);
  }
}, 120_000);
