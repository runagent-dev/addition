import { expect, test } from "vitest";
import { pretty } from "./pretty";

const nested = (depth: number, inner = "") => "[".repeat(depth) + inner + "]".repeat(depth);

test("indents a JSON body and leaves other text as it is", () => {
  expect(pretty('{"a":[1,{"b":"c"}]}')).toBe(JSON.stringify({ a: [1, { b: "c" }] }, null, 2));
  expect(pretty("not json")).toBe("not json");
  expect(pretty("[cut")).toBe("[cut");
});

test("brackets inside a string do not count as nesting", () => {
  const text = JSON.stringify({ a: "[".repeat(1000), b: 'quote " then {{{{' });
  expect(pretty(text)).toBe(JSON.stringify(JSON.parse(text), null, 2));
});

test("a body whose indented form would be far larger is left as it arrived", () => {
  const deep = nested(128 * 1024);
  expect(pretty(deep)).toBe(deep);
  const wide = nested(60, "1,".repeat(100_000) + "1");
  expect(pretty(wide)).toBe(wide);
});
