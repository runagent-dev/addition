// Indenting grows with depth, so a small body can expand into more text than a page can hold.
const maxDepth = 64;
const maxIndented = 4 << 20;

// A string, a punctuator, or a number or literal, each kept exactly as written.
const token = /"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\],:]|[^\s"{}[\],:]+/g;

// pretty indents a JSON body; other text, and a body too large once indented, is left as it is.
export function pretty(text: string): string {
  const start = text.trimStart()[0];
  if ((start !== "{" && start !== "[") || !isJSON(text)) return text;
  return indented(text) ?? text;
}

// indented lays out the tokens of valid JSON without parsing its values, which would round numbers and merge repeated keys.
function indented(text: string): string | undefined {
  let out = "";
  let depth = 0;
  let opened = false;
  const newline = () => "\n" + "  ".repeat(Math.max(depth, 0));
  for (const [part] of text.matchAll(token)) {
    if (part === "}" || part === "]") {
      depth--;
      out += opened ? part : newline() + part;
      opened = false;
    } else {
      if (opened) out += newline();
      opened = part === "{" || part === "[";
      if (opened) depth++;
      out += part === "," ? part + newline() : part === ":" ? ": " : part;
    }
    if (depth > maxDepth || out.length > maxIndented) return undefined;
  }
  return out;
}

function isJSON(text: string): boolean {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}
