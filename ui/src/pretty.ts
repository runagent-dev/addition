// Indenting grows with depth, so a small body can expand into more text than a page can hold.
const maxDepth = 64;
const maxIndented = 4 << 20;

// pretty indents a JSON body; other text, and a body too large once indented, is left as it is.
export function pretty(text: string): string {
  const start = text.trimStart()[0];
  if ((start !== "{" && start !== "[") || !fitsIndented(text)) return text;
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

function fitsIndented(text: string): boolean {
  let depth = 0;
  let size = text.length;
  let quoted = false;
  for (let i = 0; i < text.length && depth <= maxDepth && size <= maxIndented; i++) {
    const c = text[i];
    if (quoted) {
      if (c === "\\") i++;
      else if (c === '"') quoted = false;
    } else if (c === '"') {
      quoted = true;
    } else if (c === "{" || c === "[" || c === "}" || c === "]" || c === ",") {
      if (c === "{" || c === "[") depth++;
      else if (c !== ",") depth--;
      size += 1 + 2 * depth;
    }
  }
  return depth <= maxDepth && size <= maxIndented;
}
