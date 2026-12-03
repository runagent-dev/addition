import type { ReactNode } from "react";

// Markdown renders the subset the embedded guide uses, as React elements only: headings, paragraphs, flat lists,
// fenced code, tables, inline code, bold and links. Anything else stays text.
export function Markdown({ source }: { source: string }) {
  return <>{blocks(source.split("\n"))}</>;
}

const fence = /^```/;
const heading = /^(#{1,3}) (.*)$/;
const listItem = /^(?:- |(\d+)\. )(.*)$/;
const startsBlock = (line: string) => fence.test(line) || heading.test(line) || listItem.test(line) || line.startsWith("|");

function blocks(lines: string[]): ReactNode[] {
  const out: ReactNode[] = [];
  let at = 0;
  const takeWhile = (wanted: (line: string) => boolean) => {
    const taken = [];
    while (at < lines.length && wanted(lines[at]!)) taken.push(lines[at++]!);
    return taken;
  };
  while (at < lines.length) {
    const line = lines[at]!;
    const key = at;
    const title = heading.exec(line);
    const item = listItem.exec(line);
    if (fence.test(line)) {
      at++;
      out.push(<pre key={key}>{takeWhile((l) => !fence.test(l)).join("\n")}</pre>);
      at++;
    } else if (title) {
      at++;
      const Heading = (["h3", "h4", "h5"] as const)[title[1]!.length - 1]!;
      out.push(<Heading key={key}>{inline(title[2]!)}</Heading>);
    } else if (item) {
      const ordered = item[1] !== undefined;
      const items = takeWhile((l) => {
        const next = listItem.exec(l);
        return next !== null && (next[1] !== undefined) === ordered;
      }).map((l, i) => <li key={i}>{inline(listItem.exec(l)![2]!)}</li>);
      out.push(
        ordered ? (
          <ol key={key} start={Number(item[1])}>
            {items}
          </ol>
        ) : (
          <ul key={key}>{items}</ul>
        ),
      );
    } else if (line.startsWith("|")) {
      out.push(<Table key={key} rows={takeWhile((l) => l.startsWith("|"))} />);
    } else if (line.trim() === "") {
      at++;
    } else {
      const text = takeWhile((l) => l.trim() !== "" && !startsBlock(l)).join(" ");
      out.push(<p key={key}>{inline(text)}</p>);
    }
  }
  return out;
}

// Each pipe starts a cell, empty or not; one inside a code span belongs to its cell.
const cells = (row: string) =>
  ("|" + row.trim().replace(/^\||\|$/g, "")).match(/\|(?:`[^`]*`|[^|])*/g)!.map((c) => c.slice(1).trim());

const isRule = (row: string) => /^[|\s:-]+$/.test(row);

function Table({ rows }: { rows: string[] }) {
  const headed = rows.length > 1 && isRule(rows[1]!);
  const body = headed ? rows.slice(2) : rows;
  return (
    <div className="table-scroll">
      <table>
        {headed && (
          <thead>
            <tr>
              {cells(rows[0]!).map((c, i) => (
                <th key={i}>{inline(c)}</th>
              ))}
            </tr>
          </thead>
        )}
        <tbody>
          {body.map((row, i) => (
            <tr key={i}>
              {cells(row).map((c, j) => (
                <td key={j}>{inline(c)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// Code, bold, then links and images; the first to start wins. A link part stops at "[" to keep matching linear.
const span = /`([^`]+)`|\*\*((?:`[^`]*`|[^*`])+)\*\*|(!?)\[([^[\]]*)\]\(([^)\s[]*)\)/g;

function inline(text: string): ReactNode[] {
  const out: ReactNode[] = [];
  let done = 0;
  for (const match of text.matchAll(span)) {
    const [whole, code, bold, image, label, url] = match;
    out.push(text.slice(done, match.index));
    done = match.index + whole.length;
    const key = match.index;
    if (code !== undefined) out.push(<code key={key}>{code}</code>);
    else if (bold !== undefined) out.push(<strong key={key}>{inline(bold)}</strong>);
    else if (image || !isHTTPS(url!)) out.push(label!);
    else
      out.push(
        <ExternalLink key={key} url={url!}>
          {label}
        </ExternalLink>,
      );
  }
  out.push(text.slice(done));
  return out;
}

export const isHTTPS = (url: string) => /^https:\/\//i.test(url);

export function ExternalLink({ url, children }: { url: string; children: ReactNode }) {
  return (
    <a href={url} target="_blank" rel="noreferrer noopener">
      {children}
    </a>
  );
}
