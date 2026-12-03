import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  getCall,
  getLog,
  verifyLog,
  type CallDetail,
  type CallDetails,
  type CallEvent,
  type CallSummary,
  type HeaderMap,
  type LogFilters,
  type RecordedBody,
  type Verification,
} from "./api";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

const outcomes = ["finished", "failed", "refused", "incomplete", "2xx", "3xx", "4xx", "5xx"];

// Every logged value is rendered as React text, never as markup: a response may hold anything a server sent.
export function ActivityPage({ callsLogged }: { callsLogged: number }) {
  const [draft, setDraft] = useState<LogFilters>({});
  const [filters, setFilters] = useState<LogFilters>({});
  const [calls, setCalls] = useState<CallSummary[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [tail, setTail] = useState(true);
  const [selected, setSelected] = useState<string | null>(null);
  const [loadingMore, setLoadingMore] = useState(false);
  // latest numbers each first-page load; an answer, or a further page, from before the newest load is dropped.
  const latest = useRef(0);
  // A live event during a load queues one follow-up instead of superseding it, so slow answers still show.
  const busy = useRef(false);
  const queued = useRef(false);
  const tailing = useRef(tail);
  tailing.current = tail;

  // load replaces the list with the newest first page, dropping the old cursor at once.
  const load = useCallback(async function load(wanted: LogFilters, background: boolean) {
    const seq = ++latest.current;
    busy.current = true;
    queued.current = false;
    setNext(null);
    try {
      const page = await getLog(wanted, undefined, background);
      if (seq !== latest.current) return;
      setCalls(page.calls);
      setNext(page.next);
      setError(undefined);
    } catch (e) {
      if (seq === latest.current) setError(message(e));
    } finally {
      if (seq === latest.current) {
        setLoading(false);
        busy.current = false;
        if (queued.current && tailing.current) void load(wanted, true);
      }
    }
  }, []);

  useEffect(() => {
    void load(filters, false);
  }, [filters, load]);

  useEffect(() => {
    if (callsLogged === 0 || !tailing.current) return;
    if (busy.current) queued.current = true;
    else void load(filters, true);
    // Only a newly logged call reloads here; a filter change has its own effect.
  }, [callsLogged]);

  const more = async () => {
    if (!next || loadingMore) return;
    // A live refresh replaces the list with the newest page, so reading older calls pauses it.
    tailing.current = false;
    setTail(false);
    const seq = latest.current;
    setLoadingMore(true);
    try {
      const page = await getLog(filters, next);
      if (seq !== latest.current) return;
      setCalls((shown) => appendPage(shown, page.calls));
      setNext(page.next);
    } catch (e) {
      if (seq === latest.current) setError(message(e));
    } finally {
      setLoadingMore(false);
    }
  };

  const apply = (e: FormEvent) => {
    e.preventDefault();
    setNext(null);
    setFilters({ ...draft });
  };

  if (selected) return <CallView id={selected} callsLogged={callsLogged} onBack={() => setSelected(null)} />;

  return (
    <section className="card activity">
      <div className="activity-head">
        <h2>Activity</h2>
        <label className="choice">
          <input type="checkbox" aria-label="Live tail" checked={tail} onChange={(e) => setTail(e.target.checked)} /> Live tail
        </label>
      </div>
      <form className="filters" onSubmit={apply}>
        <FilterInput label="App" value={draft.app} placeholder="gmail" onChange={(app) => setDraft({ ...draft, app })} />
        <FilterInput label="Account" value={draft.account} placeholder="gmail:work" onChange={(account) => setDraft({ ...draft, account })} />
        <label>
          Outcome
          <select aria-label="Outcome" value={draft.status ?? ""} onChange={(e) => setDraft({ ...draft, status: e.target.value })}>
            <option value="">any</option>
            {outcomes.map((o) => (
              <option key={o} value={o}>
                {o}
              </option>
            ))}
          </select>
        </label>
        <FilterInput label="Agent" value={draft.agent} placeholder="claimed name" onChange={(agent) => setDraft({ ...draft, agent })} />
        <FilterInput label="Since" type="date" value={draft.since} onChange={(since) => setDraft({ ...draft, since })} />
        <FilterInput label="Until" type="date" value={draft.until} onChange={(until) => setDraft({ ...draft, until })} />
        <button type="submit" className="primary">
          Apply
        </button>
      </form>
      {error && <p className="banner banner-fail">{error}</p>}
      {loading ? (
        <p className="muted">Loading…</p>
      ) : calls.length === 0 ? (
        <p className="muted">
          No calls match. Agents' <code>addition call</code> and tool commands show up here as they run.
        </p>
      ) : (
        <ul className="calls">
          {calls.map((call) => (
            <CallRow key={call.call_id} call={call} onOpen={() => setSelected(call.call_id)} />
          ))}
        </ul>
      )}
      {next && (
        <button type="button" onClick={() => void more()} disabled={loadingMore}>
          Load more
        </button>
      )}
      <VerifyChain />
    </section>
  );
}

// appendPage adds a further page; a call listed again, as one that has since closed may be, replaces its row.
function appendPage(shown: CallSummary[], page: CallSummary[]): CallSummary[] {
  const again = new Map(page.map((call) => [call.call_id, call]));
  const kept = shown.map((call) => {
    const newer = again.get(call.call_id);
    again.delete(call.call_id);
    return newer ?? call;
  });
  return [...kept, ...again.values()];
}

function FilterInput(props: { label: string; value?: string; placeholder?: string; type?: string; onChange: (value: string) => void }) {
  return (
    <label>
      {props.label}
      <input
        aria-label={props.label}
        type={props.type ?? "text"}
        value={props.value ?? ""}
        placeholder={props.placeholder}
        onChange={(e) => props.onChange(e.target.value)}
      />
    </label>
  );
}

function CallRow({ call, onOpen }: { call: CallSummary; onOpen: () => void }) {
  return (
    <li>
      <button type="button" className="call" data-call={call.call_id} onClick={onOpen}>
        <span className="call-line">
          <OutcomeBadge outcome={call.outcome} status={call.status} />
          {call.start_purged && <span className="status status-skip">start purged</span>}
          <code>{call.method}</code>
          <span className="call-path">{call.path || call.host || ""}</span>
        </span>
        <span className="call-line muted">
          <time dateTime={call.started_at}>{when(call.started_at)}</time>
          <span>{call.account || call.app}</span>
          {call.outcome !== "incomplete" && call.outcome !== "refused" && <span>{call.duration_ms} ms</span>}
          {call.claimed_agent && <span>claimed: {call.claimed_agent}</span>}
        </span>
        {call.reason && <span className="call-line call-reason">{call.reason}</span>}
      </button>
    </li>
  );
}

function OutcomeBadge({ outcome, status }: { outcome: string; status?: number }) {
  const tone =
    outcome === "finished" ? (status && status >= 500 ? "fail" : status && status >= 400 ? "warn" : "ok") : outcome === "incomplete" ? "warn" : "fail";
  return (
    <span className={`status status-${tone}`}>
      {outcome}
      {outcome === "finished" && status ? ` ${status}` : ""}
    </span>
  );
}

function when(iso: string): string {
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? iso : date.toLocaleString();
}

function VerifyChain() {
  const [result, setResult] = useState<Verification | { failed: string }>();
  const [busy, setBusy] = useState(false);
  const verify = async () => {
    setBusy(true);
    try {
      setResult(await verifyLog());
    } catch (e) {
      setResult({ failed: message(e) });
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="verify">
      <button type="button" onClick={() => void verify()} disabled={busy}>
        Verify
      </button>
      {result &&
        ("failed" in result ? (
          <span className="banner banner-fail">Could not verify: {result.failed}</span>
        ) : result.ok ? (
          <span className="banner banner-ok">The hash chain is intact: {result.rows} rows.</span>
        ) : (
          <span className="banner banner-fail">The call log was tampered with: {result.problem}</span>
        ))}
    </div>
  );
}

// CallView shows one call, and fetches it again on each newly logged event while it has no closing event yet,
// with one request in flight and at most one queued behind it.
function CallView({ id, callsLogged, onBack }: { id: string; callsLogged: number; onBack: () => void }) {
  const [call, setCall] = useState<CallDetail>();
  const [error, setError] = useState<string>();
  const refresh = useRef(() => {});
  useEffect(() => {
    let current = true;
    let busy = false;
    let queued = false;
    let closed = false;
    const fetchCall = async (background: boolean) => {
      busy = true;
      queued = false;
      try {
        const answer = await getCall(id, background);
        if (!current) return;
        closed = answer.outcome !== "incomplete";
        setCall(answer);
        setError(undefined);
      } catch (e) {
        if (current) setError(message(e));
      } finally {
        busy = false;
        if (current && queued && !closed) void fetchCall(true);
      }
    };
    refresh.current = () => {
      if (busy) queued = true;
      else if (!closed) void fetchCall(true);
    };
    void fetchCall(false);
    return () => {
      current = false;
    };
  }, [id]);

  const seen = useRef(callsLogged);
  useEffect(() => {
    if (callsLogged === seen.current) return;
    seen.current = callsLogged;
    refresh.current();
  }, [callsLogged]);
  return (
    <section className="card activity">
      <div className="activity-head">
        <button type="button" onClick={onBack}>
          ← Calls
        </button>
        <h2>
          Call <code>{id}</code>
        </h2>
        {call && <OutcomeBadge outcome={call.outcome} status={call.events.find((e) => e.status)?.status} />}
      </div>
      {error && <p className="banner banner-fail">{error}</p>}
      {!call && !error && <p className="muted">Loading…</p>}
      {call?.outcome === "incomplete" && (
        <p className="banner banner-warn">Only the start was logged: the process ended or its output closed before a response.</p>
      )}
      {call?.events.map((event) => (
        <EventView key={event.id} event={event} />
      ))}
    </section>
  );
}

function EventView({ event }: { event: CallEvent }) {
  const d = event.details;
  return (
    <article className="event">
      <h3>
        {event.event} <time dateTime={event.at}>{when(event.at)}</time>
      </h3>
      <dl className="facts">
        {event.method && <Fact name="Request">{`${event.method} ${event.host ?? ""}${d?.path ?? ""}${d?.query ? `?${d.query}` : ""}`}</Fact>}
        {event.account && <Fact name="Account">{event.account}</Fact>}
        {event.operation && <Fact name="Operation">{event.operation}</Fact>}
        {event.status ? <Fact name="Status">{String(event.status)}</Fact> : null}
        {event.duration_ms ? <Fact name="Duration">{`${event.duration_ms} ms`}</Fact> : null}
        {event.claimed_agent && <Fact name="Agent (claimed)">{event.claimed_agent}</Fact>}
        {d && (d.cwd || d.parent_process) && <Fact name="Caller (observed)">{observed(d)}</Fact>}
        {d?.attempts && d.attempts.length > 0 && <Fact name="Attempts">{d.attempts.map((a) => (a === 0 ? "no response" : String(a))).join(" → ")}</Fact>}
        {d?.reason && <Fact name="Reason">{d.reason}</Fact>}
        {d?.error && <Fact name="Error">{d.error}</Fact>}
      </dl>
      {event.details_withheld && <p className="muted">Details were not stored: the vault's credentials could not be read to scrub them.</p>}
      {d?.request_headers && <HeadersView title="Request headers" headers={d.request_headers} />}
      {d?.request_body && <BodyView title="Request body" body={d.request_body} />}
      {d?.response_headers && <HeadersView title="Response headers" headers={d.response_headers} />}
      {d?.response_body && <BodyView title="Response body" body={d.response_body} />}
    </article>
  );
}

function observed(d: CallDetails): string {
  const parts = [];
  if (d.parent_process) parts.push(d.parent_pid ? `${d.parent_process} (pid ${d.parent_pid})` : d.parent_process);
  if (d.cwd) parts.push(`in ${d.cwd}`);
  return parts.join(" ");
}

function Fact({ name, children }: { name: string; children: string }) {
  return (
    <>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </>
  );
}

export function HeadersView({ title, headers }: { title: string; headers: HeaderMap }) {
  const lines = Object.entries(headers).flatMap(([name, values]) => values.map((v) => `${name}: ${v}`));
  if (lines.length === 0) return null;
  return (
    <>
      <h4>{title}</h4>
      <pre>{lines.join("\n")}</pre>
    </>
  );
}

function BodyView({ title, body }: { title: string; body: RecordedBody }) {
  const digest = body.sha256 ? `, sha256 ${body.sha256}` : "";
  let content;
  if (body.to_file) {
    content = <p className="muted">{`Written to a file with -o, not kept in the log: ${body.bytes} bytes${digest}.`}</p>;
  } else if (body.binary) {
    content = <p className="muted">{`Binary, not kept in the log: ${body.bytes} bytes${digest}.`}</p>;
  } else if (!body.text) {
    content = <p className="muted">{body.bytes ? `${body.bytes} bytes, not kept${digest}.` : "Empty."}</p>;
  } else {
    content = (
      <>
        <pre>{pretty(body.text)}</pre>
        {body.truncated && (
          <p className="muted">
            {body.shown_bytes
              ? `Showing the first ${body.shown_bytes} of ${body.bytes} bytes.`
              : `Truncated: the log keeps the first part of ${body.bytes} bytes.`}
          </p>
        )}
      </>
    );
  }
  return (
    <>
      <h4>{title}</h4>
      {content}
    </>
  );
}

// pretty indents a JSON body and leaves any other text as it is.
export function pretty(text: string): string {
  const start = text.trimStart()[0];
  if (start !== "{" && start !== "[") return text;
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}
