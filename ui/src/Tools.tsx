import { useEffect, useRef, useState, type FormEvent, useSyncExternalStore } from "react";
import { HeadersView } from "./Activity";
import {
  APIError,
  callOperation,
  getOperation,
  previewOperation,
  searchOperations,
  type Account,
  type AppCount,
  type CallResult,
  type Confirmation,
  type Effect,
  type Operation,
  type OperationForm,
  type OperationParam,
  type Preview,
  type SearchOutput,
} from "./api";
import { ExternalLink, isHTTPS } from "./Markdown";
import { pretty } from "./pretty";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

// Everything an operation or a response holds is rendered as React text, never as markup.
export function ToolsPage({ accounts }: { accounts: Account[] }) {
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <>
      <div hidden={selected !== null}>
        <Explorer onOpen={setSelected} />
      </div>
      {selected !== null && <OperationView key={selected} id={selected} accounts={accounts} onBack={() => setSelected(null)} />}
    </>
  );
}

function Explorer({ onOpen }: { onOpen: (op: string) => void }) {
  const [query, setQuery] = useState("");
  const [app, setApp] = useState("");
  const [effect, setEffect] = useState("");
  const [apps, setApps] = useState<AppCount[]>([]);
  const [found, setFound] = useState<SearchOutput>();
  const [error, setError] = useState<string>();
  const latest = useRef(0);

  const search = async (q: string, inApp: string, withEffect: string) => {
    const seq = ++latest.current;
    try {
      const answer = await searchOperations(q, inApp, withEffect);
      if (seq !== latest.current) return;
      setFound(answer);
      if (answer.apps && !answer.query) setApps(answer.apps);
      setError(undefined);
    } catch (e) {
      if (seq === latest.current) setError(message(e));
    }
  };

  useEffect(() => {
    void search("", "", "");
  }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void search(query, app, effect);
  };

  return (
    <section className="card">
      <h2>Tools</h2>
      <form className="filters" onSubmit={submit}>
        <label>
          What do you want to do?
          <input aria-label="Search operations" value={query} placeholder="send an email" onChange={(e) => setQuery(e.target.value)} />
        </label>
        <label>
          App
          <select aria-label="App" value={app} onChange={(e) => setApp(e.target.value)}>
            <option value="">any</option>
            {apps.map((a) => (
              <option key={a.app} value={a.app}>
                {a.app}
              </option>
            ))}
          </select>
        </label>
        <label>
          Effect
          <select aria-label="Effect" value={effect} onChange={(e) => setEffect(e.target.value)}>
            <option value="">any</option>
            <option value="read">read</option>
            <option value="write">write</option>
            <option value="destructive">destructive</option>
          </select>
        </label>
        <button type="submit" className="primary">
          Search
        </button>
      </form>
      {error && <p className="banner banner-fail">{error}</p>}
      {!found ? (
        !error && <p className="muted">Loading…</p>
      ) : !found.query ? (
        <ul className="calls">
          {found.apps?.map((a) => (
            <li key={a.app}>
              <button type="button" className="call" data-app={a.app} onClick={() => setApp(a.app)}>
                <strong>{a.app}</strong>
                <span className="muted">
                  {a.operations} operations
                  {Object.entries(a.effects).map(([name, count]) => ` · ${count} ${name}`)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      ) : found.results.length === 0 ? (
        <p className="muted">No operation matches. Try other words.</p>
      ) : (
        <>
          <ul className="calls">
            {found.results.map((r) => (
              <li key={r.op}>
                <button type="button" className="call" data-op={r.op} onClick={() => onOpen(r.op)}>
                  <span className="call-line">
                    <EffectBadge effect={r.effect} />
                    <code>{r.op}</code>
                  </span>
                  <span>{r.summary}</span>
                  <span className="call-line muted">
                    <code>
                      {r.method} {r.path}
                    </code>
                  </span>
                </button>
              </li>
            ))}
          </ul>
          {found.truncated && (
            <p className="muted">
              Showing {found.results.length} of {found.total}. Add words or filters to narrow them.
            </p>
          )}
        </>
      )}
    </section>
  );
}

const tones: Record<Effect, string> = { read: "ok", write: "warn", destructive: "fail" };

function EffectBadge({ effect }: { effect: Effect }) {
  return <span className={`status status-${tones[effect]}`}>{effect}</span>;
}

function OperationView({ id, accounts, onBack }: { id: string; accounts: Account[]; onBack: () => void }) {
  const [operation, setOperation] = useState<Operation>();
  const [error, setError] = useState<string>();
  useEffect(() => {
    getOperation(id).then(setOperation, (e) => setError(message(e)));
  }, [id]);
  return (
    <section className="card">
      <div className="activity-head">
        <button type="button" onClick={onBack}>
          ← Operations
        </button>
        <h2>
          <code>{id}</code>
        </h2>
        {operation && <EffectBadge effect={operation.effect} />}
      </div>
      {error && <p className="banner banner-fail">{error}</p>}
      {!operation && !error && <p className="muted">Loading…</p>}
      {operation && (
        <>
          <About operation={operation} />
          <TryIt operation={operation} accounts={accounts.filter((a) => a.provider === operation.app)} />
        </>
      )}
    </section>
  );
}

function About({ operation }: { operation: Operation }) {
  return (
    <>
      <p>{operation.summary}</p>
      <p className="call-line">
        <code>
          {operation.method} {operation.path}
        </code>
        {operation.docs && isHTTPS(operation.docs) && <ExternalLink url={operation.docs}>API documentation</ExternalLink>}
      </p>
      {operation.scopes_any_of.length > 0 && <p className="hint">Needs one of: {operation.scopes_any_of.join(", ")}</p>}
      <p className="hint">
        In a terminal: <code>{operation.call}</code>
      </p>
      {operation.upload_path && <p className="hint">Uploading a file is not offered here.</p>}
    </>
  );
}

// formFor is what the server is sent: empty fields are left out and a list takes one value per line.
function formFor(operation: Operation, account: string, values: Record<string, string>, body: string): OperationForm {
  const params: Record<string, string[]> = {};
  for (const p of operation.params) {
    const raw = values[p.name] ?? "";
    const list = (p.type.endsWith("[]") ? raw.split("\n") : [raw]).filter((v) => v !== "");
    if (list.length > 0) params[p.name] = list;
  }
  return body.trim() ? { account, params, body } : { account, params };
}

// Writes still being sent, by operation; leaving a form does not end one.
const writing = new Set<string>();
const writingWatchers = new Set<() => void>();

function setWriting(op: string, on: boolean) {
  if (on) writing.add(op);
  else writing.delete(op);
  writingWatchers.forEach((changed) => changed());
}

function watchWriting(changed: () => void) {
  writingWatchers.add(changed);
  return () => void writingWatchers.delete(changed);
}

// A write may have taken effect unless it plainly succeeded or the provider rejected it.
function mayHaveApplied({ status, error }: CallResult): boolean {
  if (status >= 400 && status < 500) return false;
  return status >= 300 || error !== undefined;
}

const checkFirst = "The call may have been sent: check Activity before sending again.";

function TryIt({ operation, accounts }: { operation: Operation; accounts: Account[] }) {
  const [chosen, setChosen] = useState<string>();
  const [values, setValues] = useState<Record<string, string>>({});
  const [body, setBody] = useState("");
  const [review, setReview] = useState<{ form: OperationForm; preview: Preview; accounts: string }>();
  const [result, setResult] = useState<CallResult>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState<"Checking…" | "Sending…">();
  const inFlight = useRef(false);
  const stillSending = useSyncExternalStore(watchWriting, () => writing.has(operation.op)) && busy === undefined;

  // A confirmation holds only for the accounts it was previewed against; a token refresh does not change them.
  const accountsNow = JSON.stringify(accounts.map(({ expires_at: _, ...rest }) => rest));
  const confirmable = review?.accounts === accountsNow ? review : undefined;
  useEffect(() => {
    if (review && !confirmable) setReview(undefined);
  }, [review, confirmable]);

  const preferred = (accounts.find((a) => a.default) ?? accounts[0])?.alias;
  const account = accounts.some((a) => a.alias === chosen) ? chosen : preferred;
  // The pick sticks, so a default changed elsewhere does not move it under the person.
  useEffect(() => {
    if (account !== chosen) setChosen(account);
  }, [account, chosen]);

  if (account === undefined) {
    return (
      <p className="banner banner-warn">
        No {operation.app} account is connected. Connect one on the <a href="#accounts">Accounts</a> page to try this.
      </p>
    );
  }
  const changes = operation.effect !== "read";

  const run = async (doing: NonNullable<typeof busy>, step: () => Promise<void>) => {
    if (inFlight.current) return;
    inFlight.current = true;
    setBusy(doing);
    setError(undefined);
    try {
      await step();
    } catch (e) {
      // A write is repeated only knowingly; a read only when the server never answered, as it may still be running.
      const maybeSent = doing === "Sending…" && (e instanceof APIError ? changes && !e.notSent : true);
      setError(maybeSent ? `${message(e)}. ${checkFirst}` : message(e));
    } finally {
      inFlight.current = false;
      setBusy(undefined);
    }
  };
  const send = (form: OperationForm, confirmed?: Confirmation) =>
    run("Sending…", async () => {
      setReview(undefined);
      setResult(undefined);
      const confirmation = confirmed && { confirm: true, connection: confirmed.connection, digest: confirmed.digest };
      if (changes) setWriting(operation.op, true);
      try {
        const answer = await callOperation(operation.op, { ...form, ...confirmation });
        setResult(answer);
        if (changes && mayHaveApplied(answer)) setError(checkFirst);
      } finally {
        if (changes) setWriting(operation.op, false);
      }
    });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (stillSending) return;
    const form = formFor(operation, account, values, body);
    if (!changes) void send(form);
    else
      void run("Checking…", async () =>
        setReview({ form, accounts: accountsNow, preview: await previewOperation(operation.op, form) }),
      );
  };
  // A confirmation is for what it shows, so any edit withdraws it.
  const edit = (change: () => void) => {
    setReview(undefined);
    change();
  };

  return (
    <>
      <h3>Try it</h3>
      <form onSubmit={submit}>
        <fieldset className="form" disabled={busy !== undefined}>
          <label>
            Account
            <select aria-label="Account" value={account} onChange={(e) => edit(() => setChosen(e.target.value))}>
              {accounts.map((a) => (
                <option key={a.alias} value={a.alias}>
                  {a.alias} ({a.identity})
                </option>
              ))}
            </select>
          </label>
          {operation.params.map((p) => (
            <ParamField
              key={p.name}
              param={p}
              value={values[p.name] ?? ""}
              onChange={(value) => edit(() => setValues({ ...values, [p.name]: value }))}
            />
          ))}
          {operation.body && (
            <label>
              Body (JSON, {operation.body.Schema})
              <textarea aria-label="Body" rows={8} spellCheck={false} value={body} onChange={(e) => edit(() => setBody(e.target.value))} />
              {operation.body.Fields && (
                <span className="hint">Fields: {operation.body.Fields.map((f) => `${f.Name} (${f.Type})`).join(", ")}</span>
              )}
            </label>
          )}
          <div className="actions">
            <button type="submit" className="primary" disabled={busy !== undefined || stillSending}>
              {busy ?? (changes ? "Review" : "Send")}
            </button>
          </div>
        </fieldset>
      </form>
      {error && <p className="banner banner-fail">{error}</p>}
      {stillSending && (
        <p className="banner banner-warn">
          This operation is still being sent. Its outcome will show in <a href="#activity">Activity</a>.
        </p>
      )}
      {confirmable && (
        <Confirm
          preview={confirmable.preview}
          onConfirm={() => void send(confirmable.form, confirmable.preview)}
          onCancel={() => setReview(undefined)}
        />
      )}
      {result && <Response result={result} />}
    </>
  );
}

function ParamField({ param, value, onChange }: { param: OperationParam; value: string; onChange: (value: string) => void }) {
  const required = param.required && !param.default;
  const list = param.type.endsWith("[]");
  const choices = param.enum ?? (param.type === "boolean" ? ["true", "false"] : undefined);
  const props = { "aria-label": param.name, required, value };
  let control;
  if (list) {
    control = <textarea {...props} rows={2} placeholder="one value per line" onChange={(e) => onChange(e.target.value)} />;
  } else if (choices) {
    control = (
      <select {...props} onChange={(e) => onChange(e.target.value)}>
        <option value="">{param.default ? `default: ${param.default}` : ""}</option>
        {choices.map((c) => (
          <option key={c} value={c}>
            {c}
          </option>
        ))}
      </select>
    );
  } else {
    control = <input {...props} placeholder={param.default ?? param.pattern} onChange={(e) => onChange(e.target.value)} />;
  }
  return (
    <label>
      <span>
        <code>{param.name}</code>{" "}
        <span className="hint">
          {param.in} · {param.type}
          {required && " · required"}
        </span>
      </span>
      {control}
      {list && param.enum && <span className="hint">One of: {param.enum.join(", ")}</span>}
      {param.description && <span className="hint">{param.description}</span>}
    </label>
  );
}

function Confirm({ preview, onConfirm, onCancel }: { preview: Preview; onConfirm: () => void; onCancel: () => void }) {
  return (
    <div className="confirm">
      <p>
        <strong>
          This {preview.effect === "destructive" ? "deletes or destroys data" : "changes data"} in {preview.app}:{preview.account} (
          {preview.identity || "identity unknown"}).
        </strong>
      </p>
      <p>
        <code>
          {preview.method} {preview.url}
        </code>
      </p>
      {preview.body ? <pre>{preview.body}</pre> : <p className="muted">No body.</p>}
      <div className="actions">
        <button type="button" className={preview.effect === "destructive" ? "danger" : "primary"} onClick={onConfirm}>
          Confirm and send
        </button>
        <button type="button" onClick={onCancel}>
          Cancel
        </button>
      </div>
    </div>
  );
}

function Response({ result }: { result: CallResult }) {
  const { status, body, headers, error, notices, request } = result;
  const tone = status >= 500 ? "fail" : status >= 300 ? "warn" : "ok";
  const size = body && `${body.partial ? "at least " : ""}${body.bytes} bytes`;
  let content;
  if (!body) {
    content = <p className="muted">No body shown.</p>;
  } else if (body.binary) {
    const type = headers?.["Content-Type"]?.join(", ") ?? "unknown type";
    content = <p className="muted">{`Binary (${type}), ${size}. Not shown.`}</p>;
  } else {
    content = (
      <>
        <pre>{pretty(body.text ?? "")}</pre>
        {body.truncated && <p className="muted">{`Showing the first ${body.shown_bytes ?? 0} of ${size}.`}</p>}
      </>
    );
  }
  return (
    <div className="response">
      <h3>
        Response <span className={`status status-${tone}`}>{status}</span>
      </h3>
      <p>
        <code>
          {request.method} {request.url}
        </code>
      </p>
      {error && (
        <p className="banner banner-fail">
          {error.code}: {error.message}
        </p>
      )}
      {notices?.map((notice) => (
        <p key={notice} className="banner banner-warn">
          Notice: {notice}
        </p>
      ))}
      {headers && <HeadersView title="Headers" headers={headers} />}
      <h4>Body</h4>
      {content}
      <p className="hint">
        Recorded in <a href="#activity">Activity</a> as claimed agent addition-ui.
      </p>
    </div>
  );
}
