import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import {
  addClient,
  APIError,
  checkAccount,
  completeOAuth,
  connectToken,
  getApps,
  getClients,
  getConnectionStatus,
  removeAccount,
  setDefault,
  startOAuth,
  type Account,
  type App,
  type Authorization,
  type Client,
  type Connection,
} from "./api";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
const refOf = (a: { provider: string; alias: string }) => `${a.provider}:${a.alias}`;
const titleCase = (id: string) => id.charAt(0).toUpperCase() + id.slice(1);

interface Notice {
  kind: "ok" | "warn" | "fail";
  text: string;
}

function NoticeBanner({ notice }: { notice?: Notice }) {
  if (!notice) return null;
  return (
    <p className={`banner banner-${notice.kind}`} role="status">
      {notice.text}
    </p>
  );
}

function connectedText(c: Connection) {
  const a = c.account;
  return a ? `Connected ${refOf(a)}${a.identity ? ` as ${a.identity}` : ""}.` : "Connected.";
}

// AccountsPage manages OAuth clients and accounts. changed is new whenever the vault changed, so the
// client list is read again.
export function AccountsPage({
  accounts,
  error,
  changed,
  secretsAllowed,
}: {
  accounts: Account[];
  error?: string;
  changed: unknown;
  secretsAllowed: boolean;
}) {
  const [apps, setApps] = useState<App[]>([]);
  const [appsError, setAppsError] = useState<string>();
  const [clients, setClients] = useState<Client[]>([]);
  const latest = useRef(0);

  useEffect(() => {
    getApps().then(setApps, (e) => setAppsError(message(e)));
  }, []);

  const reloadClients = useCallback(async () => {
    const seq = ++latest.current;
    try {
      const listed = await getClients(true);
      if (seq === latest.current) setClients(listed);
    } catch {
      // The overview's own refresh reports a server that cannot answer.
    }
  }, []);

  useEffect(() => {
    void reloadClients();
  }, [changed, reloadClients]);

  return (
    <>
      {appsError && <p className="banner banner-fail">Could not read the apps: {appsError}</p>}
      {!secretsAllowed && <p className="banner banner-warn">{cleartextExplanation}</p>}
      <Clients apps={apps} clients={clients} onAdded={reloadClients} secretsAllowed={secretsAllowed} />
      <Connect apps={apps} clients={clients} changed={changed} secretsAllowed={secretsAllowed} />
      <AccountList apps={apps} accounts={accounts} error={error} />
    </>
  );
}

const cleartextExplanation =
  "This page reaches Addition over plain http on the network, where a token or client secret could be read on the way, " +
  "so it sends neither. Open addition ui through an SSH forward to loopback, or behind an HTTPS proxy (--https-proxy).";

// oauthRoots are the providers whose OAuth client the apps share, such as google.
function oauthRoots(apps: App[]) {
  return [...new Set(apps.filter((a) => a.auth_methods.includes("oauth2")).map((a) => a.identity_root))];
}

interface ClientsProps {
  apps: App[];
  clients: Client[];
  onAdded: () => Promise<void>;
  secretsAllowed: boolean;
}

function Clients({ apps, clients, onAdded, secretsAllowed }: ClientsProps) {
  const roots = oauthRoots(apps);
  const [root, setRoot] = useState("");
  const [notice, setNotice] = useState<Notice>();
  const chosen = root || (roots.includes("google") || roots.length === 0 ? "google" : roots[0]);
  const chosenName = chosen === "google" ? "Google" : (apps.find((a) => a.id === chosen)?.name ?? titleCase(chosen));

  const upload = async (input: HTMLInputElement) => {
    const file = input.files?.[0];
    if (!file) return;
    if (!secretsAllowed) {
      setNotice({ kind: "fail", text: cleartextExplanation });
      input.value = "";
      return;
    }
    setNotice(undefined);
    try {
      const added = await addClient(chosen, file.name, await file.text());
      setNotice({ kind: "ok", text: `Saved the ${added.provider} OAuth client ${added.client_id}.` });
      await onAdded();
    } catch (e) {
      setNotice({ kind: "fail", text: message(e) });
    } finally {
      input.value = "";
    }
  };

  return (
    <section className="card">
      <h2>OAuth clients</h2>
      {clients.length > 0 && (
        <ul className="rows">
          {clients.map((c) => (
            <li key={c.provider}>
              <strong>{c.provider}</strong> <code>{c.client_id}</code>
            </li>
          ))}
        </ul>
      )}
      {!clients.some((c) => c.provider === chosen) && <ClientSteps provider={chosen} name={chosenName} />}
      <p className="muted">The client&apos;s secret stays in the vault and is never shown here.</p>
      <div className="form-row">
        {roots.length > 1 && (
          <label>
            For
            <select name="client-provider" value={chosen} onChange={(e) => setRoot(e.target.value)}>
              {roots.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>
        )}
        <label className="file">
          {clients.some((c) => c.provider === chosen) ? "Replace the client" : "Add the client"} (client_secret.json)
          <input type="file" name="client-file" accept="application/json,.json" onChange={(e) => void upload(e.currentTarget)} />
        </label>
      </div>
      <NoticeBanner notice={notice} />
    </section>
  );
}

// ClientSteps says how to get the client file for provider.
function ClientSteps({ provider, name }: { provider: string; name: string }) {
  if (provider === "google") {
    return (
      <ol className="steps">
        <li>
          In the{" "}
          <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener noreferrer">
            Google Cloud console
          </a>
          , create an OAuth client of type &quot;Desktop app&quot; (it allows the loopback redirect Addition signs in with) and
          enable the APIs you want.
        </li>
        <li>Download its JSON (client_secret_….json) and choose it below.</li>
      </ol>
    );
  }
  return (
    <ol className="steps">
      <li>
        In {name}&apos;s developer settings, register an OAuth app whose callback URL is <code>http://127.0.0.1/callback</code>, the
        loopback redirect Addition signs in with.
      </li>
      <li>
        Save its client ID and secret as <code>{'{"installed":{"client_id":"…","client_secret":"…"}}'}</code> in a .json file and
        choose it below.
      </li>
    </ol>
  );
}

interface Pending {
  ref: string;
  authorization: Authorization;
}

// Connect connects an app with a token or through its sign-in page. A sign-in finished in another tab is
// learned from its own status, asked again whenever the vault changes (changed).
interface ConnectProps {
  apps: App[];
  clients: Client[];
  changed: unknown;
  secretsAllowed: boolean;
}

function Connect({ apps, clients, changed, secretsAllowed }: ConnectProps) {
  const [appID, setAppID] = useState("");
  const [alias, setAlias] = useState("");
  const [method, setMethod] = useState("");
  const [token, setToken] = useState("");
  const [redirect, setRedirect] = useState("");
  const [busy, setBusy] = useState(false);
  const [pending, setPending] = useState<Pending>();
  const [notice, setNotice] = useState<Notice>();
  const app = apps.find((a) => a.id === appID) ?? apps[0];
  const how = method && app?.auth_methods.includes(method) ? method : app?.default_method;
  const current = useRef<Pending>(undefined);
  current.current = pending;

  // learn asks what became of the sign-in and shows its outcome; it reports whether there was one.
  const learn = useCallback(async (asked: Pending) => {
    let result;
    try {
      result = await getConnectionStatus(asked.authorization.state);
    } catch {
      return false;
    }
    if (current.current !== asked) return true;
    if (result.status === "connected") {
      setPending(undefined);
      setNotice({ kind: "ok", text: connectedText(result) });
      return true;
    }
    if (result.status === "failed") {
      setNotice({ kind: "fail", text: result.error?.message ?? "the sign-in failed" });
      return true;
    }
    return false;
  }, []);

  useEffect(() => {
    if (pending) void learn(pending);
  }, [changed, pending, learn]);

  // Besides each vault change, a pending sign-in is asked after 1 s, doubling to 10 s, until it has an outcome
  // or expires, so an outcome recorded after the last event still shows.
  useEffect(() => {
    if (!pending) return;
    const expires = Date.parse(pending.authorization.expires_at);
    let delay = 1000;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let stopped = false;
    const poll = async () => {
      if (stopped || Date.now() > expires) return;
      if ((await learn(pending)) || stopped) return;
      delay = Math.min(delay * 2, 10_000);
      timer = setTimeout(() => void poll(), delay);
    };
    timer = setTimeout(() => void poll(), delay);
    return () => {
      stopped = true;
      clearTimeout(timer);
    };
  }, [pending, learn]);

  // forget drops what was typed or started for the app or method being left, so a token goes only to its own app.
  const forget = () => {
    setToken("");
    setRedirect("");
    setPending(undefined);
    setNotice(undefined);
  };

  if (!app) return null;
  const needsClient = how === "oauth2" && !clients.some((c) => c.provider === app.identity_root);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setNotice(undefined);
    setPending(undefined);
    const sent = token;
    setToken("");
    try {
      if (how === "api_key" && !secretsAllowed) {
        setNotice({ kind: "fail", text: cleartextExplanation });
      } else if (how === "api_key") {
        setNotice({ kind: "ok", text: connectedText(await connectToken(app.id, alias, sent)) });
      } else {
        const started = await startOAuth(app.id, alias);
        if (started.authorization) setPending({ ref: `${app.id}:${alias}`, authorization: started.authorization });
      }
    } catch (err) {
      setNotice({ kind: "fail", text: message(err) });
    } finally {
      setBusy(false);
    }
  };

  const finish = async (e: FormEvent) => {
    e.preventDefault();
    try {
      const done = await completeOAuth(redirect.trim());
      setPending(undefined);
      setRedirect("");
      setNotice({ kind: "ok", text: connectedText(done) });
    } catch (err) {
      setNotice({ kind: "fail", text: message(err) });
    }
  };

  return (
    <section className="card">
      <h2>Connect an app</h2>
      <form className="form" onSubmit={(e) => void submit(e)}>
        <label>
          App
          <select
            name="app"
            value={app.id}
            onChange={(e) => {
              setAppID(e.target.value);
              setMethod("");
              forget();
            }}
          >
            {apps.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.id})
              </option>
            ))}
          </select>
        </label>
        <label>
          Alias
          <input name="alias" value={alias} placeholder="work" autoComplete="off" required onChange={(e) => setAlias(e.target.value)} />
        </label>
        {app.auth_methods.length > 1 && (
          <fieldset className="choice-row">
            <legend>Sign in with</legend>
            {app.auth_methods.map((m) => (
              <label key={m} className="choice">
                <input type="radio" name="method" value={m} checked={how === m} onChange={() => {
                    setMethod(m);
                    forget();
                  }}
                />
                {m === "api_key" ? "a token" : "OAuth"}
              </label>
            ))}
          </fieldset>
        )}
        {how === "api_key" && app.token && (
          <div className="token-help">
            <p>
              Create a token at{" "}
              <a href={app.token.create_url} target="_blank" rel="noopener noreferrer">
                {app.token.create_url}
              </a>
            </p>
            {app.token.instructions.length > 0 && (
              <ul>
                {app.token.instructions.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            )}
            <label>
              Token
              <input
                name="token"
                type="password"
                value={token}
                autoComplete="off"
                spellCheck={false}
                required
                onChange={(e) => setToken(e.target.value)}
              />
            </label>
            <p className="muted">Addition checks the token with one request to {app.name} before storing it, and never shows it again.</p>
          </div>
        )}
        {needsClient && <p className="banner banner-warn">Add the {app.identity_root} OAuth client above first.</p>}
        <div className="actions">
          <button type="submit" className="primary" disabled={busy}>
            Connect
          </button>
        </div>
      </form>
      {pending && (
        <div className="pending">
          <p>
            <a className="button primary" href={pending.authorization.authorize_url} target="_blank" rel="noopener noreferrer">
              Sign in to connect {pending.ref}
            </a>
          </p>
          <p className="muted">
            Allow access in the new tab. When it says Connected, the account appears below. If that tab cannot load the page it lands on
            (you opened Addition from another device), copy that page&apos;s address and paste it here.
          </p>
          <form className="form-row" onSubmit={(e) => void finish(e)}>
            <input
              name="redirect"
              value={redirect}
              placeholder={`${pending.authorization.redirect_uri}?state=…`}
              autoComplete="off"
              onChange={(e) => setRedirect(e.target.value)}
            />
            <button type="submit">Finish</button>
          </form>
        </div>
      )}
      <NoticeBanner notice={notice} />
    </section>
  );
}

function AccountList({ apps, accounts, error }: { apps: App[]; accounts: Account[]; error?: string }) {
  const [notice, setNotice] = useState<Notice>();
  const [removing, setRemoving] = useState<string>();
  return (
    <section className="card">
      <h2>Accounts</h2>
      <NoticeBanner notice={notice} />
      {error ? (
        <p className="banner banner-fail">Could not read the accounts: {error}</p>
      ) : accounts.length === 0 ? (
        <p className="muted">No accounts yet.</p>
      ) : (
        <ul className="accounts">
          {accounts.map((a) => (
            <AccountRow
              key={refOf(a)}
              account={a}
              root={apps.find((app) => app.id === a.provider)?.identity_root}
              removing={removing === refOf(a)}
              onRemove={(open) => setRemoving(open ? refOf(a) : undefined)}
              onNotice={setNotice}
            />
          ))}
        </ul>
      )}
    </section>
  );
}

interface RowProps {
  account: Account;
  root?: string;
  removing: boolean;
  onRemove: (open: boolean) => void;
  onNotice: (n: Notice) => void;
}

function AccountRow({ account: a, root, removing, onRemove, onNotice }: RowProps) {
  const [check, setCheck] = useState<Notice>();
  const [busy, setBusy] = useState(false);
  const ref = refOf(a);

  const run = async (action: () => Promise<void>) => {
    setBusy(true);
    try {
      await action();
    } catch (e) {
      onNotice({ kind: "fail", text: message(e) });
    } finally {
      setBusy(false);
    }
  };

  const live = () =>
    run(async () => {
      const result = await checkAccount(a);
      setCheck(result.live ? { kind: "ok", text: "Works" } : { kind: "fail", text: `Does not work: ${result.live_reason ?? "unknown"}` });
    });

  return (
    <li className="account">
      <div className="account-name">
        {ref}
        {a.default && <span className="pill">default</span>}
      </div>
      <div className="muted">{a.identity}</div>
      <div className="account-meta">
        <span className={`status status-${a.status === "active" ? "ok" : "warn"}`}>{a.status}</span>
        <span className="muted">{a.method === "api_key" ? "token" : "OAuth"}</span>
        {check && <span className={`status status-${check.kind}`}>{check.text}</span>}
      </div>
      {a.scopes && a.scopes.length > 0 && (
        <details className="scopes">
          <summary>
            {a.scopes.length} scope{a.scopes.length === 1 ? "" : "s"}
            {a.missing_scopes && a.missing_scopes.length > 0 && `, ${a.missing_scopes.length} missing`}
          </summary>
          <ul>
            {a.scopes.map((s) => (
              <li key={s}>
                <code>{s}</code>
              </li>
            ))}
            {a.missing_scopes?.map((s) => (
              <li key={s} className="missing">
                <code>{s}</code> (missing; connect again to grant it)
              </li>
            ))}
          </ul>
        </details>
      )}
      <div className="actions">
        <button type="button" disabled={busy} onClick={() => void live()}>
          Check
        </button>
        {!a.default && (
          <button type="button" disabled={busy} onClick={() => void run(async () => void (await setDefault(a)))}>
            Make default
          </button>
        )}
        <button type="button" className="danger" disabled={busy} onClick={() => onRemove(!removing)}>
          Remove
        </button>
      </div>
      {removing && <ConfirmRemove account={a} root={root} onClose={() => onRemove(false)} onNotice={onNotice} />}
    </li>
  );
}

function ConfirmRemove({ account: a, root, onClose, onNotice }: { account: Account; root?: string; onClose: () => void; onNotice: (n: Notice) => void }) {
  const [revoke, setRevoke] = useState(false);
  const [siblings, setSiblings] = useState<string>();
  const [busy, setBusy] = useState(false);
  const ref = refOf(a);
  const shared = root !== undefined && root !== a.provider;
  const rootName = titleCase(root ?? a.provider);

  const remove = async (andSiblings: boolean) => {
    setBusy(true);
    try {
      const done = await removeAccount(a, revoke, andSiblings);
      const invalidated = done.also_invalidated ?? [];
      const others = invalidated.length
        ? ` ${invalidated.join(", ")} now ${invalidated.length === 1 ? "needs" : "need"} reconnecting.`
        : "";
      if (revoke && !done.revoked) {
        onNotice({
          kind: "warn",
          text:
            `Removed ${ref} from Addition, but revoking its access failed: ${done.revoke?.error ?? "unknown error"}. ` +
            `The access may still work; remove it in your ${rootName} account's security settings (third-party access).`,
        });
      } else {
        onNotice({ kind: "ok", text: `Removed ${ref}${done.revoked ? " and revoked its access" : ""}.${others}` });
      }
      onClose();
    } catch (e) {
      if (e instanceof APIError && e.code === "revoke-affects-other-apps") {
        setSiblings(e.message);
      } else {
        onNotice({ kind: "fail", text: message(e) });
        onClose();
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="confirm" role="dialog" aria-label={`Remove ${ref}`}>
      <p>
        <strong>Remove {ref}?</strong> Addition forgets the account and its tokens.
      </p>
      {a.method === "api_key" ? (
        <p className="muted">The token keeps working until you revoke it where you created it.</p>
      ) : (
        <label className="choice">
          <input
            type="checkbox"
            name="revoke"
            checked={revoke}
            onChange={(e) => {
              setRevoke(e.target.checked);
              setSiblings(undefined);
            }}
          />
          Also revoke its access at {rootName}
        </label>
      )}
      {revoke && shared && (
        <p className="banner banner-warn">
          {rootName} revokes the whole sign-in: other {rootName} apps connected for the same user lose access too. Addition asks before doing that.
        </p>
      )}
      {revoke && siblings ? (
        <>
          <p className="banner banner-warn">{siblings}</p>
          <div className="actions">
            <button type="button" className="danger" disabled={busy} onClick={() => void remove(true)}>
              Revoke for all of them
            </button>
            <button type="button" onClick={onClose}>
              Cancel
            </button>
          </div>
        </>
      ) : (
        <div className="actions">
          <button type="button" className="danger" disabled={busy} onClick={() => void remove(false)}>
            {revoke ? `Revoke and remove ${ref}` : `Remove ${ref}`}
          </button>
          <button type="button" onClick={onClose}>
            Cancel
          </button>
        </div>
      )}
    </div>
  );
}
