import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { AccountsPage } from "./Accounts";
import { ActivityPage } from "./Activity";
import { GuidePage } from "./Guide";
import { APIError, eventsURL, getAccounts, getDoctor, getSetup, type Account, type DoctorCheck, type DoctorReport, type Setup } from "./api";
import { ToolsPage } from "./Tools";
import { Wizard } from "./Wizard";

type Session = "loading" | "failed" | "live" | "needed" | "ended";

interface Overview {
  reload?: () => void;
  session: Session;
  doctor?: DoctorReport;
  accounts?: Account[];
  accountsError?: string;
  error?: string;
  connected: boolean;
  // changes counts the stream's ready and change events, each a moment the vault may have changed.
  changes: number;
  // callsLogged counts the stream's call-log and ready events: a call was logged, or one may have been missed.
  callsLogged: number;
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

// useOverview loads the doctor report and accounts, and reloads them in the background whenever the server's
// event stream (re)starts or says the vault changed. Only the newest answer is shown. When the server says the
// session is gone, one more check decides: a session the browser has since replaced keeps the page going; else
// the page shows that the session ended and nothing is loaded or reopened again.
function useOverview(): Overview {
  const [state, setState] = useState<Overview>({ session: "loading", connected: false, changes: 0, callsLogged: 0 });
  const [stream, setStream] = useState(0);
  const requested = useRef(0);
  const applied = useRef(0);
  const ended = useRef(false);
  const checking = useRef(false);
  const shown = useRef(false);
  const events = useRef<EventSource | null>(null);
  const backoff = useRef(new Backoff());

  // show applies a successful load; the server answered, so a stream that gave up is opened again.
  const show = useCallback((doctor: DoctorReport, accounts: PromiseSettledResult<Account[]>) => {
    shown.current = true;
    if (events.current?.readyState === EventSource.CLOSED) backoff.current.schedule(() => setStream((n) => n + 1));
    setState((s) => ({
      ...s,
      session: "live",
      doctor,
      accounts: accounts.status === "fulfilled" ? accounts.value : s.accounts,
      accountsError: accounts.status === "rejected" ? message(accounts.reason) : undefined,
      error: undefined,
    }));
  }, []);

  const confirmEnded = useCallback(async () => {
    if (ended.current || checking.current) return;
    checking.current = true;
    setState((s) => ({ ...s, connected: false }));
    const seq = ++requested.current;
    const [doctor, accounts] = await Promise.allSettled([getDoctor(true), getAccounts(true)]);
    checking.current = false;
    if (doctor.status === "fulfilled") {
      if (seq >= applied.current) {
        applied.current = seq;
        show(doctor.value, accounts);
      }
      return;
    }
    if (doctor.reason instanceof APIError && doctor.reason.needsSession) {
      ended.current = true;
      backoff.current.cancel();
      setState((s) => ({ ...s, session: "ended", connected: false }));
      return;
    }
    // Only a 401 ends the session; an unreachable or failing server keeps the page and is asked again later.
    setState((s) => ({ ...s, error: message(doctor.reason) }));
    backoff.current.schedule(() => void confirmEnded());
  }, [show]);

  const load = useCallback(
    async (background: boolean) => {
      if (ended.current) return;
      const seq = ++requested.current;
      const [doctor, accounts] = await Promise.allSettled([getDoctor(background), getAccounts(background)]);
      if (ended.current || seq < applied.current) return;
      applied.current = seq;
      const failures = [doctor, accounts].flatMap((r) => (r.status === "rejected" ? [r.reason] : []));
      if (failures.some((e) => e instanceof APIError && e.needsSession)) {
        if (shown.current) {
          void confirmEnded();
          return;
        }
        ended.current = true;
        setState((s) => ({ ...s, session: "needed" }));
        return;
      }
      if (doctor.status === "rejected") {
        setState((s) => ({ ...s, session: s.session === "loading" ? "failed" : s.session, error: message(doctor.reason) }));
        return;
      }
      show(doctor.value, accounts);
    },
    [confirmEnded, show],
  );

  useEffect(() => {
    void load(false);
  }, [load]);

  useEffect(() => {
    const pending = backoff.current;
    return () => pending.cancel();
  }, []);

  const live = state.session === "live";
  useEffect(() => {
    if (!live || ended.current) return;
    const source = new EventSource(eventsURL);
    events.current = source;
    source.addEventListener("ready", () => {
      backoff.current.reset();
      setState((s) => ({ ...s, connected: true, changes: s.changes + 1, callsLogged: s.callsLogged + 1 }));
      void load(true);
    });
    source.addEventListener("change", () => {
      setState((s) => ({ ...s, changes: s.changes + 1 }));
      void load(true);
    });
    source.addEventListener("call-log", () => setState((s) => ({ ...s, callsLogged: s.callsLogged + 1 })));
    // A lost stream may mean the session ended; a refresh answered 401 says so.
    source.addEventListener("error", () => {
      setState((s) => ({ ...s, connected: false }));
      void load(true);
    });
    source.addEventListener("session-ended", () => {
      source.close();
      void confirmEnded();
    });
    return () => source.close();
  }, [live, stream, load, confirmEnded]);

  return { ...state, reload: () => void load(false) };
}

const pages = ["overview", "accounts", "activity", "tools", "guide"] as const;
type Page = (typeof pages)[number];

const pageOf = (hash: string): Page => pages.find((page) => `#${page}` === hash) ?? "overview";
const hashOf = (page: Page) => (page === "overview" ? "" : `#${page}`);
const titleOf = (page: Page) => page[0]!.toUpperCase() + page.slice(1);

// usePage follows the page named in the URL's hash, so a reload or a link opens the same page.
function usePage(): [Page, (page: Page) => void] {
  const [page, setPage] = useState(() => pageOf(window.location.hash));
  useEffect(() => {
    const follow = () => setPage(pageOf(window.location.hash));
    window.addEventListener("hashchange", follow);
    return () => window.removeEventListener("hashchange", follow);
  }, []);
  const go = useCallback((next: Page) => {
    window.location.hash = hashOf(next);
    setPage(next);
  }, []);
  return [page, go];
}

// useSetup asks whether the vault opens: at start, whenever the vault may have changed (changes), and when the
// window regains focus, so an init in another tab or the terminal shows. Only the newest answer is kept, and
// one it cannot get leaves the pages as they are.
function useSetup(changes: number): [Setup | null, () => Promise<void>] {
  const [setup, setSetup] = useState<Setup | null>(null);
  const latest = useRef(0);
  const load = useCallback(async (background = false) => {
    const seq = ++latest.current;
    try {
      const answer = await getSetup(background);
      if (seq === latest.current) setSetup(answer);
    } catch {
      // The overview's own load reports a server that cannot answer.
    }
  }, []);
  useEffect(() => {
    void load();
  }, [load]);
  useEffect(() => {
    if (changes > 0) void load(true);
  }, [changes, load]);
  useEffect(() => {
    const again = () => void load(true);
    window.addEventListener("focus", again);
    return () => window.removeEventListener("focus", again);
  }, [load]);
  return [setup, () => load()];
}

// secretsAllowedHere is the browser's own half of the rule for secrets, which must hold as well as the server's
// secrets_allowed: a secret goes only over https or to a loopback name.
function secretsAllowedHere(): boolean {
  const host = window.location.hostname;
  return window.location.protocol === "https:" || host === "localhost" || host === "127.0.0.1" || host === "[::1]";
}

// Backoff runs one delayed retry at a time, waiting 1 s and doubling to 60 s until reset, so a proxy that
// refuses the event stream cannot make the page hammer the server.
class Backoff {
  private delay = 1000;
  private timer: ReturnType<typeof setTimeout> | undefined;

  schedule(run: () => void) {
    if (this.timer !== undefined) return;
    this.timer = setTimeout(() => {
      this.timer = undefined;
      run();
    }, this.delay);
    this.delay = Math.min(this.delay * 2, 60_000);
  }

  reset() {
    this.delay = 1000;
  }

  cancel() {
    clearTimeout(this.timer);
    this.timer = undefined;
  }
}

export function App() {
  const overview = useOverview();
  const [page, go] = usePage();
  const [setup, reloadSetup] = useSetup(overview.changes);
  const live = overview.session === "live";
  const wizard = live && setup !== null && !setup.initialized;
  const finishWizard = async () => {
    await reloadSetup();
    overview.reload?.();
    go("accounts");
  };
  return (
    <div className="shell">
      <header className="topbar">
        <h1>
          <img src="/icon.svg" alt="" width={28} height={28} /> Addition
        </h1>
        {live && !wizard && (
          <nav className="tabs">
            {pages.map((name) => (
              <a key={name} href={hashOf(name) || "#"} aria-current={page === name ? "page" : undefined} onClick={(e) => (e.preventDefault(), go(name))}>
                {titleOf(name)}
              </a>
            ))}
          </nav>
        )}
        {live && <span className={`pill ${overview.connected ? "pill-live" : "pill-off"}`}>{overview.connected ? "Live" : "Reconnecting"}</span>}
      </header>
      <main>{wizard && setup ? <Wizard setup={setup} onDone={finishWizard} /> : body(overview, page, secretsAllowedHere() && (setup?.secrets_allowed ?? true))}</main>
    </div>
  );
}

function body(overview: Overview, page: Page, secretsAllowed: boolean) {
  switch (overview.session) {
    case "loading":
      return <p className="muted">Loading…</p>;
    case "failed":
      return (
        <section className="card">
          <h2>Addition could not load this page</h2>
          <p className="banner banner-fail">{overview.error}</p>
          <p className="muted">
            Reload to try again; <code>addition doctor</code> in your terminal shows the same report.
          </p>
        </section>
      );
    case "needed":
      return (
        <SignIn title="Sign in from your terminal">
          Run <code>addition ui</code> in a terminal on the machine that holds your vault and open the link it prints.
        </SignIn>
      );
    case "ended":
      return (
        <SignIn title="Your session ended">
          It ends after 30 minutes without use or when the UI stops. Run <code>addition ui</code> again for a new link.
        </SignIn>
      );
  }
  if (page === "activity") {
    return (
      <>
        {overview.error && <p className="banner banner-fail">{overview.error}</p>}
        <ActivityPage callsLogged={overview.callsLogged} />
      </>
    );
  }
  if (page === "tools") {
    return (
      <>
        {overview.error && <p className="banner banner-fail">{overview.error}</p>}
        <ToolsPage accounts={overview.accounts ?? []} />
      </>
    );
  }
  if (page === "guide") return <GuidePage />;
  if (page === "accounts") {
    return (
      <>
        {overview.error && <p className="banner banner-fail">{overview.error}</p>}
        <AccountsPage
          accounts={overview.accounts ?? []}
          error={overview.accountsError}
          changed={overview.doctor}
          secretsAllowed={secretsAllowed}
        />
      </>
    );
  }
  return (
    <>
      {overview.error && <p className="banner banner-fail">{overview.error}</p>}
      {overview.doctor && <Health report={overview.doctor} />}
      <Accounts accounts={overview.accounts ?? []} error={overview.accountsError} />
      {overview.doctor && (
        <footer className="muted">
          addition {overview.doctor.version} · {overview.doctor.home}
        </footer>
      )}
    </>
  );
}

function SignIn({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="card signin">
      <h2>{title}</h2>
      <p>{children}</p>
    </section>
  );
}

function Health({ report }: { report: DoctorReport }) {
  return (
    <section className="card">
      <h2>Health</h2>
      {report.ok ? (
        <p className="banner banner-ok">Everything is ready.</p>
      ) : (
        report.next && (
          <p className="banner banner-warn">
            Run next: <code>{report.next}</code>
          </p>
        )
      )}
      <ul className="checks">
        {report.checks.map((check) => (
          <Check key={check.id} check={check} />
        ))}
      </ul>
    </section>
  );
}

function Check({ check }: { check: DoctorCheck }) {
  return (
    <li className="check">
      <span className={`status status-${check.status}`}>{check.status}</span>
      <div>
        <div>{check.summary}</div>
        {check.fix && (
          <div className="muted">
            Fix: <code>{check.fix}</code>
          </div>
        )}
        {check.hint && <div className="muted">{check.hint}</div>}
      </div>
    </li>
  );
}

function Accounts({ accounts, error }: { accounts: Account[]; error?: string }) {
  return (
    <section className="card">
      <h2>Accounts</h2>
      {error ? (
        <p className="banner banner-fail">Could not read the accounts: {error}</p>
      ) : accounts.length === 0 ? (
        <p className="muted">
          No accounts yet. Connect one on the <a href="#accounts">Accounts</a> page, or with{" "}
          <code>addition connect &lt;app&gt; --as &lt;alias&gt;</code>.
        </p>
      ) : (
        <ul className="accounts">
          {accounts.map((a) => (
            <li key={`${a.provider}:${a.alias}`} className="account">
              <div className="account-name">
                {a.provider}:{a.alias}
                {a.default && <span className="pill">default</span>}
              </div>
              <div className="muted">{a.identity}</div>
              <div className="account-meta">
                <span className={`status status-${a.status === "active" ? "ok" : "warn"}`}>{a.status}</span>
                <span className="muted">{a.method === "api_key" ? "token" : "OAuth"}</span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
