import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { APIError, eventsURL, getAccounts, getDoctor, type Account, type DoctorCheck, type DoctorReport } from "./api";

type Session = "loading" | "failed" | "live" | "needed" | "ended";

interface Overview {
  session: Session;
  doctor?: DoctorReport;
  accounts?: Account[];
  accountsError?: string;
  error?: string;
  connected: boolean;
}

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

// useOverview loads the doctor report and accounts, and reloads them in the background whenever the server's
// event stream (re)starts or says the vault changed. Only the newest answer is shown. When the server says the
// session is gone, one more check decides: a session the browser has since replaced keeps the page going; else
// the page shows that the session ended and nothing is loaded or reopened again.
function useOverview(): Overview {
  const [state, setState] = useState<Overview>({ session: "loading", connected: false });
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
      setState((s) => ({ ...s, connected: true }));
      void load(true);
    });
    source.addEventListener("change", () => void load(true));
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

  return state;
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
  return (
    <div className="shell">
      <header className="topbar">
        <h1>
          <img src="/icon.svg" alt="" width={28} height={28} /> Addition
        </h1>
        {overview.session === "live" && (
          <span className={`pill ${overview.connected ? "pill-live" : "pill-off"}`}>{overview.connected ? "Live" : "Reconnecting"}</span>
        )}
      </header>
      <main>{body(overview)}</main>
    </div>
  );
}

function body(overview: Overview) {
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
          No accounts yet. Connect one with <code>addition connect &lt;app&gt; --as &lt;alias&gt;</code>.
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
