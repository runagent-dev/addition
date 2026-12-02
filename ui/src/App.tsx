import { useCallback, useEffect, useState, type ReactNode } from "react";
import { APIError, eventsURL, getAccounts, getDoctor, type Account, type DoctorCheck, type DoctorReport } from "./api";

type Session = "loading" | "failed" | "live" | "needed" | "ended";

interface Overview {
  session: Session;
  doctor?: DoctorReport;
  accounts?: Account[];
  error?: string;
  connected: boolean;
}

// useOverview loads the doctor report and accounts, and reloads them in the background whenever the server's
// event stream (re)starts or says the vault changed.
function useOverview(): Overview {
  const [state, setState] = useState<Overview>({ session: "loading", connected: false });

  const load = useCallback(async (background: boolean) => {
    try {
      const [doctor, accounts] = await Promise.all([getDoctor(background), getAccounts(background).catch(accountsUnavailable)]);
      setState((s) => ({ ...s, session: "live", doctor, accounts, error: undefined }));
    } catch (e) {
      if (e instanceof APIError && e.needsSession) {
        setState((s) => ({ ...s, session: s.session === "loading" ? "needed" : "ended", connected: false }));
        return;
      }
      const error = e instanceof Error ? e.message : String(e);
      setState((s) => ({ ...s, session: s.session === "loading" ? "failed" : s.session, error }));
    }
  }, []);

  useEffect(() => {
    void load(false);
  }, [load]);

  const live = state.session === "live";
  useEffect(() => {
    if (!live) return;
    const events = new EventSource(eventsURL);
    events.addEventListener("ready", () => {
      setState((s) => ({ ...s, connected: true }));
      void load(true);
    });
    events.addEventListener("change", () => void load(true));
    // A lost stream may mean the session ended; a refresh answered 401 says so.
    events.addEventListener("error", () => {
      setState((s) => ({ ...s, connected: false }));
      void load(true);
    });
    events.addEventListener("session-ended", () => {
      events.close();
      setState((s) => ({ ...s, session: "ended", connected: false }));
    });
    return () => events.close();
  }, [live, load]);

  return state;
}

// accountsUnavailable keeps the doctor report on screen when only the accounts cannot be read, as before init.
function accountsUnavailable(e: unknown): Account[] {
  if (e instanceof APIError && !e.needsSession) return [];
  throw e;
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
      <Accounts accounts={overview.accounts ?? []} />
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

function Accounts({ accounts }: { accounts: Account[] }) {
  return (
    <section className="card">
      <h2>Accounts</h2>
      {accounts.length === 0 ? (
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
