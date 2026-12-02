import { useState } from "react";
import { initVault, type Setup } from "./api";

const message = (e: unknown) => (e instanceof Error ? e.message : String(e));

// Wizard runs `addition init` for a data dir without a vault, then hands over to the Accounts page.
export function Wizard({ setup, onDone }: { setup: Setup; onDone: () => Promise<void> }) {
  const [keyFile, setKeyFile] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();

  const create = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await initVault(keyFile);
      await onDone();
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  return (
    <section className="card">
      <h2>Set up Addition</h2>
      <ol className="steps">
        <li aria-current="step">
          <strong>Create the vault.</strong> Every credential lives in one encrypted file in your data dir, locked by a master key.
        </li>
        <li>Add your Google OAuth client (a &quot;Desktop app&quot; client_secret.json).</li>
        <li>Connect the apps your agents use: Gmail, Drive, Calendar, or a token for GitHub.</li>
      </ol>
      {setup.problem && (
        <p className={`banner ${setup.can_init ? "banner-warn" : "banner-fail"}`}>
          The vault in your data dir does not open: {setup.problem.summary}.
          {setup.problem.fix && (
            <>
              {" "}
              {setup.can_init ? "Creating it below finishes the setup, as " : "Fix: "}
              <code>{setup.problem.fix}</code>
              {setup.can_init ? " does." : ", then reload this page."}
            </>
          )}
        </p>
      )}
      {!setup.can_init ? null : setup.master_key_from_env ? (
        <p className="banner banner-warn">ADDITION_MASTER_KEY is set, so the vault is locked with that key and keeps none of its own.</p>
      ) : (
        <>
          <p>The master key goes to your OS keychain.</p>
          {setup.key_file_supported && (
            <label className="choice">
              <input type="checkbox" name="key-file" checked={keyFile} onChange={(e) => setKeyFile(e.target.checked)} />
              Keep it in a file instead (<code>master.key</code> in the data dir, readable only by you), for a machine without a keychain
            </label>
          )}
        </>
      )}
      {error && <p className="banner banner-fail">{error}</p>}
      {setup.can_init && (
        <div className="actions">
          <button type="button" className="primary" disabled={busy} onClick={() => void create()}>
            Create the vault
          </button>
        </div>
      )}
    </section>
  );
}
