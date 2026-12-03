Every stable error code addition emits, with its exit code and the fix.

# Errors

A failure prints one JSON line on stderr and exits non-zero:

Example: `{"error":{"code":"needs-reauth","message":"gmail:work must be reconnected; …"}}`.

Branch on `code` (stable), not `message`. Exit: 1 internal, 2 usage, 3 needs (re)connect, 4 upstream 4xx, 5 upstream 5xx or network, 6 policy denied; "4 or 5" follows the HTTP status.

| Code | Exit | Fix |
|---|---|---|
| `usage`, `app-required`, `unknown-topic` | 2 | Wrong arguments: `addition <command> --help`; `addition guide` lists topics |
| `unknown-operation` | 2 | `addition describe` was given an id that does not exist; the message names the closest ones, `addition search <words>` finds the right one |
| `unknown-provider`, `not-an-app`, `not-identity-root`, `not-oauth` | 2 | Use an app from `addition guide apps`; for `client add` use `google` |
| `no-oauth-client`, `bad-client-file`, `web-client` | 2 | `addition client add google --file client_secret.json` with a "Desktop app" client |
| `bad-redirect`, `state-mismatch`, `redirect-mismatch` | 2 | Paste the whole callback URL of the newest link |
| `unknown-state`, `authorization-expired`, `authorization-in-progress`, `stale-authorization` | 2 | Link used, expired or superseded: run `connect --no-browser` again |
| `authorization-timeout`, `loopback` | 2, 1 | Use `connect --no-browser` |
| `identity-mismatch` | 2 | The alias belongs to another account (or the token does): use another alias |
| `method-not-supported` | 2 | The app lacks that method: `addition providers` lists its `auth_methods`; pick one with `--method` |
| `token-required` | 2 | A token app needs `--token-stdin` or `--token-env NAME` when nobody is at a terminal |
| `empty-token`, `bad-token`, `token-env-unset`, `token-prefix-mismatch` | 2 | The token is empty, not one printable line, from an unset variable, or lacks the app's prefix; nothing was sent |
| `identity-not-allowed` | 2 | Identity URL off the allowed hosts; nothing sent |
| `revoke-affects-other-apps` | 2 | Add `--and-siblings`, or drop `--revoke` |
| `account-required` | 2 | Pass `-a <alias>` or run `accounts default <app>:<alias>` |
| `alias-conflict` | 2 | User runs `addition sync pick` |
| `account-changed` | 2 | Repeat |
| `bad-method`, `bad-path`, `bad-query`, `bad-header`, `forbidden-header`, `bad-data`, `body-too-large`, `bad-provider`, `bad-request` | 2 | Fix the call per `addition guide call` |
| `host-not-allowed`, `path-not-allowed` | 2 | Only the app's own https hosts and paths |
| `bad-output`, `file-exists`, `target-is-symlink`, `binary-response` | 2 | Fix the `-o` target; `--force` replaces; binary needs `-o` |
| `not-connected`, `needs-reauth`, `legacy-account`, `scopes-not-granted` | 3 | `addition connect <app> --as <alias>`, ticking every permission; for a token account the same with `--token-stdin` and a new token |
| `invalid-token` | 3 | The app refused the token and nothing was stored: create a new one where the message says, then `connect` again |
| `client-changed`, `refresh-owned-elsewhere`, `no-refresh-token` | 3 | Run the command in the message |
| `needs-action` | 3 | `addition doctor` found something for you to do; run its `next` command |
| `access-denied`, `authorization-error` | 4 | Cancelled or refused; ask, then retry `connect` |
| `token-exchange-rejected`, `identity-rejected`, `revoke-rejected`, `refresh-rejected` | 4 or 5 | Provider refused; check the OAuth client, reconnect |
| `upstream-error`, `unsupported-encoding` | 4 or 5 | Read the body on stdout; a compressed response is withheld |
| `network`, `credential-echo`, `mailbox-busy`, `mailbox-full`, `mailbox-incomplete`, `mailbox-unreachable`, `mailbox-error` | 5 | Retry later |
| `interrupted`, `output`, `internal`, `catalog`, `guide`, `vault`, `bundle` | 1 | A `call` was cancelled, stdout was unwritable, or a bug: reinstall; `addition doctor` shows what is wrong |
| `log-unavailable` | 1 | Nothing was sent; retry |
| `ui-unavailable` | 1 | `addition ui` could not start or reach its server; the user retries it |
| `vault-busy` | 1 | Another process holds the vault. A request may already have gone out (a renewal after a 401 can hit this): ask the user to check `addition log` before retrying a write |
| `log-tampered` | 1 | The call log was changed outside addition: tell the user |
| `not-initialized` | 2 | `addition init` |
| `sync-not-configured`, `sync-configured`, `no-mailbox`, `no-chain`, `invalid-invite`, `invalid-recovery-key`, `not-pending`, `not-accepted`, `unknown-device`, `unknown-record`, `already-home`, `membership-moved`, `mailbox-in-data-dir`, `invalid-mailbox`, `no-mailbox-credentials`, `no-move`, `move-in-progress`, `move-published` | 2 | `addition sync status` |
| `mailbox-timeout`, `sync` | 5, 1 | Retry `addition sync` |
| `revoke-failed`, `revocation-in-progress`, `rotate-in-progress` | 5, 2, 2 | The user's `sync rotate` is not done; retry |
| `sync-watch-running` | 2 | One `addition sync watch` runs per vault already; `addition sync status` shows its `watcher` |
| `device-removed` | 6 | `sync watch` stopped: this device was removed from its sync group; give the user `addition sync join` |
| `human-only`, `no-terminal`, `pairing-changed`, `not-primary`, `membership-halted`, `not-a-member`, `wrong-recovery-key`, `words-mismatch`, `mailbox-denied` | 6 | Only a person at a terminal may run this: give the user the command |
| `wrong-passphrase`, `bad-bundle`, `weak-passphrase`, `passphrase-mismatch`, `no-passphrase`, `bundle-too-large` | 2 | `addition guide vault` |
| `import-conflict` | 2 | `--skip-existing` or `--replace` (`addition guide vault`) |
| `unknown-account`, `unknown-call` | 2 | No such account or logged call |
| `remote-logged-in`, `not-logged-in` | 2 | This machine does, or does not, use a broker (`addition guide broker`) |
| `remote-ambiguous`, `invalid-remote` | 2 | `ADDITION_REMOTE` clashes with this data dir, or is not an identity; ask the user |
| `remote-denied` | 3 | The broker removed or expired this client: ask the user for a new invite |
| `not-granted`, `not-allowed` | 6 | Outside this client's grant: `addition accounts list`; ask the user |
| `reserved-alias` | 2 | `--` in an alias is for broker clients' accounts: pick another |
| `response-too-large` | 2 | Over 16 MiB through a broker: ask for less |
| `broker-unreachable`, `broker-error`, `broker-busy`, `broker-response-invalid` | 5 | Retry reads; before repeating a write, ask the user to check the broker's log. The same for any error that says the call may have run |
| `login-changed` | 2 | Another login replaced this one during `remote logout`; the newer one is kept |
| `vault-not-empty`, `broker-not-configured`, `serve-running`, `ui-running`, `unknown-client`, `client-exists`, `too-many-clients`, `invite-expired`, `namespace-taken`, `grant-full` | 2 | The user's broker setup: do what the message says |
| `broker-mismatch`, `invite-used`, `pairing-denied` | 6 | Pairing refused: the user makes a new invite on the broker |
| `keychain-unavailable`, `no-master-key`, `wrong-master-key`, `invalid-master-key`, `key-file-unsupported` | 2 | Key problems: `addition guide troubleshooting` |
| `insecure-key-file`, `insecure-home`, `relative-path`, `schema-too-new`, `invalid-account` | 2 | Fix permissions; absolute `ADDITION_HOME`; upgrade; `<app>:<alias>` |
| `vault-needs-upgrade` | 2 | Only from `addition ui`'s read paths: run `addition doctor`, which applies the upgrade |
