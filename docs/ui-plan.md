# Addition UI — Direction & Build Plan

> Status: **accepted 2026-11-25.** Extends `docs/cli-plan.md`; where the two differ on the UI, the call log or
> `addition log`, this file wins. Multi-machine use is planned in `docs/sync-plan.md`.

---

## 1. What we're adding

`addition ui` starts a local web UI over the same vault the CLI uses. People who would rather click than type get
every tool; everyone gets a page showing what their agents did.

- **One binary, two faces.** The UI is embedded in the `addition` binary. No second install, no runtime, no cgo.
- **One database.** CLI and UI both work on `addition.db`. A connection made in the UI is there in the CLI, and the
  other way round. The CLI never needs the UI to be running.
- **Distribution like T3 Code.** `npx @addition/cli` runs a small shim that fetches the released binary and verifies its
  checksum (§9). With no arguments, at a terminal, `addition` opens the UI (from U2). `npm i -g @addition/cli` puts `addition` on `PATH` for agents.
- **Everything agents did is visible to the user and hidden from the agents** (§5, §6).

Still true, and unchanged: no hosted component is required and no account with us is needed (the optional hosted
pieces are in `docs/sync-plan.md`), no telemetry, tokens never leave the vault in plaintext.

## 2. Decisions

| # | Decision |
|---|---|
| 1 | The UI is a React + Vite + TypeScript single-page app over a versioned JSON API (`/api/v1`). Few dependencies, a pinned lockfile, npm only at build time; the binary embeds static files. |
| 2 | Every `addition call` (and every curated tool, which goes through it) is recorded in full for audit: request and response, headers and bodies, success or failure. Tokens are never recorded. |
| 3 | A call is recorded **before** it is sent. If the record cannot be written, the call is not sent. |
| 4 | The record can be read only by a human: `addition log` and `addition ui` need a terminal on stdin. |
| 5 | Retention has a default (90 days) and is configurable from the UI and the CLI, by a human only. |
| 6 | Agent attribution has two columns: the name the caller claims (`ADDITION_AGENT`) and what addition observed (working directory, parent process). |
| 7 | The UI is responsive from the start, installable as a PWA, and reachable remotely through SSH forwarding or Tailscale. |
| 8 | Desktop: browser first. A native shell (Tauri) is a later, optional milestone; it loads the same local URL. |
| 9 | `npx @addition/cli` with no arguments opens the UI. |

## 3. Architecture

```
npx @addition/cli ─► shim (.mjs) ─► downloads + checks sha256 ─► addition binary (Go)
                                                                   │
                   ┌───────────────────────────────────────────────┴───────────┐
             CLI (agents, scripts)                                    addition ui (people)
             separate process per command                             127.0.0.1 server + embedded SPA
                   └──────────────────► addition.db (WAL) ◄────────────────────┘
```

- **Service layer first (U0).** Connect, call, accounts, doctor, search and the rest currently live in `internal/cli`.
  They move behind a service package that returns typed results; cobra commands and the HTTP handlers are both thin
  callers. No behaviour change, all existing tests stay green. This is the milestone that makes everything after it
  small.
- **JSON API is the contract.** `/api/v1` is what the SPA calls, and what a desktop shell or later clients can call.
  Handlers have `httptest` tests like the rest of the repo; the SPA is tested against a fake API.
- **Live updates.** The server watches `PRAGMA data_version` and pushes events over SSE, so a call made by an agent
  shows up on the Activity page while it is open, and a change in the UI shows up in the next CLI command.
- **No token endpoint.** The API has no route that returns a token. The "Try it" console uses the same proxy engine
  as `addition call`, so the host allow-list, path rules and echo guard apply unchanged.
- **Layout:** `ui/` holds the SPA source; its build output is embedded from `internal/uiserver`. The Go packages
  keep building and testing without Node when the embedded assets are absent (a stub page), so `go test ./...` needs
  no JS toolchain.

## 4. The UI server

- Binds `127.0.0.1` on a random port (`--port` to fix it). Nothing else listens by default.
- Each launch makes a fresh session secret. The first request carries a single-use code that expires in a few
  minutes; it is exchanged for an `HttpOnly`, `SameSite=Strict` cookie (`Secure` over HTTPS).
- Every request checks `Host` against an allow-list and `Origin` on state-changing requests (DNS rebinding, CSRF).
  No CORS headers.
- Idle timeout ends the session; stopping `addition ui` stops everything.
- A second `addition ui` finds the first through a lock in the data dir and opens its page instead of starting
  another server.
- The server takes a session secret from its launcher; it does not decide who is human. That check lives in the
  `addition ui` command (§5), so a desktop shell can launch the server later with its own secret and nothing in
  the server changes.
- The first-run wizard runs the same steps as `addition init` through the service layer.
- Connecting with OAuth uses the two-step flow with `redirect_uri` `http://<loopback>:<port>/callback` on the UI server
  itself, the path the CLI's loopback flow uses, so a client registered for the CLI works unchanged (`/oauth/callback`
  answers the same way). The host and port are the loopback name and port the browser reached it on (`localhost`,
  `127.0.0.1` or `[::1]`), so the callback page is same-origin with the session, else the server's own loopback
  address; http's default port 80 is left out, here and when the posted-back URL is compared. The callback page completes nothing:
  its script posts the address, same-origin with the session cookie, to the authenticated
  `/api/v1/connections/complete`, which completes only an authorization that live session started. The pending
  authorization's single-use `state` and PKCE verifier stay in the vault. Without that session (another browser or
  device), the page asks for the address to be pasted into the app, which goes through the same check.
- Routes that take a secret (a token, a `client_secret.json`) refuse plain http off loopback (`cleartext-refused`);
  they work over loopback, TLS, or through `--https-proxy`. `/api/v1/setup` reports the same rule as
  `secrets_allowed`; the page sends a secret only when that is true and it is itself on https or a loopback name.

## 5. Human-only access

`addition log` (every subcommand) and `addition ui` refuse to run unless **stdin is a terminal**. Otherwise they exit
`6` with `{"error":{"code":"human-only","message":"…"}}`.

- Shells that agent harnesses give their tools usually have no terminal on stdin, so an agent that runs
  `addition log` or `addition ui` is refused. A person at a real terminal (including a phone SSH app, which
  allocates a pty) is not, and `addition log | jq` works because stdin is still the terminal.
- `addition ui` prints its link to the terminal itself (`/dev/tty`), never to stdout. A QR code of the link is a
  later addition (U2 adds no dependency for it). There is no `--no-open` mode that prints a URL for a script to read.
- Changing retention, `purge` and `export` sit behind the same gate.

**Limit.** This is a guard against mistakes and prompt injection, not against an agent that is willing to defeat
it (allocating a pty, or reading `$ADDITION_HOME` and the keychain directly as the same OS user). Stopping that needs
OS-level separation: the agent runs as another user or in a sandbox without the data directory and keychain.
`addition doctor` will say so. A stricter mode that asks for a vault passphrase to read the log is a possible later
milestone; it does not exist in the current master-key model.

## 6. The call log

Today `audit_log` keeps, per call, the method, status, account id and provider. That cannot answer "what did the
agent do". The call log can.

### 6.1 What is stored

Plain columns, so filtering needs no decryption: call id, event kind, account id, provider, operation id (when it
maps to one), method, host, status, duration, request and response byte counts, truncation flags, claimed agent
name, timestamp, and the hash chain fields.

The operation id is the one whose method, path template and parameter patterns match the request, preferring the most
literal text; it is left empty when none, or more than one equally, matches.

One sealed blob per event (AES-256-GCM, AAD binding vault id, table, row id and column, as for every vault secret):
path, query, request and response headers and bodies, working directory, parent process name and pid, and the error
text for a failure.

- **Never stored:** the `Authorization` header or any token. The request is recorded as the caller sent it, before
  addition attaches a token. A token string in a response is removed the same way the echo guard removes it.
  Token-endpoint exchanges (refresh, code exchange) are not recorded with bodies.
- **Binary and large bodies:** a body written to disk with `-o` is not copied into the log: size and sha256 only.
  Text bodies are capped (default 1 MiB per body) and marked truncated.

### 6.2 Every attempt is recorded, in order

The log is append-only. A call writes `started` before anything leaves the machine, then one closing event:

| What happened | Events |
|---|---|
| Response received (any status) | `started`, `finished` with the status |
| Connection failed or timed out | `started`, `failed` with the reason |
| Refused by addition (host not allowed, path rule, policy) | `refused` with the reason; nothing was sent |
| Process died or the output pipe closed first | `started` only; shown as incomplete |

"Leaves the machine" means the machine that sends to the provider. For a call a thin client forwards to its broker
(`docs/sync-plan.md` §6), that is the broker: it writes `started` before the request goes to the provider, and the
thin client keeps no log.

If `started` cannot be written (disk full, database locked past its deadline), `addition call` sends nothing and
fails with code `log-unavailable`, exit `1`. Cancellation still never drops a refresh-token rotation (invariant 6);
the call log never blocks a refresh, only the API request that follows it.

### 6.3 Tamper evidence and retention

- Each row stores `prev_hash` and `row_hash` over its plain columns and sealed bytes, so `addition log verify`
  detects a changed, removed or reordered row without decrypting anything.
- Retention defaults to 90 days. `addition log retention set <days>`, `addition log purge --before <date>` and the
  Settings page change it; all are human-only. A purge writes a `purged` row holding the hash of the last row it
  removed, so the chain still verifies from there.

### 6.4 Who called

`ADDITION_AGENT=claude-code` (or any name) is stored as the **claimed** name. The log shows it as claimed because the
caller can set anything. Working directory and the parent process name are recorded as **observed**, best effort
(not available on every platform). Nothing leaves the machine, with one exception: a call forwarded to the user's own
broker carries the claimed name, the working directory and the parent process the client observed, sealed to that
broker, which records them with the client's id and name (`client`). To the broker they are the client's word.

### 6.5 `addition log`

JSON on stdout, like every tool command, behind §5's gate:

```
addition log                         # newest first; --app --account --status --since --until --agent --limit
addition log --follow                # live tail
addition log show <call-id>          # the whole request and response
addition log verify                  # walks the hash chain
addition log retention [set <days>]
addition log purge --before <date>
addition log export -o file.jsonl
```

The `export` file is written with mode `0600` and contains the sealed content in plaintext; it is the user's file,
and the command says so.

### 6.6 The Activity page

The UI session is the human gate (§5), so the page reads the log through the authenticated API, never through a new
surface. Every answer passes the credential scrubber like any other route.

- `GET /api/v1/log`: `addition log`'s filters (`app`, `account`, `status`, `agent`, `since`, `until`) plus `limit`
  (1–200, default 50) and `cursor`; answers `{"calls":[…],"next":"<cursor>"|null}`. An unknown parameter is a `400`.
- `GET /api/v1/log/<call-id>`: `addition log show`; each body's text is capped at 256 KiB once scrubbed, marked
  `truncated` with `shown_bytes`. An unknown id is a `404`.
- `GET /api/v1/log/verify`: `{"ok":true,"rows":n}`, or `{"ok":false,"problem":"…"}` for a tampered log.
- Live tail: the event stream sends `call-log` after a commit that added call-log rows, beside the usual `change`.
  Loading older calls turns live tail off, since a refresh replaces the list with the newest page.
- Bodies are rendered as text only; nothing logged is ever parsed as markup.
- The server's reads open the vault read-only (no migration, pruning, classification or file removal); it applies
  those once when it starts. Reads leave out calls past the retention that are not pruned yet.
- The cursor is opaque. A call whose start a purge removed between two pages is listed on the next page when it
  closes, so a client replaces a call it already shows. Each call-log row carries a small sealed summary (path, reason, attempts), outside
  the hash chain, so a listing never opens a body; rows from before it are summarised at that start.
- The scrubber caches the vault's secrets until a write to a table that holds one bumps the vault's secrets version.

## 7. Remote access

The UI is for your own machine, reached by your own route. Addition runs no relay, tunnel or hosted service.

- **SSH forwarding:** `ssh -L 8787:127.0.0.1:8787 host`, then `http://localhost:8787` in a browser on the other
  device. A phone SSH app that supports port forwarding works. The UI never listens on the network.
- **Tailscale:** preferred is `tailscale serve`, which keeps the UI on loopback and adds HTTPS and tailnet-only
  access: `tailscale serve --bg <port>` with `addition ui --port <port> --allow-host <name> --https-proxy`, which
  expects https origins on that name, sets a Secure cookie there and opens the browser on `https://<name>`;
  loopback beside it stays plain http, and forwarded headers are never trusted. A plain-http address on the
  network (`--host`) is printed, never opened in a browser.
  `--host <tailscale-ip>` works too and needs `--allow-host <name>` for the `Host` check.
- **Login** is the single-use link of §4, printed to the terminal where the vault lives. A phone SSH session has a
  pty, so `addition ui` runs there.
- **Phone:** the layout is responsive from the first page. Over HTTPS or `localhost` the UI installs as a PWA.

Not planned in this phase: a public endpoint, a third-party tunnel, a relay or a native phone app. Using accounts
from several machines is `docs/sync-plan.md` (export/import, encrypted sync, a broker, optional hosted pieces).

## 8. Pages

| Page | Content |
|---|---|
| Overview | the `addition doctor` report: vault, master-key source, clients, account health |
| Accounts | add an OAuth client (upload `client_secret.json`), connect per app (the UI hosts the OAuth callback), token connections, check, remove |
| Activity | the call log (§6): filters, live tail, one call's full request and response, incomplete and refused calls marked |
| Tools | `search` / `describe`, and "Try it" forms generated from the operation schemas |
| Guide | the embedded recipes |
| Settings | retention, allowed hosts, idle timeout |

### 8.1 Tools, Try it and Guide

All routes need the session like the rest of the API, and every answer passes the credential scrubber.

- `GET /api/v1/operations?q=&app=&effect=`: `addition search` (at most 25 results; with no `q`, the apps).
  `GET /api/v1/operations/<op>`: `addition describe`; an unknown id is a `404`. Curated toolkit tools are not listed:
  search holds the imported operations only.
- `POST /api/v1/operations/<op>/preview` and `/call` take `{"account","params":{name:[values]},"body"}` (`/call` also
  `confirm`) and never a method, path or header. The server builds the request: a param named in `{}` is consumed by
  the path with everything but unreserved characters percent-encoded; one whose pattern spans segments
  (`^spaces/[^/]+$`) keeps its slashes and must match; empty, `.` and `..` segments are refused. Other params go to
  the query, a list repeating its name. A parameter that is `null`, or holds one, is refused (`bad-request`).
  `account` is required, as an alias of the operation's app.
- The built request must still be the chosen operation: a value that makes the path, percent-decoded, spell the
  literal text of another route of the app (any method) is refused. A file id `trash` would otherwise turn a one-file
  delete into emptying the trash.
- `preview` answers the method, URL and body that would be sent, the account's `identity` and `connection`, and a
  `digest` (HMAC-SHA-256, keyed per launch, over the operation id, method, URL, body and connection), and sends and logs nothing. The page
  shows it, with the identity the server answered, before any operation whose effect is not `read`.
- `/call` refuses such an operation without `confirm: true`, that `connection` and that `digest`
  (`confirmation-required`), refuses a request that no longer gives the digest (`confirmation-mismatch`), and refuses,
  logged and unsent, an alias that now names another connection (`account-changed`). The page withdraws a confirmation
  when the inputs or accounts change.
- An error from `/call` that certainly reached no provider carries the header `Addition-Not-Sent: 1`. For a write that
  fails without it, whatever the failure, the page says to check Activity before sending again; for a read, only when
  the server's answer never arrived or could not be read.
- `/call` goes through the same `service.Call` as `addition call`. A response answers
  `{"request","status","headers","body","error","notices"}`, including a `401` whose token could not be renewed; a
  call that got none answers the error envelope. `request.url` is scrubbed of every credential seen during the call.
  Text bodies are capped at 256 KiB, binary ones give their size only, and a body not read to its end is `partial`,
  its `bytes` counting what was read. Nothing is written to a file and no file is uploaded. The request is limited to
  64 KiB like every API request. The page indents JSON only while the result stays within 4 MiB and 64 levels, and
  changes only its whitespace: numbers and repeated keys are shown as they arrived.
- An error message that cannot be checked against the vault's credentials is withheld; its code stays.
- The call log records the claimed agent `addition-ui`, and as observed the server's own process (`addition ui` and
  its pid), with no working directory.
- A call does not stop when the browser disconnects: what was sent cannot be taken back, so its outcome is logged.
  It ends after 2 minutes or when the server stops, which waits for a started token refresh to commit.
- `GET /api/v1/guide`: `{"index","topics"}`; `GET /api/v1/guide/<topic>`: `{"id","body"}`, both Markdown. The page
  renders the subset the guide uses as React elements; only `https` links are clickable and no image is loaded.

## 9. Packaging

- **npm shim (M7c).** `@addition/cli` is a zero-dependency Node script: it picks the archive for the platform from
  the release, checks it against `checksums.txt`, unpacks the binary beside a completion marker, runs
  `addition version` to validate it, publishes it with an atomic rename, then runs it with the caller's arguments,
  stdin and exit code. The shim adds no behaviour of its own: that `addition` with no arguments at a terminal opens
  the UI is the binary's job, from U2. Installs are cached under `$ADDITION_HOME/runtime/versions/<version>`. This is
  the same shape T3 Code's `t3` package uses.
- **Desktop.** Level 1: the browser. Level 2: a browser app window, where the OS offers one (a courtesy, not a
  milestone). Level 3: an installable app with a tray icon, autostart and updates, built as a Tauri shell that starts
  the Go binary and loads its local URL.
- **Cost.** Levels 1 and 2 cost nothing. At level 3, Linux packages are free; Windows can ship unsigned (a
  SmartScreen warning) or use a free open-source signing programme if we qualify; macOS has no free notarization
  (the Apple Developer Program is about $99 a year), and an unsigned app asks the user to right-click → Open. The
  CLI binary and the npm shim need none of this.

## 10. Milestones

Each milestone keeps the usual loop (Red → Green → Refactor, one PR, stop after it opens). The npm shim comes first
because it needs no UI and gives the `npx` entry point from day one.

| # | Milestone | Ships |
|---|---|---|
| M7c | npm shim | `@addition/cli` as in §9 (PyPI and Homebrew follow as already planned) |
| U0 | Service layer | extract the logic out of `internal/cli`; no behaviour change |
| U1 | Call log + `addition log` | migration, write-ahead recording in the proxy path, redaction, caps, hash chain, `verify`, retention, human-only gate, `ADDITION_AGENT`; `CLAUDE.md` invariant 11 rewritten; guide topic |
| U2 | `addition ui` | server, session and Host/Origin checks, embedded SPA shell, SSE, Overview page, responsive layout, PWA manifest, `--host` / `--allow-host`, single-instance lock |
| U3 | Accounts | clients, connect, token connections, remove, first-run wizard |
| U4 | Activity | the call-log page and live tail |
| U5 | Tools and Guide | explorer, "Try it", recipes |
| U6 | Desktop shell (optional) | Tauri shell, tray, autostart, installers, signing as §9 allows |

## 11. Changes to the repo's rules

These land with the milestone that makes them true, not before:

- **U1:** `CLAUDE.md` invariant 11 becomes: *audit_log holds token-free metadata (connect, refresh, revoke);
  `call_log` holds every call in full, sealed, append-only, hash-chained, never a token, readable only by a human at a
  terminal.* The "no token in logs" part of invariant 4 is unchanged and gets a test over `call_log`.
- **U1:** the output contract's exit `6` also covers `human-only`.
- **U2:** repo layout gains `ui/` and `internal/uiserver/`; the security checklist gains the UI-server items of §4.

## 12. Tests

- **No-leak:** no token string in `call_log` rows (plain or sealed, after decryption), UI responses, SSE events,
  `addition log` output or `export` files.
- **Every attempt:** success, 4xx, 5xx, network error, timeout, refusal and a killed process each leave the events §6.2
  lists; a failing log write sends no request (fake provider sees none).
- **Tamper:** editing, deleting or reordering a row makes `verify` fail; a purge keeps it passing.
- **Human-only:** `addition log` and `addition ui` exit 6 without a terminal on stdin and work with one (a pty in the
  test).
- **Server:** Host and Origin checks, single-use link, expired code, cookie flags, idle timeout, second instance.
- **Encryption:** the sealed blob roundtrips and is bound to its row (moving it to another row fails to open).
- **Live:** a call from another process appears through SSE.

## 13. Open questions

- Remote access beyond §7: answered by `docs/sync-plan.md`.
- Stricter log reading (vault passphrase), and OS-level separation guidance for agents.
- Whether level 3 is built at all, decided after the browser UI is in use.
