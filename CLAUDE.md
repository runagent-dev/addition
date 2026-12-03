# CLAUDE.md — Addition

This file is loaded automatically by Claude Code when working in this repo. It captures the project's shape, ground rules, and the exact workflow we use to ship milestones. Treat these instructions as authoritative — they override defaults.

---

## 1. What Addition is

**Addition** (CLI: `addition`) is a **local-first, single-binary CLI that gives any coding agent authenticated access to the user's accounts**: several Gmail inboxes, several Drives, calendars, and later GitHub, Slack, Discord. Every credential stays on the user's machine in one encrypted SQLite file.

```bash
addition connect gmail --as work
addition connect google-drive --as work
addition connect google-calendar --as work
addition gmail search-messages -a work --query "has:attachment newer_than:7d"
addition call google-calendar -a work GET /calendar/v3/calendars/primary/events
# on a machine that should hold no token: `addition serve invite` on yours, then on that one
addition remote login
```

It is a tool, not a platform: no server of ours is required, no account with us unless you choose the hosted pieces, no telemetry. Optional multi-machine sync and hosted pieces are planned in `docs/sync-plan.md`. Agents need only a shell. MCP and language wrappers are projections layered on top later.

**Plan and direction:** `docs/cli-plan.md` — authoritative for design, phases, milestone order, and the decisions already taken.
**SDK-era history:** the earlier TypeScript + Python embeddable SDK (Postgres, multi-tenant) lives on branch `archive/sdk-v0.1`. Its behaviour is ported, not resurrected. Do not copy its Postgres, multi-tenancy, or framework-handler code back into `main`.

---

## 2. Architecture principles (don't violate these)

1. **Local first.** Everything works with no server of ours. Nothing contacts a server the user did not configure; no telemetry. A server we run holds no secret it can read and nothing naming the user's accounts, except the opt-in hosted broker (`docs/sync-plan.md` H2).
2. **One static binary, one data dir.** Go, pure-Go SQLite, no cgo, no runtime. All state under `$ADDITION_HOME` (default XDG data dir) in one `addition.db`. The only exception is the master key: OS keychain, env, or an opted-in `master.key`. The data dir also holds transient runtime files (`ui.lock`, `ui.json`, short-lived login pages, `sync-watch.lock`, `sync-watch.json`, `serve.lock`), never a secret of the vault. A sync mailbox (`docs/sync-plan.md`) is an external destination the user chose, not state.
3. **Agent-first output.** Tool commands print JSON on stdout. Errors print `{"error":{"code","message"}}` on stderr with a stable exit code. Never prompt unless stdin is a TTY.
4. **Tokens never leave the vault in plaintext.** Not in stdout, stderr, logs, errors, `--debug`, files written by `-o`, or test snapshots, and not as a provider's echo of a token it was sent (the `addition call` echo guard). There is no command that prints a token; agents reach APIs through `addition call`. A thin client of a broker is never sent one: the broker uses it and returns what the API said. The ways out are sealed: `addition vault export` writes credentials only inside a passphrase-sealed bundle (invariant 15), and only for a person at a terminal; sync carries them only inside op bodies sealed with the group key (invariant 18).
5. **Provider config is data (YAML), provider quirks are code (adapters).** Keep `if provider == "slack"` out of the core engine. That includes the rotation pages and revoke behaviour the removal walk-through follows (`rotation:`, `revoke_url`, `revoke_scope`, `refresh_token_rotates`).
6. **One connection = one app + alias.** Each app is its own provider with its own scopes and hosts; the OAuth client is shared per identity root. `--` in an alias is reserved for broker clients' namespaces: no person's `connect` (CLI or UI) creates one; existing ones keep working, and import and sync apply move them.
7. **Tools as curated data.** Toolkit YAML is the source for generated commands, JSON schemas and (later) MCP tools. Commands are generated at runtime, not code-generated.

---

## 3. Repo layout

```
addition/
├── CLAUDE.md
├── README.md
├── docs/cli-plan.md        # direction + phases + milestones (authoritative)
├── go.mod                  # module github.com/runagent-dev/addition
├── cmd/addition/           # main package; thin
├── npm/cli/                # @addition/cli: dependency-free Node shim that fetches the released binary
├── internal/               # all implementation packages (cli, catalog, vault, oauth, proxy, …)
│   ├── mailboxserve/       # `addition mailbox serve`: a sync mailbox that stores sealed blobs and reads none
│   ├── brokerchan/         # the broker's formats and client: invites, pairing, sealed and signed requests
│   ├── brokerserve/        # `addition serve`'s device listener; what it does with a request is in service/
│   ├── netserve/           # listening rules, connection caps and rate limits both listeners share
│   └── uiserver/           # `addition ui`: loopback server, sessions, /api/v1, embedded build of ui/
├── ui/                     # the web UI (React + Vite + TypeScript, pinned lockfile); build lands in internal/uiserver/dist/app
└── shared/                 # language-agnostic data, embedded into the binary
    ├── providers/          # provider config YAML
    ├── toolkits/           # tool definitions YAML (curated)
    ├── operations/         # every API operation, generated by tools/specgen
    └── test-fixtures/      # behavioural contract carried over from the SDK era
```

---

## 4. How we work: TDD + one-PR-per-milestone

**This is a strict workflow. Do not deviate.**

### 4.1 Red → Green → Refactor, per milestone

Each milestone (M0, M1, … as listed in `docs/cli-plan.md §3`) follows the same loop:

1. **Red.** Write the failing tests for that milestone. Run them — they MUST fail for the right reason (missing package, missing function, wrong output). No implementation code yet.
2. **Green.** Write the minimum implementation needed to make them pass.
3. **Refactor.** Clean up while tests stay green. No behaviour change.

Do not mix milestones in one session. Do not start M_n+1 before M_n is merged.

### 4.2 One PR per milestone

```
M_n → tests green locally
    → commit on branch feat/m<N>-<slug> (e.g. feat/m2-vault)
    → push + open PR titled "M<N>: <milestone name>"
    → a SEPARATE reviewer reviews the PR
    → apply review fixes on the SAME branch/PR
    → reviewer approves → merge to main
    → only then start M_{n+1} on a fresh branch off main
```

**Hard rules:**
- **Stop after the PR is opened.** Wait for the user to signal "go / next / merged".
- **One milestone per branch, one branch per PR.** No stacked milestones.
- **Fixes go on the original PR branch.** Never open a follow-up PR for the same milestone.
- **main is always green.** If CI is red, stop everything and fix it.

### 4.3 Commit message style

- `test(m2): add failing vault tests` (Red)
- `feat(m2): implement sqlite vault` (Green)
- `refactor(m2): extract key resolution` (optional)

Co-authored-by Claude trailer as configured.

### 4.4 Scope discipline

Every milestone has a tight scope in `docs/cli-plan.md`. If you find something out of scope, note it in the PR description for its own milestone — do not fix it in this PR.

---

## 5. Tests

| Concern | Tool |
|---|---|
| Runner | `go test ./...` (standard `testing`; table tests) |
| HTTP / provider fakes | `net/http/httptest` — a fake provider API and a fake OAuth server |
| Storage | real SQLite in `t.TempDir()`, starting empty and running the real bootstrap every time |
| CLI | run the cobra root in-process with captured stdout/stderr; assert JSON, not prose |
| Time | inject a clock; never `time.Sleep` in tests |

- **Mock only at the network edge.** Fake the HTTP server, never internal packages against each other.
- **Fixtures in `shared/test-fixtures/` are the contract** that the Go port behaves like the SDK. A Go conformance driver consumes them.
- **No-leak tests:** any command touching credentials gets a test asserting no token string appears in stdout, stderr or debug output.

---

## 6. Core invariants (must never silently break)

1. **Encryption wire format:** `base64(iv[12] || tag[16] || ciphertext)`, AES-256-GCM, 32-byte key parsed from 64 hex chars. `crypto_interop.yaml` pins it.
2. **Master key never silently downgrades.** A set `ADDITION_MASTER_KEY` always wins (set-but-empty is an error); otherwise only the source recorded at `addition init` is used (`keychain`, indexed by the vault ID, or an opted-in `master.key`). No fallback chain. Fail loudly when it is unavailable. Vault secrets are AES-GCM with AAD binding vault ID, table, row and column; op log bodies, sync conflicts, credential history and the device's private keys are sealed the same way.
3. **`extends` merge semantics:** scalars override, arrays **replace**, `id` and `name` come from the child.
4. **Path interpolation:** params named in `{}` are **consumed** — stripped from body/query.
5. **401 retry:** exactly once, and only when a refresh token exists. Never loop. The HTTP transport never replays a request either: each attempt is a fresh connection with a non-replayable body.
6. **Refresh under lock:** concurrent `addition` processes whose refreshes commit hit the token endpoint once per rotation (SQLite `BEGIN IMMEDIATE`, re-read before refresh, "already refreshed" decided by the credential revision, not expiry or token text). A rotation lost to a crash before commit ends in `needs-reauth`, never a retry loop. Cancellation never drops a rotation: once the exchange starts, it and its commit finish, and `interrupted` is reported after. A refresh token that rotates (`oauth2.refresh_token_rotates`, missing means true) never leaves the device that connected it: export skips it, and no op carries it (the op names its home device instead). When its home moves to another device, the old home keeps its own token parked and unusable; it is revoked only on a person's yes in `sync rotate`, only where the provider revokes that token alone (never grant-wide, which would take the new home's token down), then dropped.
7. **OAuth:** PKCE S256, `state` validated and discarded after use; loopback redirect on `127.0.0.1`, with a paste-back path for headless machines.
8. **Slack non-standard errors:** HTTP 200 with `ok: false` is a failure, detected by the Slack adapter, not core; so is an `auth.revoke` answer without `revoked: true`. Which tokens a revoke endpoint takes is data (`oauth2.revoke_token_kinds`).
9. **Scopes delimiter:** read from YAML (space for most, comma for Slack). Never hardcode.
10. **Token extraction is data:** `oauth2.token_response_mapping` dot-paths, else the standard OAuth2 layout. Adapters may reject error shapes but never extract tokens.
11. **Audit and call logs:** `audit_log` holds token-free metadata (connect, refresh, revoke, broker and remote events); `call_log` holds every call in full, sealed, append-only, hash-chained, never a token, readable only by a human at a terminal. The write-ahead `started` event covers the request to the provider; a sync pull or push before or after a command is not that request. A forwarded call is logged on the broker, with the client's id and name and the working directory and parent it reports; the thin client keeps none.
12. **Token destinations:** an access token is sent only over https to a host in its own app's `api.allowed_hosts` (default: the host of `api.base_url`) and, when the app lists `api.allowed_path_prefixes`, only to a path that starts with one of them, on every host; so apps sharing a host (Drive and Calendar on `www.googleapis.com`) never receive each other's tokens. A path a server could normalise into another route (dot segments, double or encoded slashes, backslashes, whitespace) is refused, checked on the exact bytes sent where the token is attached. A target outside the list is refused before anything is sent, and redirects are never followed.
13. **Output contract:** stdout is JSON for tool commands; errors are the JSON envelope on stderr with exit codes `0` ok · `1` internal · `2` usage · `3` needs (re)connect · `4` upstream 4xx · `5` upstream 5xx/network · `6` policy denied (including `human-only`). The one stdout exception is `addition vault export -o -`, which writes the bundle there and its summary to the terminal.
14. **API tokens are credentials like any other:** an `api_key` credential (a token the user created) lives in the vault exactly like OAuth tokens: same AES-256-GCM sealing and AAD, same no-leak rules (never in argv, stdout, stderr, logs, audit rows or the echo guard's reach), same allowed hosts and paths. It differs only in `credentials.kind`: it is never refreshed, and a `401` marks the account `needs-reauth`. A token is verified with one request through the `addition call` engine before `connect` stores it; `vault import` stores tokens that were verified when first connected. A token may leave the vault only sealed: in an export bundle, or in a sync op sealed with the group key. A token a thin client connects also travels, sealed over the paired channel, from that client to its broker (the user's own, or H2 if they chose it), where it is verified before it is stored; the client keeps no copy.
15. **Vault bundles:** `addition vault export` / `vault import` are human-only (stdin must be a terminal; exit 6 `human-only`). A bundle is one JSON header line (format, version, KDF profile, salt, time, counts; never an account, provider or secret), a newline, and one AES-256-GCM payload in the vault wire format, keyed by Argon2id (profile `argon2id-v1`) over the passphrase, with the header line as AAD. An unknown KDF profile is refused before any key derivation. A generated passphrase goes only to the terminal, never stdout or stderr. `shared/test-fixtures/vault_bundle.yaml` pins it.
16. **Client binding:** a stamped OAuth credential is refreshed only with the client that issued it. When the identity root's current client differs, the account becomes `needs-reauth` (`client-changed`, exit 3) and nothing is sent. This is checked before any use, so even an unexpired access token from the old client is not sent. The stamp is sealed together with the refresh token, so editing its plain column changes nothing. An unstamped credential is tried with the current client, and a success stamps it; a reconnect that keeps the old refresh token keeps its stamp.
17. **State is derived from the op log:** clients, accounts and credentials carry stable UUIDs, and a connect gets a new connection id. Every write that syncs appends one op per record in the same transaction (`docs/sync-plan.md` §5.2a pins the body), and rebuilding from the log (`RebuildFromLog`) must leave the tables unchanged. Ops merge in HLC order with the original author as tie-break, last write wins per record, tombstones are kept for good, and two records claiming one alias or root client keep the later one in the sealed `sync_conflicts` table instead of overwriting. Each new op is applied incrementally to the groups it touches, and the result must equal a full rebuild. A refreshable access token is each device's cache and never in an op; a refresh token that stays home is parked by connection, account, provider and stamp, outside the rebuilt tables. Every op is validated before it is stored or applied, and a merged op carrying a rotating provider's refresh token is refused.
18. **Mailbox:** a sync mailbox receives only signed ops whose bodies are sealed with the epoch's group key, signed membership changes that name only devices (ids, public keys, status, epochs, cutoffs), key envelopes inside those changes, join requests and acceptances; nothing in a blob or its name names an account, provider, alias, identity or scope. Blobs are named by their SHA-256 and never replaced. A rotating refresh token is in no op. `docs/sync-plan.md` §5.8 and `shared/test-fixtures/sync_crypto.yaml` pin the formats.
19. **Membership:** only the primary changes membership (enroll, confirm, remove, handover, move), one change per parent; the recovery key can only take the primary role over, and a takeover (highest number, then lowest hash) always wins. A device never moves back from the head it follows; two changes by one primary on one parent halt membership until a takeover. No group key is sealed to a device before it accepted and the primary confirmed. Sync membership commands (init, invite, join, approve, remove, primary, pick) are human-only like `vault export`, and the recovery key and invite codes go only to the terminal.
20. **Network mailboxes:** every request to `mailbox serve` is signed (Ed25519 over the pinned request, fresh date and nonce) by a device the group's chain lists, by its recovery key, or carries an invite token whose hash the primary registered; the server decides from the chain alone (a removed or pending device reads only the membership changes), stores only protocol blobs, never logs a body, and creates a group only with its one-time setup code. A bucket's credentials are the device's own, sealed in its sync state, never in an op or any output. A *move* change ends a group: after it only a takeover is valid. `shared/test-fixtures/mailbox_request.yaml` pins the request signature, the invite token and SigV4.

21. **Broker channel:** a client pins the broker's keys from its invite. Every request and response is sealed and signed end to end, whatever TLS is around it: one route, so a proxy learns no operation, account or content. A request carries a date within 2 minutes and a nonce kept in the vault (with a floor over pruned ones), is judged on its headers, in a bounded place, before its body is read, and its response opens only for it. A refusal made before the seal opens is unsigned, so a client never drops a stored login or a key awaiting confirmation on it, and a `call` answered without the broker's signature warns that it may have run. A client takes no redirect, never retries and outwaits the broker's own deadlines. `shared/test-fixtures/broker_channel.yaml` pins the formats (`docs/sync-plan.md` §6.1).
22. **Broker grants:** a grant is account record ids chosen at the broker's terminal, and only those accounts are ever read for its client: one outside it and one that does not exist answer identically. The client reaches only `status`, `logout`, `call`, `accounts` list/show/check, `search` and `describe`; calls run the normal proxy engine (invariant 12 applies there), never to a provider's OAuth endpoint, and a response holding any credential the vault knows is withheld, as is one whose scan did not finish. A pending client gets nothing until the person at the broker types yes; an unattended identity is one operation (`status` counts, `logout` does not) for 15 minutes unless that person widens it. Removal, expiry or logout ends access at once: the grant that admitted the request (not a later one to the same key) is the one a logout removes and is checked again with the `started` row, before a token exchange, a retry or a live probe and before the response is sealed. A failure of the broker's own storage answers 500, never a refusal; only a `started` row that cannot be written answers a sealed `log-unavailable`, so the client learns nothing was sent. What a client reports about itself is scrubbed, then capped.
23. **Thin client:** a machine using a broker holds no provider token, OAuth client, account or call log, only its own key and the broker's, sealed. `remote login` needs a vault with nothing of its own and no history (ops, replaced credentials, call log), and a marked vault refuses to store an account, client, credential, sync state or logged call; `serve` refuses a marked vault under the write lock. `remote logout` forgets the login only on the broker's signed answer; `--local` forgets it without asking, even one that no longer opens. Neither deletes a login stored after it began. `call`, `search`, `describe` and `accounts` list/show/check run on the broker; every other command about accounts is refused. A login that cannot be read, or `ADDITION_REMOTE` beside a vault with anything of its own, is an error: never a local account when remote was meant, or the reverse. `serve`, `serve invite`, `serve clients remove` and `remote login` are human-only; the invite code and an unattended identity go only to the terminal.

21. **Broker connects:** a client connects only if its invite said `--connect`: it may reconnect an account in its grant or, with `--connect-new`, add `<client>--<alias>`; everything else gets one identical refusal before anything is built or sent. A flow carries one snapshot (grant serial, account record and connection id, or "new"); the grant is rechecked before each provider request and, with the target, in the transaction that stores, where a new account joins the grant. A pending authorization is completed only by the grant that started it. `serve invite` refuses a name that already has `<name>--` accounts. `docs/sync-plan.md` §6.2 pins it.

---

## 7. Dev commands

```bash
go test ./...                 # all tests (older local Go fetches the pinned toolchain)
go vet ./...
"$(go env GOROOT)/bin/gofmt" -l .   # must print nothing
go run ./cmd/addition version
go build -o addition ./cmd/addition
go generate ./internal/uiserver   # build ui/ into the binary (npm ci + vite build); without it `addition ui` serves a stub page
cd ui && npm ci --ignore-scripts && npm test && npm run build
```

---

## 8. Security checklist (per PR)

- [ ] No plaintext tokens or client secrets in output, logs, errors, or test snapshots.
- [ ] Encryption roundtrip tested for code touching the vault.
- [ ] OAuth `state` validated and deleted after use (for code touching OAuth).
- [ ] Audit row written for each sensitive event the PR touches.
- [ ] Sync (`internal/syncengine`): every mailbox blob is signed; an op body is sealed with the group key; nothing in a blob or file name names an account (no-leak test over the mailbox folder).
- [ ] No new network destination other than the provider APIs the user connected, the sync mailbox or broker the user configured (`serve --public-url`, an invite code, `ADDITION_REMOTE`), the loopback (or recorded `--host`) probe of a running `addition ui` instance, and the HTTPS proxy name the user gave `addition ui` (`--https-proxy` with `--allow-host`).
- [ ] UI server (`internal/uiserver`): listens on loopback unless `--host` with `--allow-host`; every request checks `Host` against the allow-list; state-changing requests check `Origin`; no CORS headers.
- [ ] UI sessions: single-use, short-lived login codes from the launcher's secret; a per-launch `HttpOnly`, `SameSite=Strict` cookie (`Secure` over TLS); an idle timeout that background refreshes do not renew; the login link goes only to the terminal, and the browser launcher gets a 0600 page file, never the code.
- [ ] No `/api/v1` route or SSE event returns a token or client secret (no-leak test); the server's service writes no local file.
- [ ] Broker (`internal/brokerserve`, `internal/brokerchan`): loopback unless `--listen` with TLS or `--plain-http`; `Host`, rate, size, concurrency, signature, date and nonce checked before anything runs; no UI route on the device listener, and `serve`'s UI on `[::1]`, a host name the device side may not use (cookies ignore ports); nothing logged names more than a shortened client id; a new operation or argument is grant-limited, bounded and tested with an out-of-grant account; no response, error or log line carries a token, client secret or an ungranted account.
- [ ] Every new command is listed in `internal/cli/remote.go` as local or forwarded, or is refused on a thin client.
- [ ] `mailbox serve` (`internal/mailboxserve`): loopback unless `--host` with `--allow-host` and TLS (`--tls-cert`/`--tls-key`, or an explicit `--plain-http`); every request checks `Host`, rate, size, date, nonce and signature before it touches a group; nothing logged names more than a shortened id; its `--dir` never nests with the data dir.

---

## 9. Non-goals (until their phase in `docs/cli-plan.md`)

- **Phase 1 excludes:** MCP, policies, non-Google providers beyond GitHub's token connection (M6a), sync, language wrappers. API-key (token) auth is included from M6a.
- **Operation lists come from the vendor's own API description** (`tools/specgen`), never from another aggregator's registry (e.g. withone.ai's OKCL-1.0 data: share-alike and no competing registries).
- **Hosted pieces** only as `docs/sync-plan.md` plans them (H1 mailbox that can read nothing, H2 opt-in broker), and last.
- **Never:** telemetry, a hosted service that is required to use Addition, a shared OAuth client we operate (revisit only by explicit decision).

If a milestone surfaces one of these as "nice to have", note it in the PR description as follow-up — do not implement.

---

## 10. References

- `docs/cli-plan.md` — direction, architecture, phases, decisions.
- `docs/ui-plan.md` — the local UI, the npm entry point and the call log (milestones M7c, U0–U6).
- `docs/sync-plan.md` — export/import, encrypted multi-device sync, the removal walk-through (`sync rotate`, §5.9), the broker, optional hosted pieces (S0–S2b, H1, H2).
- `shared/test-fixtures/` — behavioural contract.
- `archive/sdk-v0.1` branch — the SDK implementation the Go port is based on.

When user instructions and the plan disagree: **user instructions win**. Flag the disagreement before coding.
