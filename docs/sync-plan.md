# Addition Sync — Direction & Build Plan

> Status: **accepted 2026-12-01.** Replaces the Phase 4 sketch in `docs/cli-plan.md`; where the two differ on export,
> sync, the broker or hosted services, this file wins. It answers `docs/ui-plan.md` §13's open "remote plan".

---

## 1. The problem

One person, several machines: a laptop, a few servers, short-lived boxes. Today each one needs its own
`addition init`, its own Google OAuth client import and its own connections. A token created once (a ClickUp or
GitHub API key shown a single time) lives on one machine only. Losing that machine, or reinstalling it, loses it.

The goal: **connect once, use it everywhere, and still owe nobody your tokens.**

### 1.1 The experience we are aiming for

Every protocol rule below exists to make these moments true. If a rule breaks one, the rule is wrong.

1. **First machine, nothing changes.** `addition init`, `client add google`, `connect gmail --as work`,
   `connect clickup --as main` work exactly as today. Sync is off until you turn it on.
2. **Turn on sync, once.** `addition sync init --mailbox ~/Sync/addition` (or your bucket, your server, or ours). You
   get a recovery key to keep somewhere safe. That is the only secret you ever write down.
3. **Add a server in under a minute.** On the laptop, `addition sync invite` prints a code. On the server,
   `addition sync join <code>`. Both screens show the same few words; you confirm on both. Done: the server has the
   Google client, Gmail, Drive, Calendar and the ClickUp key. No `client_secret.json` to copy, no key to find again.
4. **The laptop can be closed.** The server has its own full, encrypted copy and keeps working. Its agents call
   `addition gmail search-messages -a work` as if they had connected it there.
5. **Connect anywhere, have it everywhere.** Connect Slack on a server; the laptop has it the next time it runs any
   `addition` command (within the pull interval, or at once with `addition sync`).
6. **Reinstall or lose every machine.** `addition sync join <mailbox> --recovery` with the recovery key brings
   everything back. With sync off, `addition vault import` of an export does the same.
7. **A box that should hold nothing** (CI, a shared or throwaway server): `addition remote login https://home` and
   approve on the home machine. Calls work; the box never holds a token; `remote logout` ends it.
8. **A machine is lost or compromised.** `addition sync remove <it>` cuts it off from everything new and walks you
   through revoking or rotating what it could have read, provider by provider.
9. **Hosted or not is a URL.** Moving the mailbox between a folder, your server and ours is one `sync move` plus one
   `sync follow` per device. Nobody running a mailbox can read a token.
10. **Agents see none of this.** They run the same commands as before. They cannot invite, approve, export, import or
    remove devices; those need a person at a terminal.

What we do not promise: a machine that already read a token cannot be made to forget it (8 is about rotation, not
recall), and a rotating refresh token (none of today's providers) lives on one machine and is reached through it.

## 2. The shape: three layers, one rule

**Rule:** a server stores only data it cannot read, unless the user deliberately runs it in a mode where it can
(the broker, S2, which is always the user's own choice of host).

| Layer | What it is | Trust |
|---|---|---|
| **S0 Export / import** | `addition vault export` writes a passphrase-sealed bundle; `addition vault import` reads it. | None. You carry the file. |
| **S1 Encrypted sync** | Every device keeps a full vault. Changes travel as sealed, signed operations through a *mailbox* that stores ciphertext only. | The mailbox learns nothing. A new device needs approval from an existing one or the recovery key. |
| **S2 Broker** | `addition serve` on an always-on machine. Thin clients `addition remote login` and their calls run on the broker. Tokens never reach the client. | The broker can decrypt. It is yours, or ours only under H2. |

Hosted pieces come last and stay optional:

- **H1 hosted mailbox:** the S1 mailbox run by us. Ciphertext only, so it keeps the local-first promise.
- **H2 hosted broker:** S2 run by us. The only mode where we could read tokens. Opt-in, with its own gate (§8).

What Addition is **not**: a Doppler-style secret server that holds plaintext and hands it out. Pure peer-to-peer is
not enough either. A closed laptop cannot serve its keys, so peers need a store-and-forward point. The mailbox is
that point, and it can be a folder, a bucket, one of your servers or H1.

## 3. Decisions

| # | Decision |
|---|---|
| 1 | Layers ship in order S0 → S1 → S2 → H1 → H2. Every feature works with no server of ours. |
| 2 | S0 ships first, before U0. |
| 3 | A mailbox never sees plaintext: not tokens, client secrets, aliases, identities, provider names or scopes. |
| 4 | One vault format and one protocol for self-hosted and hosted. Moving between them is enrolling and removing devices. |
| 5 | Export, import, pairing, approval and device removal are human-only (terminal on stdin, as `docs/ui-plan.md` §5). Like that gate, this stops mistakes and prompt injection, not an agent running as the same OS user that allocates a pty: such an agent can already read the data dir and keychain. Real isolation is OS-level separation. |
| 6 | A credential whose refresh token rotates never leaves the device that connected it, by export or by sync. Other machines use it through a broker (§5.5). |
| 7 | The call log and audit log stay on the device that wrote them. |
| 8 | Removing a device rotates the group key and lists the credentials that device has seen, with how to rotate each at its provider. Removal alone does not take back what a device already read. |

## 4. S0 — export and import

```bash
addition vault export -o vault.addb              # all of it
addition vault export --only gmail:work,clickup:main -o some.addb
addition vault export -o - | ssh box 'umask 077; cat > vault.addb'
addition vault import vault.addb                  # on the other machine, at a terminal
```

- **Contents:** OAuth clients (with secrets), accounts, credentials (refresh tokens, API tokens, and access tokens that
  cannot be refreshed, such as GitHub OAuth's), account defaults.
  **Not** included: `pending_auth`, `audit_log`, the call log, device settings, the master key.
- **Passphrase:** by default addition generates one (128 bits, base32 in groups, e.g. `7KQ2-MX4P-…`) and shows it
  once on the terminal (`/dev/tty`, the console on Windows). `--passphrase` prompts for your own instead, asked twice; it must pass a
  strength estimate of at least 80 bits, which refuses repeats, sequences and common phrases. Never taken from argv,
  env or a file.
- **Format:** a small header (magic, format version, KDF parameters, salt, creation time, item counts) and one
  AES-256-GCM payload in the vault's wire format (`base64(iv || tag || ciphertext)`), keyed by Argon2id over the
  passphrase (`golang.org/x/crypto/argon2`), with the whole header as AAD. The parser accepts only a fixed set of KDF
  parameter profiles and refuses anything else before running Argon2id, so a crafted header cannot exhaust memory. A fixture
  (`shared/test-fixtures/vault_bundle.yaml`) pins it like `crypto_interop.yaml` pins the vault.
- **Import** opens the bundle, then re-seals every secret under the target vault's master key and row AAD. A vault
  that does not exist yet is created first (`addition init` defaults). Conflicts are checked before anything is
  written, and the import is one transaction:
  - same app and alias already present → refused with the list (exit 2), unless `--skip-existing` or `--replace`;
  - same identity root with a different OAuth client → refused. `--replace` is allowed only when the bundle also
    replaces every account under that root, because each sibling's refresh token belongs to the old client.
- **Rotating providers:** an account whose refresh token rotates is never exported (decision 6). It is listed as
  skipped, with the command to reconnect it on the target. A file cannot be imported "only once", so exporting such a
  token would always risk two machines spending it.
- **Human-only:** both commands exit 6 `human-only` without a terminal on stdin. A bundle is plaintext tokens behind a
  passphrase, so an agent should not be able to mint one by accident or by prompt injection (decision 5 has the
  limit).
- **Output:** with `-o <file>` the JSON summary goes to stdout as usual (counts, skipped, conflicts, never a secret or
  passphrase). With `-o -` the bundle goes to stdout and the summary to the terminal. The file is created 0600 and
  never overwritten without `--force`.
- **Audit:** `vault-export` and `vault-import` rows with counts only.

S0 is also the answer to "an API key shown once": keep an export of the vault somewhere safe, and a reinstall is one
import.

## 5. S1 — encrypted sync

### 5.1 Pieces

```
 device A (laptop)            mailbox (ciphertext only)             device B (server)
 addition.db ──push ops──▶  manifest · wrapped keys · op log  ◀──pull ops── addition.db
 device keys                folder | S3 bucket | mailbox serve | H1   device keys
```

- **Sync group:** the set of devices sharing one vault. It has a random group id and a **group key** (GK) per key
  *epoch*.
- **Device keys:** each device makes an X25519 key (to receive GK) and an Ed25519 key (to sign). Private halves are
  sealed in the local vault under the device's master key, as every other secret is today. The local master key and
  invariant 2 do not change.
- **Wrapped keys:** for each epoch, GK sealed to each member's X25519 key (HPKE-style: X25519, HKDF-SHA256, AES-256-GCM)
  and to the recovery key. The manifest change that starts an epoch carries a commitment to GK (a keyed hash), and each
  envelope is signed by a member of the current manifest version: the one that started the epoch, or any member
  wrapping the current GK for a device it enrolls. A device accepts a GK only from a signed envelope whose key matches
  the commitment, so a mailbox cannot slip in a key of its own. Each new epoch's change also carries the previous
  epoch's GK sealed under the new one, so a device holding the current GK can read records written under every
  earlier epoch.
- **Manifest chain:** membership is an append-only chain of signed changes, each naming the hash and version of the
  one before it: members and their public keys, the current epoch, the mailbox location. A change is valid only if
  signed by a member of the previous version, or by the recovery key (§5.3). A device remembers the highest version
  it has seen and refuses anything older. Two valid changes with the same parent are a fork: sync stops and
  `sync status` shows both; a human runs `addition sync resolve <version>` on a member of the branch to keep, which
  publishes a merge change naming both heads. It must be signed by a device that is a member at **both** heads, or by
  the recovery key (always a member, so a merge is possible even when concurrent removals leave no device in common).
  A device removed on either branch cannot sign one. Devices accept it and continue from it, and a device removed on
  the discarded branch is removed again if the human chooses. Every op names the manifest version and hash its sender was on, so
  a fork a mailbox shows only to some devices surfaces as soon as one op crosses between them. The chain needs only
  put, list and get, so a folder can carry it (§5.6).
- **Op log:** each device appends its own operations. An op is `{record id, kind, body, device id, device seq, HLC
  time, previous op hash, manifest version, the sender's latest seq for every device}`, sealed with GK (AAD: group id,
  epoch, device id, seq) and signed by the device. Ops wait in a local queue sealed under the device's master key and
  are sealed with GK only at upload, after fetching the manifest, so they use the newest epoch the device knows.

### 5.2 What syncs

| Record | Syncs | Notes |
|---|---|---|
| OAuth clients | yes | client secret inside the sealed op |
| Accounts, defaults | yes | records get stable ids (UUIDs) in S1a |
| Refresh tokens, API tokens | yes, except rotating refresh tokens (decision 6) | each OAuth credential records the client id that issued it |
| Access tokens | only when the provider cannot refresh | a refreshable access token is a cache each device refreshes for itself; one that cannot be refreshed (GitHub OAuth, `refresh_supported: false`) is the credential and syncs |
| `pending_auth`, audit log, call log, device settings | no | device-local |

Ops are applied by re-sealing into local rows under the local master key, so everything after the apply step (proxy,
refresh, `call`) is the code that exists today.

### 5.3 Pairing and recovery

```bash
addition sync init --mailbox <url>         # first device: creates the group, uploads a snapshot, prints the recovery key once
addition sync invite                       # existing device: prints a one-time invite code (valid 15 minutes)
addition sync join <invite-code>           # new device: sends a join request, shows a word fingerprint
addition sync approve                      # existing device: shows pending joins; you compare the words and confirm
addition sync join <url> --recovery        # no device at hand: type the recovery key
```

- The **invite code** holds the mailbox location, the group id, the current manifest hash and a 128-bit secret. Two
  keys are derived from the secret: a MAC key that never reaches the mailbox, which authenticates the join request
  (the new device's public keys), and an access token whose hash the inviting device gives the mailbox. Until the
  invite expires, that token lets the new device post one join request and read the manifest chain and its own
  enrollment; after the first request it can post no other. The mailbox can check the token but cannot forge the MAC.
- The **enrollment** is itself a manifest change and obeys the chain's rule: signed by a member of its parent version,
  with the parent equal to, or descended from, the manifest the code names.
- The **words** shown on both screens are derived from the whole exchange: the new device's keys, the group id and
  the hash of the enrollment change itself. The approver shows them after signing the enrollment, the new device after
  receiving it. The approver publishes the new device's GK envelope only after the human confirms the match on the
  approver, and the new device activates only after the human confirms it there too. Until the approver's signed
  confirmation, the enrollment makes the device a **pending** member: it gets no GK envelope from anyone, including
  when another device starts a new epoch. A mailbox that swaps
  keys, shows another group, or substitutes a competing enrollment (for example one signed by a device removed after
  the invite) is caught. A mismatch cancels on both sides; the approver removes the half-enrolled device.
- The **recovery key** (256 bits, shown once at `sync init`) derives both a key that unwraps GK and a signing key
  that the manifest lists as a member. So it can enroll a replacement device on its own when every device is lost.
  If both the recovery key and every device are gone, the data is gone. Neither we nor a mailbox can recover it.

### 5.4 Removal

`addition sync remove <device>` starts a new epoch: a fresh GK, wrapped to the remaining members and the recovery key;
later ops use it. The removal records the last seq of the removed device that the remover accepted, and that op's
hash. Because each op names the hash of the one before it, that hash pins the device's whole chain: an op at or
below that seq is accepted only if it lies on the chain ending at the pinned hash, and every op past it is refused, including a delayed op it really wrote before removal (that one is lost, which is the safe side).

The removed device keeps what it already decrypted. Nobody can know exactly what it read, so the command lists every
credential it could have read (since every epoch's GK unlocks the earlier ones, that is every credential the group
held up to the removal) and the right step for each, taken
from the provider data:

- revoke by API and reconnect where the provider has a per-token revoke;
- where revocation is grant-wide (Google, `revoke_scope: grant`): reconnecting alone does **not** invalidate the old
  refresh token, so the step is revoking the grant (`--and-siblings`, listing what it takes down) and reconnecting
  each sibling;
- where there is no revoke endpoint (GitHub OAuth) or the token is user-made (API tokens), the provider page to
  revoke or rotate it by hand.

`addition sync devices` lists members, their manifest version and when each last synced, so a device still on an old
epoch shows up.

**Limit.** A mailbox colluding with the removed device can hide the removal from a remaining device for a while; that
device then keeps sealing new writes under the old epoch. The op cross-checks above end this as soon as the devices
hear from each other, but not before. That is why removal for a compromise always comes with the rotation list, and
`sync remove` tells the user to run `addition sync` on every remaining device before connecting anything new.

### 5.5 Conflicts and rotating refresh tokens

- **Order:** ops apply in HLC order with device id as tie-break; per record, the last write wins.
- **Client binding:** a credential is usable only while the client id it names is its identity root's current client.
  This is checked on every use, not just when the client changes, so an old-client credential that arrives late and
  wins its own merge is still caught. It shows as `needs-reauth` with a message saying why.
- **Alias collisions:** two devices that each create `gmail:work` offline produce two records. Both are kept and the
  pair is reported (`addition sync status`, exit 2 on the conflicting alias) until a human picks one. Nothing is
  silently overwritten.
- **Refresh tokens:** providers mark `oauth2.refresh_token_rotates` in YAML (unknown means `true`). Google does not
  rotate, and API tokens never refresh, so everything connected today replicates freely: each device refreshes its own
  access token. A rotating provider's account syncs as metadata only, with its home device; its refresh token stays
  there (decision 6). Other devices get `refresh-owned-elsewhere` (exit 3) and use it through a broker (S2) on its home
  device, or reconnect it themselves. Moving it means reconnecting on the new device and removing it on the old one.
  There is no handoff protocol, so there is nothing to race.
- Invariant 6 (refresh under lock) still holds inside each device.

### 5.6 Mailboxes

All mailboxes implement one interface: put an immutable blob, list blobs after a cursor, get a blob. Blobs are named
by content hash, and nothing is ever replaced, so a folder copied by Syncthing or git works: concurrent writers
produce distinct blobs, and the manifest chain (§5.1) turns concurrent membership changes into a visible fork.

| Mailbox | Setup |
|---|---|
| Folder | any path; Syncthing, Dropbox, iCloud, a git repo or a shared disk move the files |
| S3-compatible | your bucket (S3, R2, B2, MinIO); its credentials are device-local, stored in the vault, never synced |
| `addition mailbox serve` | a small HTTP store on one of your machines; requests signed by member device keys; a live invite token (§5.3) instead allows exactly its one join request and reading the manifest chain and its own enrollment; size- and rate-limited |
| H1 | the same HTTP protocol, run by us |

**What a mailbox sees:** the group id; the manifest chain, so member public keys, device count, epoch numbers and the
mailbox location; blob sizes, timing and client addresses; and for H1, the account that owns the group. It never sees
an account, alias, provider, scope, identity or secret.

**What it can do:** delay, withhold or delete blobs. It cannot read or forge them. Per-device hash chains and sequence
numbers make a reordered or replayed op, or a hole in a chain, detectable. Every op also carries its sender's view of
every device's latest seq, so a device learns another's progress from any op that reaches it. What cannot be detected
from inside: a mailbox that hides everything new from a device looks like nobody wrote. `sync status` therefore shows,
per device, when it was last heard from, and staleness past a threshold is a warning.

**Moving mailbox:** `addition sync move <new-url>` uploads a snapshot there and records the new location in the
manifest. Other devices never follow on their own: `sync status` reports the move, and a human runs
`addition sync follow` on each device, adding that device's own credentials for the new mailbox when it needs them.
`follow` pulls from the old mailbox one last time, then uploads to the new one any ops it holds that the new one
lacks, so writes made on the old mailbox by a device that was offline still arrive. The old mailbox should stay up
until `sync devices` shows every device has followed.

### 5.7 When it syncs

Configured sync is the user's own destination, so it is not "phoning home". It still runs only when the user has
configured it:

- `addition sync` pulls and pushes now.
- After a local write (connect, remove, client add), addition pushes.
- Before resolving an account, addition pulls if the last pull is older than `sync.pull_interval` (default 5 minutes),
  and always on an unknown alias. A slow or offline mailbox never blocks a call longer than `sync.timeout` (default
  2 s); the local copy is used.
- `addition sync watch` keeps a device current for anyone who wants a background process. Optional.

## 6. S2 — the broker

For machines that should hold no credentials at all: CI, throwaway servers, shared boxes.

```bash
addition serve --listen 127.0.0.1:8788      # on the always-on machine, behind `tailscale serve` or your TLS
addition remote login https://home.tailnet   # on the thin client; approve on the broker's terminal
addition gmail search-messages -a work …     # runs on the broker
```

- **API:** the same service layer and `/api/v1` the UI uses (U0, U2), with a device-key auth scheme next to the
  browser session. Every request is signed by the client's device key, and only HTTPS (or loopback) is accepted.
  Device-key clients reach only the call, tools, search and describe endpoints, and only for accounts they were
  granted. Activity, the call log, settings and account management stay behind the human browser session, which
  only the single-use link `addition serve` prints to its own terminal can start (on H2, the hosted account login
  with a fresh passkey check plays that role), as
  `docs/ui-plan.md` §5 requires.
- **Calls:** `addition call` and curated tools send the request to the broker. The broker runs the normal proxy
  engine, so host lists, path rules, the echo guard and the call log apply there, attributed to the client device.
- **Scope per client:** at approval the human picks which accounts a client may use (`--allow gmail:work`). The grant
  stores the account's stable record id, not the alias, so an alias removed and reused for another account is not
  covered. That is the first piece of Phase 2's policy work.
- **Connecting through a broker:** OAuth uses the existing paste-back flow (or the broker's UI). An API token goes
  from the client's `--token-stdin` straight to the broker over TLS and is never stored on the client.
- A broker can be a member of a sync group, so a laptop and a broker can share accounts while thin clients see none.
- `addition remote logout` and `addition serve clients remove` end a client's access at once. Nothing is cached
  client-side to rotate.

## 7. Moving between local and hosted

Because every mode uses the same vault and protocol, a move is always "enroll, sync, remove":

| From → to | Steps |
|---|---|
| One machine → many | `sync init` on it, `sync join` + `approve` on each other machine |
| Local → H1 | `sync move <hosted-url>`. Data stays end-to-end sealed. |
| H1 → self-hosted | `sync move <your-url>` |
| Local → broker (yours or H2) | the broker joins your group (or you `vault import` into it), then `remote login` the clients |
| H2 → local | if the hosted broker is in your sync group: enroll a laptop, let it sync, reconnect on the laptop any rotating account whose home is the broker, then `sync remove` the broker and rotate what it saw. If it is not, pick one. **Keep the tokens** (you trust what H2 held): export from the H2 account page (same bundle format and rules, after re-authenticating), `vault import` it, reconnect the rotating accounts the export skipped, then delete the H2 vault, which destroys its tenant keys and every client grant. **Rotate everything** (you do not): export only the OAuth clients and `vault import` them, then on H2 revoke what it holds following the §5.4 list, then delete the H2 vault and its grants, then connect each account fresh locally and rotate API tokens (and, if you want, the OAuth client secrets) at their providers |
| Any → nothing | `vault export`; every S1 device already has a full copy |

You can always leave. No mode is the only copy of your data unless you made it so.

## 8. Hosted (H1, H2)

- **H1 hosted mailbox.** Needs an account with us only to stop storage abuse (email link or passkey). Stores
  ciphertext, the manifest and wrapped keys. Same code as `addition mailbox serve`, in this repo, Apache-2.0.
- **H2 hosted broker.** We could read tokens, so it gets its own go/no-go when we reach it, with at least: per-tenant
  data keys wrapped by a KMS/HSM, no human access path to tenant data, the user's call log visible to them, the same
  open code as `addition serve`, clear statements of what we can see, and one-command exit (§7). Open question: what
  Google's verification rules mean for a hosted service using each user's own OAuth client with Gmail's restricted
  scopes.
- Neither adds telemetry, and the binary never contacts H1 or H2 unless the user configured it.

## 9. Milestones

Same loop as always: Red → Green → Refactor, one PR per milestone, stop after it opens.

| # | Milestone | Ships |
|---|---|---|
| S0 | Export / import | §4: `vault export`, `vault import`, bundle fixture, human-only gate, `oauth2.refresh_token_rotates` in provider data, guide topic |
| S1a | Records and op log | stable record ids, local op log, apply/re-seal, device keys; no network |
| S1b | Folder mailbox and pairing | mailbox interface, folder backend, manifest chain, rotating refresh tokens kept out of every op from the first syncing release, `sync init/invite/join/approve/status/devices/resolve`, recovery key |
| S1c | Removal and home devices | epochs, `sync remove` with the rotation list, home devices for rotating accounts, client binding, conflict reporting |
| S1d | Network mailboxes | `addition mailbox serve`, S3-compatible backend, `sync move/follow` |
| S1e | Automatic sync | push after write, pull-before-use, `sync watch` |
| S2a | Broker | `addition serve`, `remote login/logout`, forwarded `call` and tools, per-client account scope |
| S2b | Connect through a broker | paste-back OAuth and token connections via the broker, `serve clients` |
| H1 | Hosted mailbox | the service, accounts, limits; no client change beyond a URL |
| H2 | Hosted broker | only after its own go/no-go (§8) |

**Order with the UI track:** S0 → U0 → U1 → U2 → S1a–S1e → S2a–S2b, with U3–U5 fitting in where they help (a Devices
page belongs in the UI once S1b exists). S2 needs U0's service layer.

## 10. Changes to the repo's rules

Taken now (this plan):

- `CLAUDE.md` §2.1 becomes **local first**: everything works with no server of ours; nothing contacts a server the
  user did not configure; no telemetry.
- `CLAUDE.md` §9: "never a hosted service" becomes "hosted pieces only as `docs/sync-plan.md` H1/H2: opt-in, last".

With the milestone that makes them true:

- **S0:** invariant for the bundle format (Argon2id + the vault wire format, header as AAD) and "export and import are
  human-only"; exit 6 covers them.
- **S1b:** invariant "a mailbox receives only sealed, signed ops; nothing in it names an account, provider or alias".
- **S0/S1c:** invariant 6 gains "a rotating refresh token never leaves the device that connected it".
- **S2a:** invariant 12 applies on the broker; the security checklist gains the broker items (TLS, signed requests,
  per-client scope).

## 11. Tests

- **No-leak:** no token, client secret or passphrase in export summaries, mailbox blobs (searched in plaintext),
  sync output, broker responses or audit rows.
- **Bundle:** roundtrip, a wrong passphrase, a flipped bit in the header or payload, the fixture vector, conflicts
  leave the target vault unchanged, a rotating account is skipped, a header with an unknown KDF profile is refused
  before any key derivation.
- **Sync:** two and three devices against a folder mailbox in `t.TempDir()`, offline edits, alias collisions, a
  mailbox that drops, reorders or replays a blob, a forged or stale manifest change, a manifest fork, a swapped join
  request, an invite replayed after use, an op queued offline across a removal (sealed under the new epoch), removal
  and a new epoch the removed device cannot open, an op from a removed device past its recorded seq, a GK envelope
  that does not match its commitment, a client change marking old credentials, recovery with every device gone.
- **Broker:** an `httptest` broker; unsigned or replayed requests refused; a client outside its account scope refused;
  the client's data dir holds no token after a call.

## 12. Open questions

- Google verification rules for H2 (§8).
- Whether the recovery key can also be split (for example 2-of-3 shares) for people who want that.
- Syncing the call log, opt-in, for people who want one Activity page across machines.
