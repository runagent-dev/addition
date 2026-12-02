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

Every rule below exists to make these moments true. If a rule breaks one, the rule is wrong.

1. **First machine, nothing changes.** `addition init`, `client add google --file client_secret.json`,
   `connect gmail --as work`, `connect google-drive --as work`, `connect google-calendar --as work`,
   `connect clickup --as main` work exactly as today. Sync is off until you turn it on.
2. **Turn on sync, once.** `addition sync init --mailbox <where>`: a folder your machines share (Syncthing, Dropbox),
   your bucket, `addition mailbox serve` on one of your machines, or ours. You get a recovery key to keep somewhere
   safe (a recovery kit: the key, the group id, which also pins the group's first change, and the mailbox location). It is the only secret you ever write down.
3. **Add a server in under a minute.** On the laptop (the primary, see 9), `addition sync invite` prints a code. On the server,
   `addition sync join <code>` (for a bucket it also asks for that server's bucket credentials; for a folder, the
   folder must already be shared to it, and it asks where). Back on the laptop, `addition sync approve`. Both screens
   show the same few words; you confirm on both. Done: the server
   has the Google client, Gmail, Drive, Calendar and the ClickUp key. No `client_secret.json` to copy, no key to find
   again.
4. **The laptop can be closed.** The server has its own full, encrypted copy and keeps working. Its agents call
   `addition gmail search-messages -a work` as if they had connected it there.
5. **Connect anywhere, have it everywhere.** Connect Google Chat on a server; the laptop has it within `sync.pull_interval`
   (5 minutes) the next time it uses or lists an account, or at once with `addition sync` (with a folder
   mailbox, once your folder tool has delivered the files).
6. **Reinstall or lose every machine.** `addition sync join --recovery` with the recovery kit brings
   everything back, except rotating accounts (§5.5), which you connect again. With sync off, `addition vault import` of an export does the same.
7. **A box that should hold nothing** (a shared or throwaway server): `addition serve invite` on the home machine
   prints a code, `addition remote login <code>` on the box, compare words, choose which accounts it may use. Calls
   work, the box never holds a provider token, and `remote logout` ends it. **CI** has no terminal, so you pair it
   once from the home machine with `addition serve invite --unattended --allow github:ci`, which prints a client
   identity to store as a CI secret (`ADDITION_REMOTE`); the runner holds that revocable, narrowly granted key, never
   a provider token.
8. **A machine is lost or compromised.** `addition sync remove <it>` cuts it off from everything new and walks you
   through revoking or rotating what it could have read, provider by provider.
9. **One primary device at a time.** The first device is the **primary**: only it invites, approves and removes
   devices or moves the mailbox. Every device reads and writes accounts and tokens alike. `addition sync primary
   <device>` on the primary hands the role over; if the primary is lost, or closed for good, `addition sync primary
   --take` on any device with the recovery kit takes it, and the old primary is removed.
10. **Hosted or not is a URL.** Moving the mailbox between a folder, your server and ours is one `sync move` on the
   primary plus one `sync follow` per device. Nobody running a mailbox can read a token.
11. **Agents see none of this.** They run the same commands as before. They cannot invite, approve, export, import or
    remove devices; those need a person at a terminal.

What we do not promise: a machine that already read a token cannot be made to forget it (8 is about rotation, not
recall), and a rotating refresh token lives on one machine and is reached through it (§5.5).

## 2. The shape: three layers, one rule

**Rule:** a server never holds a secret it can read, or anything that names the user's accounts, unless the user
deliberately runs it in a mode where it can: the broker (S2), on a host the user chose.

| Layer | What it is | Trust |
|---|---|---|
| **S0 Export / import** | `addition vault export` writes a passphrase-sealed bundle; `addition vault import` reads it. | None. You carry the file. |
| **S1 Encrypted sync** | Every device keeps a full vault. Changes travel as sealed, signed operations through a *mailbox* that cannot read them. | The mailbox learns no secret and no account. A new device needs approval from the primary device. |
| **S2 Broker** | `addition serve` on an always-on machine. Thin clients `addition remote login` and their calls run on the broker. Tokens never reach the client. | The broker can decrypt. It is yours, or ours only under H2. |

Hosted pieces come last and stay optional:

- **H1 hosted mailbox:** the S1 mailbox run by us. It can read no secret, so it keeps the local-first promise.
- **H2 hosted broker:** S2 run by us. The only mode where we could read tokens. Opt-in, with its own gate (§8).

What Addition is **not**: a Doppler-style secret server that holds plaintext and hands it out. Pure peer-to-peer is
not enough either. A closed laptop cannot serve its keys, so peers need a store-and-forward point. The mailbox is
that point, and it can be a folder, a bucket, one of your servers or H1.

## 3. Decisions

| # | Decision |
|---|---|
| 1 | Layers ship in order S0 → S1 → S2 → H1 → H2. Every feature works with no server of ours. |
| 2 | S0 ships first, before U0. |
| 3 | A mailbox never sees a token, client secret, alias, identity, provider name or scope. It does see the signed membership chain (device public keys) and blob metadata (§5.6). |
| 4 | One vault format and one protocol for self-hosted and hosted. Moving between them is enrolling and removing devices, or moving blobs. |
| 5 | Export, import, sync init, invite, approve, join, recovery, device removal, primary handover and takeover, mailbox moves and broker pairing are human-only: a terminal on stdin, as `docs/ui-plan.md` §5; on H2, a fresh passkey check in the account session. Like that gate, this stops mistakes and prompt injection, not an agent running as the same OS user that allocates a pty: such an agent can already read the data dir and keychain. Real isolation is OS-level separation. |
| 6 | A credential whose refresh token rotates never leaves the device that connected it, by export or by sync. Other machines use it through a broker (§5.5). |
| 7 | The call log and audit log stay on the device that wrote them. |
| 8 | Removing a device rotates the group key and lists everything that device could have read, with how to revoke or rotate each. Removal alone does not take back what a device already read. |
| 9 | The first release with sync contains at least S1a–S1c, so sync never ships without removal. |
| 10 | One **primary** device at a time is the only one that changes membership (invite, approve, remove, epochs, mailbox moves). The recovery key can only take the primary role over. Data (accounts, tokens, clients) is written by every device. This keeps membership a single line, never a fork to merge. |

## 4. S0 — export and import

```bash
addition vault export -o vault.addb              # all of it
addition vault export --only gmail:work,clickup:main -o some.addb
addition vault export --clients-only -o clients.addb
addition vault export -o - | ssh box 'umask 077; cat > vault.addb'
addition vault import vault.addb                  # on the other machine, at a terminal
```

- **Contents:** OAuth clients (with secrets), accounts, credentials (refresh tokens, API tokens, and access tokens that
  cannot be refreshed: GitHub OAuth's, or any credential stored without a refresh token), account defaults. `--only` picks accounts (and the clients they need);
  `--clients-only` takes OAuth clients and nothing else. **Never** included: `pending_auth`, `audit_log`, the call
  log, device settings, sync keys, the master key.
- **Passphrase:** by default addition generates one (128 bits, base32 in groups, e.g. `7KQ2-MX4P-…`) and shows it
  once on the terminal (`/dev/tty`, the console on Windows). `--passphrase` prompts for your own instead, asked twice;
  it must pass a strength estimate of at least 80 bits, which refuses repeats, sequences and common phrases. Never
  taken from argv, env or a file.
- **Format:** a small header (magic, format version, KDF profile id, salt, creation time, item counts) and one
  AES-256-GCM payload in the vault's wire format (`base64(iv || tag || ciphertext)`), keyed by Argon2id over the
  passphrase (`golang.org/x/crypto/argon2`), with the whole header as AAD. The parser accepts only known KDF profile
  ids and refuses anything else before running Argon2id, so a crafted header cannot exhaust memory. A fixture
  (`shared/test-fixtures/vault_bundle.yaml`) pins it like `crypto_interop.yaml` pins the vault.
- **Import** opens the bundle, then re-seals every secret under the target vault's master key and row AAD. A vault
  that does not exist yet is created first, with the same choices as `addition init` (`--key-file` where there is no
  keychain), and refused with the same error `init` would give. Conflicts are checked before anything is
  written, and the import is one transaction:
  - same app and alias already present → refused with the list (exit 2), unless `--skip-existing` or `--replace`.
    `--replace` deletes the old account and creates a new one with a new record id, so nothing bound to the old one
    (a default, a broker grant) carries over to a possibly different identity;
  - same identity root with a different OAuth client → refused. `--replace` is allowed only when the bundle also
    replaces every account under that root, because each sibling's refresh token belongs to the old client;
    `--skip-existing` skips that client together with every account under it.
- **Access tokens:** a refreshable credential is exported without its access token. S0 therefore ships the proxy
  change that a credential with no access token counts as expired and is refreshed on first use (today an empty
  token would be sent).
- **Rotating providers:** an account whose refresh token rotates is never exported (decision 6). It is listed as
  skipped, with the command to reconnect it on the target. S0 adds `oauth2.refresh_token_rotates` to provider data;
  a provider without it counts as rotating.
- **Human-only:** both commands exit 6 `human-only` without a terminal on stdin (decision 5).
- **Output:** with `-o <file>` the JSON summary goes to stdout as usual (counts, skipped, conflicts, never a secret or
  passphrase). With `-o -` the bundle goes to stdout and the summary to the terminal. The file is created 0600 and
  never overwritten without `--force`.
- **Audit:** `vault-export` and `vault-import` rows with counts only.

S0 is also the answer to "an API key shown once": keep an export somewhere safe, and a reinstall is one import.

## 5. S1 — encrypted sync

### 5.1 Pieces

```
 device A (laptop)            mailbox (cannot read)                 device B (server)
 addition.db ──push ops──▶  membership chain · key envelopes · ops ◀──pull ops── addition.db
 device keys                folder | S3 bucket | mailbox serve | H1   device keys
```

- **Sync group:** the devices sharing one vault. Its **group id is the hash of its first chain change** (the *create*,
  signed by the first device and by the recovery key), so a mailbox cannot pass off another chain, even one built
  around the real recovery public key, under that id. It has a **group key** (GK) per *epoch*.
- **Device keys:** each device makes an X25519 key (to receive GK) and an Ed25519 key (to sign). Private halves are
  sealed in the local vault under the device's master key, like every other secret. The local master key and
  invariant 2 do not change.
- **Recovery key:** 256 bits, shown once at `sync init`. It derives an X25519 key and an Ed25519 key, and the chain
  lists it as a permanent member that can never be removed (§5.3).
- **Membership chain:** an append-only chain of signed changes (create, enroll, accept, confirm, remove, new epoch,
  move, handover, takeover). Each names the hash and version of its parent and states the members, their public keys
  and status (`pending` or `confirmed`), the **primary**, the current epoch and the mailbox location.
  - **Who may sign:** a change is valid only if signed by the primary of its parent version, or, for a *takeover*
    only, by the recovery key. No other device, and no removed device, can sign anything valid, so membership is one
    line. (A pending device's *accept* is a separate blob, not a chain change; the primary's *confirm* names its
    hash. So it never races the primary's next change.)
  - **Rollback:** a device refuses a change it already has or one that is an ancestor of its head.
  - **Handover:** `addition sync primary <device>` on the primary publishes a handover naming a confirmed member. From
    that change on, only the new primary signs.
  - **Takeover:** `addition sync primary --take` on a confirmed device, with the recovery kit, publishes a takeover
    signed by the recovery key: the device becomes primary, the old primary is removed (§5.4), and a new epoch
    starts, sealed to the members at the takeover's parent minus the old primary. It attaches to the newest head the
    device has, and **a takeover always wins**: any change the old primary signed on the same parent, or after it on
    a branch the takeover does not contain, is void, devices it enrolled there are dropped, and their ops are refused.
    No human merge is ever needed.
  - **Removals survive a takeover.** A removal on a voided branch still holds: the device stays removed. If the
    takeover's new epoch was sealed to a device removed on a branch it had not seen (a mailbox hid it), the new
    primary removes it again as soon as it sees that removal (a new epoch without it), and everything sealed under the
    epoch in between counts as exposed (§5.4).
  - **Two takeovers on one head** (the recovery kit used on two devices at once): the one with the lower hash wins,
    and the other device continues as an ordinary member. The losing takeover's epoch was sealed to the same members,
    so ops already written under it are kept; the winner's next change carries the loser's GK so every device can
    read them.
  - **A misbehaving primary:** two different changes signed by the primary on the same parent are proof it is
    compromised. Every device stops accepting membership changes and `sync status` tells the human to run a takeover
    from a device they trust.
  - Removed devices can still write blobs into a folder or bucket mailbox, but nothing they sign is valid, so they
    cannot disturb membership.
- **Key envelopes:** for each epoch, GK sealed to each confirmed member's X25519 key and to the recovery key
  (HPKE-style: X25519, HKDF-SHA256, AES-256-GCM). The change that starts an epoch carries a commitment to GK (a keyed
  hash) and the previous epoch's GK sealed under the new one, so the current GK opens every earlier epoch. An envelope
  is signed by the primary of the version it belongs to (or the recovery key, for a takeover), and a device accepts a GK only if it matches the
  commitment, so a mailbox cannot slip in a key of its own.
- **Ops:** each device appends its own operations. An op has a **signed clear header** (group id, device id, device
  seq, hash of its previous op, epoch, the membership version and hash its sender was on, and the gossip below) and a **sealed body** (record id, kind, fields), sealed with GK (AAD: the header) and signed with
  the header. The header names no account or provider. Because the membership hash is in the clear, a device sees at
  once when an op comes from a membership state it does not have (a newer one it should fetch, or one a takeover
  voided), even across epochs it cannot open.
- **Equivocation:** two different ops signed by one device at the same seq are proof it is misbehaving. Every op
  gossips, for each device, its latest seq, that op's hash and **that device's own signature over the header**. A
  device whose held op differs from a gossiped one therefore has proof signed by the accused itself, with no need to
  fetch the other op (which a mailbox could withhold), and a member cannot frame another by gossiping a made-up hash.
  On proof, every device stops applying that device's ops past the divergence and `sync status` asks the human to
  remove it.
- **Queue:** a device's own new ops wait in a local queue sealed under its master key. They are sealed with GK only
  at upload, right after reading the chain, so they use the newest epoch the device knows.
- **State is derived from the log.** Local rows are a cache built by applying accepted ops in order. When a removal
  or a takeover changes which ops count, the affected records are rebuilt without the refused ops, so a write accepted
  before a cutoff was known is undone everywhere once the cutoff is.

### 5.2 What syncs, and what S1a changes in the vault

| Record | Syncs | Notes |
|---|---|---|
| OAuth clients | yes | client secret inside the sealed body |
| Accounts, defaults | yes | records get stable ids (UUIDs) |
| Refresh tokens, API tokens | yes, except rotating refresh tokens (decision 6) | each OAuth credential records the client id that issued it |
| Access tokens | only when the credential cannot be refreshed | a refreshable access token is a cache each device refreshes for itself; one that cannot be refreshed (the provider has no refresh, like GitHub OAuth, or the credential has no refresh token) is the credential and syncs; S0 exports it under the same rule |
| `pending_auth`, audit log, call log, device settings, mailbox credentials | no | device-local |

Vault changes in S1a, before anything syncs:

- **Stable ids** for clients, accounts and credentials.
- **Client binding:** `credentials` gains the issuing client id. A credential is refreshed only with the client that
  issued it: when the root's current client differs, the account is `needs-reauth` with a message saying why, instead
  of a refresh with the wrong client. (An access token that cannot be refreshed, like GitHub OAuth's, does not depend
  on the client.) Existing credentials, and ones whose issuer is otherwise unknown, have no stamp: they are tried
  with the current client, which is exactly today's behaviour; a success stamps them, and a failure is `needs-reauth`
  as today. The S1a invariant is worded to match: a *stamped* credential is refreshed only with its issuing client. Unstamped
  credentials sync like any other, so nothing is held back from the first sync.
- **Client conflicts:** one OAuth client per identity root, as today. Two devices that each add a client for `google`
  offline produce one winner in log order; the other goes to `sync_conflicts` and is reported until a human picks
  one with `sync pick`. Credentials stamped with the losing client then show as `needs-reauth` (client binding).
- **Alias conflicts:** `accounts` keeps `UNIQUE (provider, alias)` and lookups stay the same. When two devices create
  the same app and alias offline, the later one in log order is kept in a `sync_conflicts` table (sealed) and
  reported by `sync status` and on any use of that alias (exit 2) until a human picks one with `sync pick`. Nothing is silently
  overwritten.

### 5.3 Pairing and recovery

```bash
addition sync init --mailbox <where>       # first device: creates the group, uploads its state, prints the recovery key once
addition sync invite                       # primary: prints a one-time invite code (valid 15 minutes)
addition sync join <invite-code>           # new device: sends a join request, then shows words to compare
addition sync approve                      # primary: shows pending joins and the words; you confirm
addition sync primary <device>             # primary: hand the role over
addition sync primary --take               # any confirmed device, with the recovery kit: take the role
addition sync join --recovery              # every device lost: type the recovery kit
```

- **Reaching the mailbox comes first.** A folder must already be shared to the new device, which may see it at another
  path: `join` asks for the local path (`--mailbox <path>`), since the code carries only the group id for a folder; for a bucket, `join` (and
  `join --recovery`) asks for this device's own bucket credentials; for `mailbox serve` and H1, the invite token
  below, or the recovery key, is enough.
- **A blank machine:** `join` and `join --recovery` create the local vault first, with the same choices as
  `addition init` (`--key-file` where there is no keychain).
- The **invite code** holds the mailbox location, the group id, the current membership hash and a 128-bit secret. Two
  keys come from the secret: a MAC key that never reaches the mailbox, which authenticates the join request (the new
  device's public keys), and an access token whose hash the inviting device gives the mailbox. Until the invite
  expires, the token lets the new device post its one join request and its one acceptance, and read the chain and
  its own envelope. The mailbox
  can check the token but cannot forge the MAC.
- **Approval** happens on the primary, in order: it checks the request's MAC and publishes an *enroll* change (the device is
  `pending`: no authority, no envelope from anyone, even across a new epoch). Both screens then show words derived
  from the new device's keys, the group id and the hash of that enroll change. A mailbox that swaps keys, shows
  another group, or substitutes a competing enrollment is caught here. The human confirms on the **new device
  first**; it posts a signed *accept* of that enroll change. Then the human confirms on the primary, which
  requires that acceptance and only then publishes a *confirm* change and the new device's envelope. So no key is
  sealed to a device until both sides have confirmed. A mismatch on either side cancels, and the primary removes the
  pending device. If the primary is closed when you want to add a device, hand the role over first, or take it with
  the recovery kit.
- **Recovery** is for when no enrolled device is left. The recovery kit printed at `sync init` holds the key and the
  group id, plus the mailbox location as a hint; `join --recovery --mailbox <where>` overrides it after a move (and
  `sync move` reminds you to update the location you keep with the kit; the old mailbox also keeps the signed move
  change for as long as it exists). With the group id, `join --recovery` knows which group to ask for; a network mailbox accepts requests
  signed by that group's recovery key. It is a takeover (signed by the recovery key) that makes the
  new device primary and starts a new epoch whose only members are the new device and the recovery key; every other
  device is removed and must be invited again. That way a mailbox that shows the recovering device an old chain (one that still lists a removed
  device) gains nothing: nothing new is ever sealed to anyone else. **Limit:** with no device left there is no trusted
  record of the latest state, so a mailbox can hand the recovering device an older (valid) history and it cannot
  tell. `sync status` shows the newest time it saw, for the human to judge. If both the recovery key and every device
  are gone, the data is gone; neither we nor a mailbox can recover it.

### 5.4 Removal

`addition sync remove <device>`, on the primary, publishes a remove change and a new epoch: a fresh GK, sealed to the remaining
confirmed members and the recovery key. The change records the removed device's last accepted seq and that op's hash.
Each op names the hash of the one before it, so that hash pins the device's whole history: its ops are accepted only
if they lie on the chain ending at the pinned hash, and everything past it is refused. A device that had already
applied a refused op rebuilds the affected records (§5.1). A real op the device wrote before removal but delivered
late is lost too; that is the safe side.

The removed device keeps what it already decrypted. Nobody can know exactly what it read, and every epoch's GK opens
the earlier ones, so the command lists everything the group held up to the removal, with the step for each, taken from
the provider data. **Exposure rule:** any secret sealed under an epoch the removed device held is exposed, wherever and
whenever it turns up. An op from a remaining device sealed under such an epoch but arriving after the removal (an
honest race: it read the chain just before the removal) is still applied, and every remaining device that receives
it, or holds a record the remover never saw, adds that record to the list in `sync status`. The steps:

- **Stored OAuth credentials:** revoke by API and reconnect where the provider revokes per token. Where revocation is
  grant-wide (Google, `revoke_scope: grant`), reconnecting alone does **not** invalidate the old refresh token: the
  step is revoking the grant (`--and-siblings`, listing what it takes down) and reconnecting each sibling.
- **No revoke endpoint** (GitHub OAuth) or a user-made token (API tokens): the provider page to revoke or rotate it.
- **Credentials no longer stored** (an account removed, or replaced since; they stay readable in the mailbox's
  history): for OAuth, the provider's page that revokes an app's access wholesale (Google's third-party access,
  GitHub's authorized OAuth apps); for API tokens, the provider's token page (GitHub's personal access tokens,
  ClickUp's API settings), deleting every token ever connected to Addition.
- **Rotating accounts whose home was the removed device:** no other device has their token, so the step is the
  provider's app-access page, then connecting them again.
- **OAuth client secrets:** rotate the secret in the provider's console, then `client add` the new one on any device;
  it syncs.

`addition sync devices` lists members, their membership version and when each last synced, so a device still on an
old epoch shows up.

**Limit.** A mailbox colluding with the removed device can hide the removal from a remaining device for a while; that
device keeps sealing new writes under the old epoch. Any device that is current sees such a write at once (its clear
header names the old epoch and membership) and lists it as exposed; the stale device itself stops only when a newer
chain reaches it, which the mailbox can delay. So removal for a compromise always comes with the list above, and
`sync remove` tells the user to run `addition sync` on every remaining device before connecting anything new. To
remove the primary itself, hand the role over first, or take it over (which removes the old primary).

### 5.5 Merge order and rotating refresh tokens

- **Order:** ops apply in HLC order with device id as tie-break; per record, the last write wins. An account's
  connection state (identity, subject, scopes, status) and its credential travel in **one op**, so a reconnect's
  scopes and token always stay paired. Client binding and conflicts (§5.2) cover the cases where last-write-wins
  alone would be wrong.
- **Refresh tokens:** `oauth2.refresh_token_rotates` (from S0; missing means `true`). Google does not rotate, and API
  tokens never refresh, so Google apps, GitHub and ClickUp replicate freely: each device refreshes its own access
  token. Slack is classified in S1c from Slack's own documentation; until then it counts as rotating.
- A rotating provider's account syncs as metadata only, with its **home device**; its refresh token stays there
  (decision 6). Other devices get `refresh-owned-elsewhere` (exit 3) and use it through a broker (S2) on its home
  device. Moving it is `addition sync home <app>:<alias>` on the new device: a fresh OAuth consent there (a new,
  independent refresh token), then a signed change naming the new home. The old home drops (and revokes) its own
  token when it sees the change. The account record stays, so nothing is deleted, and the two tokens are different,
  so there is nothing to race.
- Invariant 6 (refresh under lock) still holds inside each device.

### 5.6 Mailboxes

All mailboxes implement one interface: put an immutable blob, list blobs after a cursor, get a blob. Blobs are named
by content hash and never replaced, so a folder copied by Syncthing or git works: concurrent writers produce distinct
blobs, and only the primary writes membership changes.

| Mailbox | Access |
|---|---|
| Folder | any path the device can read and write; Syncthing, Dropbox, iCloud or a shared disk move the files on their own (a git repo works only if something commits, pushes and pulls it for you) |
| S3-compatible | your bucket (S3, R2, B2, MinIO); each device's bucket credentials are its own, stored in its vault, never synced |
| `addition mailbox serve` | a small HTTP store on one of your machines. Creating a group needs the one-time setup code `mailbox serve` prints on its own terminal. After that: requests signed by a confirmed member or the recovery key; a live invite token allows exactly its one join request and one acceptance, and reading the chain and its own envelope. Size- and rate-limited |
| H1 | the same HTTP protocol, run by us; creating a group (and a `sync move` into H1) first signs in to your H1 account |

**What a mailbox sees:** the group id; the membership chain (device public keys and status, device count, epochs, the
mailbox location); op headers (device ids, sequence numbers, epochs); blob sizes, timing and client addresses; and for
H1, the account that owns the group. It never sees a token, client secret, account, alias, provider, scope or identity.

**What it can do:** delay, withhold or delete blobs. It cannot read or forge them. Per-device hash chains and sequence
numbers make a reordered or replayed op, or a hole in a chain, detectable, and every op carries its sender's view of
every device's latest seq. What cannot be detected from inside: a mailbox that hides everything new from a device looks
like nobody wrote. `sync status` shows, per device, when it was last heard from, and warns past a threshold.

**Moving mailbox:** `addition sync move <new>`, on the primary, first registers the group at the destination (the
setup code of a `mailbox serve`, or signing in to H1), then copies every blob (the chain, envelopes and ops; they are
immutable and content-addressed) to it, then appends a *move* change there and on the old one. Other devices never
follow on their own: `sync status` reports the move, and a human runs `addition sync follow` on each device, adding
that device's own credentials for the new mailbox if it needs them. `follow` pulls from the old mailbox one last time
and copies any blob the new one lacks; it holds the device's sync lock, and a device that has followed never writes to
the old mailbox again, so every op there was written before its writer's own `follow`, which copies it. `follow` also
publishes a signed *followed* marker to both mailboxes, which `sync devices` counts.

While a move is incomplete, the primary writes every membership change (a removal above all) to **both** mailboxes,
which it can reach because it started the move, and devices that have followed keep reading the old one. A handover
during a move is refused unless the new primary has followed (and so can reach both mailboxes). A takeover
during a move is written to every mailbox the device can reach, and `sync status` names any it could not. Keep the
old mailbox up until `sync devices` shows every device has followed; it may hold your only copy of something until
then.

### 5.7 When it syncs

Sync talks only to the mailbox the user configured, so it is not "phoning home", and nothing runs until it is
configured.

- `addition sync` pushes the queue and pulls, now.
- After a local write (connect, remove, client add, default), addition pushes. Until a push succeeds the change
  exists only on that device: `connect` says so in its output, and `sync status` lists unpushed changes. If that
  device is lost first, the change is lost with it.
- Every command that reads accounts (`call`, tools, `accounts`, `doctor`, `connect`) first pushes any queued ops and
  pulls if the last pull is older than `sync.pull_interval` (default 5 minutes), and always pulls on an unknown alias.
  A slow or offline mailbox never delays a command by more than `sync.timeout` (default 2 s); the local copy is used
  and the queue waits for the next try.
- `addition sync watch` keeps a device current for anyone who wants a background process. Optional.

## 6. S2 — the broker

For machines that should hold no credentials at all: CI, throwaway servers, shared boxes.

```bash
addition serve --listen 127.0.0.1:8788 --public-url https://home.tailnet   # behind `tailscale serve` or your TLS
addition serve invite --allow gmail:work    # on that machine, at its terminal: prints a one-time code
addition remote login <code>                 # on the thin client; both sides show words; confirm on the broker
addition gmail search-messages -a work …     # runs on the broker
```

- **Pairing** works like §5.3: the code carries the broker's `--public-url`, the broker's key fingerprint and a secret that
  authenticates the client's key. Both sides show words over both keys, and the grant becomes active only when the
  human confirms on the broker. A competing requester cannot take the grant: it has neither the secret nor the
  matching words.
- **Channel:** the client pins the broker's key from the invite. Every request and response is sealed and signed
  end to end between the client's and the broker's keys, on top of HTTPS or loopback, so a TLS-terminating proxy
  (`tailscale serve`) or a forwarded port another local user grabs learns and changes nothing. Each request carries a
  fresh nonce and a timestamp; the broker refuses one outside a short window or with a nonce it has seen, and each
  response is bound to its request, so a captured request cannot be replayed.
- **API:** the same service layer and `/api/v1` the UI uses (U0, U2), with this device-key scheme next to the browser
  session. A device-key client
  reaches only: call, tools, search and describe, and `accounts list/show`, for the accounts in its grant; ending its own grant
  (`remote logout`); and, if its grant includes `connect`, the connect endpoints (S2b). Activity, the call log,
  settings and other account management stay behind the human browser session, which only the single-use link
  `addition serve` prints to its own terminal can start (on H2, the account login with a fresh passkey check), as
  `docs/ui-plan.md` §5 requires. A self-hosted broker serves that session only on its own loopback (`addition ui`'s rules), never on
  the device listener, so a proxy in front of the device listener never sees a session cookie; on H2 it is the
  hosted account front end, separate from the device endpoint.
- **Calls:** `addition call` and curated tools send the request to the broker. The broker runs the normal proxy
  engine, so host lists, path rules, the echo guard and the call log apply there, attributed to the client. The
  write-ahead rule of `docs/ui-plan.md` §6.2 is about the provider: the broker records the call before it goes to the
  provider, and the thin client keeps no log.
- **Grants** store accounts by stable record id, not alias, so an alias removed and reused (or replaced by an import)
  is not covered.
- **Connecting through a broker (S2b):** a client may create a new alias or reconnect an account in its grant;
  anything else is refused before an authorization URL is built, so nothing about other accounts leaks. OAuth uses
  the paste-back flow, completed on the broker; the pending authorization records the initiating client and the
  account's record id (or "new alias") at the start, and completion is refused from any other client or if the alias
  now resolves to anything else. An API token goes
  from the client's `--token-stdin` to the broker over the sealed channel and is never stored on the client; it does
  pass through that host's memory, so on a host you do not trust, add the token in the broker's UI instead. An
  account created this way is added to that client's grant.
- A broker can be a member of a sync group, so a laptop and a broker share accounts while thin clients see none.
- `addition remote logout` and `addition serve clients remove` end a client's access at once. Nothing is cached
  client-side to rotate.

## 7. Moving between local and hosted

Every mode uses the same vault and protocol, so a move is "enroll, sync, remove" or "move the blobs":

| From → to | Steps |
|---|---|
| One machine → many | `sync init` on it; for each other machine: `sync invite` and `sync approve` on the first, `sync join` on the new one |
| Local → H1 | sign in to H1, then `sync move <h1-url>` and `sync follow` on each device. Nothing becomes readable. |
| H1 → self-hosted | `sync move <your-url>` and `sync follow` on each device |
| Local → your broker | `sync invite` and `sync approve` on the primary, `sync join` on the broker; `sync home` to the broker any rotating account it should serve; then `serve invite` / `remote login` the clients. (With `vault import` instead of sync, rotating accounts are not included: connect them on the broker.) |
| Local → H2 | in the H2 account page (fresh passkey check): run `sync invite` on your primary, paste the code into the page, then `sync approve` on the primary and confirm the words on both; or upload an export bundle; then pair clients from the page. H2 can join only a mailbox it can reach: `mailbox serve` on a public address, H1, or a bucket whose credentials you enter in the page. A folder mailbox moves first (`sync move`) |
| H2 → local, H2 in your group | enroll a laptop (if H2 is the primary, invite and approve from H2's account page) and let it sync; if H2 is the primary, hand the role to the laptop; reconnect on the laptop any rotating account whose home is H2; `sync remove` H2 and follow the §5.4 list; delete the H2 vault, which destroys its tenant keys and every client grant |
| H2 → local, H2 not in a group | **Keep the tokens** (you trust what H2 held): export from the account page, `vault import` (with `--skip-existing` or `--replace` if the laptop still has some of those aliases; if the laptop's Google client differs from H2's, either `--replace` the whole Google root, or keep the laptop's client: `--skip-existing` skips a conflicting client together with every account under it, and you reconnect those), reconnect the rotating accounts it skipped, delete the H2 vault. **Rotate everything** (you do not): `--clients-only` export from the account page and import it; on H2 revoke what it holds following the §5.4 list; delete the H2 vault; rotate each OAuth client secret in the provider's console and `client add` the new one locally; connect each OAuth account fresh; rotate each API token: where the provider allows several (GitHub), create a new one, connect it locally, then delete the old; where it allows one (ClickUp regenerates in place), regenerate and connect the new one at once |
| Any → nothing | `vault export`; every S1 device already has a full copy |

You can always leave. No mode is the only copy of your data unless you made it so.

## 8. Hosted (H1, H2)

- **H1 hosted mailbox.** An account with us exists only to stop storage abuse (email link or passkey). It stores what
  any mailbox stores (§5.6): no secret it can read, nothing naming your accounts. Same code as
  `addition mailbox serve`, in this repo, Apache-2.0.
- **H2 hosted broker.** We could read tokens, so it gets its own go/no-go when we reach it, with at least: per-tenant
  data keys wrapped by a KMS/HSM, no human access path to tenant data, the user's call log visible to them, the same
  open code as `addition serve`, clear statements of what we can see, and the exits in §7. Human-only actions on H2
  (export, import, pairing, reading the call log) need a fresh passkey check in the account session. Open question:
  what Google's verification rules mean for a hosted service using each user's own OAuth client with Gmail's
  restricted scopes.
- Neither adds telemetry, and the binary never contacts H1 or H2 unless the user configured it.

## 9. Milestones

Same loop as always: Red → Green → Refactor, one PR per milestone, stop after it opens. Each milestone depends only on
earlier ones.

| # | Milestone | Ships |
|---|---|---|
| S0 | Export / import | §4: `vault export` (`--only`, `--clients-only`), `vault import`, bundle fixture, human-only gate, `oauth2.refresh_token_rotates`, no-access-token refresh, guide topic |
| S1a | Vault for sync | §5.2's vault changes (stable ids, client binding, `sync_conflicts`), device keys, local op log and state derived from it; no network |
| S1b | Folder mailbox and pairing | mailbox interface, folder backend, membership chain with the primary (pending/accept/confirm, handover, takeover with its new epoch), epochs and the key chain, op headers and sealing, cutoffs and rebuilding state (recovery and takeovers remove devices), home devices and `sync home` for rotating accounts, equivocation, `sync conflicts` / `sync pick` for alias and client collisions, push after every local write, push-and-pull before account reads, invite/join/approve, recovery key and recovery join, `sync`, `sync status`, `sync devices`; rotating refresh tokens kept out of every op |
| S1c | Removal | `sync remove`, the §5.4 list and exposure rule, Slack classified. First release with sync (decision 9) |
| S1d | Network mailboxes | `addition mailbox serve` (setup code, signatures, invite tokens), S3-compatible backend, `sync move` / `sync follow` |
| S1e | Background sync | `sync watch` |
| S2a | Broker | `addition serve`, `serve invite` (and `--unattended` for CI), `serve clients` (list, remove), the sealed channel, `remote login/logout`, forwarded `call` and tools, grants |
| S2b | Connect through a broker | paste-back OAuth and token connections via the broker |
| H1 | Hosted mailbox | the service, accounts, limits; no client change beyond sign-in and a URL |
| H2 | Hosted broker | only after its own go/no-go (§8) |

**Order with the UI track:** S0 → U0 → U1 → U2 → U3 → S1a–S1e → S2a–S2b, with U4–U5 fitting in where they help (a
Devices page belongs in the UI once S1b exists). S2 needs U0's service layer and U3's connect endpoints.

## 10. Changes to the repo's rules

Taken now (this plan):

- `CLAUDE.md` §2.1 becomes **local first**: everything works with no server of ours; nothing contacts a server the
  user did not configure; no telemetry; a server we run holds no secret it can read and nothing naming the user's
  accounts, except the opt-in hosted broker.
- `CLAUDE.md` §8: "no new network destination" also allows the mailbox and broker the user configured.
- `CLAUDE.md` §2.2: "all state in one `addition.db`" is about the vault. A mailbox (a folder, a bucket) is an external
  destination the user chose, like a file written with `-o`. It holds only blobs it cannot read, but it can be the only
  surviving copy after device loss, so retiring one follows §5.6.
- `CLAUDE.md` §9: "never a hosted service" becomes "hosted pieces only as this plan's H1/H2: opt-in, last".

With the milestone that makes them true:

- **S0:** invariant for the bundle format (Argon2id + the vault wire format, header as AAD); exit 6 covers export
  and import; invariant 6 gains "a rotating refresh token never leaves the device that connected it"; the output
  contract notes that `vault export -o -` writes the bundle, not JSON, to stdout; invariants 4 and 14 note that a
  credential may leave the vault sealed in an export bundle, and that invariant 14's verify-before-storing applies to
  `connect`, not to an import of a token verified when it was first connected.
- **S1a:** invariant "a stamped OAuth credential is refreshed only with the client that issued it".
- **S1b:** invariants 4 and 14 note that a credential may also leave the vault sealed in a sync op; invariant "a
  mailbox receives signed ops whose bodies are sealed, signed membership changes that name only
  devices, and key envelopes; nothing in it names an account, provider or alias"; invariant "only the primary
  changes membership; the recovery key can only take the primary role over, and a takeover always wins".
- **S2a:** invariant 12 applies on the broker; the security checklist gains the broker items (TLS, signed requests,
  grants).
- **S2b:** invariant 14: besides an export bundle and a sync op, an API token may also travel, sealed over the paired
  channel, to the broker the client is paired with (the user's own, or H2 if they chose it), to be stored there.
- **H2:** "human-only" on H2 means a fresh passkey check in the account session; invariant 2 gains the hosted broker's
  key source (a per-tenant key wrapped by a KMS/HSM), used only there; in hosted mode `ADDITION_MASTER_KEY` is
  refused, so no process-wide key can override tenant keys.

## 11. Tests

- **No-leak:** no token, client secret or passphrase in export summaries, mailbox blobs (searched in plaintext,
  headers included), sync output, broker responses or audit rows; no alias or provider name in any blob header.
- **Bundle:** roundtrip, a wrong passphrase, a flipped bit in the header or payload, the fixture vector, conflicts
  leave the target vault unchanged, `--replace` gives a new record id, a rotating account is skipped, an unknown KDF
  profile is refused before any key derivation, `--clients-only` holds no credential.
- **Vault (S1a):** an old-client credential is not refreshed with the new client; an unstamped credential is stamped by
  its next successful refresh; two offline `gmail:work` creations end in one account and one
  reported conflict; state rebuilt from the log equals the incremental state.
- **Sync:** two and three devices against a folder mailbox in `t.TempDir()`; offline edits; a membership change
  signed by a non-primary or a removed device refused; handover, then the old primary's signature refused; a takeover
  racing the old primary's enrollment (the takeover wins, the enrollee is dropped and its ops refused); a takeover
  from a head that hides a removal (the device stays removed, a new epoch follows, the gap is listed as exposed); two
  takeovers on one head (the lower hash wins, ops under the loser stay readable); an accept and a primary change at
  the same time (no fork); a gossiped hash without the accused's signature (ignored); a fabricated chain around the
  real recovery key under the real group id (refused); a handover during a move to a device that has not followed
  (refused); two offline client adds for one root (one conflict); two changes
  by the primary on one parent (membership halts until a takeover); no envelope before both sides confirm; an honest op sealed
  under the old epoch just after a removal (applied and listed as exposed); a mailbox that drops,
  reorders or replays a blob; a forged or stale chain change; a pending member's signature refused (except its accept); a swapped join request; an invite replayed after
  use; an op queued offline across a removal (sealed under the new epoch); an op from a removed device past its
  cutoff, and one already applied before the cutoff arrived (rebuilt away); an envelope that does not match its
  commitment; a new device reading pre-removal records through the key chain; recovery with every device gone and
  with a stale chain shown to it; `sync move` and `follow` with an offline writer.
- **Broker:** an `httptest` broker; unsigned, replayed or unpaired requests refused; a proxy between client and broker
  sees no plaintext; a connect for an alias outside the grant refused before any authorization URL; a client outside its grant, or
  reaching activity or settings, refused; the client's data dir holds no token after a call.

## 12. Open questions

- Google verification rules for H2 (§8).
- Whether the recovery key can also be split (for example 2-of-3 shares) for people who want that.
- Syncing the call log, opt-in, for people who want one Activity page across machines.
