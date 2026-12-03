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
3. **Add a server in under a minute** (with a network mailbox; with a folder, each step waits for your folder tool to
   carry it). On the laptop (the primary, see 9), `addition sync invite` prints a code. On the server,
   `addition sync join` (pasting the code) (for a bucket it also asks for that server's bucket credentials; for a folder, the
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
   everything back from the mailbox, except rotating accounts (§5.5), which you connect again. This needs the mailbox
   to survive: one that lived only on a machine you lost (a `mailbox serve` there, an unsynced folder) is gone with it,
   so keep the mailbox somewhere other than your only machine. With sync off, `addition vault import` of an export does the same.
7. **A box that should hold nothing** (a shared or throwaway server): `addition serve invite` on the home machine
   prints a code, `addition remote login` on the box (pasting the code), compare words, choose which accounts it may use. Calls
   work, the box never holds a provider token, and `remote logout` ends it. **CI** has no terminal, so you pair it
   once from the home machine with `addition serve invite --unattended --allow github:ci`, which prints a client
   identity to store as a CI secret (`ADDITION_REMOTE`): the broker URL, the broker's pinned key and the client's own
   private key. Running that command at the broker's terminal is the human confirmation, so the grant is active at
   once, and the runner needs no `remote login`. It holds that revocable, narrowly granted key, never a provider
   token.
8. **A machine is lost or compromised.** `addition sync remove <it>` on the primary cuts it off from everything new
   and walks you through revoking or rotating what it could have read, provider by provider. If it was the primary,
   `addition sync primary --take` from another device does the same, with the same walk-through.
9. **One primary device at a time.** The first device is the **primary**: only it invites, approves and removes
   devices or moves the mailbox. Every device reads and writes accounts and tokens alike. `addition sync primary
   <device>` on the primary hands the role over. If the primary is lost, or closed for good,
   `addition sync primary --take` on any of your devices with the recovery kit (`sync join --recovery` on a blank
   one) takes it as a fresh start: that device becomes
   the only member, and you invite the others back from it.
10. **Hosted or not is a URL.** Moving the mailbox between a folder, your server and ours is one `sync move` on the
   primary; then each device rejoins (`sync invite`/`approve` on the primary, `sync join` on it), as in 3. Nobody running a mailbox can read a token.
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
| 5 | Export, import, sync init, invite, approve, join, recovery, device removal and its rotation walk-through (`sync rotate`), primary handover and takeover, mailbox moves and broker pairing are human-only: a terminal on stdin, as `docs/ui-plan.md` §5; on H2, a fresh passkey check in the account session. Like that gate, this stops mistakes and prompt injection, not an agent running as the same OS user that allocates a pty: such an agent can already read the data dir and keychain. Real isolation is OS-level separation. |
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
- **Passphrase:** by default addition generates one (160 bits, base32 in eight groups of four, e.g. `7KQ2-MX4P-…`) and shows it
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
    replaces every account under that root, because each sibling's refresh token belongs to the old client, or when
    it is a `--clients-only` bundle: then the target's accounts under that root are marked `needs-reauth` and listed;
    `--skip-existing` skips that client together with every account under it.
- **Access tokens:** a credential is exported with its current access token and expiry, so an account works on the
  target exactly as long as on the source, even one whose refresh would fail. S0 also ships the proxy change that a
  credential with no access token counts as expired and is refreshed on first use (today an empty token would be
  sent), which sync needs.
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
  - **Takeover is a fresh start.** `addition sync primary --take` on any device that has this group's vault (even one that was removed), or
    `join --recovery` on a blank one, with the recovery kit, publishes a
    takeover signed by the recovery key. The device becomes primary and the **only** member (with the recovery key);
    every other device, the old primary included, is removed, and a new epoch starts, sealed to that device and the
    recovery key alone. For each removed device the takeover records a cutoff (its last op the taking device accepted,
    and that op's hash), exactly like a removal (§5.4), so anything a removed device signs later is refused; what it
    wrote after the cutoff comes back when it rejoins. The new primary invites back the devices it wants (`sync status`
    lists who was a member and marks any device that was ever removed, so you do not re-invite one by mistake). A
    takeover is for emergencies (the primary is lost, closed for good, or misbehaving), so re-inviting is an
    acceptable price for having nothing to reconcile.
  - **Takeovers are numbered.** Each takeover names the newest takeover its device knows and carries the next number.
    Among takeovers, the higher number wins, and on equal numbers the lower hash wins, wherever in the chain they
    attach. A takeover voids everything not in its own history (the old primary's later changes, a losing takeover,
    their epochs). **Limit:** a write sealed only under a voided epoch reaches the group again only when its writer
    rejoins; if that writer is gone for good, the write is lost. Two takeovers at once need the recovery kit used on
    two machines at once, so this is rare and visible.
  - Recovery (`join --recovery`, §5.3) is the same takeover run on a blank device.
  - **A misbehaving primary:** the primary signs membership changes one at a time, under its sync lock and only on its
    current head, so its own commands never collide. Two different changes signed by one primary on the same parent
    (handovers included, with no exception) are therefore proof it is compromised: every device stops accepting
    membership changes (data keeps syncing under the current epoch) and `sync status` tells the human to run a
    takeover from a device they trust. A halt is the safe outcome; any rule that picked a winner could be used by a
    former primary to undo a removal.
  
      - Removed devices can still write blobs into a folder or bucket mailbox, but nothing they sign is valid, so they
    cannot disturb membership.
- **Key envelopes:** for each epoch, GK sealed to each confirmed member's X25519 key and to the recovery key
  (HPKE-style: X25519, HKDF-SHA256, AES-256-GCM). The change that starts an epoch carries a commitment to GK (a keyed
  hash), the recovery key's envelope inside the same blob (so no epoch exists that the recovery key cannot open), and
  the previous epoch's GK sealed under the new one, so the current GK opens every earlier epoch. An envelope
  is signed by the primary of the version it belongs to (or the recovery key, for a takeover), and a device accepts a GK only if it matches the
  commitment, so a mailbox cannot slip in a key of its own.
- **Ops:** each device appends its own operations. An op has a **core header** (group id, device id, device seq, hash
  of its previous op, epoch, the membership version and hash its sender was on, the hash of its sealed body), a
  **gossip list**, and a **sealed body** (record id, kind, fields) sealed with GK (AAD: the core header **without** its body-hash field, which is filled in after sealing, so
  nothing depends on itself). The signature
  covers the core header and the gossip list; the op's hash is the hash of its core header, which already commits to
  the body. Nothing in the header names an account or provider. Because the membership hash is in the clear, a device
  sees at once when an op comes from a membership state it does not have, even across epochs it cannot open.
- **Gossip and equivocation:** the gossip list holds, for each device, that device's latest **core header and its
  signature over it**: a fixed size per device, never nested, so ops do not grow over time. (A core header signature
  is a second, separate signature each op carries, over the core header alone.) Two different core headers signed by
  one device at the same seq are proof it is misbehaving, signed by the accused itself, so a device needs no other op
  (which a mailbox could withhold), and a member cannot frame another by gossiping something it made up. On proof,
  every device stops applying that device's ops past the divergence and `sync status` asks the human to remove it.
  At or below a recorded cutoff (§5.4) the pinned chain decides: a conflicting header there is logged as proof and
  changes nothing.
- **Queue:** a device's own new ops wait in a local queue sealed under its master key. They are sealed with GK once,
  at the first upload attempt, right after reading the chain, so they use the newest epoch the device knows. The
  sealed blob is kept and every retry sends it byte for byte, so a lost acknowledgement never produces a second,
  different op at the same seq.
- **Rejoining** (after a takeover or a mailbox move): a device keeps its own ops locally forever, even when the
  group voided them. Invited back, it enrolls with fresh device keys (a new device id, so a new op chain with no
  equivocation); its join request is also signed by its old key, so the confirm records old id → new id, and
  rotating-account homes and cutoffs follow it. It then re-publishes, as new ops carrying their original HLC times,
  each of its own ops whose effect the group's state does not already contain; status ops name a connection by its **connection
  id** (chosen once at connect time and kept by re-publishing), so a status op still finds its connection whether or
  not the connection itself had to be re-published. Last-write-wins then orders them as if they had never left.
- **Tombstones:** deleting a record leaves a tombstone with its HLC time, kept for good (they are tiny). The state that
  seeds a new group (after a takeover or a move) carries the tombstones, so a re-published older create of a deleted
  account loses to its deletion instead of bringing it back.
- **Credential history:** each device keeps a sealed inventory of every credential the group ever held (provider,
  alias, kind, identity and subject, issuing client id, scopes, when; no secret), enough to find the grant or token
  to revoke at the provider even after an alias or client was replaced. A new group's seed carries it, so the §5.4 list stays complete after a move or a
  takeover.
- **State is derived from the log.** Local rows are a cache built by applying accepted ops in order. When a removal
  or a takeover changes which ops count, the affected records are rebuilt without the refused ops, so a write accepted
  before a cutoff was known is undone everywhere once the cutoff is.

### 5.2 What syncs, and what S1a changes in the vault

| Record | Syncs | Notes |
|---|---|---|
| OAuth clients | yes | client secret inside the sealed body |
| Accounts, defaults | yes | records get stable ids (UUIDs) |
| Refresh tokens, API tokens | yes, except rotating refresh tokens (decision 6) | each OAuth credential records the client id that issued it |
| Access tokens | only when the credential cannot be refreshed | a refreshable access token is a cache each device refreshes for itself; one that cannot be refreshed (the provider has no refresh, like GitHub OAuth, or the credential has no refresh token) is the credential and syncs; S0 exports every access token with its expiry (§4); only sync leaves refreshable ones out |
| `pending_auth`, audit log, call log, device settings, mailbox credentials | no | device-local |

Vault changes in S1a, before anything syncs:

- **Stable ids** for clients, accounts and credentials.
- **Client binding:** `credentials` gains the issuing client id. A credential is refreshed only with the client that
  issued it: when the root's current client differs, the account is `needs-reauth` with a message saying why, instead
  of a refresh with the wrong client. (An access token that cannot be refreshed, like GitHub OAuth's, does not depend
  on the client.) Existing credentials, and ones whose issuer is otherwise unknown, have no stamp: they are tried
  with the current client, which is exactly today's behaviour; a success stamps them, and a failure is `needs-reauth`
  as today. The stamp belongs to the refresh token: a reconnect that gets no new refresh token (and keeps the old one,
  as `connect` does today) keeps the old stamp. The S1a invariant is worded to match: a *stamped* credential is refreshed only with its issuing client. Unstamped
  credentials sync like any other, so nothing is held back from the first sync.
- **Client conflicts:** one OAuth client per identity root, as today. Two devices that each add a client for `google`
  offline produce one winner in log order; the other goes to `sync_conflicts` and is reported until a human picks
  one with `sync pick`. Credentials stamped with the losing client then show as `needs-reauth` (client binding).
- **Alias conflicts:** `accounts` keeps `UNIQUE (provider, alias)` and lookups stay the same. When two devices create
  the same app and alias offline, the later one in log order is kept in a `sync_conflicts` table (sealed) and
  reported by `sync status` and on any use of that alias (exit 2) until a human picks one with `sync pick`. Nothing is silently
  overwritten.

### 5.2a What S1a pins

Details the sections above leave open, fixed by S1a (`internal/vault`):

- **Op body** (what S1b seals with GK, unchanged): `{"v":1,"hlc":{"wall":<unix ms>,"logical":<n>},"origin":"<device id>","record":"<id>","kind":"<kind>","fields":{…}}`.
  `origin` and `hlc` are the first writer's and survive re-publishing. Kinds: `client` (record: client UUID; fields `root`,
  `client_id`, `client_secret`, `replaces`), `connection` (record: account UUID; fields provider, alias, `connection_id`,
  identity, subject, scopes, status and the credential's synced part), `status` (account UUID; `connection_id`, status),
  `tombstone` (account UUID; provider, alias), `default` (record: provider id; the default account's UUID). Locally an op
  is stored with its author and seq in the clear and its body sealed under the master key (AAD: author and seq).
- **Credential in an op:** kind, token type and stamp, plus the refresh token, or `refresh_home` (a device id) when it
  rotates, or, for a credential with no refresh token, its access token and expiry.
- **The stamp is the OAuth `client_id`** that issued the refresh token, so re-adding the same client never strands a credential.
- **Client conflicts** use `replaces`: a client add that replaced the root's current client (or sets the same id and
  secret again) takes over; one that replaced something else was made without seeing it and is kept as a conflict.
- **Alias conflicts:** the record whose first `connection` op is earliest holds the alias. Conflicts are derived, so
  removing the holder hands the alias to the next claimant. A conflicted alias is refused on use (exit 2 `alias-conflict`).
- **Tombstones** win over older writes only: a connection written after a removal brings the record back (last write wins).
- **Status ops** apply only when they name the record's current connection and are newer than it.
- **Upgrading a vault** gives every record its ids, makes the device keys and seeds the log from the existing data.
  Existing credentials are unstamped. Their refresh tokens are kept home until the first command after the upgrade
  reads the catalog and marks those of non-rotating providers portable (once, recorded); every refresh classifies again.
- **Home refresh tokens** are parked in a device-local sealed table by connection id, sealed with the account
  record, provider and issuing client they belong to. One is reattached only when all four match, so an account that
  loses its alias and later wins it back gets its token again, and nothing else can claim it.
- **Incremental application:** the merge state is kept sealed per group (each alias, identity root and default, named
  in the clear only by a keyed hash). Each new op, local or merged, is applied to the groups it touches and only those
  are re-resolved, in the same transaction; `RebuildFromLog` replays the whole log and is the reference they must equal.
  Materialising frees every alias that changes hands before taking any, so swaps never collide.
- **One encoding:** an op's fields are decoded strictly and encoded again (Go's compact JSON) before anything
  hashes, size-checks or stores them, so every tie-break and limit sees the stored bytes.
- **Connection ids** are bound to the account record and provider they first appear with; an op reusing one for
  another account is refused.
- **Validation:** every op is checked before it is stored or applied (UUID ids, known kind and status, valid provider
  and alias, the credential shapes above, a known token type: Bearer, MAC, DPoP or N_A, an expiry in years 2000 to 9999, size caps (client ids and stamps 16 KiB), a logical counter
  below 2^31); a merged op dated more than 24 hours ahead, or carrying a refresh token of a provider the catalog says
  rotates (unknown counts as rotating), is refused too. One bad op refuses its whole batch.
- **HLC:** a logical counter at its bound carries into the next millisecond.
- **Conflicts** are keyed by kind, group and record id, so one record id can lose an alias and a client, or clients
  under two roots, at once. Whichever client line adopts the other's exact client (id and secret), the conflict clears.
- **Issuer checks** fail closed: a stamped credential whose root has no client counts as replaced, and the
  needs-reauth write checks the client and the credential revision again under the writer lock. A clients-only
  `--replace` that keeps the client id (a new secret) keeps every refresh token. `connect` refuses an alias in
  conflict before any authorization, and `accounts remove --revoke` reads the account and the credential it revokes
  together.
- **Upgrades** normalise legacy rows (token types, long identities). A connection whose whole op would be too large
  is kept sealed in `upgrade_parked`, slimmed to what syncs, marked needs-reauth, and `doctor` shows why. Every
  command that opens the vault, `doctor` and `vault import` included, classifies the upgraded refresh tokens once; a
  token whose portable op would be too large stays home with a note, and classification never blocks a command. Export bundles now carry each credential's issuing client (an optional
  field; older bundles import unstamped).
- **Revocation siblings** are every account of the same identity root and subject: Google can revoke across the
  clients of one Cloud project, so a sibling stamped with another client, or none, is marked too and listed as
  `unverified_issuer`.
- **Stamps** belong to the refresh token: a reconnect that keeps the old one keeps its stamp; with no refresh token old
  or new, the stamp is the client that issued the new access token. A provider with `refresh_supported: false` is
  never sent a refresh token, and the issuer check covers every credential that holds one.
- **Positions:** a rotated home refresh token appends a connection op (no token in it), and a merged connection with
  a new connection id always bumps the local credential revision, so a judgement of the old connection never lands
  on the new one.
- **Redaction** covers every secret the vault holds anywhere: the tables, the op log, parked home tokens and the
  upgrade's parked rows.
- **The stamp is sealed** with the refresh token (issuer, NUL, token in one sealed value); the plain column is a copy
  for queries, so editing it changes nothing. Listings and `doctor` report a stamped credential of a replaced client
  as needs-reauth (`client-changed`) without a call.
- **Non-refreshable OAuth:** for a provider with `refresh_supported: false` no refresh token is kept, so its access
  token is the credential and syncs. A refresh never makes a refresh token portable unless its op fits.
- **Names never echo secrets:** a connection whose identity, subject or scopes contain its own tokens, or a client
  secret this vault knows, is refused; the upgrade parks such legacy metadata with a note instead of copying it.
- **One read per call:** a call reads the account and its credential in one transaction and checks the provider and
  record it chose, so a merge moving the record cannot hand it another provider's token. An empty access token is
  refreshed, never handed out. `vault import --replace` of an alias in conflict is refused until `sync pick`.
- **Import** appends ops like any local write and keeps the stamp a bundle carries.
- **Credential history** holds one entry per connection id: the time of its first op, the fields of its newest, and
  the newest issuer known, ties broken as derivation breaks them, so arrival order never changes it.

### 5.3 Pairing and recovery

```bash
addition sync init --mailbox <where>       # first device: creates the group, uploads its state, prints the recovery key once
addition sync invite                       # primary: prints a one-time invite code (valid 15 minutes)
addition sync join                        # new device: asks for the invite code, sends a join request, shows words
addition sync approve                      # primary: shows pending joins and the words; you confirm
addition sync primary <device>             # primary: hand the role over
addition sync primary --take               # any device of the group, with the recovery kit: take the role
addition sync join --recovery              # every device lost: type the recovery kit
```

- **Reaching the mailbox comes first.** A folder must already be shared to the new device, which may see it at another
  path: `join` asks for the local path (`--mailbox <path>`), since the code carries only the group id for a folder; for a bucket, `join` (and
  `join --recovery`) asks for this device's own bucket credentials; for `mailbox serve` and H1, the invite token
  below, or the recovery key, is enough.
- **A blank machine:** `join` and `join --recovery` create the local vault first, with the same choices as
  `addition init` (`--key-file` where there is no keychain).
- The **invite code** is typed at the terminal prompt, never passed as an argument or piped (the command is human-only), so it is not in shell
  history or another user's process list. It holds the mailbox location, the group id, the current membership hash and a 128-bit secret. Two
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
  group id, plus the mailbox location as a hint; a move creates a new group (below), so `sync move` prints a new recovery kit to keep instead of
  the old one. With the group id, `join --recovery` knows which group to ask for; a network mailbox accepts requests
  signed by that group's recovery key. It is a takeover (§5.1) run on a blank device. That way a mailbox that shows the recovering device an old chain (one that still lists a removed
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
- **Rotating accounts whose home is, or ever was, the removed device:** no other device has their token, so the step is the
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

- **Order:** ops apply in HLC order with the op's **original author** id as tie-break (re-published ops keep it), so
  rejoining never reorders equal times; per record, the last write wins. An account's
  connection (identity, subject, scopes and credential) travels in **one op**, written only by connect, reconnect or
  a refresh that changes the stored token, so a reconnect's scopes and token always stay paired. A status change
  (`needs-reauth` after a 401 or a failed refresh) is a separate op naming the connection id it judged (a group-wide
  id, unlike the local revision counter); it is ignored when a newer connection exists for that account, so a device holding an old token cannot undo a replacement. Client binding and conflicts (§5.2) cover the cases where last-write-wins
  alone would be wrong.
- **Refresh tokens:** `oauth2.refresh_token_rotates` (from S0; missing means `true`). Google does not rotate, and API
  tokens never refresh, so Google apps, GitHub and ClickUp replicate freely: each device refreshes its own access
  token. Slack is classified as rotating (S1c, §5.9): rotation is opt-in per Slack app and cannot be turned off, and an app
  without it gets no refresh token at all, so the classification costs those nothing.
- Rotation is about refresh tokens: a credential with no refresh token syncs like any non-refreshable one, whatever
  its provider. A rotating provider's account that has a refresh token syncs as metadata only, with its **home device**; its refresh token stays there
  (decision 6). Other devices get `refresh-owned-elsewhere` (exit 3) and use it through a broker (S2) on its home
  device. Moving it is `addition sync home <app>:<alias>` on the new device: a fresh OAuth consent there (a new,
  independent refresh token), then a signed change naming the new home. The old home keeps its own token parked and unusable when it
  sees the change, and `sync rotate` revokes it on a person's yes only where the provider revokes it per token; where
  revocation is grant-wide it does not, since that would take the new home's token down too (§5.9). The account record stays, so nothing is deleted, and the two tokens are different,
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
| `addition mailbox serve` | a small HTTP store on one of your machines. Creating a group needs the one-time setup code `mailbox serve` prints on its own terminal. After that: reads and writes of every blob (chain, envelopes, ops) by a confirmed member or the recovery key; reading the chain also by any device the chain ever listed, so a removed device can learn it was removed; a live invite token allows exactly its one join request and one acceptance, and reading the chain and its own envelope. Size- and rate-limited |
| H1 | the same HTTP protocol, run by us; creating a group (by `sync init` or `sync move`) first signs in to your H1 account |

**What a mailbox sees:** the group id; the membership chain (device public keys and status, device count, epochs, the
mailbox location); op headers (device ids, sequence numbers, epochs); blob sizes, timing and client addresses; and for
H1, the account that owns the group. It never sees a token, client secret, account, alias, provider, scope or identity.

**What it can do:** delay, withhold or delete blobs. It cannot read or forge them. Per-device hash chains and sequence
numbers make a reordered or replayed op, or a hole in a chain, detectable, and every op carries its sender's view of
every device's latest seq. What cannot be detected from inside: a mailbox that hides everything new from a device looks
like nobody wrote. `sync status` shows, per device, when it was last heard from, and warns past a threshold.

**Moving mailbox** is a fresh start without the recovery key. `addition sync move <new>` on the primary first pulls the old mailbox completely, then creates a
new group at the destination from its own copy of the vault (with tombstones and the credential history) (a new group id, a new epoch, the primary as only member,
a new recovery kit), and publishes a final signed *moved* change on the old mailbox naming the new location. The primary records each
step locally; until the *moved* change is published the old group stays the live one for everyone, and a crash is
finished with `addition sync move --resume` (or undone with `--abandon`, which deletes the unpublished new group). Every
other device, on seeing it, stops writing to the old mailbox, and `sync status` asks the human to rejoin it: `sync
invite` and `sync approve` on the primary, `sync join` on the device, with that device's own path or credentials for
the new mailbox. On rejoining, a device re-publishes its own changes the new group lacks (§5.1), so a write made to
the old mailbox by a device that had not yet seen the move still arrives. **Limit:** as with a takeover, a write that
reached only the old mailbox after the primary's final pull, by a writer that never rejoins, is lost. Keep the old mailbox until `sync devices`
on the new group shows everyone back. There is no window with two live mailboxes, so nothing has to be written
twice or reconciled.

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

### 5.8 What S1b pins

Details §5.1–§5.7 leave open, fixed by S1b (`internal/syncrypto`, `internal/membership`, `internal/mailbox`,
`internal/syncengine`); `shared/test-fixtures/sync_crypto.yaml` pins the byte formats with a vector made
independently of the Go code.

- **Envelope:** an ephemeral X25519 key; `HKDF-SHA256(ikm = shared secret, salt = ephemeral public || recipient
  public, info = "addition-sync-envelope/v1" NUL context)` gives 44 bytes, a 32-byte AES-256-GCM key and a 12-byte
  nonce; the envelope is `ephemeral public || ciphertext || tag`, no AAD. The context is the epoch's binding (the hash of
  the change the epoch starts after, NUL, the decimal epoch), NUL, the recipient's id (`recovery` for the recovery key).
- **Group key:** 32 random bytes per epoch. Its commitment is `hex(HMAC-SHA256(GK, "addition-sync-gk/v1" NUL binding))`.
  The previous epoch's key is sealed under the new one in the vault wire format with AAD `"addition-sync-previous/v1"
  NUL binding`. Envelopes live inside the signed change: an epoch start (create, remove, takeover) carries one per
  confirmed member and the recovery key; a confirm carries the new member's for the current epoch. A key that opens but
  misses its commitment is refused, and the device reads nothing under it. Every device checks every envelope's exact size
  (80 bytes) and the previous key's (60 bytes) before it accepts an epoch, the recovery key's included. **Residual:** no
  device but the recovery key's holder can open the recovery envelope, so a primary can still seal garbage of the right
  size to the recovery key; it can only sabotage its own group's recovery, never read or steal anything.
- **Recovery key:** 32 bytes, written as unpadded base32 in groups of four (13 groups); its X25519 key and Ed25519 seed
  are `HKDF-SHA256(ikm = key, no salt, info = "addition-sync-recovery-x25519/v1" / "…-ed25519/v1")`. The kit shown once
  is the key, the group id and the mailbox path. It is never stored.
- **Signatures:** Ed25519 over a domain string, NUL, the message: `addition-sync-change/v1`, `-header/v1`, `-op/v1`,
  `-accept/v1`, `-join/v1`, `-former/v1`. Every encoding that is signed or hashed is Go's compact JSON of a fixed struct,
  and a change is accepted only if it encodes back to the same bytes.
- **Changes:** each states the whole membership after it (members with keys and status, the primary, the epoch, the
  takeover number, the mailbox label, the recovery public keys, and every removed device with its cutoff) and is checked
  against its parent alone. Hash: `sha256("addition-sync-change/v1" NUL bytes)`; the create's hash is the group id. A
  remove and a takeover also carry `seen`, the signer's last accepted op of every device, which the exposure rule reads.
  A device keeps every valid change it saw, so a fork stays proven after the mailbox forgets it.
- **Who signs:** a change on a parent is valid only from that parent's primary (a confirmed member), or, for a takeover,
  the recovery key. **A former primary's change on top of its own handover is void and halts nothing**; two valid
  changes on one parent (a handover among them or not) halt membership. A takeover's number must exceed its parent's;
  the taking device must not be a removed id (a removed device takes over or rejoins under a new id).
- **Ops:** the core header is `{v, group, device, seq, prev, epoch, mseq, mhash, body_hash}`; the body (the §5.2a body,
  unchanged) is sealed with the epoch's key in the vault wire format with AAD `"addition-sync-op/v1" NUL header with
  body_hash ""`; `body_hash = hex(sha256(sealed text))`; the op's hash is `sha256("addition-sync-header/v1" NUL header)`.
  The blob is `{t:"op", header:{header, sig}, gossip:[{header, sig}], sig, body}`: the header signature is over the
  header alone, the op signature over header and gossip. Gossip holds each other device's newest accepted header.
- **Mailbox blobs:** every blob is one JSON object whose `t` is `change`, `op`, `join` or `accept`, stored as
  `<folder>/<group id>/<sha256 of the blob>`, written to a temporary file, synced and renamed. The folder backend lists
  every name (its cursor is empty); a network mailbox (S1d) adds a real cursor. A blob whose content does not match its
  name is refused. Blobs are at most 1 MiB.
- **Accepting an op:** in its device's seq order, only after the op before it (by `prev`); its `mhash` must be a change
  on the line (an unknown one waits; one a takeover voided is refused) with the same `mseq` and `epoch`, where the device
  is confirmed; then the vault validates and merges it with its header in one transaction. A removed device's ops count
  only up to its cutoff and only on the chain ending at the pinned hash; a proof of equivocation refuses its device's ops
  from the divergence on, except at or below a cutoff, where the pinned chain decides. The pinned chain is walked down from
  its tip over the headers at hand: while the tip is withheld every op of that device waits, an op below a hole in the
  walk waits, and only an op at a seq the walk reached with another hash is refused, so nothing is judged off the chain
  from missing data. Every accepted op of another device whose membership hash is off the line (a branch a takeover
  voided), past a cutoff, not yet proven on the pinned chain, or past a divergence is dropped from the log, the state is
  rebuilt, and every blob is judged again, so devices that saw the branches in any order converge. A push applies the
  same rule before the command reads anything, and before it uploads. Storing a new head and enforcing it happen in one
  writer transaction (pull, push, a join request and the primary's own changes alike, all through one function that
  merges with the chain as stored under the lock), and enforcement always resolves the head stored
  under that lock, so no state has a new head with a credential it refuses still in use, so a failed upload never leaves a known cutoff
  unenforced. A device never drops its own ops. Only a blob bad in itself (a failed signature, a body that does not open,
  an op the vault refuses) is set aside for good; one refused on what the chain says (a fork, a cutoff, a voided branch,
  a proof) stays to be judged again, so a later cutoff that pins it gets it applied. A merge checks the membership head,
  the op's predecessor, its seq and every proof again under the writer lock, and a push resolves the head under that
  lock before it seals, so two processes never act on different heads. Which account a connection id belongs to is
  derived from the ops in the log, with the rest of the state.
- **Proofs:** only a confirmed member's headers are observed, after their signature verifies against its key; the
  lowest-seq proof of every device is always kept, then other proofs lowest first, up to 4 per device and 64 in all,
  so every replica keeps the same evidence whatever order it arrived in; observed headers are capped at 256 per
  device. A new proof and the drop it causes commit in one writer transaction.
- **Exposure:** an op (any device's, this one's included) sealed under an epoch a removed device held, past the removing
  change's `seen` for its author, puts its record on `sync status`'s exposed list, after a pull and after a push alike;
  the ops a pull saw but refused count too, a push records exposure before its upload, whatever becomes of it, and
  enforcement records the exposure of every op it drops in the same transaction, before dropping it. Each entry keeps,
  sealed, what the op's own body names (kind, provider, alias or root, client id, credential kind; never a secret), so
  `exposed_steps` can give a rotation step for an op that never entered this device's history.
  The list only grows: a later cutoff or takeover never erases an exposure, since the removed device can still read the
  old blob.
- **Queue:** an own op is sealed once, at the first push after it is written, under the newest epoch the push reads,
  and kept sealed under the master key with its blob name until the mailbox acknowledges it; retries send those bytes.
- **Pairing:** the invite code (version 1; S1d writes version 2 with the expiry, §5.10) is unpadded base32 in groups of four of `1 || group id || head hash || 16-byte secret ||
  location` (empty for a folder); from the secret come the invite id (`HKDF … "addition-sync-invite-id/v1"`, 16 bytes) and
  the MAC key (`"…-invite-mac/v1"`). The join request (group, invite id, device, keys, former id) carries an HMAC under
  that key, the device's signature, and, for a rejoin, the former key's. The primary lists a request only for a live
  invite of its own not yet used by another device; enrolling marks the invite used. The words are six words from a
  256-word list, from `sha256("addition-sync-words/v1" NUL length-prefixed group id, enroll hash, the device's X25519
  and Ed25519 keys)`. `join` and `approve` wait up to the invite's 15 minutes and can be run again to continue.
- **Rejoining:** a device rotates to a new id and keys before its join request when the line removed it, or when its id is
  known elsewhere (a voided branch listed it, or it sealed ops) but the line does not list it; the request names the
  former id only when the line removed it. The vault keeps former ids as its own (their home refresh tokens stay its),
  and once confirmed it re-publishes, unchanged, every op of a former id past that id's current cutoff (or all of them
  when the line never listed that id) that it has not re-published already, so a takeover that lowers a cutoff brings
  back the writes in between. A join request that expired or whose pending device was removed is dropped by the next
  `sync join`, which asks for a new code.
- **Words bind the change:** the accept and the confirm name the enroll change whose words were shown; if the chain now
  holds another, nothing is signed and the person compares the new words.
- **Homes:** a credential whose rotating refresh token another device keeps stores that device in
  `credentials.refresh_home`; a call that would need to refresh it fails with `refresh-owned-elsewhere` (exit 3).
  `sync home <app>:<alias>` is a fresh consent on this device; a grant without a refresh token is refused
  (`no-refresh-token`) and the home stays. The old home keeps its parked token sealed and marked superseded when it sees the move (a rebuild that voids the move
  hands it back); S1c makes revoking it a rotation item a person confirms (§5.9). The credential history records every device that ever
  kept a connection's refresh token, and `sync remove` lists every account whose home ever was the removed device, every OAuth client the op log ever set
  (replaced ones too) and the accounts no longer stored, each with its step; `sync status` names the records the exposure
  rule listed the same way (`exposed_steps`).
- **Conflicts:** `sync pick <app>:<alias> <record>` tombstones every other claimant; `sync pick <root> <record>` makes
  every other client line adopt the kept client's exact id and secret. Both are human-only.
- **When:** reads (`call`, tools, `accounts`, `connect`) push queued ops and pull when the last pull is over
  5 minutes old, and pull once on an unknown alias (a token connect included); `doctor` stays read-only and reports
  the local copy; only the CLI syncs around commands (the UI server's service never touches the mailbox, so a change
  made in the UI reaches it on the next CLI command); commands that may write push after they finish and, when changes stay
  local or the mailbox could not be reached, print one JSON line on stderr, `{"notice":{"code":"sync-pending" or
  "sync-unavailable",…}}`, and still succeed; the count of local-only changes is taken with a fresh deadline, and a push
  that did not finish always says so. Every mailbox call around a command, opening the folder included, is bounded by 2
  seconds, and an explicit `sync` command by a minute (plus the pairing wait for `join` and `approve`). The folder
  backend works through `os.Root`, so no path or symlink in the folder leads a read or write outside it. A connect
  (OAuth, token or `--complete`) of an alias this device does not know always pulls first.
- **`sync init`** shows the recovery kit before anything is written; if the terminal cannot show it, no group exists.
- **Takeover** plans on the head it read and checks, under the writer lock, that the head is still that one, taking the
  previous key from that exact head; if it moved, the takeover is planned again.
- **Client history** is an append-only, sealed record of every OAuth client the group ever set (root, client id,
  records; never a secret), so rotation guidance still names a client whose op a cutoff later dropped.
- **`sync init`** and recovery first take this vault's claim to a group under the writer lock (a sealed marker that
  lapses after 15 minutes), before a recovery kit is shown or anything is published, and store the group only while
  they hold it, so of two concurrent inits, or an init and a recovery, one fails with `sync-configured` having shown and
  published nothing; the outbox is kept per group. **`sync remove`** of a device
  already removed (a run that failed after storing the change) publishes it and prints the checklist again.
- **`sync home`** checks that the grant itself returned a refresh token, before any reconnect keeps an old one, and
  asks for one by intent: the authorization records its purpose, so the grant is refused
  without one even if the account changed meanwhile.
- **Headers** are refused unless well formed: positive seq, epoch and membership version, ids and hashes of the right
  shape, a previous hash exactly when seq is above 1; a malformed one is neither stored, compared nor taken as proof.
- **Folder durability:** a blob is synced, then its directory after the rename (and again before a write of a blob
  already there is acknowledged), and the mailbox folder after a new
  group directory; a failed directory sync fails the write. Resolving the mailbox path at `init` and `join` runs under
  the command's deadline.
- **The mailbox and the data dir never nest**, either way, symlinks resolved (`mailbox-in-data-dir`). A `sync join` on a
  device already in a group pulls first, so a device the mailbox shows removed can join with a new invite.
- **Upgrades:** schema 6's seeding runs after schema 7's `credentials.refresh_home` column exists, so a schema-5 vault
  upgrades in one step.
- **Recovery** marks the group configured only after the history is read and the takeover published; until then the
  device counts as not in a group, and running `sync join --recovery` again resumes. A `sync primary --take` that already
  made this device the only member only publishes and syncs when run again. `sync status` warns about a device unheard
  from for 7 days.

### 5.9 What S1c pins

S1c turns the §5.4 list into a walk-through (`internal/service/rotation.go`).

- **Provider data:** each provider YAML may carry `rotation: {app_access_url, token_page_url, client_console_url}`,
  https pages from the vendor's own documentation (cited in the YAML). The catalog refuses any other key and any URL
  that is not https on a dotted public DNS name (every label holding a letter and an alphabetic top level, so no IP
  address in any notation, no `localhost`, no single label) or holds credentials, and its errors never repeat the URL. Every shipped
  provider has the pages its auth methods need (a missing token page falls back to `api_key.create_url`).
  `oauth2.revoke_token_kinds` lists the tokens the revoke endpoint accepts, preferred first (missing means refresh,
  then access): Google takes both, Slack's `auth.revoke` access tokens only, so a refresh token never goes there.
  Which step applies comes from `revoke_url`, `revoke_scope`, `revoke_token_kinds`, `refresh_token_rotates` and the
  credential's kind. Whether a revocation took effect is the provider adapter's call (invariant 8): Slack's HTTP 200
  counts only with `"ok": true, "revoked": true`. Only a confirmed revocation, or a refusal that says the token is
  already gone (RFC 7009's 400 `invalid_token`, Slack's `token_revoked` / `token_expired`), counts; a rate limit, a 5xx,
  a network failure, `invalid_client` or a malformed-request 400 leaves the item to do, in the first attempt, a resumed
  one and an old home's alike.
- **Guidance:** a step that revokes by API points to `addition sync rotate`, which revokes the planned connection,
  never to an alias-only command such as `accounts remove --revoke`.
- **Actions:** every list entry (`sync remove`'s `exposed`, `sync status`'s `exposed_steps`) carries an `action` and,
  for page steps, its `url`: `revoke-and-reconnect`, `revoke-grant-and-reconnect`, `revoke-on-page-and-reconnect` (no
  revoke endpoint for a token held, or a rotating account whose home is or was the removed device),
  `rotate-token-and-reconnect`, `revoke-app-access` and `delete-tokens` (credentials no longer stored),
  `rotate-client-secret`, `revoke-old-home-token`, and `reconnect` (an account a grant revocation signed out that no
  list named, such as one first connected after the removal). URLs come only from the catalog, never from an op.
- **What a removal lists:** only what its removed devices could open: every connection and client set by an op
  sealed under an epoch they held, or written by them. Ops this device sealed only after it knew of the removal, and
  ops another device sealed under the new epoch, are never on it, however late this device learns of the removal, so
  the list needs no snapshot taken at any moment: it is a function of the epochs the ops were sealed under. A device
  removed while still pending (a word mismatch included) never held a group key; its removal lists nothing and
  exposes nothing. A removed device's own ops past its cutoff are refused, but it wrote them: the exposure rule lists
  them.
- **Unreadable ops:** the exposure rule takes labels only from an op that passes validation; another becomes an
  opaque `unreadable-op` item, named by its device and seq, with the generic app-access step, and nothing it says is
  shown.
- **Items** are keyed by what they rotate: an account's (record id, connection id), a client's (root, client id), a
  kept token's connection id; an item's id is the SHA-256 of its key, in hex. Reconnect commands in steps name the
  method when the account's is not the app's default (`--method oauth2`, `--token-stdin`). A late exposure is matched by its op's connection id or client, never by record alone,
  so two exposed connections of one record are two items and a stored connection never stands in for an exposed one.
  An item already planned is never added again, except that a done client item opens again when a newly readable op
  set the secret its root uses now.
- **`addition sync rotate`** is human-only. It syncs first: only an unreachable mailbox (missing, unmounted or
  stalled, at opening or at syncing) lets it go on with the local state, saying the list may be stale; any other sync
  failure stops it with its code. Then for each item not done it shows the step (every
  synced string stripped of control characters) and asks `y`, `d`, `s` or `q`. The plan and each item's state
  (`pending`, `revoking`, `revoked`, `done`) are sealed in this device's `sync_state`, which never leaves it.
  - A revocation by API reads the account and credential in one snapshot and goes ahead only on the planned
    (record, connection); otherwise the person gets the app-access page, and nothing newer is revoked. A grant-wide
    one first lists every account it takes down, computed fresh, marking as unverified a sibling stamped by another
    OAuth client, and needs the word `yes`. One transaction stores `revoking` with that confirmed list after checking
    under the writer lock that the planned connection and the sibling list are unchanged (a changed list is shown and
    confirmed again, nothing sent; a credential refreshed meanwhile, by its revision, is read again). The same
    transaction stores a device-local revocation lock for this attempt (its own id) on every account record it
    reaches, and for a grant-wide one the identity root and subject: while it holds, `connect` of those accounts, or
    of any alias that would get a grant for that root and subject, fails with `revocation-in-progress`, a refresh of
    them is refused the same way, and a pull holds back any connection op for them (it waits unseen for the next
    pull; a connection op for the locked grant's identity root and subject is held back too, whatever its alias).
    Locks of different attempts coexist; a lock lives exactly while its item is `revoking`, so every way an
    item settles (revoked, done, `d`, back to pending, a restored old-home token) releases it, and every plan update
    sweeps locks no revoking item owns, including those a crash left. One `sync rotate` runs per vault at a time
    (a claim renewed per item and right before acting, lapsing after 15 minutes); another fails with
    `rotate-in-progress`. Every change the walk makes checks under the writer lock that it still holds the claim; a
    run whose prompt outlived it stops before acting, with `rotate-in-progress`, and what it was told is discarded. A `sent` marker is stored only once the provider confirmed
    the revocation (or said the token is already gone); a refused or failed request puts the item back to pending with
    no marker and no lock. `revoked` is stored in one
    transaction with marking each reached, verified account needs-reauth, matched by connection id, never alias;
    unverified siblings keep their own items, and a signed-out account no list named gets a `reconnect` item, followed
    in the same run. A run interrupted while `revoking` sends the request again if the planned connection is still the
    account's, after recomputing the grant's siblings (a changed list is confirmed again first); once the account
    has moved on, a request marked sent stands, and one never marked gives the app-access page, still to do until
    the person confirms.
  - A failed revocation puts the item back to pending; the run continues and then exits 5 `revoke-failed`, with every
    item still on stdout.
  - Reconnecting is the normal reconnect with the planned connection as its precondition (`account-changed`
    otherwise, which counts as done): the record, subject and scopes stay, and a consent by another account is refused.
    Nothing is deleted first. When the revoked credential had a refresh token, the reconnect must bring a new one:
    a grant without one is refused (`no-refresh-token`), the item stays to do, and the revoked token is never kept.
    Grant siblings moved to `revoked` carry their own connection id and whether they had a refresh token, and so does
    a revocation the person confirms on the provider's page, so the same holds for them.
  - A client item is done only once its exposed secret is no longer the vault's current one for that root, judged in
    the transaction that marks it done. A client item shows its client id. For the
    root's current client the walk can take the new `client_secret.json` and `client add` it there and then: the file
    is read once, a file of another client id replaces it only on the word `yes`, and the write checks in its
    transaction that the root's client is still the one checked, id and secret (else the person is asked again). A retired client
    gets the console step alone.
- **`sync status`** adds `rotation: {remaining, steps}` and a warning while steps remain; `sync remove` and `sync`
  refresh the plan too. `sync remove`'s `exposed` adds what the exposure rule already lists for the removed device
  (its own ops past its cutoff included), so it shows what the walk shows. No sync command repeats a stray
  positional argument.
- **Old home (refines §5.5):** when a home move arrives, the old home's token stays parked, superseded and unusable;
  nothing is revoked or dropped on sight, so a forged move by a peer costs nothing and a move later voided hands the
  token back. The token becomes a rotation item: `revoke-old-home-token` where the provider revokes a refresh token by
  itself (a revoke endpoint, `revoke_scope: token`, refresh among `revoke_token_kinds`), otherwise the app-access page,
  with the warning that it signs the new home out too. On a yes, the walk checks under the writer lock that the token
  is still parked and superseded, and that its own connection is not homed here again, and marks it `revoking` (with
  the revocation lock on its record), which no rebuild hands back; then it revokes it and drops it with an audit row, recorded even if the run is cancelled once the provider answered.
  If a pull voided the move while the request was out, that same connection (matched by connection id and home,
  never a newer one under the record) becomes needs-reauth with a `reconnect` item. A failed revocation takes the
  mark back and rebuilds, so a move voided meanwhile gets its token back. A move undone before the yes, or an item
  left `revoking` by a crash whose connection is homed here again, hands the token back and ends the item with
  nothing revoked.
- **Slack:** `refresh_token_rotates: true`, explicitly. Token rotation is opt-in per Slack app and "may not be turned
  off once it's turned on"; with it, each refresh returns a new refresh token and the redeemed one stops working
  (docs.slack.dev, using token rotation). Without it Slack issues no refresh token and the access token never expires,
  so such accounts sync like any non-refreshable credential. `auth.revoke` revokes the one access token it is given.

### 5.10 What S1d pins

S1d adds the network mailboxes (`internal/mailbox`: `Remote`, `S3`; `internal/mailboxserve`) and `sync move`
(`internal/syncengine/move.go`). `shared/test-fixtures/mailbox_request.yaml` pins the request signature, the invite
token and a SigV4 vector, made independently of the Go code.

- **Locations:** a path is a folder; `https://host[:port][/prefix]` is `mailbox serve` (or H1), `http://` only on
  loopback (`invalid-mailbox` otherwise); `s3://bucket[/prefix]?region=…[&endpoint=https://…][&style=path|virtual]`
  is a bucket (endpoint https, or http on loopback; no other query key, so no credential, fits). The chain's mailbox
  label is `folder` for a folder and the location itself otherwise, and an invite code carries it for a network
  mailbox or a bucket, so `sync join` needs no `--mailbox` there.
- **Requests:** every request carries `Addition-Date` (unix ms) and `Addition-Nonce` (16 random bytes, hex), and any
  of: `Addition-Device: <id> <base64 sig>`, `Addition-Recovery: <base64 sig>`, `Addition-Invite: <hex token>`,
  `Addition-Setup: <code>`, and `Addition-Body-Hash` (the body's hex SHA-256, which the signatures cover, so a request
  is judged on its headers before its body is read or a place held for it; the body must then match). A signature is Ed25519 over `"addition-mailbox-request/v1"` NUL the compact JSON of
  `{v, method, path, query, date, nonce, body, signer}`: the API path from `/v1` on (a proxy's prefix is not part of
  it), the raw query, the hex SHA-256 of the body, and the device id or `recovery`. The server takes a request
  only within 5 minutes of its clock and with a nonce it has not seen; the nonce is kept only once a credential
  checked out. Seen nonces live in memory, so before serving a request dated past what it persisted, the server
  persists (synced) a ceiling 5 seconds past that date in `<dir>/.replay`, and a restart refuses every date at or
  before the ceiling it finds.
- **API:** `PUT /v1/groups/{g}/blobs/{name}` (201 stored, 200 already there), `GET /v1/groups/{g}/blobs?after=<n>`
  (`{names, next, more}`, in arrival order: the cursor is a position), `GET …/blobs/{name}`, `POST /v1/groups/{g}/invites`
  (`{token_hash, expires_at}`), `DELETE /v1/groups/{g}`. 401 is no valid credential (and costs the client five
  requests of its rate), 403 a credential that may not do this, 404 an unknown group or blob, 413 a blob over 1 MiB,
  429 the rate limit, 507 a full group or server. The client maps 401 and 403 to `mailbox-denied`.
- **Who may do what**, decided per request from the group's own chain (resolved by the server, never trusted from a
  client, from the head it accepted and persisted in `<group>/.chain` with the rules devices use: it never moves
  back, and past a fork it takes nothing more, so a removed former primary cannot fork its way back in; a device's
  signature is checked only with the key the winning line lists for it, never one a losing branch gave it): a confirmed member on the head, or the recovery key, reads and writes everything; a device any valid change
  ever listed (pending, removed) lists and reads the membership changes only, and a pending one may post its own signed
  acceptance; a live invite token lists and reads the changes and posts one join request and one acceptance; only the
  head's primary registers an invite (expiry at most an hour ahead, 32 live per group) or deletes the group (the
  recovery key may too). Anyone authenticated may publish a membership change that is valid on the stored chain, since
  it is signed; nothing else is stored unless its `t` is `change`, `op`, `join` or `accept`, a change that is not
  valid is refused, and the same bytes again are always a 200, so a retry after a lost answer never fails or
  duplicates. Each blob is checked as far as a server without the group key can: an op's header is well formed, of
  this group, its body hash matches, and both its signatures verify with the key the winning line lists for its
  device; its body is in the sealed wire format (base64 of at least the 28-byte iv and tag), never plaintext; an op
  sealed on a *move* change is refused; a change is judged on its parent's state alone (no resolving of the whole
  chain per submission; one that extends the head extends the cached line), after the cheap refusals (a read-only
  signer's quota, the group's size); an acceptance and a join request carry valid signatures.
  One copy is kept per change (its hash), op (its header hash), join (device and invite) or acceptance, however
  it is wrapped: another wrapping is a 200 that stores nothing. A read-only signer (a removed or pending device,
  an invite) stores at most 16 blobs in a group. Membership changes count against their own 16 MiB, apart from
  the group's 256 MiB, so ops filling a group never block a removal, a takeover or a move; the last MiB of it is
  for takeovers alone. A read-only signer (a removed former primary among them) stores only a change on the head
  or a takeover, never one on a parent long past. An acceptance must name an enroll of its device the chain holds.
  A blob a read-only signer may not read answers 404, as an absent one does. A join request is
  checked field by field (an invite id of 16 bytes in hex, a 32-byte MAC, 64-byte signatures, a former id only
  with its signature), unknown fields refused. A restricted listing counts, and pages over, only the changes it
  shows.
- **Setup code:** 20 random bytes, base32 in groups of four, made at every start and replacing the last, valid one
  hour and once: it lets one `PUT` of a valid create change whose hash is the group id create that group (64 groups at
  most). The group is written in a temporary directory, synced and renamed into place, and the code is spent in that
  same step: a failure leaves nothing and the code unspent, a crash forgets the code with the process. It goes to `mailbox serve`'s terminal, or with none to `<dir>/setup-code` (0600), never stdout or the log.
  `sync init` and `sync move` ask for it at the terminal.
- **Invite code, version 2:** unpadded base32 in groups of four of `2 || group id || head hash || 16-byte secret ||
  expiry (8 bytes, big-endian unix seconds) || location`; a joining device takes the invite's expiry from it, so a
  late joiner learns its invite lapsed when the invite did. Version 1 codes (no expiry) are still read.
- **Invite token:** `HKDF-SHA256(ikm = the invite's 16-byte secret, no salt, info = "addition-sync-invite-token/v1",
  32 bytes)`; the primary registers `hex(sha256(token))` when it makes the invite, and the joining device keeps the token
  sealed with its join request (sync state) until it is enrolled, after which its own key reads the chain. The
  server spends an invite durably before it stores the join or acceptance, so a crash between leaves only a retry of
  those same bytes possible. A join whose invite expired is stale on the joining device without asking the mailbox.
- **Storage:** one server per `--dir` (an exclusive OS lock on `<dir>/.lock`; a second one refuses to start); the folder layout under `--dir` (`<group>/<blob>`, written with the folder mailbox's durability rules),
  plus `<group>/.index` (each blob's name, kind, signer, size and identity hash in arrival order, appended and
  synced before the blob, so a blob never lands without its signer, a request cancelled midway finishes its
  write, and a line whose blob never landed is skipped), `<group>/.chain` (the valid changes and the accepted head) and `<group>/.invites` (both
  replaced by a synced rename; an invite is live only once its file is). A request is judged from `.chain` and
  `.invites` alone, so a stranger costs no blob read; before that, when the group's directory changed, any change
  on disk the chain record lacks (one a crash left between storing it and recording it) is taken in, reading only
  what neither the record nor the index accounts for; the index is read once a request is let in, and a restricted
  listing pages over the index's membership changes alone. A group renamed into place is committed: a failure
  after the rename still spends the setup code. A blob on disk the index lacks (a crash between the two, a blob
  restored by hand) is checked against its name and indexed on the next access. Limits: 1 MiB a blob, 256 MiB a
  group, a token bucket of 20 requests a second with a burst of 600 per client address (the connection's, an IPv6
  one by its /64, or the last address in a header a reverse proxy sets, named with `--client-ip-header` and trusted
  only then; at most 10,000 addresses are remembered, full and then idlest buckets forgotten first), 8 requests in flight per
  address and 32 MiB of bodies in flight in all (a body's declared length, or the most its route takes, is
  reserved before it is read, and the answer's room too), held until the answer is fully written, so a slow
  reader holds no more than its place and memory stays bounded without spooling bodies to disk.
- **Log:** one line per request (refusals coalesced: one a second, with a count of those not logged): time, method
  (GET, PUT, POST, DELETE, HEAD, else OTHER), the route with group and blob ids cut to 8 characters, status, and
  which credentials checked out (`device <id8>`, `recovery`, `invite`, `setup`). Never a body, a header or a key.
- **Listening:** loopback by default; off loopback only on one IP with `--allow-host` for each name (any other `Host` is
  421) and TLS: `--tls-cert`/`--tls-key` (TLS 1.2 at least), or `--plain-http` behind a TLS proxy or on an encrypted
  network. Timeouts: headers 10 s (TLS handshakes included), a request a minute; headers at most 16 KiB. The listener
  closes a connection past 256 open, or 32 from one address, before any TLS or HTTP is read from it. The HTTP
  server's own error lines (failed handshakes, broken requests) are replaced by one fixed line a second, since
  they can carry what a client sent. `--dir` must not nest with the data dir.
- **Clients** (`mailbox serve` and buckets) send https through `HTTPS_PROXY`/`NO_PROXY` as provider calls do and plain
  http (loopback only, decided on the host the request really goes to) through no proxy; a proxy sees no more than
  the mailbox, and nothing inside TLS. They never follow a redirect, give the transport no body it could rewind (so
  it never replays a signed request on its own), and try a request three times on a network error or a 5xx, signed
  afresh each time; a command's deadline (§5.8) bounds all of it. An error never carries text the server sent (a
  malformed answer or Location can echo anything).
- **Buckets:** each blob is the object `<prefix>/<group>/<name>`, signed with AWS Signature Version 4 (the standard
  library only), listed with ListObjectsV2 (by name, so a bucket has no cursor and lists everything, like a folder;
  a truncated page without a continuation token is an error). A put first asks `HEAD` and, when the object is there,
  reads it back to check it; otherwise it writes with `If-None-Match: *` and a 412 is checked the same way, so a
  versioned bucket never keeps a second copy. A 409 (a conditional write racing another) is asked
  again and retried; a plain delete asks `HEAD` before every attempt, so a lost answer never leaves a second
  delete marker; version-id markers are passed back as given. Every attempt asks `HEAD` again, and a store that refuses
  `If-None-Match` (Backblaze B2: 400 or 501) is written with the HEAD check alone. Listings ask for
  `encoding-type=url` and decode the keys. Deleting a group (an abandoned move) deletes every version and delete
  marker by version id; a bucket that will not list versions keeps old ones, and the command says so. The query is parsed strictly (one value per known key; anything
  malformed is `invalid-mailbox`); a dotted bucket on AWS's endpoint is addressed path-style.
  Each device's credentials come from `--s3-credentials <file>` (an AWS shared-credentials file, `--s3-profile`),
  `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (and `AWS_SESSION_TOKEN`), or the terminal, and are kept sealed in its
  vault's sync state by location: device-local, never in an op, never printed. On every later command the
  environment, when it sets them, wins over the sealed copy and replaces it, so a renewed session token takes over;
  a credentials file given to the command itself wins over the environment for that command. Each location's
  credentials are their own sealed row. A put whose `HEAD` fails (5xx or no answer) is tried again, never written
  blind; a group deleted where versions may not be deleted still loses its current objects first; version pages
  follow their markers decoded once. An error never repeats the bucket's
  answer, which can echo the access key.
- **Recovery** with a network mailbox (an unknown group answers 404, which a client reads as no chain, never as an
  empty one; an abandon needs the old group listed with at least its create) signs with the recovery key; a mailbox that refuses it is `wrong-recovery-key`.
- **Moving:** a *move* change (signed by the primary; `moved: {group, mailbox}`, its subject the new group id) ends
  the line: after it only a takeover is valid. `sync move <new>` pulls the old mailbox, makes the new identity and
  the new group's create in memory, shows the new recovery kit, then stores a sealed plan (the new identity, the create
  and the moved change, both already signed) under the writer lock, only if the head is still the one it pulled. While
  a plan exists the primary makes no other membership change (`move-in-progress`). Then: the create goes to the new
  mailbox, the moved change to the old one, and one transaction switches the vault: it adopts the new identity (the old
  id stays its own), re-publishes every op it holds, deduplicated (everyone's, tombstones included, with their HLC
  times and origins; its own former ids' marked so they are not re-published twice), and follows the new chain; then it
  pushes; the plan stays (`switched`, shown as `move_pending`) until that seed upload succeeds. `--resume`
  finishes from any step; `--abandon` is refused once the moved change is in the old mailbox, decided only from
  a read of the old mailbox that succeeded (a listing that names the change and a fetch of it, or a listing and
  chain without it), and otherwise deletes the new group there. A sealed device-local move lock, taken under the
  writer lock, lets one move, resume or abandon run at a time (`move-in-progress`); it lapses after 15 minutes.
  A move runs only on a complete pull of the old group: a pull that could not fetch a blob the mailbox listed fails
  with `mailbox-incomplete` rather than judging a partial view. A plan whose moved change a takeover went ahead of
  is cleared when it is resumed (`membership-moved`), and its unannounced group deleted. The seed upload marks each
  acknowledged blob seen, so a resume never fetches it back, and waits out a mailbox's rate limit. A push that finds
  the move under the writer lock seals nothing. A joining device keeps the exact join request (and the identity it
  names) before sending it, so a retry after a lost answer resends the same bytes. A waiting join is always
  checked on the mailbox it was made on, so its invite token goes nowhere else, nor do bucket credentials given
  for another mailbox; one whose invite lapsed and that was never enrolled is stale on the device alone; given another `--mailbox`, it is
  refused unless that check finds the join stale (the group moved), and then a new invite is asked for. A seed that
  a takeover of the new group cut off is reported (`membership-moved`) and its plan cleared, never taken for done,
  and the new group, which the old one already points to, is never deleted: deleting is only for a move positively
  unpublished in the old group, checked on its chain whatever the plan recorded; a published move whose old group
  was taken over since is cleared (`membership-moved`) and nothing deleted. A rejoining device keeps the old group's
  removals (`past_removals`) too. A device offline through several moves joins whichever group it is paired with
  now (the words bind it). A push that finds the move under the writer lock sends nothing more, sealed before or
  not. Endpoints with an IPv6 zone are refused. `--resume`, `--abandon` and a waiting bucket join take a `--s3-credentials` file
  given to them, which also replaces the sealed copy. A mailbox that never answered, or kept failing, is exit 5
  (`mailbox-unreachable`, `mailbox-error`).
  Before switching groups a device keeps every removal of the old one with what its devices could read
  (`past_removals`), so `sync rotate` still lists it; a client item is judged on the fingerprints of the secrets
  it exposed, kept with the item, never on ops a move retires. A device that reads a move stops pushing to the old mailbox (its writes wait),
  shows `role: moved` and the new location, and its `sync join` with an invite of the new group rejoins under a new id
  and re-publishes its own ops once confirmed; a device whose join was still pending is told its join is stale and
  asks for a new invite. A device joining a group other than the one its stored chain belongs to always does so
  under a new id. Until it is confirmed, ops accepted in the old group are kept and never judged by the new chain
  (enforcement, gossip and a removal's `seen` look only at headers of the current group); once confirmed, it takes
  every other device's old-group op out of its log: what the new group carries (the seed) is what counts, and what
  it does not is kept sealed aside and counted as `left_behind` in `sync status`, until its writer rejoins and
  re-publishes it: every pull forgets what the log carries again. Exposure and removal lists compare epochs only within one group. The old group's ops sealed on
  its move change are refused by every device and by `mailbox serve`.
- **Limit:** the confirm of a device rejoining after a move records no former id (the new chain never listed it), so a
  rotating account whose home was another device shows `refresh-owned-elsewhere` naming the old id until `sync home`
  moves it.

### 5.11 What S1e pins

S1e adds `addition sync watch` (`internal/service/sync_watch.go`, `internal/runlock`).

- **What it is:** a foreground process the user runs, under their own supervisor if they want (systemd, launchd,
  tmux); nothing is installed. It is not human-only, but it never prompts and never takes a human-only step: no
  join, approve, remove, takeover, move or rotation. It needs a configured group (`sync-not-configured` otherwise).
  `--interval` is from 10 seconds to 24 hours (default 5 minutes); anything else, 0 included, is `usage`.
- **One per vault:** an exclusive OS lock on `sync-watch.lock` in the data dir as the vault opened it (symlinks
  resolved then, so retargeting a link later moves nothing), dropped by the OS if the process dies; a second watch
  fails with `sync-watch-running` (exit 2). The lock file is opened without following a symlink at its name and
  must be a regular file with no other name (no hard link); anything else at that name (a FIFO, a device) is refused
  before it is opened, and it is opened without blocking. The
  holder writes its pid into the lock file (on Windows the locked byte
  lies past it), then `sync-watch.json` (replaced by a rename) with the pid, start and last activity, no secret.
  `sync status` reads the vault alone, never the mailbox, and reports `watcher: {running, pid, started_at,
  last_activity}`: running only while a shared-lock probe (dropped at once; the watch tries its lock three times, so a
  probe never keeps it out) finds the lock held and the record's pid is the one in the lock.
- **When it works:** it polls `PRAGMA data_version` every second; a commit by any process (an agent command, `addition
  ui`, its own pulls) schedules a push 2 seconds after the vault goes quiet, at most 10 seconds after the first write,
  and the push runs only when this device has unpushed ops. It pulls at start and every `--interval`, each wait
  spread by up to a tenth either way, reports the pull, then pushes what is queued.
- **One config per step:** a step reads the config once and opens that mailbox and an engine pinned to it
  (`syncengine.Options.Pinned`): every mailbox request first checks the stored config is still that one, and every
  upload checks it again under the writer lock, so a move or rejoin landing mid-step ends the step
  (`ErrConfigChanged`, no backoff) and the next round works on the new config. Nothing of a new group, and no invite
  token, goes to the old mailbox. The pin also holds whether the group's head was a move: every write the step
  makes (uploads, chain stores, cleanup, the last pull's time) runs through a store that checks config and head
  under the writer lock first (`vault.Store.Guarded`), judging the head as read in that same transaction (never an
  earlier unlocked read), so once any process records a move, or switches this vault to another group, the old
  group's step neither sends nor applies anything more. Every upload attempt asks again right before it is sent
  (`mailbox.CheckedPutter`): each retry of a `mailbox serve` request, each bucket attempt after its existence
  check, and a folder write after its existence check, even one that outlived its caller. A step on a group whose
  head was a move reads and writes nothing for an upload, and a membership head that did not change is not
  written again, so a moved device holding changes stays idle instead of waking itself.
- **Failures:** a failed step waits 5 s, doubling to at most 10 minutes, spread the same way, and longer when the
  mailbox asked: a 429's `Retry-After` (seconds or an HTTP date, capped at 15 minutes) reaches the engine as
  `mailbox.BusyError`, read from the headers alone (an error's body is never read, so a stalled one cannot hide it);
  a watch's pull meeting one stops fetching and returns the wait, applying nothing (a partial read could hold a
  removed device's ops without the removal listed after them), but keeps every blob it fetched, sealed in sync
  state by name, so the next step reads them from there and fetches only new ones, whatever order the mailbox lists
  in, and a backlog larger than the burst catches up over several steps; the kept blobs are dropped once a whole
  read went through. A blob and its index entry are kept in one transaction, at most 4096 blobs and 64 MiB (the
  oldest dropped first, to be fetched again), and a kept blob no index names is swept at the next read. A push's
  read of the membership uses the same keeping; a join request or acceptance whose device is confirmed or removed
  is marked seen, so no read fetches it again. A bucket listing a 429 cut short on a later page resumes from that
  page's token in the next step; such a resumed listing only fills the keeping: before anything is applied the
  group is listed again from the first page (`mailbox.FreshLister`) and whatever that adds is read too, so a
  change that landed before the carried position is judged with the ops it governs. A carried listing holds at
  most 100,000 names and 64 cut-short pages in a row, else the next starts over, and a carried token the bucket
  refuses (400) is dropped and the listing starts over. Past the keeping caps only blobs the current listing does
  not name are dropped, so a backlog larger than the caps still arrives; a hard cap of 256 MiB bounds even those. A 429 anywhere in a read wins over a failed fetch before it. A foreground command keeps S1d's
  answer, `mailbox-incomplete`, for a rate-limited fetch, and a bucket that kept answering 503 is not a rate limit
  either, and an upload a store kept answering 503 that runs out of time is `mailbox-timeout`, as in S1d: only a
  real 429 hands a wait back, and only to a watch step: a foreground upload a 429 holds past its deadline stays
  `mailbox-timeout`. An upload the mailbox acknowledged counts even when recording it afterwards fails. A config
  change met while fetching is that, not an incomplete read; a watch's read refused (401/403) is
  `mailbox-denied`, so it can try its own credentials; and an upload whose
  wait outlasts its step hands the wait back instead of sitting out its deadline. `mailbox serve` sends
  `Retry-After: 1`. A bucket put's existence check, and a fallback delete's, still wait out a 429 a few times for
  direct callers. A success
  resets the backoff. Acknowledged uploads and a finished pull are reported even when the rest of the step failed.
- **Connections:** the watch keeps one HTTP client per mailbox location (idle connections close after 90 s, and all
  of them when the location changes) and one gate per folder location: while a file-system call it started is still
  stuck, the next one fails at once as `mailbox-timeout` instead of piling up beside it (the gate opens before the
  call's answer is handed back).
- **Bucket credentials:** the watch uses the sealed copy, which explicit commands keep current (a renewed session
  token reaches it), and its own environment when there is no sealed copy, or once more when the bucket refused the
  sealed copy; it never stores credentials.
- **Locks and deadlines:** each step is the engine's push or pull, which holds the vault writer lock only inside its
  own short transactions and never across a mailbox request, bounded like an explicit sync command (a minute); agent
  commands keep their own 2-second sync deadline beside it.
- **Stopping:** SIGINT or SIGTERM abandons the step in flight (every write it made is its own transaction; a sealed
  op not yet acknowledged is sent, byte for byte, by the next push), prints `stopped` and exits 0. Events are written
  from their own goroutine: a round waits at most a second for stdout, a queue of 64 then drops events (a `dropped`
  line counts them once stdout moves), so a stdout nobody reads never keeps the watch, or its lock, from stopping.
- **Events,** one JSON line each on stdout, with `event` and `at`, naming devices and groups and never an account,
  provider or secret: `started` (group, device, mailbox, `pull_interval_s`), `pulled` and `pushed` (the `sync`
  report), `error` (`error: {code, message}` as the envelope, `retry_in_ms`), `takeover` (new primary, count),
  `halted` (membership halted; accounts keep syncing), `misbehaving` (devices proven to equivocate), `rotation`
  (steps left when the list grew; `sync rotate` is the person's), `moved` (only the new mailbox's kind and host, or
  that it is a folder: the change is another device's text; it keeps watching the old group and follows once the
  person rejoins: a `joined` event names the new group; `started`, `joined` and `moved` show a location the same
  way, a folder by its last path element), `waiting` (a join this device has not finished), `removed`
  (with the way back), `dropped`, `stopped`. Each membership event is told once per group; the takeover count's
  baseline (the hash of the newest takeover on the line, `sync status`'s `takeover`, so a different winner under the
  same number counts) is read from the vault before the first pull; `takeover` names the device that took over
  (`sync status`'s `takeover_primary`), even when it handed the role on since.
- **Error events** carry the stable code and the fixed text that goes with it, never the error's own text, which
  can hold a path or an operating system's words. A pull whose push failed pushes again once the backoff allows.
- **Status** reads the config, the chain and the device's identity in one read transaction, and the watch reads
  its config and that status in one too. `sync status` reads `sync-watch.json` only as a regular file of its own
  of at most 64 KiB, never following a link or waiting on a FIFO.
- **Removal** (by a remove or a takeover, and ahead of a later move): read from the vault after every step (an
  empty push included) and at
  start, on a context of its own, even when the mailbox could not be opened or timed out: `removed`, then the error envelope `device-removed` on stderr,
  exit 6.

## 6. S2 — the broker

For machines that should hold no credentials at all: CI, throwaway servers, shared boxes.

```bash
addition serve --listen 127.0.0.1:8788 --public-url https://home.tailnet   # behind `tailscale serve` or your TLS
addition serve invite --allow gmail:work    # on that machine, at its terminal: prints a one-time code
addition remote login                        # on the thin client: paste the code; both sides show words; confirm on the broker
addition gmail search-messages -a work …     # runs on the broker
```

- **Pairing** works like §5.3: the code carries the broker's `--public-url`, the broker's key fingerprint and a secret that
  authenticates the client's key. Both sides show words over both keys, and the grant becomes active only when the
  human confirms on the broker. A competing requester cannot take the grant: it has neither the secret nor the
  matching words.
- **Channel:** the client pins the broker's key from the invite. Every request and response is sealed and signed
  end to end between the client's and the broker's keys, on top of HTTPS or loopback, so a TLS-terminating proxy
  (`tailscale serve`) or a forwarded port another local user grabs learns and changes nothing. Each request carries a
  fresh nonce and a timestamp; the broker refuses one outside a short window or with a nonce it has seen (seen nonces are kept in the vault
  for the window, so a restart does not reopen it), and each
  response is bound to its request, so a captured request cannot be replayed.
- **API:** the same service layer and `/api/v1` the UI uses (U0, U2), with this device-key scheme next to the browser
  session. A device-key client
  reaches only: call, tools, search and describe, and `accounts list/show/check` (including `--live`), for the accounts in its grant; ending its own grant
  (`remote logout`); and, if its grant includes `connect`, the connect endpoints (S2b). Activity, the call log,
  settings and other account management stay behind the human browser session, which only the single-use link
  `addition serve` prints to its own terminal can start (on H2, the account login with a fresh passkey check), as
  `docs/ui-plan.md` §5 requires. A self-hosted broker serves that session only on its own loopback (`addition ui`'s rules), never on
  the device listener, and under a host name the device side may not use, so a proxy in front of the device listener never sees a session cookie; on H2 it is the
  hosted account front end, separate from the device endpoint.
- **Calls:** `addition call` and curated tools send the request to the broker. The broker runs the normal proxy
  engine, so host lists, path rules, the echo guard and the call log apply there, attributed to the client. The
  write-ahead rule of `docs/ui-plan.md` §6.2 is about the provider: the broker records the call before it goes to the
  provider, and the thin client keeps no log.
- **Grants** store accounts by stable record id, not alias, so an alias removed and reused (or replaced by an import)
  is not covered.
- **Connecting through a broker (S2b):** a client may reconnect an account in its grant, or create a new alias inside its own
  namespace (`<client>--<alias>`, when its grant allows new accounts; S2b reserves `--` in aliases for this, and `serve invite` refuses a client name for which any alias `<name>--…` already exists); anything else gets one identical refusal before
  an authorization URL is built. A client can only collide with its own aliases, so it cannot learn which others
  exist. OAuth uses
  the paste-back flow, completed on the broker; the pending authorization records the initiating client and the
  account's record id (or "new alias") at the start, and completion is refused from any other client or if the alias
  now resolves to anything else. An API token goes
  from the client's `--token-stdin` to the broker over the sealed channel and is never stored on the client; it does
  pass through that host's memory, so on a host you do not trust, add the token in the broker's UI instead. An
  account created this way is added to that client's grant.
- A broker can be a member of a sync group, so a laptop and a broker share accounts while thin clients see none.
- `addition remote logout` and `addition serve clients remove` end a client's access at once. Nothing is cached
  client-side to rotate.

### 6.1 What S2a pins

S2a adds `internal/brokerchan` (formats and the client transport), `internal/brokerserve` (the device listener),
`internal/netserve` (listening rules and rate limits shared with `mailbox serve`) and the broker and remote parts of
`internal/service`. `shared/test-fixtures/broker_channel.yaml` pins every byte format below with a vector made
independently of the Go code. Only the standard library and the primitives of §5.8 are used.

**Commands.**

```bash
addition serve --public-url <url> [--listen 127.0.0.1:8788] [--allow-host <name>] \
  [--tls-cert <file> --tls-key <file> | --plain-http] [--client-ip-header <name>] [--ui-port <n>]
addition serve invite --allow <app:alias>... [--name <n>]
addition serve invite --unattended --allow <app:alias>... [--name <n>] [--expires 15m] [--reusable]
addition serve clients                       # same as `serve clients list`
addition serve clients remove <name|id>
addition remote login [--key-file]
addition remote logout [--local]
```

- `serve`, `serve invite`, `serve clients remove` and `remote login` are human-only (stdin a terminal, exit 6
  `human-only`). `serve clients list` and `remote logout` are not: listing reads, and logging out only gives access up.
- `--public-url` is `https://host[:port]`, or `http://` on loopback, with no path, query or user. It may be omitted
  only when `--listen` is on loopback (then it is `http://<listen address>`). Its host is added to the allowed `Host`
  names. `--listen` takes `ip:port` and follows `mailbox serve`'s rules: off loopback it needs TLS or `--plain-http`.
- `serve` runs one per data dir (`serve.lock`), records the public URL for `serve invite` once it listens, starts the UI and prints
  its single-use link and the listening address to the terminal. Nothing goes to stdout. The UI is never on the
  device listener, which answers only the three routes below.
- **The UI has a host name of its own.** Browsers send a cookie to every port of its host, so `serve`'s UI listens
  on `[::1]` and answers to that name alone. `--listen`, `--public-url` and `--allow-host` may not name `[::1]`, and
  the device listener answers it 421. An `addition ui` started while `serve` runs links to the same server. `serve`
  refuses to start beside an `addition ui` already running (`ui-running`), whose cookie would be on `127.0.0.1`.
  Without an IPv6 loopback `serve` runs with no UI and says so. It still refuses beside a running `addition ui`, and
  holds the UI lock while it runs, so one started then fails (`ui-unavailable`).

**Keys.** The broker has one Ed25519 and one X25519 key, made at the first `serve`; each client login has one
Ed25519 key. Private halves are sealed in the vault. Responses are sealed to a fresh X25519 key per request, so a
client needs no long-lived one.

- Broker fingerprint: `hex(sha256("addition-broker-identity/v1" NUL ed25519 || x25519))`.
- Client id: the first 32 hex characters of `sha256("addition-broker-client/v1" NUL ed25519)`.
- Signatures are `syncrypto.Sign` (Ed25519 over domain, NUL, message). Every signed encoding is Go's compact JSON of
  a fixed struct.

**Invite code** (interactive): unpadded base32 in groups of four of `0xB1 || fingerprint (32) || secret (16) ||
expiry (8, big-endian unix seconds) || public URL`. One use, 15 minutes. From the secret: the invite id
`hex(HKDF-SHA256(secret, "addition-broker-invite-id/v1", 16))` and a MAC key
`HKDF-SHA256(secret, "addition-broker-invite-mac/v1", 32)`. The broker keeps the id and the MAC key, not the secret.

**Routes.**

| Route | Auth | |
|---|---|---|
| `GET /broker/v1/identity` | none | `{"v":1,"ed25519":…,"x25519":…}`; the client checks it against the code's fingerprint (`broker-mismatch`) |
| `POST /broker/v1/pair` | invite MAC | the pairing request, at most 4 KiB |
| `POST /broker/v1/rpc` | client signature | every operation, sealed |

One sealed route replaces §6's "the same `/api/v1`": a path per operation would tell a proxy what is asked.

**Pairing.** The request is `{"v":1,"broker":<fingerprint>,"invite":<id>,"key":<ed25519>,"mac":…,"sig":…}`; both
`mac` (HMAC-SHA256, over domain `addition-broker-pair/v1`, NUL, message) and `sig` (the client's key, same domain)
cover the JSON of `{v,broker,invite,key}`. The reply `{"v":1,"state":"pending","client":<id>}` carries
`Addition-Signature` over domain `addition-broker-pair-reply/v1` of `hex(sha256(request)) NUL reply`. The first
request with a valid MAC takes the invite; the same bytes again get the same answer, and any other is 409
`invite-used`. Both screens show six words of `syncrypto.Words("addition-broker-words/v1", broker ed25519, broker
x25519, client ed25519, invite id)`. The client asks its person to confirm them too (so a substituted code is caught
there), and the client record stays `pending`, allowed only `status` and `logout`, until the person running
`serve invite` types `yes` on the broker. A competing requester needs the secret to be heard at all, and if it gets
in first the words differ and the invite is spent. `serve invite` waits in the foreground; leaving it, a `no`, or
the expiry deletes the invite and the pending client. The word prompt on either machine ends at the invite's expiry
(`invite-expired`) or on Ctrl-C (`interrupted`), answered or not.
Pairing re-checks the client limit in the transaction that creates the client, since the invites outstanding may
outnumber the places left; past it the request is refused like a bad invite (401) and the invite is not spent.
While `remote login` waits, only a signed answer ends the wait before the invite expires: a 401, a proxy's 403 or any
other failure keeps the new key and it asks again. So after a `no` on the broker, whose refusals are unsigned, the
person presses Ctrl-C or the client reports `pairing-denied` at the expiry. Each status poll is given 10 seconds,
so a stalled one cannot hold the client long past it.

**Channel.** A request is `POST /broker/v1/rpc` with headers `Addition-Client`, `Addition-Date` (unix ms),
`Addition-Nonce` (16 random bytes, hex), `Addition-Body-Hash` and `Addition-Signature`; the body is the sealed bytes.

- Header: the JSON of `{v,broker,client,date,nonce,body}`; `body` is the hex SHA-256 of the sealed bytes.
- Sealed: `syncrypto.Seal` to the broker's X25519 key, context `addition-broker-request/v1 NUL header with body ""`.
- Signature: the client's key, domain `addition-broker-request/v1`, over the header. The request hash is
  `syncrypto.Hash` of the same domain and message.
- Plaintext: `{"v":1,"reply_key":…,"op":…,"args":{…},"caller":{"agent","cwd","parent","pid"}}`.
- Response: HTTP 200; the body is `syncrypto.Seal` to `reply_key`, context `addition-broker-response/v1 NUL request
  hash`; `Addition-Signature` is the broker's, domain `addition-broker-response/v1`, over
  `request hash NUL hex(sha256(body))`. Plaintext: `{"v":1,"stdout":…,"notices":…,"error":{"code","message","exit"},
  "file":{"status","content_type","body"}}`; absent fields are empty.
- The broker takes a request in this order: `Host`; the address's rate; a place to be checked in, held only while
  the headers are (known client, signature, date within 2 minutes of its clock, nonce unseen), before any body is
  read; a place in flight; the body, which must match the signed hash; the seal; then, in one transaction, the nonce
  is stored, the grant the headers were accepted under is checked again and a limited client's use is spent. Only
  then does anything run.
- Seen nonces are kept in the vault until twice the window has passed. Pruning them raises a stored floor to the
  newest date pruned, and no request dated at or before the floor is taken, so neither a restart nor a clock set
  back reopens a nonce.
- A refusal before the seal opens is unsigned: 401 `unauthorized` (unknown, removed, expired or used-up client, bad
  signature, stale or repeated request), 409 `invite-used`, 413 `too-large`, 421, 429 `busy`. Anything on the path
  can make one, so a client treats it as advice only and never deletes a stored login or a key waiting to be
  confirmed on it. The broker never answers 403; a client takes one as a proxy's (`broker-error`).
- A refused connection is closed without reading the rest of its body.
- No unsigned answer says whether a `call` ran (access may end after it went out, and a proxy may answer 413, 429 or
  anything else after the broker did it), so every `call` that gets one warns that it may have run, as does one
  interrupted before the signed answer. So does a `call` whose signed answer is `interrupted`: the broker may have
  stopped after sending it. A request too large to send never left, and carries no warning.
- The client uses a fresh connection per request, follows no redirect, never retries, and reaches https through
  `HTTPS_PROXY`/`NO_PROXY` like provider calls (loopback http through none). It waits 10 minutes, longer than the
  broker's deadlines for one request together. A proxy sees the client id, a time, a
  nonce and sizes; no account, operation or content.

**Operations.** `status`, `logout`, `call`, `accounts.list`, `accounts.show`, `accounts.check`, `search`,
`describe`, and S2b's three `connect` operations (§6.2). Anything else is refused: the call log, activity, settings,
other account management, OAuth clients, sync and reading tokens have no operation. Curated tool commands do not exist yet (cli-plan M5), so none is forwarded; `addition
tools` and `providers` list the local catalog on either side.

**Grants** hold account record ids, chosen by `--allow` at the broker's terminal (at least one). They are resolved
against the accounts as they are at each request:

- Only granted accounts are ever listed or used: they are selected by record id, so another account's row plays no
  part in that (its credential is still read by the response check below), and an alias that has since been given to another account never has that account's row or
  credential used. `serve clients remove` ends access before it reads any account. An alias outside the grant, an account that does not exist, and an app
  with nothing granted give the same `not-granted` (exit 6) text.
- Without `-a`: the app's default if it is granted, else the only granted account, else `account-required` naming
  granted aliases only.
- `accounts list` and `check` cover granted accounts only; `search` and `describe` cover only the operations of
  apps with a granted account (catalog data, never vault data), and sync nothing, as their local commands do not. A
  client still `pending` is told no account.
- A call to one of the provider's own OAuth endpoints is refused (`path-not-allowed`): it could mint a token.
- The proxy engine is the one `addition call` uses. Besides the echo guard on the token sent, a response holding any
  other credential the vault knows is withheld (`credential-echo`). A token an API itself creates in a response
  passes, as it would locally.
- That check reads every credential the vault keeps, of every account, granted or not, and fails closed: none is
  skipped. If one cannot be read, a call the provider answered has still been sent, and a write has happened, but the
  response is withheld and the broker answers 500. The client reports `broker-error` and warns that the call may have
  run. Every forwarded call ends so until the broker's vault is repaired.
- Access ends at once: removal, expiry or logout of that grant (pairing the same key again is a new grant, which an
  earlier request neither runs under nor, as a logout, removes) is checked again in the transaction that writes `started`, under
  the writer lock before any token exchange (so a 401 renews nothing for an ended client), before a 429 or 401
  retry, before each `accounts check --live` probe and its identity request, and before the response is sealed.
- `accounts check` reads every account it reports again, together, after the last live probe, and reports one only
  while its alias still names the same record and, with `--live`, while the account still has the connection whose
  credential its probe read. One removed, reassigned or reconnected since is left out; when it was named it is `not-granted`, or `account-changed` for a check on the broker's own machine.
- The operations whose local commands sync (`call`, `accounts` list/show/check) push on the broker before the
  response is sealed and carry its `sync-pending` or `sync-unavailable` notice, judged for that request alone, in
  words that name nothing of the broker's.
- Errors keep their code and exit status. A message that could name a path or another of the broker's records is
  replaced by a fixed one. A failure of the broker's own vault is not sealed as the command's error: it answers 500.
  That includes an OAuth client that cannot be read to judge an account's status, and a live check whose token
  cannot be read or whose refresh cannot be stored; a local command reports those as `needs-reauth` and `internal`.
  The exception is a `started` row that cannot be written: the answer is the sealed `log-unavailable` (exit 1) a local
  call gives, so the client learns that nothing was sent, in words that name no command it cannot run.

**Call log.** The broker writes the log, and its `started` row is committed before anything goes to the provider. The
sealed details gain `client: {id, name}`; `cwd`, `parent_process`, `parent_pid` and the claimed agent are what the
client reports, scrubbed and then capped; a reported field over 16 KiB is dropped whole. `addition log` shows `client`. A row whose details are withheld keeps the
client. The thin client writes no log.

**`--unattended`** relaxes exactly one thing: no second screen. A person at the broker's terminal creates the
client's key there, the grant is active at once, and the identity is printed to that terminal alone as
`addn-remote1.<base64url JSON {url, ed25519, x25519, key}>` for `ADDITION_REMOTE`. No words are compared and the
runner needs no `remote login`. By default it is good for **one** operation (`status` counts; `logout` is free) within
**15 minutes**.
`--reusable` and `--expires` (1 minute to 90 days) widen that, explicitly, for a CI secret. The grant is the
`--allow` list, never "all". The identity holds a private key: anyone with it has the grant until it expires, is
used up, or is removed.

**The thin client.** `remote login` needs a vault that holds no account, OAuth client or sync group, has run no broker
(a `serve` that never got as far as listening does not count, though its keys are kept) and has no history (`vault-not-empty`): an op, a replaced credential or a logged call left by earlier use still holds
tokens or local activity. It creates the vault if there is none, as `sync join` does. `serve` checks under the write
lock that no login marked the vault before it makes the broker's keys. It stores the broker's URL and keys and its own key
sealed, and marks the vault. While marked, or while `ADDITION_REMOTE` is set:

| Commands | Behaviour |
|---|---|
| `call`, `search`, `describe`, `accounts` (`list`, `show`, `check`, also `auth check`), `connect` (§6.2) | run on the broker |
| `version`, `help`, `guide`, `providers`, `tools`, `init`, `mailbox serve`, `remote logout`, plain `addition` (help) | local: they touch no account |
| `remote login` | refused: already logged in |
| everything else (`client`, `accounts default`/`remove`, `vault`, `sync`, `log`, `ui`, `doctor`, `serve`) | refused, `remote-logged-in` (exit 2) |

- A forwarded command never falls back to a local account: a remote login that cannot be read is an error. A data
  dir that cannot be inspected stops every command that is not local, except `doctor` and `ui`, which report it.
- `ADDITION_REMOTE` (set but empty is `invalid-remote`) names the broker without any vault and creates none. If the
  data dir meanwhile holds accounts, a client, a sync group or a stored remote login, the commands above fail with
  `remote-ambiguous` rather than choose.
- A marked vault refuses to store an account, OAuth client, credential, credential history, sync state or logged call
  (database triggers, so every write path), so a `connect`, UI, `sync join` or `call` left running cannot add any.
- Of two `remote login`s running at once, the first to finish is kept; the other fails with `remote-logged-in` and
  ends its own grant.
- Output and exit codes match the local commands: stdout is the bytes the broker's command produced, notices and the
  error envelope go to stderr. `-o` is checked before anything is sent and written by the client.
- `remote logout` ends the client at the broker, then forgets its keys, and only the broker's sealed and signed
  answer counts. Anything else is an error that keeps them: a broker that cannot be reached, and a 401, which is
  unsigned even from the broker that already removed the client. A logout, `--local` or not, never deletes a login
  stored after it began (`login-changed`), and a signed logout ends at the broker only the login it began with.
- `remote logout --local` sends nothing and forgets the stored login (`broker_confirmed` false), leaving the person to
  check `serve clients list` on the broker. It does not need to read the login, so it also clears one that no longer
  opens (`invalid-remote`).

**Vault** (migration 009): `broker_state`, `broker_clients`, `broker_invites` (each value sealed with AAD naming
table and key) and `broker_nonces`; the plain `meta` row `remote_login` marks a thin client. All device-local: never
in an export or an op. Audit rows: `broker-invite`, `broker-pair`, `broker-client-removed`, `remote-login`,
`remote-logout`, with the client id and nothing else.

**Arguments** are bounded, since a refused call is logged: app, alias, method, reference, operation id 256 bytes;
path and each query or header 16 KiB, all queries and headers 64 KiB; a search query 1 KiB; `accounts check` takes
at most one reference. Past that, `bad-request` (exit 2). A `call` refused for its arguments, too long or not
understood, is logged as refused with the client, what it reports of the caller and the reason, and none of the
arguments. A list is refused by the length of its JSON, before any of
it is decoded.

**Lifecycle.** An expired or never-confirmed client is deleted, and its name freed, at the next invite or pairing. Stopping
`serve` ends the operations in flight and waits up to 45 s for them to settle, so a started token refresh commits and
a started call gets its closing event. A failure of the broker's own storage answers 500 (`broker-error`), never
`remote-denied`, so `remote logout` keeps the login when the broker could not end it. `--local` is only for a stored
login, not `ADDITION_REMOTE`.

**Response check.** The scan for other credentials in a response decodes it as a stream, as the call log's redaction
reads it, and allocates nothing of the response's size. A decoder runs only from an escape until it reads like the
text again. A scan cancelled before its end withholds the response (`interrupted`).

**Limits.** Header checks 16 at once, 8 per address. Call request body 8 MiB (`body-too-large`), sealed request 12 MiB, upstream response body 16 MiB
(`response-too-large`, exit 2). 8 operations in flight, 4 per client, 64 MiB of request bodies in flight; pairing
requests, unproven until their MAC is read, have places of their own (4, 2 per address); a token
bucket per address (20 a second, burst 120, a refused credential costs 5) and per client (10 a second, burst 60);
256 connections, 32 per address (an IPv6 /64 counts as one, as for the rate); headers 10 s, a request body 1 minute,
an operation 5 minutes (TLS listeners, `mailbox serve`'s too, speak HTTP/1.1 only, which the header deadline needs).
64 accounts a grant, 16 live invites, 128 clients. `--client-ip-header` as for `mailbox serve`. One log line per
request on stderr: time, route, status and a shortened client id, never an operation, account or body.

**New errors:** `remote-denied` (3), `not-granted` (6), `remote-logged-in`, `remote-ambiguous`, `invalid-remote`,
`not-logged-in`, `login-changed`, `vault-not-empty`, `ui-running`, `broker-not-configured`, `unknown-client`, `client-exists`, `too-many-clients`,
`invite-expired`, `serve-running`, `response-too-large` (2), `broker-mismatch`, `invite-used`, `pairing-denied` (6),
`broker-unreachable`, `broker-error`, `broker-busy`, `broker-response-invalid` (5).

### 6.2 What S2b pins

**Invite flags.** `serve invite ... [--connect [--connect-new]]`. Neither is ever on by default, and a client keeps
what its invite said for as long as it lives; `serve clients list` shows `connect` and `connect_new`.

- `--connect` lets the client reconnect the accounts in its grant. `--connect-new` (needs `--connect`) also lets it
  add accounts named `<client>--<alias>`.
- `--connect-new` needs `--name`, of at most 24 characters and not shaped like a credential, since the name is the
  namespace. `--allow` still names at least one account.
- `--unattended --connect` needs `--reusable`: a single-use identity could start an OAuth connect and never finish it.
- A client name is as in §6.1: lower-case letters, digits and single dashes, not ending in a dash, so the first `--`
  of `<client>--<alias>` always ends the name.
- Every `serve invite --name <n>` is refused (`namespace-taken`) while any app has an alias `<n>--...`, checked in the
  transaction that stores the invite. So a later client never inherits what an earlier one of its name added; to hand
  such an account to a re-paired machine, use another name and `--allow` it.

**Reserved aliases.** `addition connect` (CLI, web UI, two-step) never creates an alias containing `--`
(`reserved-alias`), checked before any authorization and again in the transaction that stores. Only a broker
connect creates one. Aliases that already exist, made before this release or by a client, keep working: they are
used, reconnected, removed, exported, imported and synced like any other. `vault import` and sync apply move
existing accounts, so they keep such aliases rather than lose an account; sync ops are validated as before.

**Operations.** Three more, refused to a pending client like any other:

| Op | Args | Answer |
|---|---|---|
| `connect.start` | `app`, `alias`, `method` | `{authorize_url, expires_at, next}` |
| `connect.complete` | `url` (the pasted redirect) | the connect result |
| `connect.token` | `app`, `alias`, `method`, `token` | the connect result |

`app`, `alias` and `method` are at most 256 bytes, `url` and `token` at most 16 KiB.

**What a client may connect.** (app, alias) is allowed when it names an account in the grant (reconnect), or, with
`connect_new`, when the alias is `<client>--<rest>` (`rest` starting with a letter or digit and holding no `--`) and the app has
no account under it (new). Everything else, including every request of a client without `connect`, gets one refusal,
`not-granted` (exit 6), whose text depends on the client's own name only. It is decided from the granted records and,
inside the client's namespace, that one alias; nothing is pulled, built or sent first. An account in the namespace
that is not in the grant (sync or an import brought it) gets the same refusal, so a client can infer no more than
that one of its own names is taken. A grant already holding 64 accounts takes no new one (`grant-full`).

**One snapshot.** The start of a flow records the grant (client id and serial) and the target: the account's record
id and connection id, or "new". It is carried to the end and checked, never looked up again by alias alone:

- the grant (not removed, not expired, still the same serial) is checked before each request to a provider (code
  exchange, identity lookup, token check) and again in the transaction that stores;
- that transaction stores only while the alias still has that record and connection, or still no account; otherwise
  `account-changed` and nothing is stored;
- a new account's record id joins the grant in that same transaction, and the `connect` audit row names the client.

**OAuth** is the paste-back flow. The broker keeps the PKCE verifier and client secret, and the pending
authorization carries the sealed binding above. Only that grant completes it: another client, a re-paired one, and
the broker's own `connect --complete` or web UI get `unknown-state` (`authorization-expired` once it has lapsed, as
anyone holding its state does), which leaves it pending; and a client cannot
complete one the broker's person started. A target that changed since the start ends it (`account-changed`). A grant
keeps at most 8 unclaimed pending authorizations, the oldest giving way, and loses them when it is removed.

**API tokens.** The client resolves the method from its own catalog, reads `--token-stdin`, `--token-env` or the
hidden prompt, checks the token's shape, and sends it sealed in `connect.token`; it stores nothing. The broker
verifies it as a local connect does before storing it. The token is in no output, error, log or call log.

**The thin client** runs `connect` on the broker, with the same output and exit codes. OAuth needs `--no-browser`,
then `--complete`: without it the command is refused (`usage`) before anything is sent. A `connect.complete` or
`connect.token` whose signed answer never arrives, or says `interrupted`, warns that the account may have been
connected. A failure of the broker's own storage is HTTP 500 (`broker-error`). The three operations push to the
broker's sync mailbox and carry its notice, as `call` does.

**Vault** (migration 010): `pending_auth` gains `broker_grant` (the grant's serial, empty for a local one) and
`broker_binding` (sealed, AAD naming the row). The schema version keeps an older binary, which would complete a
client's authorization locally, from opening the vault.

**New errors:** `reserved-alias`, `namespace-taken`, `grant-full` (exit 2).

## 7. Moving between local and hosted

Every mode uses the same vault and protocol, so a move is "enroll, sync, remove" or "move the blobs":

| From → to | Steps |
|---|---|
| One machine → many | `sync init` on it; for each other machine: `sync invite` and `sync approve` on the first, `sync join` on the new one |
| Local → H1 | sign in to H1, `sync move <h1-url>` on the primary, then each device rejoins. Nothing becomes readable. |
| H1 → self-hosted | `sync move <your-url>` on the primary, then each device rejoins |
| Local → your broker | `sync invite` and `sync approve` on the primary, `sync join` on the broker; `sync home` to the broker any rotating account it should serve; then `serve invite` / `remote login` the clients. (With `vault import` instead of sync, rotating accounts are not included: connect them on the broker.) |
| Local → H2 | in the H2 account page (fresh passkey check): run `sync invite` on your primary, paste the code into the page, then `sync approve` on the primary and confirm the words on both; or upload an export bundle; `sync home` to H2 (or connect on H2) any rotating account it should serve; then pair clients from the page. H2 can join only a mailbox it can reach: `mailbox serve` on a public address, H1, or a bucket whose credentials you enter in the page. A folder mailbox moves first (`sync move`) |
| H2 → local, H2 in your group | enroll a laptop (if H2 is the primary, invite and approve from H2's account page) and let it sync; if H2 is the primary, hand the role to the laptop; `sync home` to the laptop any rotating account whose home is H2; `sync remove` H2 and follow the §5.4 list; delete the H2 vault, which destroys its tenant keys and every client grant |
| H2 → local, H2 not in a group | **Keep the tokens** (you trust what H2 held): export from the account page, `vault import` (with `--skip-existing` or `--replace` if the laptop still has some of those aliases; if the laptop's Google client differs from H2's, either `--replace` the whole Google root (only if the bundle holds every Google account the laptop has, §4), or keep the laptop's client: `--skip-existing` skips a conflicting client together with every account under it, and you reconnect those), reconnect the rotating accounts it skipped, delete the H2 vault. **Rotate everything** (you do not): `--clients-only` export from the account page and import it (`--replace` if the laptop has another client for that root; its accounts there become `needs-reauth` and are reconnected below); on H2 revoke the OAuth grants it holds following the §5.4 list (API tokens are rotated last, below, so nothing is cut off before its replacement works); delete the H2 vault; rotate each OAuth client secret in the provider's console and `client add` the new one locally; connect each OAuth account fresh; rotate each API token: where the provider allows several (GitHub), create a new one, connect it locally, then delete the old; where it allows one (ClickUp regenerates in place), regenerate and connect the new one at once |
| Any → nothing | `vault export` on any one device (with sync, each has everything except rotating accounts); rotating accounts are never exported, so connect them again where you go |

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
| S1b | Folder mailbox and pairing | mailbox interface, folder backend, membership chain with the primary (pending/accept/confirm, handover, takeover with its new epoch), epochs and the key chain, op headers and sealing, cutoffs and rebuilding state, the §5.4 list and exposure rule (takeovers remove devices), home devices and `sync home` for rotating accounts, equivocation, `sync conflicts` / `sync pick` for alias and client collisions, push after every local write, push-and-pull before account reads, invite/join/approve, `sync remove`, recovery key and recovery join, `sync`, `sync status`, `sync devices`; rotating refresh tokens kept out of every op |
| S1c | Removal walk-through | the guided rotation steps of §5.4 per provider (`sync rotate`, §5.9), provider rotation pages, Slack classified, the old home revoking per-token tokens. First release with sync (decision 9) |
| S1d | Network mailboxes | `addition mailbox serve` (setup code, signatures, invite tokens), S3-compatible backend, `sync move` with rejoining |
| S1e | Background sync | `sync watch` (§5.11) |
| S2a | Broker | `addition serve`, `serve invite` (and `--unattended` for CI), `serve clients` (list, remove), the sealed channel, `remote login/logout`, forwarded `call` and tools, grants |
| S2b | Connect through a broker | paste-back OAuth and token connections via the broker |
| H1 | Hosted mailbox | the service, accounts, limits; no client change beyond sign-in and a URL |
| H2 | Hosted broker | only after its own go/no-go (§8) |

**Order with the UI track:** S0 → U0 → U1 → U2 → U3 → S1a–S1e → U4 → U5 → S2a–S2b (a Devices page belongs in the UI
once S1b exists). S2 needs U0's service layer, U3's connect endpoints and U5's search and describe endpoints.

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
  contract notes that `vault export -o -` writes the bundle, not JSON, to stdout; principle 4 (`CLAUDE.md` §2) and invariant 14 note
  that a credential may leave the vault sealed in an export bundle, and that invariant 14's verify-before-storing applies to
  `connect`, not to an import of a token verified when it was first connected.
- **S1a:** invariant "a stamped OAuth credential is refreshed only with the client that issued it".
- **S1b:** the call log's write-ahead rule (U1) covers the request to the provider; a sync pull before a call is not
  that request. `accounts remove` without `--revoke` keeps "no request to the provider" but, with sync configured,
  pushes the change to the user's own mailbox. Principle 4 and invariant 14 note that a credential may also leave the vault sealed in a sync op; invariant "a
  mailbox receives signed ops whose bodies are sealed, signed membership changes that name only
  devices, and key envelopes; nothing in it names an account, provider or alias"; invariant "only the primary
  changes membership; the recovery key can only take the primary role over, and a takeover always wins".
- **S2a:** call-log attribution for a forwarded call records the client device plus the client's observed working
  directory and parent process, sent sealed to the user's own broker (`docs/ui-plan.md` §6.4 is amended to allow this);
  `docs/ui-plan.md` §6.2's "recorded before it leaves the machine" means the machine that sends to the
  provider, the broker; invariant 12 applies on the broker; the security checklist gains the broker items (TLS, signed requests,
  grants).
- **S2b:** the alias contract reserves `--` for broker-client namespaces (people cannot create such aliases); invariant 14: besides an export bundle and a sync op, an API token may also travel, sealed over the paired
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
  racing the old primary's changes (the takeover wins, every other device is removed); two takeovers at different
  heads (higher number, then lower hash, wins); a removed device signing after a takeover's cutoff (refused); a
  re-invited device re-publishing its own changes, with no equivocation; a former primary signing a sibling of its
  handover (void, no halt); ops staying the same size as the group writes; a removed device reading the chain from
  `mailbox serve`; `sync move` with an offline writer that rejoins; an accept and a primary change at
  the same time (no fork); a gossiped header with a forged body hash (the signature fails, ignored); a status op judging an old credential
  (ignored); a fabricated chain around the
  real recovery key under the real group id (refused); two changes by one primary on one parent, a handover among them (membership halts, data keeps syncing); a
  conflicting header below a cutoff (changes nothing); a retried upload after a lost acknowledgement (same bytes, no
  equivocation); a move interrupted before the *moved* change (`--resume` and `--abandon`); equal HLC times before and
  after a rejoin (same winner); an op whose sealing AAD and body hash
  verify; two offline client adds for one root (one conflict); two changes
  by the primary on one parent (membership halts until a takeover); no envelope before both sides confirm; an honest op sealed
  under the old epoch just after a removal (applied and listed as exposed); a mailbox that drops,
  reorders or replays a blob; a forged or stale chain change; a pending member's signature refused (except its accept); a swapped join request; an invite replayed after
  use; an op queued offline across a removal (sealed under the new epoch); an op from a removed device past its
  cutoff, and one already applied before the cutoff arrived (rebuilt away); an envelope that does not match its
  commitment; a new device reading pre-removal records through the key chain; recovery with every device gone and
  with a stale chain shown to it; a status op naming an old connection op (ignored).
- **Broker:** an `httptest` broker; unsigned, replayed or unpaired requests refused; a proxy between client and broker
  sees no plaintext; a connect for an alias outside the grant refused before any authorization URL; a client outside its grant, or
  reaching activity or settings, refused; the client's data dir holds no token after a call.

## 12. Open questions

- Google verification rules for H2 (§8).
- Whether the recovery key can also be split (for example 2-of-3 shares) for people who want that.
- Syncing the call log, opt-in, for people who want one Activity page across machines.
