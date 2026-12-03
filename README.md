# Addition

`addition` is a local-first CLI that gives your coding agents authenticated access
to your accounts — several Gmail inboxes, Drives and calendars, several ClickUp users,
GitHub with a token, and later Slack and Discord — from any harness, on any machine.

**New here? Start with the [quick start](docs/quickstart.md).**

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/runagent-dev/addition/main/install.sh | sh
```

The script never asks questions and never uses `sudo`. It installs one binary to
`~/.local/bin`, prints progress on stderr, and prints one JSON line on stdout:
`{"installed":true,"version":"…","path":"…","on_path":true,"next":"addition init"}`. It does not
edit your shell rc files; when the directory is not on your `PATH` it prints the line to add.

| Variable | Default | Meaning |
|---|---|---|
| `ADDITION_VERSION` | latest release | `v0.1.0` or `0.1.0` pins a release |
| `ADDITION_INSTALL_DIR` | `$HOME/.local/bin` | where the binary goes; created if missing |
| `ADDITION_BASE_URL` | `https://github.com/runagent-dev/addition/releases` | releases URL, for mirrors and tests |
| `ADDITION_ALLOW_WGET` | unset | `1` lets the installer use wget when curl is missing (less safe, see below) |

Re-running the script upgrades in place. The installer verifies one thing: the sha256 of the
archive against the `checksums.txt` published next to it. Both files come from the same release
origin, so with `ADDITION_BASE_URL` pointing at a mirror, the mirror has to be trusted. It also
refuses an archive whose members are not plain files with exactly one `addition`, and caps the
download at 100 MiB and the binary at 200 MiB. It does not verify provenance. A release has seven uploaded assets (four `tar.gz`, two `zip`
and `checksums.txt`), and each carries a GitHub artifact attestation; the source archives GitHub
adds to every release are not attested. Check an asset separately:

```bash
gh attestation verify addition_linux_amd64.tar.gz \
  --repo runagent-dev/addition \
  --signer-workflow runagent-dev/addition/.github/workflows/release.yml
```

The installer needs curl, tar, gzip, and sha256sum or shasum. Downloads use curl only, which is
held to HTTPS across redirects. Without curl it stops with `no-downloader`; set `ADDITION_ALLOW_WGET=1`
to use wget instead. That is less safe: wget may follow an https to http redirect.

Keep the install directory writable by you alone: the installer checks the destination and then
replaces it, and does not defend against another user changing the directory in between. How releases are cut and verified: [docs/RELEASING.md](docs/RELEASING.md).

Other ways in:

- **Go:** `go install github.com/runagent-dev/addition/cmd/addition@latest`
- **Windows:** download the `.zip` for your CPU from the
  [releases page](https://github.com/runagent-dev/addition/releases) and put `addition.exe` on your `PATH`.

## For agents

Install it (above), then run `addition guide`: the manual for agents is built into the binary,
matches its version and works offline. To find what an app can do, run `addition search <what you want to do>`,
then `addition describe <op>`: both work offline, with no account. [`llms.txt`](llms.txt) indexes the same pages for crawlers.

## Quick start

```bash
addition init                                           # create the vault and its master key
addition doctor                                         # what is wrong, and the one command to run next
addition client add google --file client_secret.json    # your own OAuth client; shared by every Google app
addition connect gmail --as work                        # one connection per app
addition connect google-calendar --as work
addition connect github --as me --token-env GITHUB_TOKEN   # a token you created, no OAuth client needed
addition connect clickup --as work --token-env CLICKUP_TOKEN  # one ClickUp user per alias; start with GET /api/v2/team
addition accounts list
addition accounts check --live                          # does each token still work?
addition doctor --live                                  # also probe each app's API once
addition call google-calendar -a work GET /calendar/v3/calendars/primary/events
addition call gmail -a work GET /gmail/v1/users/me/messages --query q=newer_than:7d
addition providers                                      # apps addition knows
addition tools                                          # curated tools, as JSON
addition version
```

No desktop keyring (a Linux server without a Secret Service)? Plain `addition init` fails with
`keychain-unavailable`. Keep the master key in a file instead, `addition init --key-file` (it goes to
`$ADDITION_HOME/master.key`, mode 0600), or export `ADDITION_MASTER_KEY` (64 hex characters) and run
`addition init` as usual; the variable must then stay set for every later command.

`addition doctor` prints one JSON report: `ok`, a list of `checks` (vault, master key,
OAuth client, each account) and `next`, the single command to run now. It exits 3 when you need to act.
Run it first after installing, and whenever something fails. doctor opens the vault like any other command
(it may apply a pending schema upgrade) and makes no network request unless you pass `--live`.

Apps that take a token (GitHub and ClickUp: a personal token) connect without OAuth: addition reads the token from
`--token-stdin` (one line), from the environment variable named by `--token-env NAME`, or from a prompt that does not echo at
a terminal. It is never a flag value, and it is checked with one request to the app before anything is stored
(`invalid-token`, exit 3, if the app refuses it). `addition providers` lists each app's `auth_methods`.

Headless or over SSH: `addition connect gmail --as work --no-browser`, then finish with
`addition connect --complete '<url the browser landed on>'`. Run `addition <command> --help` for details.

Another machine, or a reinstall: `addition vault export -o vault.addb` seals the OAuth clients, accounts and
tokens (a ClickUp or GitHub token shown only once included) into one file under a passphrase shown once on your
terminal; `addition vault import vault.addb` loads it there. Both need you at a terminal, never an agent.

Several machines of your own: sync keeps one vault on each, end-to-end encrypted, through a mailbox they share: a
folder (Syncthing, Dropbox, iCloud or a shared disk move it), `addition mailbox serve` on one of your machines, or an
S3-compatible bucket (S3, R2, B2, MinIO). The mailbox holds only signed, sealed blobs and never sees a token, account
or provider name; nothing of ours is involved.

```bash
addition sync init --mailbox ~/Sync/addition   # first machine: shows a recovery kit once; keep it offline
addition sync invite                           # on that machine: a one-time code
addition sync join --mailbox ~/Sync/addition   # on the new one: type the code, then compare six words on both
addition sync approve                          # back on the first, once the words match
addition sync status                           # JSON: devices, unpushed changes, warnings, rotation steps left
addition sync remove <device>                  # a lost or retired machine: cuts it off, lists what it could read
addition sync rotate                           # then revokes, rotates and reconnects each of those, step by step
```

A network mailbox instead of a folder:

```bash
addition mailbox serve --dir /srv/addition-mailbox   # on an always-on machine: prints a one-time setup code
addition sync init --mailbox https://box.tailnet.ts.net   # asks for that setup code; https, or http on loopback
addition sync init --mailbox 's3://my-bucket/addition?region=eu-central-1'   # this device's own bucket keys,
                                                     # from AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY or asked for
addition sync join                                   # on a new machine: the invite code carries the address
addition sync move https://box.tailnet.ts.net        # move the group; each other device then rejoins
```

`mailbox serve` listens on loopback; off it, it needs `--allow-host <name>` and TLS (`--tls-cert`/`--tls-key`, or
`--plain-http` behind `tailscale serve`). Only the setup code creates a group there; after that every request is
signed by a device of the group, and a removed device can only read that it was removed. A bucket's credentials stay
sealed in each device's vault and never sync; when `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY` (and
`AWS_SESSION_TOKEN`) are set, they win and replace the sealed copy, so a renewed session token takes over; a
`--s3-credentials <file>` given to a command wins over both for that command. Keep the mailbox off your only machine: after a loss it may be the
last copy.

Commands push and pull on their own; `addition sync` does it now, and `addition sync watch` keeps a machine current
in the foreground (a push a few seconds after any local write, a pull every `--interval`, default 5 minutes, JSON
lines on stdout; one per vault, stopped with Ctrl-C). Run it under your own supervisor if you want it always on, for
example a systemd user unit:

```ini
# ~/.config/systemd/user/addition-sync.service, then: systemctl --user enable --now addition-sync
[Service]
ExecStart=%h/.local/bin/addition sync watch
# The data dir must be the one your shell uses: `addition doctor` prints it as "home". It is ADDITION_HOME
# when set, else $XDG_DATA_HOME/addition (by default ~/.local/share/addition). Name it if yours differs.
Environment=ADDITION_HOME=%h/.local/share/addition
Restart=on-failure
RestartPreventExitStatus=6
[Install]
WantedBy=default.target
```

The unit needs the vault's master key the way you set it up at `addition init`: a key in the OS keychain works only
while your login keyring is unlocked for the user session (a headless server usually has none); `--key-file`'s
`master.key` in the data dir works as is; `ADDITION_MASTER_KEY` belongs in an `EnvironmentFile=` readable only by
you, never inline in the unit, which `systemctl show` prints to anyone.

With a bucket mailbox the watch uses the credentials sealed in the vault. Only commands that open the mailbox
renew that copy, from `AWS_ACCESS_KEY_ID`/`AWS_SECRET_ACCESS_KEY`/`AWS_SESSION_TOKEN` when they are set, or from
`--s3-credentials <file>` where a command takes it (`sync init`, `sync join`, `sync move`): `addition sync` and the
other sync commands that reach the mailbox (`invite`, `approve`, `remove`, `primary`, `devices`, `rotate`), and the
account commands that sync around themselves (`call`, tools, `accounts`, `connect`). `sync status`, `sync conflicts`
and `doctor` read only the vault and renew nothing. The watch reads its own environment only when there is no
sealed copy, or once when the bucket refuses the sealed copy, and never stores what it read there.

It exits 6 (`device-removed`) when the device was removed from its group, which is why the unit does not restart on
6; on macOS a launchd agent running `addition sync watch` works too. Nothing is installed for you.

Removing a device cannot take back what it already read, so `sync rotate` walks you through each credential: it revokes by API where the provider allows (the whole
Google grant, with every app under it), opens the provider's page where only you can act (GitHub's authorized apps,
token pages, OAuth client consoles), and reconnects; run it again to resume. An account whose refresh token rotates
(Slack) refreshes only on one home device, which `addition sync home <app>:<alias>` moves. Like export, setting up
and changing members needs you at a terminal, never an agent.

A machine that should hold no token (CI, a throwaway or shared server): run a broker on an always-on machine of
yours and let that one call through it. The tokens stay on the broker; calls run there, through the same host
allow-lists and call log, over a channel sealed and signed between the two, so a TLS proxy in front reads nothing.

```bash
addition serve --public-url https://home.tailnet.ts.net    # on the broker, behind `tailscale serve --bg 8788`
addition serve invite --allow gmail:work                   # on the broker, at a terminal: a one-time code
addition remote login                                      # on the other machine: paste it, compare six words
addition call gmail -a work GET /gmail/v1/users/me/profile # runs on the broker today
addition remote logout                                     # or on the broker: addition serve clients remove <name>
```

A client connects accounts only if its invite says so: `--connect` lets it reconnect the `--allow` accounts, and
`--connect-new --name ci` also lets it add its own, named `ci--<alias>` (aliases with `--` are reserved for these). It
uses `addition connect ... --no-browser` and `--complete` for OAuth, or `--token-stdin` for a token, which is sent
sealed to the broker and not kept on the client.

`serve` also prints a link to the web UI, which listens on `http://[::1]` only so that no client ever sees its
session; stop a running `addition ui` before starting it.

For CI, `addition serve invite --unattended --allow github:ci` prints a secret to set as `ADDITION_REMOTE`. It is
good for one operation within 15 minutes unless you add `--reusable --expires 720h`.

What did my agents do? Every `addition call` is recorded before it is sent, request and response in full, sealed in
the vault, hash-chained and never with a token; if the record cannot be written, the call is not sent.
`addition log` lists the calls newest first (`--follow` tails them, `log show <id>` prints one in full, `log verify`
checks the chain); it needs you at a terminal, never an agent. Calls are kept 90 days (`addition log retention set <days>`).
An agent can name itself with `ADDITION_AGENT`, which the log shows as claimed.

Rather click than type? `addition ui` (or plain `addition` at a terminal) opens a local web page over the same vault:
the `doctor` report and your accounts, updated live while agents work. Its Accounts page does what the commands above
do: on first run it creates the vault (keychain or key file), then takes your `client_secret.json` upload, connects
apps through Google's consent page (the UI itself receives the loopback redirect; from another device you paste the
address the sign-in tab lands on), stores tokens it has verified, checks, sets defaults and removes accounts, with
revoking asking first when it would reach other Google apps. Its Activity page is the call log: filter by app,
account, outcome, claimed agent or date, watch new calls arrive (live tail), open one call for its full request and
response (bodies shown as text, JSON indented, binary and `-o` bodies as size and sha256), and verify the hash chain.
It listens on 127.0.0.1 only, and the login
link goes to your terminal, works once and expires in 5 minutes; a second `addition ui` gives a new link to the running
one. From a phone or another machine, forward the port over SSH, or put `tailscale serve --bg <port>` in front of
`addition ui --port <port> --allow-host <name> --https-proxy`. Like `addition log`, it needs you at a terminal, never an agent.

### Coming

These friendly commands are planned and do not exist yet; `addition call` reaches the same APIs today.

```bash
addition gmail search-messages -a work --query "has:attachment newer_than:7d"
addition gmail get-attachment  -a work --message <id> --attachment <id> -o ./invoice.pdf
addition drive upload          -a work --file ./invoice.pdf --folder "Taxes/2026"
```

## Why addition

- **Local only.** Credentials live in one encrypted SQLite file on your machine.
  No server, no account, no telemetry.
- **One binary.** Static Go build for Linux, macOS and Windows.
- **One connection per app.** Gmail, Drive, Calendar, Chat and Docs are separate
  connections: each asks only for its own scopes and can be removed alone, and
  its token goes only to its own API hosts and routes. Google revokes a whole
  grant at once, so `addition accounts remove <app>:<alias> --revoke` refuses when
  other apps of the same Google user would stop working, unless you add
  `--and-siblings` (they are then marked `needs-reauth`).
- **Built for agents.** Tool commands print JSON on stdout, errors are
  structured JSON on stderr, exit codes are stable, and files go in and out.

> **Status:** early development. Connecting accounts and `addition call` work today; the
> curated tool commands arrive with `v0.1.0` ("Google for my agents"). See
> [`docs/cli-plan.md`](docs/cli-plan.md) for the plan.

## Development

```bash
go test ./...
go run ./cmd/addition version
```

The earlier TypeScript/Python SDK lives on the `archive/sdk-v0.1` branch.

## License

Apache License 2.0. Copyright 2026 RunAgent Technology Limited. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
