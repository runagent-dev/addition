# Addition quick start

Five steps, in order. Run `addition doctor` whenever you are unsure what to do next: its `next`
field is the exact command to run.

## 1. Install and set up once

```bash
curl -fsSL https://raw.githubusercontent.com/runagent-dev/addition/main/install.sh | sh
addition init        # creates your local, encrypted vault
addition doctor      # says what is missing and the next command
```

On a server with no OS keychain, use `addition init --key-file` (the master key goes in a 0600 file).

## 2. Connect your accounts

**Google apps** (Gmail, Drive, Calendar, Chat, Docs) need your own OAuth client, once. In Google
Cloud Console, create an OAuth client of type **Desktop app** and download its JSON file.

```bash
addition client add google --file client_secret.json   # once; every Google app shares it
addition connect gmail --as work                        # a browser opens; approve
addition connect google-drive --as work
addition connect google-calendar --as work
```

On a machine with no browser:

```bash
addition connect gmail --as work --no-browser     # prints a link; open it on any device
addition connect --complete '<the URL your browser landed on>'
```

**Token apps** (GitHub, ClickUp) take a token you created. No OAuth client needed.

```bash
addition connect clickup --as main                # asks for the token without echoing it
addition connect github --as me --token-env GITHUB_TOKEN
```

The `--as` name is yours to pick, so `gmail:work` and `gmail:personal` can live side by side.

## 3. Check your accounts

```bash
addition accounts list                   # what is connected
addition accounts check --live           # does each token still work?
addition accounts default gmail:work     # used when a call names no account
addition accounts remove gmail:work      # forget it here (--revoke also cancels it at Google)
```

## 4. Use it

Mostly your agents do this. Tell them: *"use `addition`; run `addition guide` first."*

```bash
addition search "send an email"                  # find the API operation
addition describe gmail.users.messages.send      # shows the exact call to make
addition call gmail -a work GET /gmail/v1/users/me/messages --query q=newer_than:7d
```

## 5. Move to another machine, or back up

Only you, at a terminal, can do this; agents cannot.

```bash
addition vault export -o vault.addb   # shows a passphrase ONCE: write it down
addition vault import vault.addb      # on the other machine; type the passphrase
```

## Every command and option

| Command | Options |
|---|---|
| `init` | `--key-file`: keep the master key in a file instead of the OS keychain |
| `client add google` | `--file`: the downloaded client JSON (required) |
| `connect <app> --as <name>` | `--no-browser`, then `--complete <url>`: log in from a headless machine · `--token-stdin` / `--token-env NAME`: give a token without a prompt · `--method oauth2\|api_key`: pick the login type |
| `accounts list` / `show` / `default` | none |
| `accounts check` | `--live`: actually test each token against the provider |
| `accounts remove` | `--revoke`: also cancel it at the provider · `--and-siblings`: confirm revoking every Google app on that login (Google revokes them together) |
| `call <app> METHOD path` | `-a`: account · `--query k=v` · `--data`: body (JSON, `@file`, or `-` for stdin) · `-H`: header · `-o`: save the response to a file · `--force`: overwrite that file |
| `search [words]` | `--app` · `--effect read\|write\|destructive` · `--limit` |
| `describe <operation>` | none |
| `doctor` | `--live`: also probe each app once |
| `vault export` | `-o`: a file, or `-` for stdout · `--only gmail:work,…`: just these accounts · `--clients-only`: only OAuth clients · `--passphrase`: choose your own instead of a generated one · `--force`: overwrite the file |
| `vault import <file>` | `--skip-existing`: keep what you have · `--replace`: overwrite what you have · `--key-file`: when this creates the vault |
| `guide [topic]` | `--json`: machine-readable; `addition guide` alone lists the topics |
| `providers`, `tools`, `version` | none |

## When something breaks

| You see | Do |
|---|---|
| exit code 3 (`needs-reauth`) | `addition connect <app> --as <name>` again |
| exit code 6 `human-only` | run it yourself in a terminal, not through an agent |
| anything else | `addition doctor` |
