A broker lends accounts to a machine that holds no token: what works there, and what only the user may run.

# Broker

`addition serve` on the user's always-on machine runs calls for thin clients it paired. On a thin client, run
`call`, `search`, `describe` and `accounts list/show/check` as usual: they run on the broker, for the granted
accounts only (`addition accounts list`), and `connect` if the grant has it. Other commands about accounts exit 2,
`remote-logged-in`. A call takes
up to 8 MiB of `--data` and returns up to 16 MiB. There are no curated tool commands yet.

`connect` is as in `addition guide connect`, on the broker: OAuth takes `--no-browser`, then `--complete`; a token
takes `--token-stdin` or `--token-env` and is not kept here. It may reconnect a granted account or, if allowed, add
`<client>--<alias>`; anything else is `not-granted`, whose message gives the client name. If no answer arrives, see
`addition accounts list` before connecting again.

Pairing is human-only. Give the user the commands: on the broker `addition serve --public-url <url>` kept running,
then:

```bash
addition serve invite --allow gmail:work       # on the broker: shows a code and waits
addition serve invite --allow gmail:work --connect --connect-new --name ci   # may also connect
addition remote login                          # on the client: type the code, compare the words
addition serve clients list                    # on the broker
addition serve clients remove "$CLIENT"        # on the broker: ends access at once
```

For CI, which has no terminal, the user runs this on the broker and stores the printed secret as
`ADDITION_REMOTE`; it allows one operation within 15 minutes unless widened:

```bash
addition serve invite --unattended --allow github:ci --reusable --expires 720h
```

You may run `addition remote logout` on a thin client when its work is done. Never print `ADDITION_REMOTE`.
`remote-denied` means the client was removed or expired: ask the user for a new invite. A `call` that gets no signed
answer from the broker (refused, busy, too large for a proxy, unreachable) may still have run, so check before
repeating a write. A logout refused that way keeps the login, since the refusal is
unsigned: the user checks `serve clients list` on the broker, then `addition remote logout --local` forgets it
without contacting the broker. A `sync-pending` or `sync-unavailable` notice on stderr is about the
broker's copy.
