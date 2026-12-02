Every call is recorded in full for the user, never with a token; only a person at a terminal can read the record.

# The call log

`addition call` records each call (the request as you sent it, and the response) before sending it; if it cannot, nothing is sent (`log-unavailable`, exit 1: retry). A call ends `finished` when a response arrived, with a `reason` if it could not be delivered (`credential-echo`, `binary-response`, a closed stdout: `output`), `failed` with no usable response, `refused` if never sent, or `incomplete` if the process was killed. A renewed 401 or a retried 429 stays one call; its closing event lists every attempt's status (`attempts`). A 401 whose token could not be renewed is `finished` with status 401 and the renewal's error as `reason`, without its body. Set `ADDITION_AGENT` to your name: the log shows it as claimed, beside the working directory and parent process.

`addition log` lists calls newest first (`--app --account --status --agent --since --until --limit`, or `--follow`). It and its subcommands need a person at a terminal (else exit 6, `human-only`); give the user these:

```bash
addition log show "$CALL_ID"              # one call in full
addition log verify                       # is the hash chain intact? (not a restore of an older copy)
addition log retention set 30             # default 90 days
addition log purge --before 2026-01-01
addition log export -o calls.jsonl        # plaintext, mode 0600
```
