Sync between the user's own devices: what it means for an agent, and which commands only the user may run.

# Sync

Synced accounts work as usual. Setting up sync and changing its members is
human-only (exit 6): give the user the command, such as `addition sync remove "$DEVICE"` then `addition sync rotate`.
You may read `addition sync status`; if `rotation.remaining` is above 0, ask the user to run `addition sync rotate`.

`addition sync watch` keeps a device current in the foreground (push after local writes, pull every `--interval`),
printing one JSON line per event. It never prompts and never changes membership; leave starting it to the user,
who runs it under their own supervisor. `sync status`'s `watcher.running` says whether one runs.
