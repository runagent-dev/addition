Move every connection to another machine, or back it up, with a passphrase-sealed bundle; human-only.

# Moving the vault

`vault export` and `vault import` need a person at a terminal (else exit 6, `human-only`). If the user wants to move or back up their accounts, give them these to run:

```bash
addition vault export -o vault.addb            # shows a generated passphrase once; --passphrase to type a random one
addition vault export -o - | ssh box 'umask 077; cat > vault.addb'
addition vault import vault.addb --key-file    # on the other machine; --key-file as for `init`
```

`--only app:alias,…` or `--clients-only` narrow an export. Accounts whose refresh token rotates are skipped (`skipped` names the `connect` to run). On a clash nothing is imported (`import-conflict`): `--skip-existing` keeps what is there, `--replace` takes the bundle's.
