# Signing-key handling

Every signing CLI command accepts `--nsec-file PATH` or `NOSTR_NSEC_FILE`.
Use a private, untracked file containing the Nostr signing key (bech32 nsec or
hex); surrounding whitespace is trimmed. On Unix, group/other permissions
must be unset, for example `chmod 600 /run/secrets/nostr-nsec`.

```bash
export NOSTR_NSEC_FILE=/run/secrets/nostr-nsec
membrane gate start --registry /etc/membrane/registry.yaml --iac /etc/membrane/iac.json
```

Provision the file through the operator's own secret-management process. Do not
paste the key into a shell command, commit it, or give the operator key to an
agent. Caller commands need their own caller key, not the operator issuing key.
The local walkthrough helper generates separate owner-only `operator.nsec` and
`caller.nsec` files and accepts `NOSTR_NSEC_FILE` when signing requests.

## Source

The file is the only source: `--nsec-file`, otherwise `NOSTR_NSEC_FILE`. Raw
`--nsec` values and the `NOSTR_NSEC` environment variable are not accepted
(anything in argv or the environment can leak through process listings, shell
history and `/proc/<pid>/environ`). An unreadable, empty, invalid, or
insecurely permissioned file fails the command. An empty file path is also an
error.

## What this protects

Key text read by the loader is held in the existing redacted, zeroed-on-drop
`Secret` type. CLI help does not read or display the raw environment value.
Invalid-key errors do not echo the input. The loaded key is passed to the Nostr
library for local signing; this is not remote signing or external-vault delivery.

Limits: a file does not protect against an attacker who can read the operator's
files or process memory. Argument parsing and the Nostr library can make their
own copies of the loaded key. Zeroing the loader's text is not a guarantee that
all key material in the process is erased. Unix permission checks do not
validate Windows ACLs, file ownership, symlink targets, or concurrent file
replacement. Deployments that used the removed raw flag or environment source
must switch to a key file; there is no automatic migration.
