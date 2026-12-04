# PQC anchor runbook

Operational runbook for the SLH-DSA anchor chain over the ordered receipt
log. Implements rollout steps 2 and 4 of `receipt-pqc-hardening.md`.

The anchor chain is the archive's last line of defense: receipts keep
their classical (or hybrid) signatures, and a scheduled re-anchor job
pins the whole log under one hash-based signature that no lattice news
can touch. An outsider with nothing but the chain file can verify every
anchor offline.

## One-time setup: operator anchor key

```sh
membrane keygen pqc --scheme slh-dsa-shake-128s --out anchor-operator.key
```

- The secret key lands in `anchor-operator.key`, hex, mode 0600. Store it
  in the operator vault alongside the signing nsec; treat loss as a key
  rotation event.
- The public key prints to stdout and to `anchor-operator.key.pub`
  (64 hex chars). Publish it anywhere verifiers might pin against:
  release notes, this repo, the operator's Nostr profile. A pinned pubkey
  turns "some valid chain" into "the operator's chain".

Receipt signing keys (ML-DSA-65) generate the same way:

```sh
membrane keygen pqc --scheme ml-dsa-65 --out receipt-signing.key
```

## Anchoring (operator, scheduled or per release)

Over the receipt archive (one canonical receipt JSON per line):

```sh
membrane log anchor \
  --input receipts.jsonl \
  --key-file anchor-operator.key \
  --chain anchor-chain.jsonl
```

Each run appends one anchor: the current ordered-log root and tree size,
a timestamp, the hash of the previous anchor, and the SLH-DSA-SHAKE-128s
signature. The first anchor in a chain links from `GENESIS_PREV`
(64 zero hex chars). Anchoring is cheap relative to the archive: run it
daily, per battery run for demos, and on every release tag.

The chain file is an append-only JSONL log, oldest first. Ship it with
any evidence export; it is self-contained evidence.

## Verification (outsider, offline)

Needs nothing but the chain file:

```sh
membrane log anchor-verify --chain anchor-chain.jsonl
```

Checks, in order, for every anchor:

1. the SLH-DSA signature over the anchor's signable view
   (`membrane-anchor/v1` preimage),
2. the hash link to the previous anchor (or `GENESIS_PREV` for #1),
3. monotone tree sizes (the log only grows),
4. a single operator key across the whole chain.

Pin the operator pubkey when you have it out of band:

```sh
membrane log anchor-verify --chain anchor-chain.jsonl --pubkey <64 hex>
```

A chain signed by any other key fails.

To verify one historical receipt end to end: check its classical (or
hybrid) inclusion proof up to the root of the anchor whose tree size
covers it (`membrane log verify --proof ... --root ...`), then walk the
anchor chain forward to the latest anchor as above. The receipt is good
for as long as the newest anchor verifies.

## Tamper behavior (what failure looks like)

- Editing any anchor field breaks its signature.
- Re-signing a tampered anchor with a different key breaks the key-pin
  and single-key checks.
- Deleting or reordering anchors breaks the hash links.
- Shrinking the tree size breaks monotonicity.

`anchor-verify` exits non-zero with `anchor chain verification failed`
and the reason in every case.

## Rotation

Rotate the anchor key by starting a new chain file under the new key and
publishing the new pubkey. Old chains remain verifiable under the old
pubkey forever; SLH-DSA verification of history never depends on the
current key.
