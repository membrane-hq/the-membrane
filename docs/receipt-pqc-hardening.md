# Receipt PQC hardening (draft spec, queued behind PR #130)

Status: draft for review. No code changes yet. Queued behind the ES256/EdDSA
acceptance PR (#130) merge.

## Why now

Membrane's receipt spine is hash-linked Merkle structure: cp_hash chains,
context Merkle roots, the RFC 6962-style ordered log (`membrane log`). Hash
constructions lose at most half their strength to Grover, so SHA-256 links
stay sound into the CRQC era. The weak points are the signatures: BIP-340
schnorr on every receipt and bus event, and the operator-signed tree heads
(STHs) that anchor the evidence log. Both are elliptic-curve and forgeable
once a cryptographically relevant quantum computer exists.

Two external signals set the clock: IBM's crypto-agility program makes
algorithm-swappability a formal enterprise buying criterion with quantum-
resilient trust by 2028-29, and this week's lattice-analysis news is a
reminder that no single PQC family should carry the design alone.

Goal: a verifier in 2035 can still prove a 2026 receipt chain is unforged,
without trusting any one signature algorithm.

## Design

### 1. Hybrid signatures on new receipts (classical + ML-DSA)

Every new signed artifact (session receipts, denial receipts, STHs) carries
two signatures over the same canonical digest:

- the existing BIP-340 schnorr signature (unchanged), and
- an ML-DSA-65 signature (FIPS 204) from a PQC counterpart key.

Verification requires BOTH to verify. Forgery then requires breaking both
secp256k1 schnorr and ML-DSA; a break in either alone forges nothing.
Classical-only verifiers keep working by checking the classical half
(soft rollout), with policy flagging hybrid-required scopes.

Signature agility: signature fields become versioned enums
(`schnorr_secp256k1` | `ml_dsa_65` | ...), one canonical-JSON digest signed
by each scheme. No bespoke hybrid combiner beyond "both must verify".

Hot path sizing: ML-DSA-65 signatures are ~3.3 KB — acceptable per receipt.
Keys: operator and caller identities gain a PQC keypair; the registry
`identities` map binds each caller pubkey to its ML-DSA public key, and the
policy digest covers the binding (a policy change re-keys the digest as
today).

### 2. ERS-style scheduled re-anchoring of the evidence log

Old receipts are NOT re-signed one by one. On a schedule (and on every
release), a re-anchor job:

1. computes the current ordered-log root over the receipt archive,
2. signs a fresh STH with the PQC anchor key, and
3. appends it to the anchor chain, each anchor covering (root, size,
   previous anchor hash).

This is the ERS (Evidence Record Syntax) pattern applied to the existing
`membrane log sth` machinery: verification of an old receipt checks its
classical inclusion proof up to a historical root, then the anchor chain
forward to a root whose signature is still unbroken. The user's note holds:
archive volume is small, so re-anchoring is cheap and can run eagerly
(daily, or per battery run for demos).

`membrane log` gains: `anchor` (produce a chained, PQC-signed STH) and
`anchor-verify` (walk the anchor chain). Existing `root|prove|verify|sth|
sth-verify` keep their semantics.

### 3. SLH-DSA for the archive anchors

Anchor signatures use SLH-DSA (FIPS 205, hash-based, e.g.
SLH-DSA-SHAKE-128s): no lattice assumptions, so the lattice family news
cannot touch the archive's last line of defense. SLH-DSA is slow and its
signatures are large (~8 KB at 128s), which is why it signs roots on a
schedule, never per-receipt traffic — that is ML-DSA's job. Splitting the
two schemes across two mathematical families is deliberate: the hybrid
receipt and the anchor chain fail only if BOTH families fall.

## What stays classical (and why)

- Caller proofs (X-Membrane-Caller-Proof): session-scoped, 60-second
  timestamp window, proof-of-possession only. Harvest-now-decrypt-later
  does not apply: there is nothing to decrypt, and a forged proof in 2035
  cannot authorize a 2026 call. Revisit if proofs ever gain long-lived
  semantics.
- IAC signatures: short-lived credentials (hour-scale TTL); the operator's
  PQC re-issuance path covers them by re-issue, not archival proof.

## Rollout

1. membrane-core: signature-scheme enum + hybrid verify; registry identity
   PQC bindings (policy digest covers them).
2. membrane-cli: operator PQC keygen + `log anchor|anchor-verify`; vault
   storage for the PQC operator key.
3. Gate: hybrid-sign all new receipts; `--require-hybrid` policy flag.
4. Re-anchor job (cron/manual) + demo runbook: re-anchor the membrane-goat
   battery evidence, verify across the anchor chain.
5. Deprecate classical-only signing for new scopes once hybrids are
   default-on; classical receipts remain verifiable forever through the
   anchor chain.

## Open questions

- Nostr bus event format for hybrid signatures: second `sig`-style tag vs
  new event kind; must stay relay-compatible.
- RustCrypto `ml-dsa` / `slh-dsa` maturity vs wrapping a reference
  implementation; audit status decides.
- PQC key ceremony: how operator PQC keys enter the vault and how callers
  register theirs (same tap-based flow as today's keys).
- Sizing check on the bus: 3.3 KB per receipt signature is fine; confirm
  relay event size limits with margin.

## Hybrid signatures on live receipts (Schnorr + ML-DSA-65)

Operators can now add an ML-DSA-65 signature next to the secp256k1 Schnorr
signature on every receipt object the CLI signs: bus events, IACs, signed tree
heads and rollup bundles. Both signatures cover the same digest (SHA-256 of the
canonical JSON). The second one is carried in a `pqc_signature` field that sits
outside the signable view, so classical verifiers are unaffected.

- Sign: pass `--pqc-key-file` (or `MEMBRANE_PQC_KEY_FILE`). The file is the
  32-byte ML-DSA-65 seed from `membrane keygen pqc --scheme ml-dsa-65`.
- Bind: `membrane keygen operator-bundle --nsec-file F --out bundle.json`
  signs the ML-DSA public key with the operator's Schnorr key
  (`membrane-operator-key-bundle/v1`). `membrane keygen bundle-verify
  --input bundle.json --pubkey <hex>` checks it.
- Verify: `iac verify` and `sth-verify` check the PQC signature when
  `--pqc-pubkey` (or `MEMBRANE_PQC_PUBKEY`) is set, and fail on a classical-only
  object (no silent downgrade). A present signature is always checked
  by the library verifiers.

Gate-side policy (legacy cutoff, required scopes) is a follow-up PR.

### Verifier policy

The gate verifies operator-signed events (journal recovery, bus replay,
operator severs) through `HybridPolicy`. Configure it with:

- `MEMBRANE_OPERATOR_BUNDLE`: path to the operator key bundle JSON. It must be
  signed by the operator's Schnorr key. Without it the gate checks Schnorr only.
- `MEMBRANE_HYBRID_LEGACY_CUTOFF`: unix seconds. Classical-only events stamped
  at or after this fail.
- `MEMBRANE_HYBRID_REQUIRED_SCOPES`: comma separated scopes that never accept a
  classical-only event.

Rules: hybrid events need both signatures to verify; a present ML-DSA signature
is always checked once the bundle is loaded; classical-only events are
`legacy` before the cutoff and rejected after it or in a required scope. A bad
configuration fails closed. The policy is read once per process.
