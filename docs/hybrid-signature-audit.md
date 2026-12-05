# Hybrid signature audit (live receipts)

Read-only audit of every place the repo signs or verifies, ahead of wiring the
ML-DSA-65 hybrid from `receipt-pqc-hardening.md` into live artifacts. Covers
all crates, the CLI, docs, dashboard, advisor and proof target. Written at
`main` 3a255f6.

## Summary

Every live signature is BIP-340 Schnorr over secp256k1 (the `nostr` key).
`HybridSignature` (`membrane-core/src/signature.rs`) is only called from its
own tests. The registry carries a caller `ml_dsa_pubkey` field (policy digest
covers it) but nothing reads it for verification. The SLH-DSA anchor chain
(`anchor.rs`) is independent of any elliptic curve.

## Signing sites (all Schnorr secp256k1, SHA-256 of canonical JSON)

| Artifact | Sign | Verify | Hybrid plan |
|---|---|---|---|
| MembraneEvent (receipts, alerts, IAC issue events) | `nostr_bus.rs` `sign_membrane_event` | `verify_membrane_event_signature`; callers: gate `operations.rs` (2), `server.rs`, `demo.rs`, `examples/run-manifest.rs` | Yes: the receipt |
| IAC | `iac.rs` `IntentAuthorizationCredential::sign` | `iac.rs` `verify_signature`; callers: gate `lib.rs`, CLI `main.rs` (2), `chat.rs`, `examples/operator-request.rs` | Yes: operator-issued, hour-scale TTL; hybrid needed for the issue event, optional on the credential |
| Signed tree head | `log_tree.rs` `SignedTreeHead::sign` | `SignedTreeHead::verify`; CLI `sth-verify` | Yes |
| Rollup bundle (+ embedded STH) | `rollup.rs` `SignedRollupBundle::sign` | `SignedRollupBundle::verify` | Yes |
| Caller proof | `caller.rs` `CallerProof::sign` | `CallerProof::verify` | No. 60 s window, proof of possession only, classical by design (spec) |
| Anchor chain | `anchor.rs` SLH-DSA-SHAKE-128s | `anchor::verify_chain` | Already PQC |

## Verification-only classical surface

- Nostr outer envelope: `Event::sign_with_keys` / `event.verify()`. Relay
  protocol, Schnorr only. Cannot be hybridized and is not the evidential
  signature: verifiers check the inner MembraneEvent signature. The hybrid
  second signature therefore goes inside the event content (see Design notes).
- OIDC / JWT (`jwt_verify.rs`, `oidc.rs`, `edge_auth.rs`): allowlist is exactly
  RS256, ES256, EdDSA; a unit test asserts ES384 is rejected. Session-scoped
  operator auth, no archival value. Add ES384 (P-384 keys only); keep key/alg
  confusion checks.
- TLS (`tls.rs`, rustls + aws-lc-rs): already prefers X25519MLKEM768.

## Other crates and docs

- `membrane-dashboard`, `membrane-advisor`: no signing or verification code;
  they publish through the gate and read denial reasons. No change.
- `membrane-proof-target`: SHA-256 only. No change.
- Docs naming Schnorr/secp256k1: `caller-identity.md`, `evm-enforcement.md`
  (BIP-340 vs EVM ECDSA), `operator-oidc.md` (ES256/EdDSA lists),
  `cryptography.md`, `receipt-pqc-hardening.md`, `threat-model-gate.md`. These
  need updating when the hybrid lands.
- Evidence export (`evidence export --signed-events-out`) and the SIEM
  exporters carry the full MembraneEvent JSON, so a second signature inside the
  event travels with them automatically.

## Gaps found

1. No operator ML-DSA key bundle. The registry `ml_dsa_pubkey` binds a
   caller key; receipts are signed by the operator/gate key, which has no PQC
   binding anywhere. A verifier has no way to learn it.
2. `MembraneEvent.signature` is a single hex string; no place for a second
   scheme without a schema extension (`SCHEMA_VERSION` governs).
3. IAC, STH and rollup structs each hold one Schnorr signature string.
4. ES384 is explicitly rejected by test, so the verifier change must flip it.
5. Gate and CLI have no `--require-hybrid` / cutoff policy.

## Design notes for the stack

- Keep the existing `signature` field byte-for-byte (Schnorr hex) so old
  verifiers and old receipts are unaffected. Add an optional PQC component
  alongside it, over the same digest, inside the signed object's JSON (outside
  the signable view, like `signature`).
- Operator key bundle: JSON binding the ML-DSA-65 verifying key to the Schnorr
  pubkey, signed by both keys over a domain-separated digest, so neither key
  alone can rebind. Published as a bus event and served by the gate.
- Verifier policy: hybrid accepted; classical-only accepted as `legacy` before
  a configured cutoff timestamp; at or after the cutoff, or for scopes that
  require hybrid, classical-only is refused. Present PQC components are always
  verified, never skipped (already how `HybridSignature::verify` behaves).
