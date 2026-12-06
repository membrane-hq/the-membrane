# Cryptographic inventory

Every algorithm the Membrane uses, its quantum status and its CNSA 2.0
migration target. Written in response to the NSA advisory "Immediate Actions
to Push Toward Post-Quantum" (December 2, 2026), whose step 1 is an
inventory of cryptographic dependencies. Update this page when any
dependency, feature flag or migration step changes.

## Summary

| Surface | Algorithm today | Quantum status | Migration target | Below the P-384 floor |
|---|---|---|---|---|
| Receipt spine, journal, digests | SHA-256 (`sha2`) | Weakened at most 2x by Grover; sound for integrity | SHA-384 if strict CNSA 2.0 hashing is required | n/a (hash) |
| Receipts, bus events, STHs | BIP-340 schnorr over secp256k1 (`nostr`) | Forgeable by a CRQC (Shor) | Hybrid schnorr + ML-DSA-65 (FIPS 204); see below | Yes; highest priority, hybrid plan below |
| Archive anchors | (same as receipts until anchors ship) | Forgeable by a CRQC | SLH-DSA (FIPS 205), hash-based, per the spec | Yes (inherits the receipt curve until anchors ship) |
| IACs (hour-scale TTL) | BIP-340 schnorr | Short-lived; re-issue covers migration | PQC key registration + re-issue, per the spec | Yes; short TTL lowers urgency |
| Caller proofs (60-second window) | BIP-340 schnorr | Short-lived proof of possession; no archive value | Revisit only if proofs gain long-lived semantics | Yes; 60-second window lowers urgency |
| TLS transport | rustls 0.23 (aws-lc-rs): X25519MLKEM768 hybrid key exchange offered first, X25519 / P-256 / P-384 fallback; classical CA certificate signatures | Key exchange already hybrid PQC; certificate signatures classical | PQC-capable CAs as the ecosystem ships them | X25519 and P-256 are, but the hybrid key exchange already mitigates; P-384 meets the floor |
| Operator OIDC and edge assertions | RS256, ES256, ES384, EdDSA JWTs (`jsonwebtoken`), session-scoped; ES384 accepted since #152 | Classical; harvest-now-decrypt-later does not apply to short-lived bearer tokens | JOSE PQC algorithms when standardized; IdP-driven | ES256 and Ed25519 are; ES384 meets the floor; RS256 is RSA. Session-scoped, so low urgency |
| Attestation bus transport | WebSocket; TLS terminated at the operator's tunnel | Same posture as TLS above | Same as TLS above | Same as TLS above |
| CI and pilot evidence bundles | RSA-4096 via `gpg --encrypt` (`.github/workflows/cold-install.yml`, `.github/workflows/integration.yml`); public key at `deploy/pilot/bundle-encryption-public.asc`, decryption key never touches CI | Classical; the encrypted bundles are long-lived ciphertext at rest, so harvest-now-decrypt-later applies | Hybrid or PQC KEM (ML-KEM) tooling as gpg and the ecosystem standardize it | n/a (RSA + session cipher) |
| Edge reference test fixture | RSA-2048 (`deploy/edge/test-keys/`); the private key is committed deliberately | Classical and disposable; test-only, signs nothing of value, must never be trusted by a real deployment (see `deploy/edge/test-keys/README.md`) | None; a production edge uses the operator's own edge identity issuer and keys | n/a (test-only fixture) |
| Rollup anchoring (cargo feature `ots`) | SHA-256 digest of the signed rollup submitted to OpenTimestamps calendars; the final proof rides the Bitcoin chain (ECDSA over secp256k1) | The digest hashing is sound; the chain's signature layer is forgeable by a CRQC, but anchoring is additive to the receipt spine, not a load-bearing signature of ours | Revisit as Bitcoin's own PQC path or alternative anchor commitments mature | Yes (secp256k1, on the anchor chain's side) |

The "Below the P-384 floor" column flags rows whose public-key primitive is
a curve at or below 256 bits, under the CNSA 2.0 minimum of P-384; those
rows are the migration priorities.

No symmetric encryption, key derivation or password hashing is used anywhere
in the workspace; there is nothing to inventory in those classes. Signing-key
storage and handling rules live in [signing-key.md](signing-key.md); the
operator identity rotation record lives in
[operator-identity-rotation.md](operator-identity-rotation.md).

## The one real gap and its plan

The signature spine is elliptic-curve. The fix is specified in
[receipt-pqc-hardening.md](receipt-pqc-hardening.md) (merged as #132):

1. Hybrid signatures on new receipts: the existing BIP-340 schnorr plus an
   ML-DSA-65 (FIPS 204) signature over the same canonical digest; both must
   verify, so forgery requires breaking both schemes.
2. ERS-style scheduled re-anchoring of the evidence log, so a 2035 verifier
   can prove a 2026 receipt chain without trusting any one algorithm.
3. SLH-DSA (FIPS 205, hash-based) for the archive anchors, so the lattice
   family and the hash family fail only together.

ML-DSA-65 and SLH-DSA are the CNSA 2.0 signature suites; the two-family
split is deliberate and predates the NSA advisory's warning that recently
disclosed research affects some current cryptographic systems.

## Review cadence

Revisit this inventory on every release tag, on any change to `rustls`,
`nostr`, `jsonwebtoken` or `sha2` versions, and on each step of the PQC
rollout landing.
