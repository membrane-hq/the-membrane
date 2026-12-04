# Operator identity rotation (2026-12-03)

The gate's Nostr operator identity was rotated on 2026-12-03. This page is the
deliberate record: the receipt chain reads as an intentional rotation, not a
key compromise or an unexplained change of signer.

## Keys

| | Pubkey (hex) | npub |
|---|---|---|
| Retired (from gate use) | `b3d8544ddd5896f75ef66c210f5c0d6ded9f7925163ebcbc89e678bdc1e48c6a` | `npub1k0v9gnwatzt0whhkdsss7hqddhke77f9zclte0yfueutms0y334qg380wg` |
| Current | `7defb48e559fd58d94647e1b71d81909a0c4e163240e607e556729ce71ff8df8` | `npub10hhmfrj4nl2cm9ry0cdhrkqepxsvfctrys8xqlj4vu5uuu0l3huqasgl5d` |

## Why

The original key is also the DojoPop project's identity. One identity across
two projects couples their trust and operational blast radius, so the Membrane
gate moved to its own key. No compromise is known or suspected; the retired
key stays valid for DojoPop.

## What carries the new key

- Gate receipt and alert signing (attestation bus kinds 31990 / 31991)
- Relay writer whitelist (`deploy/relay/config.toml`, `pubkey_whitelist`)
- Registry identity grants for the operator
- Rollup signer

## Verification across the rotation

Receipts and alerts published before 2026-12-03 verify under the retired
pubkey; everything from 2026-12-03 forward verifies under the current pubkey.
History is not re-signed. A verifier walking a chain that spans the rotation
must accept both keys at their respective positions: retired up to the
rotation date, current after it. The anchor/receipt chain itself is
hash-linked and unaffected.

## Secret storage

The current secret lives in the Doppler project `the-membrane` and is handed
to the gate as a mounted, chmod-600 file (`NOSTR_NSEC_FILE`), never as an
environment variable, per [signing-key handling](signing-key.md). The retired
secret remains in its original store for DojoPop use only.
