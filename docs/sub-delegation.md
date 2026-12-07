# Sub-delegation and cascading revoke

An operator-issued IAC can delegate: the caller bound to it signs a child
credential that narrows it, embedding the parent. The child can delegate
again, forming a chain whose root is the operator's signature. Revoking the
root caller's identity grant denies every descendant on its next call, and
severing a scope severs every scope delegated from it.

Single-hop, operator-issued credentials keep working unchanged: an IAC with
no `parent` is verified exactly as before.

## Model

`IntentAuthorizationCredential` gains an optional `parent` field holding the
full parent credential. The field is part of the signable view, so the
child's signature binds the exact parent it attenuates. The outer signature
on a delegated credential is made with the PARENT's caller key; the root of
the chain is signed by the operator key as today.

Chains are capped at 8 parent links (`MAX_DELEGATION_DEPTH`). Longer chains
are rejected with `delegation invalid`.

## Attenuation

Every link must narrow its parent, checked by
`IntentAuthorizationCredential::check_attenuation`:

- channels, models and tools must be subsets of the parent's;
- forbidden exports may only grow (the child may forbid more, never fewer);
- `valid_until` never moves later than the parent's;
- the context Merkle bound, decoder version and stimulation policy must be
  identical.

A credential without a caller binding cannot delegate: there is no key a
child's signature could chain to.

## Verification

`Gate::validate_iac` walks the chain. The root verifies against the
configured operator key. Each delegated link verifies against its parent's
caller key, passes the attenuation check, and must not be expired; an
expired link anywhere fails the whole chain. Failures raise
`GateError::Delegation`, recorded in the audit log under rule
`delegation_invalid` and answered with the same 403 family as other
credential failures.

Re-issue stays an operator act: `reissue` verifies the operator signature,
so a caller-signed delegated credential cannot be reissued, and a reissued
credential starts a fresh chain with no parent.

## Grant resolution

A delegated caller needs no registry identity of its own. Authorization
(chat, tool, deploy, spend and approval holds) resolves the grant of the
caller bound at the operator-signed root. The root caller's grant must
carry the child's scope in its `scopes`, or the call is denied like any
out-of-scope call.

Revoking the root caller's grant therefore denies every descendant on its
next call: every link under it resolves to the revoked grant.

## Cascading sever

Scope severance cascades down the delegation tree. The session chain keeps
a lineage map, child scope to parent scope, recorded from the credential
chain presented on each call (first record wins; self-links are ignored).
Liveness checks walk that lineage: a scope is degraded when it or any
ancestor is severed, and the denial reason names the severed ancestor.
There is no reverse cascade: severing a child leaves its ancestors live.
A lineage cycle or an over-long walk reads as degraded, failing closed.

Lineage is runtime state, rebuilt from presented chains; a gate restart
re-records it on each delegated call.

## Issuance

Build the child with `IntentAuthorizationCredential::new_delegated`, which
refuses any widening, then sign it with the parent's caller key:

```rust
let mut child = IntentAuthorizationCredential::new_delegated(
    &parent_iac,
    "child-scope",
    child_caller_pubkey_hex,
    parent_iac.permitted_channels.clone(),
    vec!["sha256:small-model".into()],  // narrower models
    parent_iac.tool_allowlist.clone(),
    parent_iac.forbidden_exports.clone(),
    parent_iac.valid_until - 3600,      // earlier expiry
    parent_cp_hash,
)?;
child.sign(&parent_caller_keys)?;
```

There is no CLI subcommand for delegated issuance yet; issuance is through
the library. Delegated links are classical (Schnorr) only in this change:
the hybrid ML-DSA field is untouched and applies per credential as before.

## Conformance note

This changes the gap recorded as v0.1-C4.2.2 (single-hop only, no cascading
revoke) in `docs/conformance/claim-register.json`. The register is not
updated in this change; re-grading is a follow-up.
