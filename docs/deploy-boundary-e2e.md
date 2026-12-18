# Deploy-boundary end-to-end proof

The deploy boundary is the path a `deploy.apply` / `deploy.remove` call takes from the gate to a production target. This page describes the boundary and the end-to-end checks against a loopback proof-target fixture (`membrane-proof-target`).

## The boundary, step by step

1. **Authorization.** `/v1/deploy/invoke` authenticates the caller (IAC plus caller proof, edge assertion where configured) and authorizes every target against the registry and the identity grant's deploy-target allowlists.
2. **Hold for approval.** A deploy call outside the caller's tool grant is held when the tool is marked holdable. The approval hash covers every deploy field, the caller, the IAC and the exact policy under which the hold opened, so an approval never widens scope, model, targets or the time window.
3. **Resume.** After the operator approves, the caller retries the identical request. The store resolves the approval, the gate rechecks everything except the tool grant, and the approval covers exactly one call.
4. **Pre-dispatch recheck.** After the intent receipt is published and before any write, the gate revalidates the IAC, session liveness and the policy snapshot, refuses dispatch if the installed policy changed since the intent was published, and re-hashes the staged artifact bytes (`DeployConnector::reverify`).
5. **Executor.** Only then does the connector run: it reads the byte-verified artifact and the `HttpPolicyExecutor` installs it over the target's fixed protocol (state read, prior-state comparison, `PUT /policy`, readback and digest recomputation). The executor holds no signing material and takes no caller-supplied commands, paths or addresses.
6. **Receipt and reservation.** The response binds the observed post-write state digest and the policy snapshot to the receipt. The durable operation reservation closes as finished, refused or failed; an uncertain outcome stays reserved for read-only reconciliation.

## Dispatch invariant

For the approval-gated `deploy.apply` path, the executor may send a write only
for the authenticated caller and exact typed request authorized by a live grant
at the final pre-dispatch check. The target must match the gate and caller
allowlists. The approval binds the exact request, including artifact digest and
target, to that caller, credential and policy snapshot. The staged bytes must
still match the digest. Approval can substitute for the tool grant on that one
request; it cannot revive an expired or revoked grant or expand the target list.

The same operation ID for the same caller can dispatch at most once through the
same durable journal, including after recovery. An unclear result stays reserved
for operator review. A fresh caller proof or even a fresh approval does not
permit a second dispatch of that ID.

This is evidence for the tested path, not a formal proof or an exactly-once
promise. The deployment must make the gate-backed executor the only path to the
protected write and keep alternate write credentials away from callers. The
checks do not cover a lost or rolled-back journal, multiple independent
journals, or entries mutated outside the gate.

## What CI checks

```
cargo test --locked -p membrane-gate deploy_boundary
```

- `held_deploy_passes_recheck_and_executor_after_approval`: a `deploy.apply` call from a caller with no tool grant is held (202, nothing written), runs once after approval, installs the exact staged bytes on the live fixture (which then enforces them on `POST /evaluate`), binds the observed state digest to the receipt, closes the reservation, and holds the next identical call again.
- `bytes_swapped_after_approval_are_refused_at_predispatch_recheck`: if staged bytes change after the hold opens, the call is refused (403). The test verifies the blocked event's envelope and inner signature against the fixture gate key, checks the scope and credential hash, and independently confirms zero target writes and unchanged state. The reservation closes as refused, never uncertain. The blocked receipt records the refusal; the target observation is separate evidence of no effect.
- `approved_operation_is_not_redispatched_after_journal_recovery`: in one run the target write succeeds normally; in the other it installs the policy but returns an error, so the gate reports uncertainty. The test reopens the on-disk journal and recovers the session in both runs. Reconciliation marks the uncertain operation for review without writing. Even a freshly signed and freshly approved retry of the same operation ID is refused by the reservation. A target-side write counter and readback show there was exactly one write in each run.

The existing `rust` CI job runs these tests as part of `cargo test --workspace --locked`. The same job covers request binding (`caller_proof_binds_the_typed_request`), both target allowlists (`target_must_be_in_registry_and_grant_lists`), and expiry (`expired_grant_window_denies`).

Unit coverage of the connector itself (digest swaps, target expansion, approval-hash binding, content-addressed staging) lives in `membrane-gate/src/deploy.rs`.

## Related

- [Edge deployment](edge-deployment.md): the required-path deployment this boundary protects
- [Approval gates](approval-gates.md): hold semantics and operator decisions
- [Signing-key handling](signing-key.md): key rules for the receipts the boundary publishes
- [Threat model](threat-model-gate.md): what the gate does and does not defend
