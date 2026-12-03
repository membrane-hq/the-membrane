# Deploy-boundary end-to-end proof

The deploy boundary is the path a `deploy.apply` / `deploy.remove` call takes from the gate to a production target. This page describes the boundary and the end-to-end test that proves it, run against the live proof-target fixture (`membrane-proof-target`).

## The boundary, step by step

1. **Authorization.** `/v1/deploy/invoke` authenticates the caller (IAC plus caller proof, edge assertion where configured) and authorizes every target against the registry and the identity grant's deploy-target allowlists.
2. **Hold for approval.** A deploy call outside the caller's tool grant is held when the tool is marked holdable. The approval hash covers every deploy field, the caller, the IAC and the exact policy under which the hold opened, so an approval never widens scope, model, targets or the time window.
3. **Resume.** After the operator approves, the caller retries the identical request. The store resolves the approval, the gate rechecks everything except the tool grant, and the approval covers exactly one call.
4. **Pre-dispatch recheck.** After the intent receipt is published and before any write, the gate revalidates the IAC, session liveness and the policy snapshot, refuses dispatch if the installed policy changed since the intent was published, and re-hashes the staged artifact bytes (`DeployConnector::reverify`).
5. **Executor.** Only then does the connector run: it reads the byte-verified artifact and the `HttpPolicyExecutor` installs it over the target's fixed protocol (state read, prior-state comparison, `PUT /policy`, readback and digest recomputation). The executor holds no signing material and takes no caller-supplied commands, paths or addresses.
6. **Receipt and reservation.** The response binds the observed post-write state digest and the policy snapshot to the receipt. The durable operation reservation closes as finished, refused or failed; an uncertain outcome stays reserved for read-only reconciliation.

## What the test proves

```
cargo test -p membrane-gate deploy_boundary
```

- `held_deploy_passes_recheck_and_executor_after_approval`: a `deploy.apply` call from a caller with no tool grant is held (202, nothing written), runs once after approval, installs the exact staged bytes on the live fixture (which then enforces them on `POST /evaluate`), binds the observed state digest to the receipt, closes the reservation, and holds the next identical call again.
- `bytes_swapped_after_approval_are_refused_at_predispatch_recheck`: artifact bytes replaced behind the approved digest after the hold opened are caught by the pre-dispatch recheck; the call is refused (403), the target is untouched and the reservation closes as refused, never uncertain.

Unit coverage of the connector itself (digest swaps, target expansion, approval-hash binding, content-addressed staging) lives in `membrane-gate/src/deploy.rs`.

## Related

- [Edge deployment](edge-deployment.md): the required-path deployment this boundary protects
- [Approval gates](approval-gates.md): hold semantics and operator decisions
- [Signing-key handling](signing-key.md): key rules for the receipts the boundary publishes
- [Threat model](threat-model-gate.md): what the gate does and does not defend
