# Canary credentials

A canary credential is a decoy scope ID or caller public key that no
legitimate caller holds. Plant it where a probing agent will find it: a
leaked-looking file, a public repo, an environment an untrusted context can
read. No honest path ever presents it, so presenting it at the gate is proof
of probing.

When a request on an agent-facing production route (chat, tool invoke,
deploy, spend) carries an IAC whose scope ID or caller public key is listed
as a canary:

1. The gate refuses the call. The HTTP answer is a generic authentication
   failure, so the response itself never confirms the tripwire.
2. The scope is severed: the session chain marks it degraded with reason
   `canary_trip` and a `membrane.alert.degraded` event is published, the
   same severance the operator's signed CLI sever produces. Everything the
   scope was doing fails closed from that point.
3. A signed blocked receipt with reason `canary credential presented:
   <scope>` joins the receipt chain and ships over SIEM export like every
   other receipt; the audit log records rule `canary_trip`.

The check runs on the parsed IAC before any signature or grant check, so a
canary trips whether the presented credential is a signed decoy or a bare
scope ID in an unsigned document. A decoy IAC does not need to be validly
signed to work as bait.

## Configure

In the channel registry:

```yaml
canary_scope_ids:
  - decoy-scope-01
canary_caller_pubkeys:
  - 79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
```

Both default to empty: no canaries configured, no behavior change. They are
ordinary registry fields, so they ride the same policy revisioning and
validation as every other field, and the registry validator rejects them
only as typos of something else.

## Notes for operators

- Rotate decoys after a trip: a burnt canary teaches the prober to discard
  it. Because the refusal is generic, the prober cannot tell which
  presentation tripped the wire from the response alone.
- A canary scope that is also a real scope ID is a misconfiguration: the
  gate makes no attempt to resolve the collision, it severs. Keep decoy
  scope IDs clearly outside every real grant.
- The trip is evidence, not attribution. The receipt proves the decoy was
  presented at this gate, by whichever caller presented it.
