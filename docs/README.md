# Documentation catalog

Every document in this directory, grouped by kind. Status labels tell you
what you are holding: **shipped** describes behavior on `main` today,
**design direction** is not built, **record** is a point-in-time artifact,
**superseded** has been replaced by a newer document.

## Start here (shipped)

| File | Description |
|------|-------------|
| [product.md](product.md) | Product overview and deployment |
| [quickstart.md](quickstart.md) | From clone to a refused call in about five minutes |
| [operator-walkthrough.md](operator-walkthrough.md) | Full operator path: keys, grants, relay, receipts and evidence export |
| [agent-evaluation.md](agent-evaluation.md) | Evaluate caller authentication locally before integrating |
| [pilot.md](pilot.md) | Self-hosted pilots: scope, prerequisites, evaluation |
| [demo.md](demo.md) | Local product dashboard, one-command demo |
| [reference-stack.md](reference-stack.md) | Self-hosted deployment with local models, including air-gapped operation |

## Operate the gate (shipped)

| File | Description |
|------|-------------|
| [caller-identity.md](caller-identity.md) | Caller-bound signed IACs and identity grants |
| [sub-delegation.md](sub-delegation.md) | Narrow-only sub-delegation and cascading revoke |
| [canary-credentials.md](canary-credentials.md) | Canary credentials tripwire for probing agents |
| [signing-key.md](signing-key.md) | Signing-key handling |
| [operator-oidc.md](operator-oidc.md) | Operator identity through an IdP (Okta, Entra ID) |
| [approval-gates.md](approval-gates.md) | Holding out-of-scope tool calls for operator approval |
| [policy-as-code.md](policy-as-code.md) | Channel registry as code: validate, diff, apply |
| [github-connector.md](github-connector.md) | GitHub connector configuration |
| [operator-dashboard.md](operator-dashboard.md) | Local operator audit dashboard and held-call decisions |
| [advisor.md](advisor.md) | Recommendation advisor: turns denials into a reviewable policy patch |
| [edge-deployment.md](edge-deployment.md) | Edge assertions and the required-path deployment |
| [mcp-chatgpt.md](mcp-chatgpt.md) | Connect a Membrane gate to ChatGPT through the OAuth MCP adapter |
| [deploy-boundary-e2e.md](deploy-boundary-e2e.md) | Deploy-boundary end-to-end proof: approval, pre-dispatch recheck and executor |
| [durable-journal.md](durable-journal.md) | Durable intent journal and upstream reconciliation |
| [siem-export.md](siem-export.md) | Vendor-neutral SIEM/SOC export (JSON Lines and OCSF-inspired JSON) |
| [siem-export-hardened.md](siem-export-hardened.md) | Hardened SIEM export with hash-chained spool and fail-closed mode |
| [pqc-anchor-runbook.md](pqc-anchor-runbook.md) | PQC anchor runbook: keygen, anchor and anchor-verify operations |

## Reference (shipped)

| File | Description |
|------|-------------|
| [merkle-trees.md](merkle-trees.md) | Merkle constructions: set commitments and the ordered receipt log tree |
| [cryptography.md](cryptography.md) | Cryptographic inventory: algorithms in use, quantum status, CNSA 2.0 targets |
| [threat-model-gate.md](threat-model-gate.md) | Gate threat model: what the gate protects and its limits |
| [eu-ai-act-mapping.md](eu-ai-act-mapping.md) | How shipped features map to EU AI Act articles 12, 14 and 15 |
| [conformance/](conformance/) | Claim register and Proof-of-Control position statement |

## Design direction (not built)

| File | Description |
|------|-------------|
| [settlement-adapters.md](settlement-adapters.md) | Spend as policy (Routstr, Crossmint) |
| [evm-enforcement.md](evm-enforcement.md) | EVM smart accounts as an authorization destination |
| [memory-as-policy.md](memory-as-policy.md) | Memory operations behind the same boundary |
| [receipt-pqc-hardening.md](receipt-pqc-hardening.md) | Draft spec for receipt PQC hardening |

## Records

| File | Description | Status |
|------|-------------|--------|
| [operator-identity-rotation.md](operator-identity-rotation.md) | Operator identity rotation (2026-12-03) | record |
| [hybrid-signature-audit.md](hybrid-signature-audit.md) | Read-only audit of every sign/verify site, written at main 3a255f6 | record |
| [audit-fixes.md](audit-fixes.md) | October enforcement fixes and remaining limits | record; storage/recovery limits superseded by [durable-journal.md](durable-journal.md) |

Research papers live in [../research/](../research/) and are not operator
documentation.
