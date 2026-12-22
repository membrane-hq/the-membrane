# AIVSS v1.0 evidence mapping

AIVSS describes how severe a specific agentic vulnerability path is. The Membrane supplies verifiable evidence of where a configured policy allowed, held or stopped an action on that path. This mapping covers actions routed through a correctly enforced gate. A stopped action does not fix the underlying weakness or establish coverage of other paths.

## Mapping

| AIVSS v1.0 section | How the Membrane supports evidence |
|---|---|
| §9.1 and §9.3: assessed system and evidence references | [Caller-bound credentials and proofs](caller-identity.md) and linked receipts support evidence for the caller, scope, policy, time and decision on a routed action. [SIEM exports](siem-export.md) can index this evidence, but omit signatures and action bodies. Reference the underlying signed artifacts separately. A caller key does not identify the model build, and a policy digest does not describe the deployment. |
| §5.3 and §§6.1–6.5: path properties | Grant checks and routed outcomes support evidence for which binding was constrained and where an action crossed or stopped at a boundary. For extension binding surface (ES), record extension identity, allowed operations, argument limits and credential scope; an allowlist alone is insufficient. A denial does not establish language-mediated control (LC), context persistence (CP) or agentic control propagation (AP). Reward hacking (RH) needs separate model- and harness-specific evidence, including prompt variants and monitor coverage. Use `X` for insufficient metric evidence and report the applicable flags, ranges and reassessment date (§6.9). |
| §7.1: exploitation evidence | Timestamped signed denials, [canary events](canary-credentials.md) and SIEM records support evidence for an observed presentation or attempt at one boundary. A canary trip is not attribution or impact. For an outside-actor observation, tie the dated source, affected version and configuration, and input channel to the same or a path-equivalent mechanism before considering `E:A` under rung 2. A lab run alone does not set `E`; `E:P` requires publicly available proof-of-concept code and the other FIRST conditions. Absence from KEV does not rule out exploitation; EPSS is metadata (§7.2). |
| §9.2: lifecycle decisions | Fail-closed enforcement, revocation, telemetry and [signed one-shot tool holds and decisions](approval-gates.md) support evidence for a deployed mitigation and its operating review. Holds are opt-in and apply to tool calls only, not chat or spend. A runtime hold is not pre-release review or human confirmation of a model-assigned score. A score alone is not a basis for automatic revocation or shutdown. |

These controls also support evidence for the [OWASP Agentic Top 10](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) prevention items ASI02 (1, 2, 4: least privilege, per-action authorization and policy enforcement), ASI03 (1, 4, 5: short task scope, human escalation and signed intent), and ASI01 (2, 4, 5: contain tool effects, block or review and bind intent). An ASI tag classifies a risk; it does not prove coverage.

For each assessment, pin a run manifest linking `finding_id` and `path_id` to receipt IDs. Record agent, model and harness names and versions; gate build; policy revision and digest; runtime, deployment and connector configuration and versions; [required-path coverage and exceptions](edge-deployment.md); assessor; timestamp; and calculator version. Record unavailable values as `unknown`.

## GOAT and limits

The published Membrane GOAT runs are ASI-tagged control-verification fixtures. They use scripted decisions, so they are outside AIVSS scoring as run (§3.4). Report test totals, authorized/held/denied outcomes and verifiable receipt coverage separately. For example, the widened log has 12 records: six authorization responses and six signed-denial objects. That is a record count, not a signature audit or a test total.

The gate does not assign CVSS or AIVSS values, verify outside exploitation or threat intelligence, decide remediation timing or accept risk. It does not prove intent was correct within an allowed scope, rule out goal or memory poisoning or reward hacking, attest supply-chain provenance or extension trust beyond connector checks, cover actions outside its route, or establish complete logs or upstream effects. For a stopped path, record the mitigation outcome; do not subtract points or report a gated zero. Assess any residual vulnerable path separately.

Sources: [AIVSS v1.0 specification](https://aivss.owasp.org/assets/OWASP-AIVSS-v1.0.pdf?v=20261221f) and [OWASP reference calculator](https://aivss.owasp.org/calculator/).
