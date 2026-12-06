# EU AI Act mapping

How Membrane features on `main` today map to the EU AI Act articles they
support evidence for. This follows the same wording discipline as the
[Proof-of-Control position statement](conformance/proof-of-control-position.md):
"supports evidence for", never "makes compliant".

## Scope and limits

The AI Act regulates providers and deployers of high-risk AI systems. The
Membrane is a self-hosted authorization and evidence component; it is not
itself a high-risk system, and deploying it does not make any system
compliant. Every obligation below stays with the provider or deployer of
the high-risk system. What the Membrane supplies is evidence and enforcement
at the point an agent acts, which a regulated deployer can use to meet those
obligations for the agent traffic they route through the gate.

The high-risk obligations in Chapter III, Sections 1 to 3 apply from
2 December 2027 for systems classified high-risk under Article 6(2) and
Annex III, and from 2 August 2028 for systems under Article 6(1) and
Annex I (Article 113(c), as amended by Regulation (EU) 2026/1744, in force
27 July 2026).

## Mapping

| AI Act article | What it requires | Membrane feature (main today) | How it supports evidence |
|---|---|---|---|
| Art. 12(1) record-keeping | High-risk systems "shall technically allow for the automatic recording of events (logs) over the lifetime of the system" | Tamper-evident receipt chain: every model and tool call through the gate writes a signed, hash-linked receipt; the durable journal (`journal.jsonl`) stores checksummed, sequence-numbered, hash-linked frames flushed on every append | Automatic, per-action event records exist by construction for the traffic the gate covers, in a tamper-evident form |
| Art. 12(2) traceability | Logging enabling traceability of the system's functioning appropriate to its intended purpose | Receipts bind each action to the caller, the signed scope (IAC), the model and tools used, and the authorizing principal; [caller-identity.md](caller-identity.md) makes an IAC non-bearer by binding a caller key | A reviewer can reconstruct which model, which context, which policy and which person or parent agent authorized a given action |
| Art. 12 (log access and retention workflows) | Logs must feed the provider's and deployer's record-keeping processes | SIEM/SOC export: vendor-neutral JSON Lines or OCSF-inspired JSON of `membrane.action_receipt` records; see [siem-export.md](siem-export.md) and [siem-export-hardened.md](siem-export-hardened.md) | Receipts reach the deployer's existing retention and monitoring stack without a new vendor dependency |
| Art. 14(1), 14(4) human oversight | Systems must allow effective oversight by natural persons, including the ability to intervene | Approval gates hold a tool call outside the caller's grant until a human operator approves or rejects it; the approval is a one-shot grant bound to that exact call, and the hold, decision and execution are each receipted; see [approval-gates.md](approval-gates.md) | Human-in-the-loop intervention is an enforced, recorded control rather than a procedure |
| Art. 14(4)(e) interruption | Oversight includes the ability to interrupt or stop the system | Fail-closed denial: a missing, expired or out-of-scope authorization blocks the action, and broken continuity can sever the agent instantly; the local operator dashboard ([operator-dashboard.md](operator-dashboard.md)) has exactly one operation: deciding held approval calls | A deployer can halt an agent's write path at the gate, and the stop is itself receipted |
| Art. 15(1), 15(4) robustness | Systems must perform consistently and be resilient to errors, faults and inconsistencies | Fail-closed behaviour: any break in authorization continuity denies by default; the durable journal never retries an unresolved write and reconciles upstream state explicitly; see [durable-journal.md](durable-journal.md) | Failure modes produce a deny and a receipt, not a silent pass |
| Art. 15(5) cybersecurity | Resilience against unauthorized third parties altering use, outputs or performance | BIP-340 schnorr signatures over the canonical receipt view and the hash-linked chain make log alteration detectable; caller-bound IACs make copied credentials insufficient to act; policy changes ship through the repo's CI (fmt, clippy, tests, secret-scan) | Tampering with the evidence trail or with caller identity is detectable; see [cryptography.md](cryptography.md) for the full algorithm inventory |

## What this mapping is not

- Not a conformance claim, certification or legal advice. The Act's duties
  on risk management (Art. 9), data governance (Art. 10), technical
  documentation (Art. 11), accuracy declarations (Art. 15(3)) and
  instructions for use remain with the provider and deployer.
- The fit depends on the customer's use case: the high-risk obligations bite
  only for systems in scope of Article 6 and the Annexes, and only for the
  agent traffic actually routed through the gate.

## Sources

- Regulation (EU) 2024/1689 (AI Act), Articles 6, 12, 14, 15, 113:
  https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng
- Regulation (EU) 2026/1744 (Digital Omnibus on AI), amending Article 113:
  https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng

Review this page when a mapped feature changes, when the Commission issues
guidance on Chapter III, and on each release tag.
