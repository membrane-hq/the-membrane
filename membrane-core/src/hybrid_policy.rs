//! Verifier policy for hybrid (Schnorr + ML-DSA-65) receipts.
//!
//! * A hybrid event verifies only if both signatures verify.
//! * Classical-only events are `Legacy`: accepted while the event timestamp is
//!   before `legacy_cutoff`, rejected at or after it.
//! * Classical-only events are rejected outright for any scope listed in
//!   `required_scopes`, whatever the time.
//! * A present PQC signature is always verified when the operator's ML-DSA key
//!   is known, so a bad second signature is never ignored.
//! * With no operator bundle configured the policy is classical, as before.
//!   A policy that has a cutoff or required scopes but no PQC key fails closed
//!   for classical-only events past the cutoff or in a required scope.

use crate::event::MembraneEvent;
use crate::nostr_bus::{verify_membrane_event_pqc, verify_membrane_event_signature};
use crate::signature::OperatorKeyBundle;
use anyhow::{bail, Context, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Assurance {
    /// Both signatures verified.
    Hybrid,
    /// Classical signature only, accepted under the legacy window.
    Legacy,
}

#[derive(Clone, Default)]
pub struct HybridPolicy {
    pqc_key: Option<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>>,
    /// Unix seconds. Classical-only events stamped at or after this fail.
    pub legacy_cutoff: Option<i64>,
    pub required_scopes: Vec<String>,
}

impl HybridPolicy {
    pub fn classical() -> Self {
        Self::default()
    }

    /// Bind the policy to the operator's key bundle, verified against the
    /// operator's Schnorr key.
    pub fn with_bundle(
        mut self,
        bundle: &OperatorKeyBundle,
        operator_pubkey: &str,
    ) -> Result<Self> {
        if bundle.schnorr_pubkey != operator_pubkey {
            bail!("operator key bundle is for a different Schnorr key");
        }
        self.pqc_key = Some(
            bundle
                .verify()
                .map_err(|e| anyhow::anyhow!("operator key bundle invalid: {e}"))?,
        );
        Ok(self)
    }

    pub fn with_cutoff(mut self, cutoff: Option<i64>) -> Self {
        self.legacy_cutoff = cutoff;
        self
    }

    pub fn with_required_scopes(mut self, scopes: Vec<String>) -> Self {
        self.required_scopes = scopes;
        self
    }

    /// Load from `MEMBRANE_OPERATOR_BUNDLE` (path to bundle JSON),
    /// `MEMBRANE_HYBRID_LEGACY_CUTOFF` (unix seconds) and
    /// `MEMBRANE_HYBRID_REQUIRED_SCOPES` (comma separated).
    pub fn from_env(operator_pubkey: &str) -> Result<Self> {
        let mut p = Self::classical();
        if let Ok(path) = std::env::var("MEMBRANE_OPERATOR_BUNDLE") {
            let text = std::fs::read_to_string(&path).context("read operator bundle")?;
            let bundle: OperatorKeyBundle =
                serde_json::from_str(&text).context("parse operator bundle")?;
            p = p.with_bundle(&bundle, operator_pubkey)?;
        }
        if let Ok(v) = std::env::var("MEMBRANE_HYBRID_LEGACY_CUTOFF") {
            p.legacy_cutoff = Some(v.trim().parse().context("MEMBRANE_HYBRID_LEGACY_CUTOFF")?);
        }
        if let Ok(v) = std::env::var("MEMBRANE_HYBRID_REQUIRED_SCOPES") {
            p.required_scopes = v
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
        }
        Ok(p)
    }

    /// Verify an operator-signed event under this policy. `scope` is the scope
    /// the event acts on, when it has one.
    pub fn verify_event(
        &self,
        event: &MembraneEvent,
        operator_pubkey: &str,
        scope: Option<&str>,
    ) -> Result<Assurance> {
        verify_membrane_event_signature(event, operator_pubkey)?;
        match (&self.pqc_key, event.pqc_signature.is_some()) {
            (Some(key), true) => {
                verify_membrane_event_pqc(event, key)?;
                return Ok(Assurance::Hybrid);
            }
            (None, true) => {
                // Cannot check it, and a signature we cannot check is not
                // evidence of hybrid assurance. Treat as classical-only.
            }
            _ => {}
        }
        if let Some(s) = scope {
            if self.required_scopes.iter().any(|r| r == s) {
                bail!("scope {s} requires a hybrid signature");
            }
        }
        if self.legacy_cutoff.is_some_and(|c| event.timestamp >= c) {
            bail!("classical-only signature is past the legacy cutoff");
        }
        Ok(Assurance::Legacy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{EventType, MembranePayload};
    use crate::nostr_bus::{BusPublisher, BusPublisherConfig};
    use crate::signature::generate_ml_dsa_keypair;

    fn cfg(keys: &nostr::Keys) -> BusPublisherConfig {
        BusPublisherConfig {
            relay_url: "local://t".into(),
            keys: keys.clone(),
        }
    }

    fn event(ts: i64) -> MembraneEvent {
        MembraneEvent {
            version: "1".into(),
            event_type: EventType::AlertDegraded,
            subject_pubkey: String::new(),
            prev_cp_hash: "0".repeat(64),
            timestamp: ts,
            payload: MembranePayload::Generic(serde_json::json!({})),
            signature: None,
            pqc_signature: None,
        }
    }

    #[test]
    fn policy_matrix() {
        let keys = nostr::Keys::generate();
        let op = keys.public_key().to_hex();
        let (sk, _vk) = generate_ml_dsa_keypair();
        let bundle = OperatorKeyBundle::create(&keys, &sk);
        let classical_pub = BusPublisher::new(cfg(&keys));
        let hybrid_pub = BusPublisher::new(cfg(&keys)).with_pqc_key(sk.clone());
        let sign = |p: &BusPublisher, ts| {
            let mut e = event(ts);
            e.subject_pubkey = op.clone();
            p.sign_membrane_event(&mut e).unwrap();
            e
        };
        let pol = HybridPolicy::classical()
            .with_bundle(&bundle, &op)
            .unwrap()
            .with_cutoff(Some(1000))
            .with_required_scopes(vec!["prod".into()]);

        let h = sign(&hybrid_pub, 2000);
        assert_eq!(
            pol.verify_event(&h, &op, Some("prod")).unwrap(),
            Assurance::Hybrid
        );
        let old = sign(&classical_pub, 500);
        assert_eq!(
            pol.verify_event(&old, &op, None).unwrap(),
            Assurance::Legacy
        );
        assert!(pol.verify_event(&old, &op, Some("prod")).is_err());
        let late = sign(&classical_pub, 1000);
        assert!(pol.verify_event(&late, &op, None).is_err());
        // A tampered second signature is refused even inside the legacy window.
        let mut bad = sign(&hybrid_pub, 500);
        let sig = bad.pqc_signature.clone().unwrap();
        let flipped = if sig.starts_with('0') { "1" } else { "0" };
        bad.pqc_signature = Some(format!("{flipped}{}", &sig[1..]));
        assert!(pol.verify_event(&bad, &op, None).is_err());
        // Stripping the second signature is a downgrade: refused past cutoff.
        let mut stripped = sign(&hybrid_pub, 2000);
        stripped.pqc_signature = None;
        assert!(pol.verify_event(&stripped, &op, None).is_err());
        // Bundle for another operator key is refused.
        assert!(HybridPolicy::classical()
            .with_bundle(&bundle, &"ab".repeat(32))
            .is_err());
        // No bundle, no cutoff: unchanged classical behaviour.
        assert_eq!(
            HybridPolicy::classical()
                .verify_event(&late, &op, Some("prod"))
                .unwrap(),
            Assurance::Legacy
        );
    }
}
