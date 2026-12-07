use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DelegationError {
    #[error("delegation widens the parent: {0}")]
    Widened(String),
    #[error("an IAC without a caller binding cannot delegate")]
    UnboundParent,
    #[error("delegation chain exceeds {0} links")]
    TooDeep(usize),
}

/// Longest delegation chain the gate verifies, counting parent links.
pub const MAX_DELEGATION_DEPTH: usize = 8;

#[derive(Debug, Error)]
pub enum IacVerifyError {
    #[error("IAC missing signature")]
    MissingSignature,
    #[error("invalid signature hex: {0}")]
    InvalidSignatureHex(String),
    #[error("signature verification failed")]
    InvalidSignature,
    #[error("canonical JSON error: {0}")]
    Canonical(#[from] crate::canonical::CanonicalError),
    #[error("invalid signer pubkey: {0}")]
    InvalidSignerPubkey(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IntentAuthorizationCredential {
    pub version: String,
    pub scope_id: String,
    /// Operator-signed caller key. None remains parseable but cannot enter production.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_pubkey: Option<String>,
    pub permitted_channels: Vec<String>,
    pub model_allowlist: Vec<String>,
    /// Tools this credential authorizes (e.g. `jira.comment`). Empty = no tools.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stimulation_policy: Option<String>,
    pub context_merkle_bound: String,
    pub forbidden_exports: Vec<String>,
    pub valid_until: i64,
    pub parent_cp_hash: String,
    /// Present when a parent caller issued this credential instead of the
    /// operator: the full parent credential this one attenuates. The outer
    /// `signature` is then by the parent's caller key, and verification
    /// walks the chain to the operator-signed root. Part of the signable
    /// view, so the child's signature binds the exact parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Box<IntentAuthorizationCredential>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    /// Optional ML-DSA-65 signature (hex) over the same digest as
    /// `signature`; outside the signable view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_signature: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignableIac {
    pub version: String,
    pub scope_id: String,
    /// Operator-signed caller key. None remains parseable but cannot enter production.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub caller_pubkey: Option<String>,
    pub permitted_channels: Vec<String>,
    pub model_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_allowlist: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoder_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stimulation_policy: Option<String>,
    pub context_merkle_bound: String,
    pub forbidden_exports: Vec<String>,
    pub valid_until: i64,
    pub parent_cp_hash: String,
    /// See the `parent` field on [`IntentAuthorizationCredential`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Box<IntentAuthorizationCredential>>,
}

impl IntentAuthorizationCredential {
    pub const SCHEMA_VERSION: &str = "0.9.14";

    pub fn signable_view(&self) -> SignableIac {
        SignableIac {
            version: self.version.clone(),
            scope_id: self.scope_id.clone(),
            caller_pubkey: self.caller_pubkey.clone(),
            permitted_channels: self.permitted_channels.clone(),
            model_allowlist: self.model_allowlist.clone(),
            tool_allowlist: self.tool_allowlist.clone(),
            decoder_version: self.decoder_version.clone(),
            stimulation_policy: self.stimulation_policy.clone(),
            context_merkle_bound: self.context_merkle_bound.clone(),
            forbidden_exports: self.forbidden_exports.clone(),
            valid_until: self.valid_until,
            parent_cp_hash: self.parent_cp_hash.clone(),
            parent: self.parent.clone(),
        }
    }

    /// The operator-issued credential at the root of the delegation chain:
    /// this credential itself when it was not delegated.
    pub fn root(&self) -> &IntentAuthorizationCredential {
        match &self.parent {
            Some(parent) => parent.root(),
            None => self,
        }
    }

    /// Number of parent links above this credential: 0 when operator-issued.
    pub fn delegation_depth(&self) -> usize {
        match &self.parent {
            Some(parent) => 1 + parent.delegation_depth(),
            None => 0,
        }
    }

    /// Attenuation check: every dimension of `self` must be a narrowing of
    /// `parent`. Subset channels, models and tools; forbidden exports only
    /// grow; expiry never moves later; the context bound and the decoder /
    /// stimulation policy fields cannot change.
    pub fn check_attenuation(
        &self,
        parent: &IntentAuthorizationCredential,
    ) -> Result<(), DelegationError> {
        let subset = |child: &[String], parent: &[String], what: &str| {
            for entry in child {
                if !parent.contains(entry) {
                    return Err(DelegationError::Widened(format!("{what}: {entry}")));
                }
            }
            Ok(())
        };
        subset(
            &self.permitted_channels,
            &parent.permitted_channels,
            "channel",
        )?;
        subset(&self.model_allowlist, &parent.model_allowlist, "model")?;
        subset(&self.tool_allowlist, &parent.tool_allowlist, "tool")?;
        // Forbidden exports narrow by growing: the child may forbid more,
        // never fewer.
        subset(
            &parent.forbidden_exports,
            &self.forbidden_exports,
            "forbidden export",
        )?;
        if self.valid_until > parent.valid_until {
            return Err(DelegationError::Widened("expiry beyond parent".into()));
        }
        if self.context_merkle_bound != parent.context_merkle_bound {
            return Err(DelegationError::Widened("context bound changed".into()));
        }
        if self.decoder_version != parent.decoder_version
            || self.stimulation_policy != parent.stimulation_policy
        {
            return Err(DelegationError::Widened("policy fields changed".into()));
        }
        Ok(())
    }

    /// Build an unsigned child credential that attenuates `parent`, ready to
    /// be signed with the PARENT's caller key (`sign`). Fails when any field
    /// would widen the parent or the parent has no caller binding.
    #[allow(clippy::too_many_arguments)]
    pub fn new_delegated(
        parent: &IntentAuthorizationCredential,
        scope_id: impl Into<String>,
        caller_pubkey: impl Into<String>,
        permitted_channels: Vec<String>,
        model_allowlist: Vec<String>,
        tool_allowlist: Vec<String>,
        forbidden_exports: Vec<String>,
        valid_until: i64,
        parent_cp_hash: impl Into<String>,
    ) -> Result<Self, DelegationError> {
        if parent.caller_pubkey.is_none() {
            return Err(DelegationError::UnboundParent);
        }
        let child = Self {
            version: parent.version.clone(),
            scope_id: scope_id.into(),
            caller_pubkey: Some(caller_pubkey.into()),
            permitted_channels,
            model_allowlist,
            tool_allowlist,
            decoder_version: parent.decoder_version.clone(),
            stimulation_policy: parent.stimulation_policy.clone(),
            context_merkle_bound: parent.context_merkle_bound.clone(),
            forbidden_exports,
            valid_until,
            parent_cp_hash: parent_cp_hash.into(),
            parent: Some(Box::new(parent.clone())),
            signature: None,
            pqc_signature: None,
        };
        child.check_attenuation(parent)?;
        Ok(child)
    }

    pub fn hash_hex(&self) -> Result<String, crate::canonical::CanonicalError> {
        let bytes = crate::canonical::canonical_json_bytes(&self.signable_view())?;
        Ok(hex::encode(Sha256::digest(bytes)))
    }

    pub fn is_valid_at(&self, now: i64) -> bool {
        self.valid_until >= now
    }

    pub fn permits_channel(&self, channel: &str) -> bool {
        self.permitted_channels.iter().any(|c| c == channel)
    }

    pub fn model_allowed(&self, model_id: &str) -> bool {
        self.model_allowlist.iter().any(|m| m == model_id)
    }

    pub fn tool_allowed(&self, tool_id: &str) -> bool {
        self.tool_allowlist.iter().any(|t| t == tool_id)
    }

    /// Build an unsigned session-scoped IAC (caller signs with `sign()`).
    pub fn new_session(
        scope_id: impl Into<String>,
        model_id: impl Into<String>,
        parent_cp_hash: impl Into<String>,
        valid_until: i64,
        permitted_channels: Vec<String>,
        forbidden_exports: Vec<String>,
    ) -> Self {
        Self::new_session_with_tools(
            scope_id,
            model_id,
            parent_cp_hash,
            valid_until,
            permitted_channels,
            forbidden_exports,
            Vec::new(),
        )
    }

    /// Session IAC with an explicit tool allowlist (agent tool scopes).
    pub fn new_session_with_tools(
        scope_id: impl Into<String>,
        model_id: impl Into<String>,
        parent_cp_hash: impl Into<String>,
        valid_until: i64,
        permitted_channels: Vec<String>,
        forbidden_exports: Vec<String>,
        tool_allowlist: Vec<String>,
    ) -> Self {
        Self {
            version: Self::SCHEMA_VERSION.to_string(),
            scope_id: scope_id.into(),
            caller_pubkey: None,
            permitted_channels,
            model_allowlist: vec![model_id.into()],
            tool_allowlist,
            decoder_version: None,
            stimulation_policy: None,
            context_merkle_bound: "f".repeat(64),
            forbidden_exports,
            valid_until,
            parent_cp_hash: parent_cp_hash.into(),
            parent: None,
            signature: None,
            pqc_signature: None,
        }
    }

    /// Sign the IAC with the subject's Nostr key (same digest binding as MembraneEvent).
    pub fn sign(&mut self, keys: &nostr::Keys) -> Result<(), IacVerifyError> {
        let bytes = crate::canonical::canonical_json_bytes(&self.signable_view())?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let message = nostr::secp256k1::Message::from_digest(digest);
        let sig = keys.sign_schnorr(&message);
        self.signature = Some(hex::encode(sig.serialize()));
        Ok(())
    }

    /// Add the ML-DSA-65 signature over the same digest. Call after the
    /// content is final; the Schnorr `sign` stays the primary signature.
    pub fn sign_pqc(
        &mut self,
        key: &ml_dsa::SigningKey<ml_dsa::MlDsa65>,
    ) -> Result<(), IacVerifyError> {
        let bytes = crate::canonical::canonical_json_bytes(&self.signable_view())?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        self.pqc_signature = Some(crate::signature::pqc_sign_hex(&digest, key));
        Ok(())
    }

    /// Verify the ML-DSA-65 component against the operator's bound key.
    pub fn verify_pqc(
        &self,
        key: &ml_dsa::VerifyingKey<ml_dsa::MlDsa65>,
    ) -> Result<(), IacVerifyError> {
        let sig = self
            .pqc_signature
            .as_deref()
            .ok_or(IacVerifyError::MissingSignature)?;
        let bytes = crate::canonical::canonical_json_bytes(&self.signable_view())?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        crate::signature::pqc_verify_hex(&digest, key, sig)
            .map_err(|_| IacVerifyError::InvalidSignature)
    }

    /// Verify Schnorr signature over canonical signable fields.
    pub fn verify_signature(&self, expected_signer_pubkey_hex: &str) -> Result<(), IacVerifyError> {
        let sig_hex = self
            .signature
            .as_ref()
            .ok_or(IacVerifyError::MissingSignature)?;
        let sig_bytes =
            hex::decode(sig_hex).map_err(|e| IacVerifyError::InvalidSignatureHex(e.to_string()))?;
        if sig_bytes.len() != 64 {
            return Err(IacVerifyError::InvalidSignatureHex(format!(
                "expected 64 bytes, got {}",
                sig_bytes.len()
            )));
        }

        let pubkey = nostr::PublicKey::from_hex(expected_signer_pubkey_hex)
            .map_err(|e| IacVerifyError::InvalidSignerPubkey(e.to_string()))?;

        let bytes = crate::canonical::canonical_json_bytes(&self.signable_view())?;
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let message = nostr::secp256k1::Message::from_digest(digest);
        let sig = nostr::secp256k1::schnorr::Signature::from_slice(&sig_bytes)
            .map_err(|e| IacVerifyError::InvalidSignatureHex(e.to_string()))?;

        let secp = nostr::secp256k1::Secp256k1::verification_only();
        let xonly = pubkey
            .xonly()
            .map_err(|e| IacVerifyError::InvalidSignerPubkey(e.to_string()))?;
        secp.verify_schnorr(&sig, &message, &xonly)
            .map_err(|_| IacVerifyError::InvalidSignature)
    }
}

/// Longest lifetime a re-issued IAC may be given.
pub const MAX_REISSUE_TTL_SECS: i64 = 7 * 24 * 3600;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ReissueError {
    #[error("previous IAC is not signed by the operator key: {0}")]
    PreviousNotOperatorSigned(String),
    #[error("ttl must be between 1 and {MAX_REISSUE_TTL_SECS} seconds")]
    BadTtl,
    #[error(
        "`{0}` is not a plain identifier; wildcards, spaces and control characters are refused"
    )]
    UnsafeIdentifier(String),
    #[error("caller key mismatch: the previous IAC is bound to a different caller")]
    CallerMismatch,
    #[error("a caller public key is required; an unbound IAC cannot enter production")]
    CallerRequired,
}

/// Explicit operator input for a re-issue. Anything not listed is copied
/// unchanged from the previous IAC. Additions are narrow and named; there is no
/// way to remove a forbidden export or to widen by pattern.
#[derive(Debug, Clone, Default)]
pub struct ReissueRequest {
    pub now: i64,
    pub ttl_secs: i64,
    pub parent_cp_hash: String,
    /// Required when the previous IAC has no caller binding; must match when it has one.
    pub caller_pubkey: Option<String>,
    pub add_models: Vec<String>,
    pub add_tools: Vec<String>,
    pub add_channels: Vec<String>,
}

/// One difference between the previous and the re-issued IAC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReissueChange {
    pub field: &'static str,
    pub from: String,
    pub to: String,
}

fn plain_identifier(v: &str) -> bool {
    !v.is_empty()
        && v.len() <= 128
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | ':' | '/'))
        && !v.contains("..")
}

impl IntentAuthorizationCredential {
    /// Build an unsigned successor of `self`. The previous IAC must verify against
    /// `operator_pubkey_hex` (a foreign or tampered credential is never carried
    /// forward), even if it has expired. Scope, models, tools, channels, export
    /// restrictions and context bound are copied; only `valid_until`,
    /// `parent_cp_hash` and explicitly named additions differ. The caller signs
    /// the result: re-issue is always an operator act, never automatic.
    pub fn reissue(
        &self,
        operator_pubkey_hex: &str,
        req: &ReissueRequest,
    ) -> Result<(Self, Vec<ReissueChange>), ReissueError> {
        self.verify_signature(operator_pubkey_hex)
            .map_err(|e| ReissueError::PreviousNotOperatorSigned(e.to_string()))?;
        if req.ttl_secs < 1 || req.ttl_secs > MAX_REISSUE_TTL_SECS {
            return Err(ReissueError::BadTtl);
        }
        for v in req
            .add_models
            .iter()
            .chain(&req.add_tools)
            .chain(&req.add_channels)
        {
            if !plain_identifier(v) {
                return Err(ReissueError::UnsafeIdentifier(v.chars().take(40).collect()));
            }
        }
        let caller = match (&self.caller_pubkey, &req.caller_pubkey) {
            (Some(old), Some(new)) if !old.eq_ignore_ascii_case(new) => {
                return Err(ReissueError::CallerMismatch)
            }
            (Some(old), _) => old.clone(),
            (None, Some(new)) => new.to_ascii_lowercase(),
            (None, None) => return Err(ReissueError::CallerRequired),
        };

        let mut next = self.clone();
        next.signature = None;
        next.pqc_signature = None;
        // Re-issue is an operator act: the result is a new chain root, so
        // any delegation parent on the old credential is dropped.
        next.parent = None;
        next.caller_pubkey = Some(caller);
        next.valid_until = req.now + req.ttl_secs;
        next.parent_cp_hash = req.parent_cp_hash.clone();

        let mut changes = Vec::new();
        if self.caller_pubkey.is_none() {
            changes.push(ReissueChange {
                field: "caller_pubkey",
                from: "(none)".into(),
                to: next.caller_pubkey.clone().unwrap_or_default(),
            });
        }
        changes.push(ReissueChange {
            field: "valid_until",
            from: self.valid_until.to_string(),
            to: next.valid_until.to_string(),
        });
        if self.parent_cp_hash != next.parent_cp_hash {
            changes.push(ReissueChange {
                field: "parent_cp_hash",
                from: self.parent_cp_hash.clone(),
                to: next.parent_cp_hash.clone(),
            });
        }
        let mut add = |field: &'static str, list: &mut Vec<String>, extra: &[String]| {
            for v in extra {
                if !list.contains(v) {
                    list.push(v.clone());
                    changes.push(ReissueChange {
                        field,
                        from: "(absent)".into(),
                        to: v.clone(),
                    });
                }
            }
        };
        add(
            "model_allowlist",
            &mut next.model_allowlist,
            &req.add_models,
        );
        add("tool_allowlist", &mut next.tool_allowlist, &req.add_tools);
        add(
            "permitted_channels",
            &mut next.permitted_channels,
            &req.add_channels,
        );
        Ok((next, changes))
    }
}

#[cfg(feature = "ots")]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollupBundle {
    pub version: String,
    pub subject_pubkey: String,
    pub period_start: i64,
    pub period_end: i64,
    pub cp_chain_root: String,
    pub last_bus_root: String,
    pub last_cp_hash: String,
    /// Ordered log tree root (MTH, membrane-log/v1) over the period's receipt
    /// entries in append order (whitepaper §5.1.2, docs/merkle-trees.md §3.6).
    /// Legacy bundles without log fields deserialize with the zero marker,
    /// which asserts no log commitment.
    #[serde(default = "RollupBundle::legacy_log_root")]
    pub log_root: String,
    /// Ordered log leaf count: the exact number of receipt entries committed
    /// under `log_root`.
    #[serde(default)]
    pub log_size: u64,
}

#[cfg(feature = "ots")]
impl RollupBundle {
    pub const SCHEMA_VERSION: &str = "0.9.16";

    /// Marker for bundles exported before the ordered log tree existed:
    /// no log commitment. A real MTH never equals this value in practice.
    pub const LEGACY_LOG_ROOT: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    fn legacy_log_root() -> String {
        Self::LEGACY_LOG_ROOT.to_string()
    }

    /// True when the bundle carries a real ordered-log commitment.
    pub fn has_log_commitment(&self) -> bool {
        self.log_root != Self::LEGACY_LOG_ROOT
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::Keys;

    fn sample_iac() -> IntentAuthorizationCredential {
        IntentAuthorizationCredential {
            version: IntentAuthorizationCredential::SCHEMA_VERSION.to_string(),
            caller_pubkey: None,
            scope_id: "test-scope".into(),
            permitted_channels: vec!["local-llm".into()],
            model_allowlist: vec!["demo".into()],
            tool_allowlist: vec!["jira.comment".into()],
            decoder_version: None,
            stimulation_policy: None,
            context_merkle_bound: "f".repeat(64),
            forbidden_exports: vec!["cloud-telemetry".into()],
            valid_until: 4_102_444_800,
            parent_cp_hash: "0".repeat(64),
            parent: None,
            signature: None,
            pqc_signature: None,
        }
    }

    #[test]
    fn tool_allowlist_bound_in_signature() {
        let keys = Keys::generate();
        let mut iac = sample_iac();
        iac.sign(&keys).unwrap();
        iac.tool_allowlist.push("github.merge".into());
        assert!(iac.verify_signature(&keys.public_key().to_hex()).is_err());
    }

    #[test]
    fn iac_sign_and_verify_roundtrip() {
        let keys = Keys::generate();
        let mut iac = sample_iac();
        iac.sign(&keys).unwrap();
        iac.verify_signature(&keys.public_key().to_hex()).unwrap();
    }

    #[test]
    fn iac_rejects_tampered_payload() {
        let keys = Keys::generate();
        let mut iac = sample_iac();
        iac.sign(&keys).unwrap();
        iac.scope_id = "tampered".into();
        assert!(iac.verify_signature(&keys.public_key().to_hex()).is_err());
    }

    #[test]
    fn iac_rejects_missing_signature() {
        let iac = sample_iac();
        assert!(matches!(
            iac.verify_signature(&Keys::generate().public_key().to_hex()),
            Err(IacVerifyError::MissingSignature)
        ));
    }

    fn signed_with_caller(keys: &Keys) -> IntentAuthorizationCredential {
        let mut iac = sample_iac();
        iac.caller_pubkey = Some("a".repeat(64));
        iac.valid_until = 100;
        iac.sign(keys).unwrap();
        iac
    }

    fn req() -> ReissueRequest {
        ReissueRequest {
            now: 1_000,
            ttl_secs: 3600,
            parent_cp_hash: "1".repeat(64),
            ..Default::default()
        }
    }

    #[test]
    fn reissue_changes_only_expiry_and_chain_head() {
        let keys = Keys::generate();
        let old = signed_with_caller(&keys);
        let (mut next, changes) = old.reissue(&keys.public_key().to_hex(), &req()).unwrap();
        assert!(next.signature.is_none());
        assert_eq!(next.valid_until, 4_600);
        assert_eq!(next.model_allowlist, old.model_allowlist);
        assert_eq!(next.tool_allowlist, old.tool_allowlist);
        assert_eq!(next.permitted_channels, old.permitted_channels);
        assert_eq!(next.forbidden_exports, old.forbidden_exports);
        assert_eq!(next.caller_pubkey, old.caller_pubkey);
        let fields: Vec<_> = changes.iter().map(|c| c.field).collect();
        assert_eq!(fields, vec!["valid_until", "parent_cp_hash"]);
        next.sign(&keys).unwrap();
        next.verify_signature(&keys.public_key().to_hex()).unwrap();
    }

    #[test]
    fn reissue_refuses_foreign_or_unsigned_previous() {
        let keys = Keys::generate();
        let old = signed_with_caller(&keys);
        let other = Keys::generate().public_key().to_hex();
        assert!(matches!(
            old.reissue(&other, &req()),
            Err(ReissueError::PreviousNotOperatorSigned(_))
        ));
        let mut unsigned = old.clone();
        unsigned.signature = None;
        assert!(unsigned
            .reissue(&keys.public_key().to_hex(), &req())
            .is_err());
        let mut tampered = old;
        tampered.tool_allowlist.push("github.merge".into());
        assert!(tampered
            .reissue(&keys.public_key().to_hex(), &req())
            .is_err());
    }

    #[test]
    fn reissue_additions_are_explicit_and_recorded() {
        let keys = Keys::generate();
        let old = signed_with_caller(&keys);
        let mut r = req();
        r.add_tools = vec!["github.comment".into(), "jira.comment".into()];
        let (next, changes) = old.reissue(&keys.public_key().to_hex(), &r).unwrap();
        assert_eq!(next.tool_allowlist, vec!["jira.comment", "github.comment"]);
        let added: Vec<_> = changes
            .iter()
            .filter(|c| c.field == "tool_allowlist")
            .collect();
        assert_eq!(added.len(), 1);
        assert_eq!(added[0].to, "github.comment");
    }

    #[test]
    fn reissue_refuses_wildcards_bad_ttl_and_caller_problems() {
        let keys = Keys::generate();
        let pk = keys.public_key().to_hex();
        let old = signed_with_caller(&keys);
        for bad in ["*", "github.*x y", "", "a/../b", "tool\nx"] {
            let mut r = req();
            r.add_tools = vec![bad.into()];
            assert!(matches!(
                old.reissue(&pk, &r),
                Err(ReissueError::UnsafeIdentifier(_))
            ));
        }
        for ttl in [0, -5, MAX_REISSUE_TTL_SECS + 1] {
            let mut r = req();
            r.ttl_secs = ttl;
            assert_eq!(old.reissue(&pk, &r).unwrap_err(), ReissueError::BadTtl);
        }
        let mut r = req();
        r.caller_pubkey = Some("b".repeat(64));
        assert_eq!(
            old.reissue(&pk, &r).unwrap_err(),
            ReissueError::CallerMismatch
        );

        let mut unbound = sample_iac();
        unbound.sign(&keys).unwrap();
        assert_eq!(
            unbound.reissue(&pk, &req()).unwrap_err(),
            ReissueError::CallerRequired
        );
        let mut r = req();
        r.caller_pubkey = Some("C".repeat(64));
        let (next, _) = unbound.reissue(&pk, &r).unwrap();
        assert_eq!(next.caller_pubkey, Some("c".repeat(64)));
    }

    #[test]
    fn reissue_works_on_expired_previous() {
        let keys = Keys::generate();
        let old = signed_with_caller(&keys);
        assert!(!old.is_valid_at(1_000));
        let (next, _) = old.reissue(&keys.public_key().to_hex(), &req()).unwrap();
        assert!(next.is_valid_at(1_000));
    }

    #[test]
    fn pqc_signature_is_additive_and_bound_to_content() {
        let keys = Keys::generate();
        let (sk, vk) = crate::signature::generate_ml_dsa_keypair();
        let mut iac = sample_iac();
        iac.sign(&keys).unwrap();
        let classical_only = serde_json::to_string(&iac).unwrap();
        assert!(!classical_only.contains("pqc_signature"));
        iac.sign_pqc(&sk).unwrap();
        // Schnorr signature is unchanged by adding the PQC one.
        iac.verify_signature(&keys.public_key().to_hex()).unwrap();
        iac.verify_pqc(&vk).unwrap();
        // Content change breaks the PQC signature.
        let mut tampered = iac.clone();
        tampered.model_allowlist.push("evil".into());
        assert!(tampered.verify_pqc(&vk).is_err());
        // Wrong key and missing component fail.
        let (_, other) = crate::signature::generate_ml_dsa_keypair();
        assert!(iac.verify_pqc(&other).is_err());
        assert!(sample_iac().verify_pqc(&vk).is_err());
        // Old JSON (no pqc field) still parses.
        let _: IntentAuthorizationCredential = serde_json::from_str(&classical_only).unwrap();
    }

    fn operator_signed_parent(operator: &Keys, caller: &Keys) -> IntentAuthorizationCredential {
        let mut iac = sample_iac();
        iac.caller_pubkey = Some(caller.public_key().to_hex());
        iac.sign(operator).unwrap();
        iac
    }

    fn delegate(
        parent: &IntentAuthorizationCredential,
        parent_caller: &Keys,
        child_caller: &Keys,
        scope: &str,
    ) -> IntentAuthorizationCredential {
        let mut child = IntentAuthorizationCredential::new_delegated(
            parent,
            scope,
            child_caller.public_key().to_hex(),
            parent.permitted_channels.clone(),
            parent.model_allowlist.clone(),
            parent.tool_allowlist.clone(),
            parent.forbidden_exports.clone(),
            parent.valid_until,
            "2".repeat(64),
        )
        .unwrap();
        child.sign(parent_caller).unwrap();
        child
    }

    #[test]
    fn delegated_chain_signs_verifies_and_counts_depth() {
        let operator = Keys::generate();
        let caller_a = Keys::generate();
        let caller_b = Keys::generate();
        let parent = operator_signed_parent(&operator, &caller_a);
        let child = delegate(&parent, &caller_a, &caller_b, "child-scope");
        // The child's signature binds the exact embedded parent.
        child
            .verify_signature(&caller_a.public_key().to_hex())
            .unwrap();
        let mut tampered = child.clone();
        tampered.parent.as_mut().unwrap().scope_id = "other".into();
        assert!(tampered
            .verify_signature(&caller_a.public_key().to_hex())
            .is_err());
        assert_eq!(child.delegation_depth(), 1);
        assert_eq!(child.root().scope_id, parent.scope_id);
        let grandchild = delegate(&child, &caller_b, &Keys::generate(), "grand-scope");
        assert_eq!(grandchild.delegation_depth(), 2);
        assert_eq!(grandchild.root().scope_id, parent.scope_id);
        // Serde roundtrip keeps the chain; old JSON without `parent` parses.
        let json = serde_json::to_string(&grandchild).unwrap();
        let back: IntentAuthorizationCredential = serde_json::from_str(&json).unwrap();
        assert_eq!(back.delegation_depth(), 2);
        let plain = serde_json::to_string(&parent).unwrap();
        assert!(!plain.contains("\"parent\""));
    }

    #[test]
    fn delegation_attenuation_rejects_every_widening() {
        let operator = Keys::generate();
        let caller_a = Keys::generate();
        let parent = operator_signed_parent(&operator, &caller_a);
        let base = |p: &IntentAuthorizationCredential| {
            IntentAuthorizationCredential::new_delegated(
                p,
                "child",
                caller_a.public_key().to_hex(),
                p.permitted_channels.clone(),
                p.model_allowlist.clone(),
                p.tool_allowlist.clone(),
                p.forbidden_exports.clone(),
                p.valid_until,
                "2".repeat(64),
            )
        };
        // An exact copy attenuates (narrowing is permitted, not required).
        base(&parent).unwrap();
        // Narrower is fine: fewer tools, earlier expiry, more forbidden exports.
        let narrower_ok = IntentAuthorizationCredential::new_delegated(
            &parent,
            "child",
            caller_a.public_key().to_hex(),
            vec![],
            vec![],
            vec![],
            vec!["cloud-telemetry".into(), "gpu-state".into()],
            parent.valid_until - 10,
            "2".repeat(64),
        )
        .unwrap();
        narrower_ok.check_attenuation(&parent).unwrap();
        // Wider channel / model / tool lists fail.
        let mut wider = base(&parent).unwrap();
        wider.permitted_channels.push("cloud-llm".into());
        assert!(matches!(
            wider.check_attenuation(&parent),
            Err(DelegationError::Widened(_))
        ));
        let mut wider = base(&parent).unwrap();
        wider.model_allowlist.push("gpt-x".into());
        assert!(wider.check_attenuation(&parent).is_err());
        let mut wider = base(&parent).unwrap();
        wider.tool_allowlist.push("github.merge".into());
        assert!(wider.check_attenuation(&parent).is_err());
        // Dropping a forbidden export widens.
        let mut wider = base(&parent).unwrap();
        wider.forbidden_exports.clear();
        assert!(wider.check_attenuation(&parent).is_err());
        // Later expiry widens.
        let mut wider = base(&parent).unwrap();
        wider.valid_until = parent.valid_until + 1;
        assert!(wider.check_attenuation(&parent).is_err());
        // A changed context bound widens.
        let mut wider = base(&parent).unwrap();
        wider.context_merkle_bound = "e".repeat(64);
        assert!(wider.check_attenuation(&parent).is_err());
        // new_delegated itself refuses a wider tool list.
        assert!(IntentAuthorizationCredential::new_delegated(
            &parent,
            "child",
            caller_a.public_key().to_hex(),
            parent.permitted_channels.clone(),
            parent.model_allowlist.clone(),
            vec!["github.comment".into(), "github.merge".into()],
            parent.forbidden_exports.clone(),
            parent.valid_until,
            "2".repeat(64),
        )
        .is_err());
    }

    #[test]
    fn delegation_requires_bound_parent_and_reissue_drops_chain() {
        let operator = Keys::generate();
        // An operator IAC with no caller binding cannot delegate.
        let unbound = sample_iac();
        assert!(matches!(
            IntentAuthorizationCredential::new_delegated(
                &unbound,
                "child",
                "a".repeat(64),
                vec![],
                vec![],
                vec![],
                vec![],
                100,
                "2".repeat(64),
            ),
            Err(DelegationError::UnboundParent)
        ));
        // Re-issue is an operator act: a caller-signed delegated credential
        // cannot be reissued at all.
        let caller_a = Keys::generate();
        let parent = operator_signed_parent(&operator, &caller_a);
        let mut child = delegate(&parent, &caller_a, &Keys::generate(), "child-scope");
        assert!(child
            .reissue(&operator.public_key().to_hex(), &req())
            .is_err());
        // If an operator-signed credential carries a parent, reissue drops
        // it: the result is a new chain root.
        child.sign(&operator).unwrap();
        let (next, _) = child
            .reissue(&operator.public_key().to_hex(), &req())
            .unwrap();
        assert!(next.parent.is_none());
    }
}
