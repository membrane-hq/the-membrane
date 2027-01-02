//! Typed operator envelopes and child grants for agent delegation (slice 1a).
//!
//! The deploy-boundary proof gives an operator one authority envelope and lets
//! an orchestrator hand a narrower, caller-bound grant to a worker. This module
//! holds the typed records and the validation that makes "narrower, never
//! wider" checkable:
//!
//! * [`OperatorEnvelope`] is what the operator installs: subject, delegate,
//!   audience, artifact digests, target IDs, actions, window, dispatch budget,
//!   delegation depth and the policy binding it was issued under.
//! * [`ChildGrant`] is what the gate records for the worker: the same
//!   dimensions narrowed, bound to its parent by ID and canonical hash.
//! * [`OperatorEnvelope::check_child`] rejects any child that widens an
//!   inherited dimension, changes audience, moves the window outward, asks for
//!   more dispatches, spends depth it does not have, or binds a different
//!   policy.
//! * [`GrantChain`] is the per-dispatch view: both records still valid at the
//!   current time, both still bound to the current accepted policy, and the
//!   exact typed request inside both.
//!
//! Nothing here issues, signs, stores or spends authority. Issuance through a
//! gate-mediated endpoint and the durable shared-use ledger are the next
//! slices; a record that has not been through that path is only a claim.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::deploy::{
    is_valid_target_id, DEPLOY_SCHEMA_VERSION, MAX_TARGETS_PER_APPROVAL, TOOL_DEPLOY_APPLY,
    TOOL_DEPLOY_REMOVE,
};

/// Longest delegation chain this version issues: one hop from the operator's
/// envelope to a worker. The credential layer separately caps IAC chains at
/// [`membrane_core::iac::MAX_DELEGATION_DEPTH`]; this cap is about grants.
pub const MAX_GRANT_DELEGATION_DEPTH: u8 = 1;
/// Artifacts a single envelope or child may name. One reviewed artifact is the
/// proof's shape; the cap keeps a record reviewable.
pub const MAX_ARTIFACTS_PER_GRANT: usize = 8;
/// Targets a single envelope may name. The operator's envelope covers a small
/// set; each child narrows to one.
pub const MAX_TARGETS_PER_ENVELOPE: usize = 8;
/// Dispatches a single envelope or child may authorize. The proof uses one
/// shared use at the root, so siblings contend for a single slot.
pub const MAX_DISPATCHES_PER_GRANT: u32 = 64;
/// Longest window a record may carry. Short windows are the point; a week is
/// the outside bound rather than an opinion about any particular deployment.
pub const MAX_GRANT_WINDOW_SECS: i64 = 7 * 24 * 3600;

/// A deploy action a grant can carry. These are the production tool IDs, so a
/// record and a request name the same thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeployAction {
    #[serde(rename = "deploy.apply")]
    Apply,
    #[serde(rename = "deploy.remove")]
    Remove,
}

impl DeployAction {
    pub fn tool_id(self) -> &'static str {
        match self {
            Self::Apply => TOOL_DEPLOY_APPLY,
            Self::Remove => TOOL_DEPLOY_REMOVE,
        }
    }

    /// Map a production tool ID onto a grant action. An unknown tool is not a
    /// deploy action and never matches a grant.
    pub fn from_tool_id(tool: &str) -> Option<Self> {
        match tool {
            TOOL_DEPLOY_APPLY => Some(Self::Apply),
            TOOL_DEPLOY_REMOVE => Some(Self::Remove),
            _ => None,
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DelegationError {
    #[error("unsupported grant schema version: {0}")]
    SchemaVersion(u32),
    #[error("invalid grant record: {0}")]
    Invalid(String),
    #[error("delegation widens the parent: {0}")]
    Widened(String),
    #[error("delegation depth {depth} exceeds the permitted {permitted}")]
    DepthExceeded { depth: u8, permitted: u8 },
    #[error("ancestry mismatch: {0}")]
    AncestryMismatch(String),
    #[error("grant is not valid at this time")]
    OutsideWindow,
    #[error("accepted policy changed since the grant was issued")]
    PolicyChanged,
    #[error("request is outside the grant: {0}")]
    OutsideGrant(String),
}

fn valid_grant_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn valid_identity(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./:@".contains(&b))
}

fn sorted_unique_targets(
    targets: &[String],
    max: usize,
    what: &str,
) -> Result<(), DelegationError> {
    if targets.is_empty() {
        return Err(DelegationError::Invalid(format!("{what}: no targets")));
    }
    if targets.len() > max {
        return Err(DelegationError::Invalid(format!(
            "{what}: {} targets, at most {max}",
            targets.len()
        )));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for target in targets {
        if !is_valid_target_id(target) {
            return Err(DelegationError::Invalid(format!(
                "{what}: not an inventory ID: {target}"
            )));
        }
        if !seen.insert(target.as_str()) {
            return Err(DelegationError::Invalid(format!(
                "{what}: duplicate target: {target}"
            )));
        }
    }
    if seen.iter().copied().ne(targets.iter().map(String::as_str)) {
        return Err(DelegationError::Invalid(format!(
            "{what}: targets are not sorted"
        )));
    }
    Ok(())
}

fn sorted_unique_artifacts(artifacts: &[String], what: &str) -> Result<(), DelegationError> {
    if artifacts.is_empty() {
        return Err(DelegationError::Invalid(format!("{what}: no artifacts")));
    }
    if artifacts.len() > MAX_ARTIFACTS_PER_GRANT {
        return Err(DelegationError::Invalid(format!(
            "{what}: {} artifacts, at most {MAX_ARTIFACTS_PER_GRANT}",
            artifacts.len()
        )));
    }
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for digest in artifacts {
        if !crate::deploy::is_sha256_hex(digest) {
            return Err(DelegationError::Invalid(format!(
                "{what}: not a sha256 digest: {digest}"
            )));
        }
        if !seen.insert(digest.as_str()) {
            return Err(DelegationError::Invalid(format!(
                "{what}: duplicate artifact: {digest}"
            )));
        }
    }
    if seen
        .iter()
        .copied()
        .ne(artifacts.iter().map(String::as_str))
    {
        return Err(DelegationError::Invalid(format!(
            "{what}: artifacts are not sorted"
        )));
    }
    Ok(())
}

fn sorted_unique_actions(actions: &[DeployAction], what: &str) -> Result<(), DelegationError> {
    if actions.is_empty() {
        return Err(DelegationError::Invalid(format!("{what}: no actions")));
    }
    let mut seen = BTreeSet::new();
    for action in actions {
        if !seen.insert(*action) {
            return Err(DelegationError::Invalid(format!(
                "{what}: duplicate action: {}",
                action.tool_id()
            )));
        }
    }
    if seen.iter().ne(actions.iter()) {
        return Err(DelegationError::Invalid(format!(
            "{what}: actions are not sorted"
        )));
    }
    Ok(())
}

fn check_window(not_before: i64, expires_at: i64, what: &str) -> Result<(), DelegationError> {
    if not_before >= expires_at {
        return Err(DelegationError::Invalid(format!(
            "{what}: window does not move forward"
        )));
    }
    if expires_at - not_before > MAX_GRANT_WINDOW_SECS {
        return Err(DelegationError::Invalid(format!(
            "{what}: window longer than {MAX_GRANT_WINDOW_SECS}s"
        )));
    }
    Ok(())
}

fn check_dispatches(max_dispatches: u32, what: &str) -> Result<(), DelegationError> {
    if max_dispatches == 0 {
        return Err(DelegationError::Invalid(format!(
            "{what}: a grant must permit at least one dispatch"
        )));
    }
    if max_dispatches > MAX_DISPATCHES_PER_GRANT {
        return Err(DelegationError::Invalid(format!(
            "{what}: {max_dispatches} dispatches, at most {MAX_DISPATCHES_PER_GRANT}"
        )));
    }
    Ok(())
}

fn hash_record<T: Serialize>(value: &T) -> String {
    let bytes = membrane_core::canonical::canonical_json_bytes(value)
        .expect("grant records are canonicalizable");
    hex::encode(Sha256::digest(bytes))
}

/// What the operator installs once. The subject (orchestrator) may delegate to
/// exactly one registered worker within these limits; the operator keeps
/// issuance and revocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorEnvelope {
    pub schema_version: u32,
    pub envelope_id: String,
    /// Trusted issuer of the envelope, normally the operator identity.
    pub issuer: String,
    /// The orchestrator that may delegate from this envelope.
    pub subject: String,
    /// The one registered worker identity a child may name.
    pub delegate_to: String,
    /// Gate audience the grant is for; a child cannot change it.
    pub audience: String,
    /// Sorted, unique deploy actions the envelope allows.
    pub actions: Vec<DeployAction>,
    /// Sorted, unique SHA-256 digests of staged artifact bytes.
    pub artifacts: Vec<String>,
    /// Sorted, unique inventory IDs.
    pub targets: Vec<String>,
    pub not_before: i64,
    pub expires_at: i64,
    /// Total dispatches available to the subject and every descendant.
    pub max_dispatches: u32,
    /// Hops the envelope permits; this version supports one.
    pub max_delegation_depth: u8,
    /// Accepted-policy digest the envelope was issued under.
    pub policy_digest: String,
    pub policy_revision: u64,
}

impl OperatorEnvelope {
    /// Shape checks only. Ancestry, policy freshness and dispatch binding are
    /// checked against the child and the current policy by [`GrantChain`].
    pub fn validate(&self) -> Result<(), DelegationError> {
        if self.schema_version != DEPLOY_SCHEMA_VERSION {
            return Err(DelegationError::SchemaVersion(self.schema_version));
        }
        if !valid_grant_id(&self.envelope_id) {
            return Err(DelegationError::Invalid("envelope_id".into()));
        }
        if !valid_identity(&self.issuer) || !valid_identity(&self.subject) {
            return Err(DelegationError::Invalid(
                "issuer and subject must be identities".into(),
            ));
        }
        if self.issuer == self.subject {
            return Err(DelegationError::Invalid(
                "an envelope cannot name its own issuer as subject".into(),
            ));
        }
        if !valid_identity(&self.delegate_to) {
            return Err(DelegationError::Invalid("delegate_to".into()));
        }
        if self.delegate_to == self.subject || self.delegate_to == self.issuer {
            return Err(DelegationError::Invalid(
                "delegate_to must be a distinct worker identity".into(),
            ));
        }
        if self.audience.is_empty() {
            return Err(DelegationError::Invalid("audience".into()));
        }
        sorted_unique_actions(&self.actions, "envelope")?;
        sorted_unique_artifacts(&self.artifacts, "envelope")?;
        sorted_unique_targets(&self.targets, MAX_TARGETS_PER_ENVELOPE, "envelope")?;
        check_window(self.not_before, self.expires_at, "envelope")?;
        check_dispatches(self.max_dispatches, "envelope")?;
        if self.max_delegation_depth > MAX_GRANT_DELEGATION_DEPTH {
            return Err(DelegationError::DepthExceeded {
                depth: self.max_delegation_depth,
                permitted: MAX_GRANT_DELEGATION_DEPTH,
            });
        }
        if !crate::deploy::is_sha256_hex(&self.policy_digest) {
            return Err(DelegationError::Invalid("policy_digest".into()));
        }
        Ok(())
    }

    /// Canonical hash the child binds as its parent.
    pub fn hash_hex(&self) -> String {
        hash_record(self)
    }

    pub fn permits(&self, action: DeployAction, artifact: &str, target: &str) -> bool {
        self.actions.contains(&action)
            && self.artifacts.iter().any(|a| a == artifact)
            && self.targets.iter().any(|t| t == target)
    }

    /// Attenuation: every dimension of `child` must be a narrowing of this
    /// envelope. Depth is consumed by one hop, and the policy binding cannot
    /// move, so a policy change invalidates outstanding delegated authority.
    pub fn check_child(&self, child: &ChildGrant) -> Result<(), DelegationError> {
        child.validate()?;
        if child.parent_id != self.envelope_id {
            return Err(DelegationError::AncestryMismatch(format!(
                "child names parent {} but the envelope is {}",
                child.parent_id, self.envelope_id
            )));
        }
        let expected_parent = self.hash_hex();
        if child.parent_hash != expected_parent {
            return Err(DelegationError::AncestryMismatch(
                "child does not bind this envelope's hash".into(),
            ));
        }
        if child.issuer != self.subject {
            return Err(DelegationError::AncestryMismatch(format!(
                "child issuer {} is not the envelope subject {}",
                child.issuer, self.subject
            )));
        }
        if child.subject != self.delegate_to {
            return Err(DelegationError::AncestryMismatch(format!(
                "child subject {} is not the permitted worker {}",
                child.subject, self.delegate_to
            )));
        }
        if child.root_budget_id != self.envelope_id {
            return Err(DelegationError::AncestryMismatch(
                "child must spend the envelope's own dispatch pool".into(),
            ));
        }
        if child.audience != self.audience {
            return Err(DelegationError::Widened("audience changed".into()));
        }
        for action in &child.actions {
            if !self.actions.contains(action) {
                return Err(DelegationError::Widened(format!(
                    "action: {}",
                    action.tool_id()
                )));
            }
        }
        for artifact in &child.artifacts {
            if !self.artifacts.contains(artifact) {
                return Err(DelegationError::Widened(format!("artifact: {artifact}")));
            }
        }
        for target in &child.targets {
            if !self.targets.contains(target) {
                return Err(DelegationError::Widened(format!("target: {target}")));
            }
        }
        if child.not_before < self.not_before {
            return Err(DelegationError::Widened(
                "child starts before its parent".into(),
            ));
        }
        if child.expires_at > self.expires_at {
            return Err(DelegationError::Widened(
                "child expires after its parent".into(),
            ));
        }
        if child.max_dispatches > self.max_dispatches {
            return Err(DelegationError::Widened(
                "child asks for more dispatches than the envelope holds".into(),
            ));
        }
        if self.max_delegation_depth == 0 {
            return Err(DelegationError::DepthExceeded {
                depth: 1,
                permitted: 0,
            });
        }
        let expected_remaining = self.max_delegation_depth - 1;
        if child.delegation_depth_remaining != expected_remaining {
            return Err(DelegationError::Widened(format!(
                "child carries {} hops remaining, expected {expected_remaining}",
                child.delegation_depth_remaining
            )));
        }
        if child.policy_digest != self.policy_digest
            || child.policy_revision != self.policy_revision
        {
            return Err(DelegationError::Widened(
                "child binds a different policy generation".into(),
            ));
        }
        Ok(())
    }
}

/// What the gate records for the worker after checking attenuation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChildGrant {
    pub schema_version: u32,
    pub child_id: String,
    pub parent_id: String,
    /// Canonical hash of the parent envelope at issuance.
    pub parent_hash: String,
    /// The orchestrator that issued this child.
    pub issuer: String,
    /// The worker the child is bound to.
    pub subject: String,
    pub audience: String,
    pub actions: Vec<DeployAction>,
    pub artifacts: Vec<String>,
    pub targets: Vec<String>,
    pub not_before: i64,
    pub expires_at: i64,
    /// Dispatches this child may spend from the root pool.
    pub max_dispatches: u32,
    /// Hops left below this child. One hop from the envelope leaves zero.
    pub delegation_depth_remaining: u8,
    /// The envelope whose shared dispatch pool every sibling spends from.
    pub root_budget_id: String,
    pub policy_digest: String,
    pub policy_revision: u64,
}

impl ChildGrant {
    pub fn validate(&self) -> Result<(), DelegationError> {
        if self.schema_version != DEPLOY_SCHEMA_VERSION {
            return Err(DelegationError::SchemaVersion(self.schema_version));
        }
        if !valid_grant_id(&self.child_id) || !valid_grant_id(&self.parent_id) {
            return Err(DelegationError::Invalid("child_id or parent_id".into()));
        }
        if self.child_id == self.parent_id {
            return Err(DelegationError::Invalid(
                "a child cannot be its own parent".into(),
            ));
        }
        if !crate::deploy::is_sha256_hex(&self.parent_hash) {
            return Err(DelegationError::Invalid("parent_hash".into()));
        }
        if !valid_identity(&self.issuer) || !valid_identity(&self.subject) {
            return Err(DelegationError::Invalid(
                "issuer and subject must be identities".into(),
            ));
        }
        if self.issuer == self.subject {
            return Err(DelegationError::Invalid(
                "a grant cannot be issued to its own issuer".into(),
            ));
        }
        if !valid_grant_id(&self.root_budget_id) {
            return Err(DelegationError::Invalid("root_budget_id".into()));
        }
        if self.audience.is_empty() {
            return Err(DelegationError::Invalid("audience".into()));
        }
        sorted_unique_actions(&self.actions, "child")?;
        sorted_unique_artifacts(&self.artifacts, "child")?;
        sorted_unique_targets(&self.targets, MAX_TARGETS_PER_APPROVAL, "child")?;
        check_window(self.not_before, self.expires_at, "child")?;
        check_dispatches(self.max_dispatches, "child")?;
        if self.delegation_depth_remaining > MAX_GRANT_DELEGATION_DEPTH {
            return Err(DelegationError::DepthExceeded {
                depth: self.delegation_depth_remaining,
                permitted: MAX_GRANT_DELEGATION_DEPTH,
            });
        }
        if !crate::deploy::is_sha256_hex(&self.policy_digest) {
            return Err(DelegationError::Invalid("policy_digest".into()));
        }
        Ok(())
    }

    pub fn hash_hex(&self) -> String {
        hash_record(self)
    }

    pub fn permits(&self, action: DeployAction, artifact: &str, target: &str) -> bool {
        self.actions.contains(&action)
            && self.artifacts.iter().any(|a| a == artifact)
            && self.targets.iter().any(|t| t == target)
    }
}

/// The accepted policy a dispatch is checked against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyBinding {
    pub digest: String,
    pub revision: u64,
}

/// One envelope plus one child, checked for a single dispatch.
#[derive(Debug, Clone, Copy)]
pub struct GrantChain<'a> {
    pub envelope: &'a OperatorEnvelope,
    pub child: &'a ChildGrant,
}

impl<'a> GrantChain<'a> {
    pub fn new(envelope: &'a OperatorEnvelope, child: &'a ChildGrant) -> Self {
        Self { envelope, child }
    }

    /// Full check at dispatch time: both records well formed, the child a
    /// strict narrowing of the envelope, both inside their window now, and
    /// both still bound to the policy the gate currently accepts. A stale
    /// cached parent allow is not enough; a policy change invalidates the
    /// chain until the operator reissues.
    pub fn validate(&self, now: i64, policy: &PolicyBinding) -> Result<(), DelegationError> {
        self.envelope.validate()?;
        self.child.validate()?;
        self.envelope.check_child(self.child)?;
        if now < self.envelope.not_before || now >= self.envelope.expires_at {
            return Err(DelegationError::OutsideWindow);
        }
        if now < self.child.not_before || now >= self.child.expires_at {
            return Err(DelegationError::OutsideWindow);
        }
        if policy.digest != self.envelope.policy_digest
            || policy.revision != self.envelope.policy_revision
            || policy.digest != self.child.policy_digest
            || policy.revision != self.child.policy_revision
        {
            return Err(DelegationError::PolicyChanged);
        }
        Ok(())
    }

    /// The exact typed request must satisfy the child and every ancestor.
    /// Checking the child alone would let a record that lost a constraint at
    /// issuance widen later, so both are consulted.
    pub fn permits(
        &self,
        action: DeployAction,
        artifact: &str,
        target: &str,
    ) -> Result<(), DelegationError> {
        if !self.child.permits(action, artifact, target) {
            return Err(DelegationError::OutsideGrant(format!(
                "child does not permit {} on {target} with artifact {artifact}",
                action.tool_id()
            )));
        }
        if !self.envelope.permits(action, artifact, target) {
            return Err(DelegationError::OutsideGrant(format!(
                "envelope does not permit {} on {target} with artifact {artifact}",
                action.tool_id()
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ART: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const ART2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const POLICY: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    fn envelope() -> OperatorEnvelope {
        OperatorEnvelope {
            schema_version: DEPLOY_SCHEMA_VERSION,
            envelope_id: "env-1".into(),
            issuer: "operator".into(),
            subject: "orchestrator".into(),
            delegate_to: "worker".into(),
            audience: "gate.prod".into(),
            actions: vec![DeployAction::Apply],
            artifacts: vec![ART.into()],
            targets: vec!["target-a".into()],
            not_before: 1_000,
            expires_at: 1_600,
            max_dispatches: 1,
            max_delegation_depth: 1,
            policy_digest: POLICY.into(),
            policy_revision: 7,
        }
    }

    fn child(parent: &OperatorEnvelope) -> ChildGrant {
        ChildGrant {
            schema_version: DEPLOY_SCHEMA_VERSION,
            child_id: "child-1".into(),
            parent_id: parent.envelope_id.clone(),
            parent_hash: parent.hash_hex(),
            issuer: parent.subject.clone(),
            subject: parent.delegate_to.clone(),
            audience: parent.audience.clone(),
            actions: parent.actions.clone(),
            artifacts: parent.artifacts.clone(),
            targets: parent.targets.clone(),
            not_before: parent.not_before,
            expires_at: parent.expires_at,
            max_dispatches: 1,
            delegation_depth_remaining: 0,
            root_budget_id: parent.envelope_id.clone(),
            policy_digest: parent.policy_digest.clone(),
            policy_revision: parent.policy_revision,
        }
    }

    fn policy() -> PolicyBinding {
        PolicyBinding {
            digest: POLICY.into(),
            revision: 7,
        }
    }

    #[test]
    fn a_narrowing_child_passes_and_permits_the_reviewed_request() {
        let env = envelope();
        let kid = child(&env);
        env.validate().unwrap();
        kid.validate().unwrap();
        env.check_child(&kid).unwrap();
        let chain = GrantChain::new(&env, &kid);
        chain.validate(1_200, &policy()).unwrap();
        chain.permits(DeployAction::Apply, ART, "target-a").unwrap();
    }

    #[test]
    fn widening_a_target_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.targets = vec!["target-b".into()];
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn adding_a_second_target_is_refused() {
        let env = OperatorEnvelope {
            targets: vec!["target-a".into(), "target-b".into()],
            ..envelope()
        };
        let mut kid = child(&env);
        kid.targets = vec!["target-a".into(), "target-b".into()];
        // The envelope permits both, but this version allows one target per
        // grant, so the child's own shape check refuses it.
        assert!(matches!(kid.validate(), Err(DelegationError::Invalid(_))));
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Invalid(_))
        ));
    }

    #[test]
    fn substituting_the_artifact_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.artifacts = vec![ART2.into()];
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn escalating_apply_to_remove_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.actions = vec![DeployAction::Remove];
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn a_later_expiry_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.expires_at = env.expires_at + 1;
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn an_earlier_start_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.not_before = env.not_before - 1;
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn asking_for_more_dispatches_is_refused() {
        let env = OperatorEnvelope {
            max_dispatches: 1,
            ..envelope()
        };
        let mut kid = child(&env);
        kid.max_dispatches = 2;
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn a_deeper_delegation_than_the_envelope_allows_is_refused() {
        let env = OperatorEnvelope {
            max_delegation_depth: 0,
            ..envelope()
        };
        let kid = child(&env);
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::DepthExceeded { .. })
        ));
        let mut env = envelope();
        env.max_delegation_depth = 1;
        let mut kid = child(&env);
        kid.delegation_depth_remaining = 1;
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn changing_audience_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.audience = "gate.dev".into();
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::Widened(_))
        ));
    }

    #[test]
    fn a_worker_that_was_not_registered_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.subject = "someone-else".into();
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::AncestryMismatch(_))
        ));
    }

    #[test]
    fn a_child_issued_by_the_worker_itself_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.issuer = "other-orchestrator".into();
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::AncestryMismatch(_))
        ));
    }

    #[test]
    fn a_forged_parent_hash_is_refused() {
        let env = envelope();
        let mut kid = child(&env);
        kid.parent_hash = ART2.into();
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::AncestryMismatch(_))
        ));
    }

    #[test]
    fn a_child_cannot_spend_another_envelopes_pool() {
        let env = envelope();
        let mut kid = child(&env);
        kid.root_budget_id = "env-2".into();
        assert!(matches!(
            env.check_child(&kid),
            Err(DelegationError::AncestryMismatch(_))
        ));
    }

    #[test]
    fn a_policy_change_invalidates_the_chain() {
        let env = envelope();
        let kid = child(&env);
        let chain = GrantChain::new(&env, &kid);
        chain.validate(1_200, &policy()).unwrap();
        let moved = PolicyBinding {
            digest: POLICY.into(),
            revision: 8,
        };
        assert_eq!(
            chain.validate(1_200, &moved),
            Err(DelegationError::PolicyChanged)
        );
    }

    #[test]
    fn expiry_blocks_a_later_dispatch() {
        let env = envelope();
        let kid = child(&env);
        let chain = GrantChain::new(&env, &kid);
        assert_eq!(
            chain.validate(1_600, &policy()),
            Err(DelegationError::OutsideWindow)
        );
        assert_eq!(
            chain.validate(999, &policy()),
            Err(DelegationError::OutsideWindow)
        );
    }

    #[test]
    fn the_chain_refuses_a_request_outside_the_child() {
        let env = OperatorEnvelope {
            targets: vec!["target-a".into(), "target-b".into()],
            ..envelope()
        };
        let mut kid = child(&env);
        kid.targets = vec!["target-a".into()];
        let chain = GrantChain::new(&env, &kid);
        assert!(matches!(
            chain.permits(DeployAction::Apply, ART, "target-b"),
            Err(DelegationError::OutsideGrant(_))
        ));
        assert!(matches!(
            chain.permits(DeployAction::Remove, ART, "target-a"),
            Err(DelegationError::OutsideGrant(_))
        ));
    }

    #[test]
    fn targets_must_be_inventory_ids_and_sorted() {
        let mut env = envelope();
        env.targets = vec!["https://target-a.example".into()];
        assert!(matches!(env.validate(), Err(DelegationError::Invalid(_))));
        let mut env = envelope();
        env.targets = vec!["target-b".into(), "target-a".into()];
        assert!(matches!(env.validate(), Err(DelegationError::Invalid(_))));
    }

    #[test]
    fn unknown_fields_are_rejected_by_the_wire_shape() {
        let env = envelope();
        let mut value = serde_json::to_value(&env).unwrap();
        value["wildcard"] = serde_json::json!("*");
        assert!(serde_json::from_value::<OperatorEnvelope>(value).is_err());
    }

    #[test]
    fn a_zero_dispatch_grant_is_refused() {
        let mut env = envelope();
        env.max_dispatches = 0;
        assert!(matches!(env.validate(), Err(DelegationError::Invalid(_))));
    }
}
