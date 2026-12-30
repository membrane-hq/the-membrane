//! Gate-mediated delegation: the envelope store and child issuance (slice 1b-i).
//!
//! [`OperatorEnvelope`] records are installed by the operator; an orchestrator
//! asks the gate for a child by naming its parent and the narrower constraints
//! it wants. [`issue_child`] is the whole decision: the parent exists, is not
//! revoked, is live now, was issued under the policy the gate currently
//! accepts, and the requested child is a strict narrowing of it. The child ID
//! is derived from the delegation operation ID, so retrying the same request
//! after a restart resolves to the same record instead of minting a second
//! grant.
//!
//! This module does not authenticate the caller, journal the operation or
//! expose an HTTP route. Those are the next piece; a caller here is already
//! assumed to be the envelope subject.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::delegation::{
    ChildGrant, DelegationError, DeployAction, OperatorEnvelope, PolicyBinding,
    MAX_GRANT_DELEGATION_DEPTH,
};
use crate::deploy::DEPLOY_SCHEMA_VERSION;
use crate::operations::OperationJournal;

/// Marker suffix for a revoked envelope.
const REVOKED_SUFFIX: &str = ".revoked";
/// Child grants live beside the envelopes that authorized them.
const CHILDREN_DIR: &str = "children";
/// Envelope records are small; refuse anything that is not.
const MAX_ENVELOPE_BYTES: u64 = 64 * 1024;

#[derive(Debug, Error)]
pub enum IssuanceError {
    #[error("unsupported delegation schema version: {0}")]
    SchemaVersion(u32),
    #[error("invalid delegation request: {0}")]
    InvalidRequest(String),
    #[error("unknown envelope: {0}")]
    UnknownEnvelope(String),
    #[error("caller {0} is not the envelope subject")]
    NotTheSubject(String),
    #[error("envelope is revoked: {0}")]
    EnvelopeRevoked(String),
    #[error("envelope is not live at this time: {0}")]
    EnvelopeInactive(String),
    #[error(transparent)]
    Delegation(#[from] DelegationError),
    #[error("envelope store error: {0}")]
    Store(String),
}

/// A directory of operator-installed envelopes plus their revocation markers.
#[derive(Debug, Clone)]
pub struct EnvelopeStore {
    root: PathBuf,
}

impl EnvelopeStore {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, IssuanceError> {
        let root = root.into();
        fs::create_dir_all(&root).map_err(|e| IssuanceError::Store(e.to_string()))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn children_dir(&self) -> Result<PathBuf, IssuanceError> {
        let dir = self.root.join(CHILDREN_DIR);
        fs::create_dir_all(&dir).map_err(|e| IssuanceError::Store(e.to_string()))?;
        Ok(dir)
    }

    fn child_path(&self, child_id: &str) -> Result<PathBuf, IssuanceError> {
        if !valid_id(child_id) {
            return Err(IssuanceError::InvalidRequest(format!(
                "not a child grant ID: {child_id}"
            )));
        }
        Ok(self.children_dir()?.join(format!("{child_id}.json")))
    }

    /// Persist an issued child. An existing record is never replaced: a
    /// different child under the same ID would mean the operation ID was
    /// reused, which issuance already refuses.
    pub fn install_child(&self, child: &ChildGrant) -> Result<(), IssuanceError> {
        child.validate()?;
        let path = self.child_path(&child.child_id)?;
        if path.exists() {
            if self.get_child(&child.child_id)? == *child {
                return Ok(());
            }
            return Err(IssuanceError::Store(format!(
                "child {} is already recorded with different contents",
                child.child_id
            )));
        }
        write_atomic(&path, &serde_json::to_vec_pretty(child).map_err(store_err)?)
    }

    pub fn get_child(&self, child_id: &str) -> Result<ChildGrant, IssuanceError> {
        let path = self.child_path(child_id)?;
        let meta = fs::metadata(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => {
                IssuanceError::UnknownEnvelope(format!("child {child_id}"))
            }
            _ => IssuanceError::Store(e.to_string()),
        })?;
        if meta.len() > MAX_ENVELOPE_BYTES {
            return Err(IssuanceError::Store(format!(
                "child {child_id} exceeds {MAX_ENVELOPE_BYTES} bytes"
            )));
        }
        let bytes = fs::read(&path).map_err(store_err)?;
        let child: ChildGrant = serde_json::from_slice(&bytes)
            .map_err(|e| IssuanceError::Store(format!("child {child_id}: {e}")))?;
        child.validate()?;
        Ok(child)
    }

    fn record_path(&self, envelope_id: &str) -> Result<PathBuf, IssuanceError> {
        if !valid_id(envelope_id) {
            return Err(IssuanceError::InvalidRequest(format!(
                "not an envelope ID: {envelope_id}"
            )));
        }
        Ok(self.root.join(format!("{envelope_id}.json")))
    }

    fn revoked_path(&self, envelope_id: &str) -> Result<PathBuf, IssuanceError> {
        Ok(self.root.join(format!("{envelope_id}{REVOKED_SUFFIX}")))
    }

    /// Install an envelope. An existing record is never replaced: changing
    /// authority means revoking the old envelope and installing a new one, so
    /// a child that bound the old hash cannot silently inherit new limits.
    pub fn install(&self, envelope: &OperatorEnvelope) -> Result<(), IssuanceError> {
        envelope.validate()?;
        let path = self.record_path(&envelope.envelope_id)?;
        if path.exists() {
            let existing = self.get(&envelope.envelope_id)?;
            if existing == *envelope {
                return Ok(());
            }
            return Err(IssuanceError::Store(format!(
                "envelope {} is already installed with different contents",
                envelope.envelope_id
            )));
        }
        write_atomic(
            &path,
            &serde_json::to_vec_pretty(envelope).map_err(store_err)?,
        )
    }

    pub fn get(&self, envelope_id: &str) -> Result<OperatorEnvelope, IssuanceError> {
        let path = self.record_path(envelope_id)?;
        let meta = fs::metadata(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => IssuanceError::UnknownEnvelope(envelope_id.into()),
            _ => IssuanceError::Store(e.to_string()),
        })?;
        if meta.len() > MAX_ENVELOPE_BYTES {
            return Err(IssuanceError::Store(format!(
                "envelope {envelope_id} exceeds {MAX_ENVELOPE_BYTES} bytes"
            )));
        }
        let bytes = fs::read(&path).map_err(store_err)?;
        let envelope: OperatorEnvelope = serde_json::from_slice(&bytes)
            .map_err(|e| IssuanceError::Store(format!("envelope {envelope_id}: {e}")))?;
        envelope.validate()?;
        Ok(envelope)
    }

    /// Revoke an envelope. Revocation blocks new child issuance; it does not
    /// recall a child that was already issued (the dispatch path checks the
    /// revocation marker too, in the next piece).
    pub fn revoke(&self, envelope_id: &str, at: i64) -> Result<(), IssuanceError> {
        let _ = self.get(envelope_id)?;
        let path = self.revoked_path(envelope_id)?;
        if path.exists() {
            return Ok(());
        }
        write_atomic(&path, at.to_string().as_bytes())
    }

    pub fn revoked_at(&self, envelope_id: &str) -> Result<Option<i64>, IssuanceError> {
        let path = self.revoked_path(envelope_id)?;
        match fs::read_to_string(&path) {
            Ok(text) => Ok(Some(text.trim().parse::<i64>().map_err(|_| {
                IssuanceError::Store(format!("revocation marker for {envelope_id} is unreadable"))
            })?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(IssuanceError::Store(e.to_string())),
        }
    }

    pub fn is_revoked(&self, envelope_id: &str) -> Result<bool, IssuanceError> {
        Ok(self.revoked_at(envelope_id)?.is_some())
    }
}

/// What the orchestrator asks for. Every constraint is explicit; the audience
/// and the policy binding come from the envelope, so a caller cannot choose
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRequest {
    pub schema_version: u32,
    /// Stable operation ID for this delegation; a retry resolves to the same
    /// child rather than minting another.
    pub operation_id: String,
    pub parent_id: String,
    /// The registered worker the child is bound to.
    pub subject: String,
    pub actions: Vec<DeployAction>,
    pub artifacts: Vec<String>,
    pub targets: Vec<String>,
    pub not_before: i64,
    pub expires_at: i64,
    pub max_dispatches: u32,
}

impl DelegationRequest {
    fn validate(&self) -> Result<(), IssuanceError> {
        if self.schema_version != DEPLOY_SCHEMA_VERSION {
            return Err(IssuanceError::SchemaVersion(self.schema_version));
        }
        if !valid_id(&self.operation_id) {
            return Err(IssuanceError::InvalidRequest(
                "operation_id must be 1-128 identifier bytes".into(),
            ));
        }
        if !valid_id(&self.parent_id) {
            return Err(IssuanceError::InvalidRequest("parent_id".into()));
        }
        if !valid_id(&self.subject) {
            return Err(IssuanceError::InvalidRequest("subject".into()));
        }
        Ok(())
    }

    /// The child ID this request resolves to. Deterministic in the operation
    /// ID, so a retry after a restart lands on the same record.
    pub fn child_id(&self) -> String {
        format!("{}-{}", self.parent_id, self.operation_id)
    }
}

/// Issue the child the request asks for, or refuse it. The caller is already
/// authenticated as the envelope subject; this function decides authority.
pub fn issue_child(
    store: &EnvelopeStore,
    request: &DelegationRequest,
    policy: &PolicyBinding,
    now: i64,
) -> Result<ChildGrant, IssuanceError> {
    request.validate()?;
    let envelope = store.get(&request.parent_id)?;
    if store.is_revoked(&envelope.envelope_id)? {
        return Err(IssuanceError::EnvelopeRevoked(envelope.envelope_id));
    }
    if now < envelope.not_before || now >= envelope.expires_at {
        return Err(IssuanceError::EnvelopeInactive(envelope.envelope_id));
    }
    if policy.digest != envelope.policy_digest || policy.revision != envelope.policy_revision {
        return Err(IssuanceError::Delegation(DelegationError::PolicyChanged));
    }
    if envelope.max_delegation_depth == 0 {
        return Err(IssuanceError::Delegation(DelegationError::DepthExceeded {
            depth: 1,
            permitted: 0,
        }));
    }
    let child_id = request.child_id();
    if !valid_id(&child_id) || child_id.len() > 128 {
        return Err(IssuanceError::InvalidRequest(
            "derived child ID is not a valid identifier".into(),
        ));
    }
    let child = ChildGrant {
        schema_version: DEPLOY_SCHEMA_VERSION,
        child_id,
        parent_id: envelope.envelope_id.clone(),
        parent_hash: envelope.hash_hex(),
        issuer: envelope.subject.clone(),
        subject: request.subject.clone(),
        audience: envelope.audience.clone(),
        actions: request.actions.clone(),
        artifacts: request.artifacts.clone(),
        targets: request.targets.clone(),
        not_before: request.not_before,
        expires_at: request.expires_at,
        max_dispatches: request.max_dispatches,
        delegation_depth_remaining: envelope.max_delegation_depth.saturating_sub(1),
        root_budget_id: envelope.envelope_id.clone(),
        policy_digest: envelope.policy_digest.clone(),
        policy_revision: envelope.policy_revision,
    };
    // The same attenuation, ancestry and shape checks a dispatch would run,
    // applied before the record exists.
    child.validate()?;
    envelope.check_child(&child)?;
    debug_assert!(envelope.max_delegation_depth <= MAX_GRANT_DELEGATION_DEPTH);
    Ok(child)
}

/// Journal-backed issuance: the reservation, the decision and the outcome
/// record. A caller that retries the same operation ID gets the same child;
/// a caller that reuses the ID for different constraints is refused.
pub struct DelegationService {
    store: EnvelopeStore,
    operations: Arc<OperationJournal>,
}

impl DelegationService {
    pub fn new(store: EnvelopeStore, operations: Arc<OperationJournal>) -> Self {
        Self { store, operations }
    }

    pub fn store(&self) -> &EnvelopeStore {
        &self.store
    }

    pub fn issue(
        &self,
        caller: &str,
        scope: &str,
        request: &DelegationRequest,
        policy: &PolicyBinding,
        now: i64,
    ) -> Result<ChildGrant, IssuanceError> {
        request.validate()?;
        let envelope = self.store.get(&request.parent_id)?;
        if envelope.subject != caller {
            return Err(IssuanceError::NotTheSubject(caller.to_string()));
        }
        // A recorded operation is re-validated, never re-reserved: issuance has
        // no external effect, so a replay is safe and a changed request is not.
        if let Some(recorded) = self
            .operations
            .recorded_grant(caller, &request.operation_id)
            .map_err(store_err)?
        {
            if recorded != *request {
                return Err(IssuanceError::InvalidRequest(
                    "operation ID was already used for a different delegation".into(),
                ));
            }
            let child = issue_child(&self.store, &recorded, policy, now)?;
            self.store.install_child(&child)?;
            return Ok(child);
        }
        let path = self
            .operations
            .reserve_grant_in_scope(caller, scope, request)
            .map_err(store_err)?;
        match issue_child(&self.store, request, policy, now) {
            Ok(child) => {
                // The child is durable before the reservation closes, so a
                // crash between the two leaves a record to reconcile against
                // rather than a grant nobody can find.
                self.store.install_child(&child)?;
                self.operations.finish(&path, true).map_err(store_err)?;
                Ok(child)
            }
            Err(err) => {
                self.operations.finish_refused(&path).map_err(store_err)?;
                Err(err)
            }
        }
    }
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn store_err(e: impl std::fmt::Display) -> IssuanceError {
    IssuanceError::Store(e.to_string())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), IssuanceError> {
    let parent = path
        .parent()
        .ok_or_else(|| IssuanceError::Store("path has no parent".into()))?;
    let tmp = parent.join(format!(
        ".tmp-{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("record")
    ));
    {
        let mut file = fs::File::create(&tmp).map_err(store_err)?;
        file.write_all(bytes).map_err(store_err)?;
        file.sync_all().map_err(store_err)?;
    }
    fs::rename(&tmp, path).map_err(store_err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::MAX_DISPATCHES_PER_GRANT;

    const ART: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const ART2: &str = "2222222222222222222222222222222222222222222222222222222222222222";
    const POLICY: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let base = std::env::temp_dir().join(format!(
                "membrane-delegation-{tag}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir_all(&base).unwrap();
            Self(base)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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
            targets: vec!["target-a".into(), "target-b".into()],
            not_before: 1_000,
            expires_at: 1_600,
            max_dispatches: 1,
            max_delegation_depth: 1,
            policy_digest: POLICY.into(),
            policy_revision: 7,
        }
    }

    fn request() -> DelegationRequest {
        DelegationRequest {
            schema_version: DEPLOY_SCHEMA_VERSION,
            operation_id: "deleg-1".into(),
            parent_id: "env-1".into(),
            subject: "worker".into(),
            actions: vec![DeployAction::Apply],
            artifacts: vec![ART.into()],
            targets: vec!["target-a".into()],
            not_before: 1_000,
            expires_at: 1_400,
            max_dispatches: 1,
        }
    }

    fn policy() -> PolicyBinding {
        PolicyBinding {
            digest: POLICY.into(),
            revision: 7,
        }
    }

    fn store_with_envelope() -> (TempDir, EnvelopeStore) {
        let dir = TempDir::new("issue");
        let store = EnvelopeStore::open(&dir.0).unwrap();
        store.install(&envelope()).unwrap();
        (dir, store)
    }

    #[test]
    fn issuance_produces_a_narrowed_child_bound_to_the_envelope() {
        let (_dir, store) = store_with_envelope();
        let child = issue_child(&store, &request(), &policy(), 1_200).unwrap();
        assert_eq!(child.child_id, "env-1-deleg-1");
        assert_eq!(child.parent_id, "env-1");
        assert_eq!(child.parent_hash, envelope().hash_hex());
        assert_eq!(child.issuer, "orchestrator");
        assert_eq!(child.subject, "worker");
        assert_eq!(child.audience, "gate.prod");
        assert_eq!(child.targets, vec!["target-a".to_string()]);
        assert_eq!(child.root_budget_id, "env-1");
        assert_eq!(child.delegation_depth_remaining, 0);
        assert_eq!(child.policy_revision, 7);
    }

    #[test]
    fn a_request_wider_than_the_envelope_is_refused() {
        let (_dir, store) = store_with_envelope();
        let mut wider = request();
        wider.targets = vec!["target-c".into()];
        assert!(matches!(
            issue_child(&store, &wider, &policy(), 1_200),
            Err(IssuanceError::Delegation(DelegationError::Widened(_)))
        ));
        let mut swapped = request();
        swapped.artifacts = vec![ART2.into()];
        assert!(matches!(
            issue_child(&store, &swapped, &policy(), 1_200),
            Err(IssuanceError::Delegation(DelegationError::Widened(_)))
        ));
        let mut later = request();
        later.expires_at = 1_601;
        assert!(matches!(
            issue_child(&store, &later, &policy(), 1_200),
            Err(IssuanceError::Delegation(DelegationError::Widened(_)))
        ));
        let mut greedy = request();
        greedy.max_dispatches = MAX_DISPATCHES_PER_GRANT;
        assert!(matches!(
            issue_child(&store, &greedy, &policy(), 1_200),
            Err(IssuanceError::Delegation(DelegationError::Widened(_)))
        ));
    }

    #[test]
    fn a_request_for_an_unregistered_worker_is_refused() {
        let (_dir, store) = store_with_envelope();
        let mut other = request();
        other.subject = "stranger".into();
        assert!(matches!(
            issue_child(&store, &other, &policy(), 1_200),
            Err(IssuanceError::Delegation(
                DelegationError::AncestryMismatch(_)
            ))
        ));
    }

    #[test]
    fn an_unknown_envelope_is_refused() {
        let (_dir, store) = store_with_envelope();
        let mut missing = request();
        missing.parent_id = "env-404".into();
        assert!(matches!(
            issue_child(&store, &missing, &policy(), 1_200),
            Err(IssuanceError::UnknownEnvelope(_))
        ));
    }

    #[test]
    fn a_revoked_envelope_stops_issuance() {
        let (_dir, store) = store_with_envelope();
        store.revoke("env-1", 1_100).unwrap();
        assert!(store.is_revoked("env-1").unwrap());
        assert_eq!(store.revoked_at("env-1").unwrap(), Some(1_100));
        assert!(matches!(
            issue_child(&store, &request(), &policy(), 1_200),
            Err(IssuanceError::EnvelopeRevoked(_))
        ));
    }

    #[test]
    fn an_expired_envelope_stops_issuance() {
        let (_dir, store) = store_with_envelope();
        assert!(matches!(
            issue_child(&store, &request(), &policy(), 1_600),
            Err(IssuanceError::EnvelopeInactive(_))
        ));
        assert!(matches!(
            issue_child(&store, &request(), &policy(), 999),
            Err(IssuanceError::EnvelopeInactive(_))
        ));
    }

    #[test]
    fn a_policy_change_stops_issuance() {
        let (_dir, store) = store_with_envelope();
        let moved = PolicyBinding {
            digest: POLICY.into(),
            revision: 8,
        };
        assert!(matches!(
            issue_child(&store, &request(), &moved, 1_200),
            Err(IssuanceError::Delegation(DelegationError::PolicyChanged))
        ));
    }

    #[test]
    fn the_same_operation_id_resolves_to_the_same_child() {
        let (_dir, store) = store_with_envelope();
        let first = issue_child(&store, &request(), &policy(), 1_200).unwrap();
        let again = issue_child(&store, &request(), &policy(), 1_300).unwrap();
        assert_eq!(first, again);
        let mut other = request();
        other.operation_id = "deleg-2".into();
        let second = issue_child(&store, &other, &policy(), 1_200).unwrap();
        assert_ne!(first.child_id, second.child_id);
    }

    #[test]
    fn envelopes_round_trip_and_never_silently_replace() {
        let (_dir, store) = store_with_envelope();
        assert_eq!(store.get("env-1").unwrap(), envelope());
        store.install(&envelope()).unwrap();
        let mut changed = envelope();
        changed.targets = vec!["target-a".into()];
        assert!(matches!(
            store.install(&changed),
            Err(IssuanceError::Store(_))
        ));
        assert_eq!(store.get("env-1").unwrap(), envelope());
    }

    #[test]
    fn envelope_ids_cannot_escape_the_store_directory() {
        let (_dir, store) = store_with_envelope();
        let mut escape = request();
        escape.parent_id = "../etc/passwd".into();
        assert!(matches!(
            issue_child(&store, &escape, &policy(), 1_200),
            Err(IssuanceError::InvalidRequest(_))
        ));
        assert!(matches!(
            store.get("../secrets"),
            Err(IssuanceError::InvalidRequest(_))
        ));
    }

    #[test]
    fn unknown_fields_in_the_request_are_rejected() {
        let req = request();
        let mut value = serde_json::to_value(&req).unwrap();
        value["audience"] = serde_json::json!("gate.dev");
        assert!(serde_json::from_value::<DelegationRequest>(value).is_err());
    }
}

#[cfg(test)]
mod service_tests {
    use super::*;
    use crate::delegation::MAX_DISPATCHES_PER_GRANT;

    const ART: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const POLICY: &str = "3333333333333333333333333333333333333333333333333333333333333333";

    struct Fixture {
        _dir: PathBuf,
        service: DelegationService,
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self._dir);
        }
    }

    fn fixture() -> Fixture {
        let base = std::env::temp_dir().join(format!(
            "membrane-delegation-service-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = EnvelopeStore::open(base.join("envelopes")).unwrap();
        store.install(&envelope()).unwrap();
        let journal = Arc::new(OperationJournal::new(base.join("operations")));
        Fixture {
            _dir: base,
            service: DelegationService::new(store, journal),
        }
    }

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
            targets: vec!["target-a".into(), "target-b".into()],
            not_before: 1_000,
            expires_at: 1_600,
            max_dispatches: 1,
            max_delegation_depth: 1,
            policy_digest: POLICY.into(),
            policy_revision: 7,
        }
    }

    fn request() -> DelegationRequest {
        DelegationRequest {
            schema_version: DEPLOY_SCHEMA_VERSION,
            operation_id: "deleg-1".into(),
            parent_id: "env-1".into(),
            subject: "worker".into(),
            actions: vec![DeployAction::Apply],
            artifacts: vec![ART.into()],
            targets: vec!["target-a".into()],
            not_before: 1_000,
            expires_at: 1_400,
            max_dispatches: 1,
        }
    }

    fn policy() -> PolicyBinding {
        PolicyBinding {
            digest: POLICY.into(),
            revision: 7,
        }
    }

    fn journal_lines(f: &Fixture) -> usize {
        let path = f._dir.join("operations").join("journal.jsonl");
        fs::read_to_string(path)
            .map(|text| text.lines().count())
            .unwrap_or(0)
    }

    #[test]
    fn issuance_reserves_and_closes_one_operation() {
        let f = fixture();
        let child = f
            .service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_200)
            .unwrap();
        assert_eq!(child.child_id, "env-1-deleg-1");
        // One intent plus one outcome.
        assert_eq!(journal_lines(&f), 2);
        assert!(f.service.operations.unresolved_grants().unwrap().is_empty());
    }

    #[test]
    fn a_replay_returns_the_same_child_without_new_journal_records() {
        let f = fixture();
        let first = f
            .service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_200)
            .unwrap();
        let before = journal_lines(&f);
        let again = f
            .service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_250)
            .unwrap();
        assert_eq!(first, again);
        assert_eq!(journal_lines(&f), before);
    }

    #[test]
    fn reusing_an_operation_id_for_different_constraints_is_refused() {
        let f = fixture();
        f.service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_200)
            .unwrap();
        let mut changed = request();
        changed.targets = vec!["target-b".into()];
        assert!(matches!(
            f.service
                .issue("orchestrator", "delegation", &changed, &policy(), 1_200),
            Err(IssuanceError::InvalidRequest(_))
        ));
    }

    #[test]
    fn a_caller_that_is_not_the_envelope_subject_is_refused() {
        let f = fixture();
        assert!(matches!(
            f.service
                .issue("worker", "delegation", &request(), &policy(), 1_200),
            Err(IssuanceError::NotTheSubject(_))
        ));
        assert_eq!(journal_lines(&f), 0);
    }

    #[test]
    fn a_refused_delegation_closes_the_operation_as_refused() {
        let f = fixture();
        let mut wider = request();
        wider.max_dispatches = MAX_DISPATCHES_PER_GRANT;
        assert!(matches!(
            f.service
                .issue("orchestrator", "delegation", &wider, &policy(), 1_200),
            Err(IssuanceError::Delegation(_))
        ));
        assert_eq!(journal_lines(&f), 2);
        assert!(f.service.operations.unresolved_grants().unwrap().is_empty());
        // The replay still refuses: the recorded request is re-validated.
        assert!(matches!(
            f.service
                .issue("orchestrator", "delegation", &wider, &policy(), 1_300),
            Err(IssuanceError::Delegation(_))
        ));
        assert_eq!(journal_lines(&f), 2);
    }

    #[test]
    fn an_issued_child_is_persisted_and_readable() {
        let f = fixture();
        let child = f
            .service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_200)
            .unwrap();
        let stored = f.service.store().get_child("env-1-deleg-1").unwrap();
        assert_eq!(stored, child);
        assert_eq!(stored.parent_hash, envelope().hash_hex());
    }

    #[test]
    fn a_child_record_is_never_silently_replaced() {
        let f = fixture();
        let child = f
            .service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_200)
            .unwrap();
        f.service.store().install_child(&child).unwrap();
        let mut different = child.clone();
        different.max_dispatches = 2;
        assert!(matches!(
            f.service.store().install_child(&different),
            Err(IssuanceError::Store(_))
        ));
        assert_eq!(f.service.store().get_child("env-1-deleg-1").unwrap(), child);
    }

    #[test]
    fn an_unknown_or_traversing_child_id_is_refused() {
        let f = fixture();
        assert!(matches!(
            f.service.store().get_child("env-1-missing"),
            Err(IssuanceError::UnknownEnvelope(_))
        ));
        assert!(matches!(
            f.service.store().get_child("../envelopes/env-1"),
            Err(IssuanceError::InvalidRequest(_))
        ));
    }

    #[test]
    fn a_revocation_between_issuance_and_replay_stops_the_replay() {
        let f = fixture();
        f.service
            .issue("orchestrator", "delegation", &request(), &policy(), 1_200)
            .unwrap();
        f.service.store().revoke("env-1", 1_250).unwrap();
        assert!(matches!(
            f.service
                .issue("orchestrator", "delegation", &request(), &policy(), 1_260),
            Err(IssuanceError::EnvelopeRevoked(_))
        ));
    }
}
