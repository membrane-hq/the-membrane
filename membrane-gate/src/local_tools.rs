//! Local-tool authorization: the decision half of the on-device route.
//!
//! The gate today knows one connector family, GitHub (`/v1/tools/invoke`). An
//! app that performs its own effects needs the opposite shape: the gate decides
//! and issues a one-shot capability, the caller performs the effect itself, and
//! the completion comes back to close the receipt.
//!
//! This module is the part of that route that must not be wrong: the decision
//! rules, and the capability that makes an allowed effect un-runnable without a
//! decision. It is deliberately free of I/O and of the HTTP layer so the rules
//! can be tested directly. The route that calls it lives in `server.rs`.
//!
//! Rules, in order, fail-closed at every step:
//!   1. The IAC must allow the model. No model, no call.
//!   2. The IAC must allow the tool for this caller. Out of grant is a refusal
//!      unless the operator marked the tool holdable, in which case it is a
//!      hold for a human, never a silent allow.
//!   3. A holdable tool that is out of grant is only held when the policy names
//!      it. An unnamed tool is denied.
//!   4. An allow carries the policy digest and revision it was decided under, so
//!      the receipt can bind them and a later dispatch can refuse a changed
//!      policy.
//!   5. A capability is bound to the exact tool and argument digest, expires,
//!      and is consumed once. Presenting it twice is an error, not a no-op.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Mutex;

/// What the app asks the gate to authorize. `args_hash` is the sha256 of the
/// canonical serialization of the tool arguments; `args_preview` is bounded and
/// human-readable, for the receipt and the approval sheet.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct LocalToolRequest {
    pub tool: String,
    pub model: String,
    pub pal_id: String,
    pub args_hash: String,
    #[serde(default)]
    pub args_preview: serde_json::Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    Allow,
    Hold,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Decision {
    pub decision: DecisionKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_revision: Option<u64>,
}

impl Decision {
    fn deny(reason: impl Into<String>) -> Self {
        Self {
            decision: DecisionKind::Deny,
            reason: Some(reason.into()),
            policy_digest: None,
            policy_revision: None,
        }
    }
    fn hold(reason: impl Into<String>) -> Self {
        Self {
            decision: DecisionKind::Hold,
            reason: Some(reason.into()),
            policy_digest: None,
            policy_revision: None,
        }
    }
}

/// The caller's grant, as the IAC carries it.
pub trait LocalToolGrant {
    fn tool_allowed(&self, tool: &str) -> bool;
    fn model_allowed(&self, model: &str) -> bool;
}

/// Decide one local tool call.
///
/// `allowed_models` is the operator's registry allowlist; it applies in addition
/// to the grant, exactly as the GitHub route applies both. An empty registry
/// allowlist denies every model, which is the fail-closed default.
pub fn decide<G: LocalToolGrant>(
    req: &LocalToolRequest,
    grant: &G,
    allowed_models: &[String],
    holdable_tools: &[String],
    policy: Option<(&str, u64)>,
) -> Decision {
    if !grant.model_allowed(&req.model) || !allowed_models.iter().any(|m| m == &req.model) {
        return Decision::deny(format!("model not in allowlist: {}", req.model));
    }

    if grant.tool_allowed(&req.tool) {
        let (digest, revision) = match policy {
            Some((digest, revision)) => (Some(digest.to_string()), Some(revision)),
            None => (None, None),
        };
        return Decision {
            decision: DecisionKind::Allow,
            reason: None,
            policy_digest: digest,
            policy_revision: revision,
        };
    }

    if holdable_tools.iter().any(|t| t == &req.tool) {
        return Decision::hold(format!("tool not in grant: {}", req.tool));
    }

    Decision::deny(format!("tool not in grant: {}", req.tool))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CapabilityError {
    Unknown,
    AlreadyUsed,
    Expired,
    Mismatch,
}

impl std::fmt::Display for CapabilityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let text = match self {
            CapabilityError::Unknown => "unknown capability",
            CapabilityError::AlreadyUsed => "capability already used",
            CapabilityError::Expired => "capability expired",
            CapabilityError::Mismatch => "capability does not match this call",
        };
        f.write_str(text)
    }
}

#[derive(Debug, Clone)]
struct Capability {
    tool: String,
    args_hash: String,
    expires_at: i64,
    used: bool,
}

/// One-shot capabilities. Held in memory only: a capability that survives a
/// restart would let a stale decision authorize a new effect, so a restart
/// invalidates every outstanding one. The app then re-asks, which is cheap.
#[derive(Debug, Default)]
pub struct CapabilityStore {
    inner: Mutex<HashMap<String, Capability>>,
}

impl CapabilityStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a capability for an allowed call. The token is 32 random bytes,
    /// hex encoded; it never leaves the process that decided.
    pub fn issue(&self, tool: &str, args_hash: &str, now: i64, ttl_secs: i64) -> String {
        // A fresh secp256k1 secret is 32 bytes of OS randomness, and the crate
        // already depends on nostr, so no new dependency is needed for this.
        let token = nostr::Keys::generate().secret_key().to_secret_hex();
        let mut map = self.inner.lock().expect("capability store poisoned");
        map.insert(
            token.clone(),
            Capability {
                tool: tool.to_string(),
                args_hash: args_hash.to_string(),
                expires_at: now.saturating_add(ttl_secs),
                used: false,
            },
        );
        token
    }

    /// Consume a capability for exactly the call it was issued for.
    pub fn consume(
        &self,
        token: &str,
        tool: &str,
        args_hash: &str,
        now: i64,
    ) -> Result<(), CapabilityError> {
        let mut map = self.inner.lock().expect("capability store poisoned");
        let entry = map.get_mut(token).ok_or(CapabilityError::Unknown)?;
        if entry.used {
            return Err(CapabilityError::AlreadyUsed);
        }
        if now >= entry.expires_at {
            return Err(CapabilityError::Expired);
        }
        if entry.tool != tool || entry.args_hash != args_hash {
            return Err(CapabilityError::Mismatch);
        }
        entry.used = true;
        Ok(())
    }

    /// Drop expired entries. Called opportunistically by the route.
    pub fn prune(&self, now: i64) {
        let mut map = self.inner.lock().expect("capability store poisoned");
        map.retain(|_, c| now < c.expires_at && !c.used);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Grant {
        tools: Vec<&'static str>,
        models: Vec<&'static str>,
    }

    impl LocalToolGrant for Grant {
        fn tool_allowed(&self, tool: &str) -> bool {
            self.tools.contains(&tool)
        }
        fn model_allowed(&self, model: &str) -> bool {
            self.models.contains(&model)
        }
    }

    fn req(tool: &str, model: &str) -> LocalToolRequest {
        LocalToolRequest {
            tool: tool.into(),
            model: model.into(),
            pal_id: "pal-1".into(),
            args_hash: "a".repeat(64),
            args_preview: serde_json::json!({"query": "rust"}),
        }
    }

    fn models() -> Vec<String> {
        vec!["sha256:abc".to_string()]
    }

    #[test]
    fn allowed_tool_is_allowed_and_binds_the_policy() {
        let g = Grant {
            tools: vec!["web_search"],
            models: vec!["sha256:abc"],
        };
        let d = decide(
            &req("web_search", "sha256:abc"),
            &g,
            &models(),
            &[],
            Some(("digest-1", 7)),
        );
        assert_eq!(d.decision, DecisionKind::Allow);
        assert_eq!(d.policy_digest.as_deref(), Some("digest-1"));
        assert_eq!(d.policy_revision, Some(7));
    }

    #[test]
    fn model_outside_the_registry_allowlist_is_denied_even_if_the_grant_allows_it() {
        let g = Grant {
            tools: vec!["web_search"],
            models: vec!["sha256:abc"],
        };
        let d = decide(&req("web_search", "sha256:abc"), &g, &[], &[], None);
        assert_eq!(d.decision, DecisionKind::Deny);
        assert!(d.reason.unwrap().contains("model not in allowlist"));
    }

    #[test]
    fn out_of_grant_tool_is_denied() {
        let g = Grant {
            tools: vec!["calculate"],
            models: vec!["sha256:abc"],
        };
        let d = decide(&req("read_url", "sha256:abc"), &g, &models(), &[], None);
        assert_eq!(d.decision, DecisionKind::Deny);
    }

    #[test]
    fn holdable_tool_outside_the_grant_is_held_not_denied() {
        let g = Grant {
            tools: vec!["calculate"],
            models: vec!["sha256:abc"],
        };
        let d = decide(
            &req("read_url", "sha256:abc"),
            &g,
            &models(),
            &["read_url".to_string()],
            None,
        );
        assert_eq!(d.decision, DecisionKind::Hold);
    }

    #[test]
    fn capability_is_single_use() {
        let store = CapabilityStore::new();
        let token = store.issue("web_search", "h1", 100, 60);
        assert_eq!(store.consume(&token, "web_search", "h1", 100), Ok(()));
        assert_eq!(
            store.consume(&token, "web_search", "h1", 100),
            Err(CapabilityError::AlreadyUsed)
        );
    }

    #[test]
    fn capability_is_bound_to_the_exact_call() {
        let store = CapabilityStore::new();
        let token = store.issue("web_search", "h1", 100, 60);
        assert_eq!(
            store.consume(&token, "read_url", "h1", 100),
            Err(CapabilityError::Mismatch)
        );
        assert_eq!(
            store.consume(&token, "web_search", "h2", 100),
            Err(CapabilityError::Mismatch)
        );
    }

    #[test]
    fn expired_and_unknown_capabilities_are_refused() {
        let store = CapabilityStore::new();
        let token = store.issue("web_search", "h1", 100, 60);
        assert_eq!(
            store.consume(&token, "web_search", "h1", 160),
            Err(CapabilityError::Expired)
        );
        assert_eq!(
            store.consume("nope", "web_search", "h1", 100),
            Err(CapabilityError::Unknown)
        );
    }

    #[test]
    fn prune_drops_expired_and_used() {
        let store = CapabilityStore::new();
        let a = store.issue("web_search", "h1", 100, 60);
        let b = store.issue("web_search", "h2", 100, 600);
        store.consume(&a, "web_search", "h1", 100).unwrap();
        assert_eq!(store.len(), 2);
        store.prune(200);
        assert_eq!(store.len(), 1);
        assert_eq!(
            store.consume(&b, "web_search", "h2", 200),
            Ok(()),
            "the unexpired capability survives the prune"
        );
    }
}
