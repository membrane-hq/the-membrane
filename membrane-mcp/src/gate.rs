//! Downstream client for the Membrane gate.
//!
//! The adapter holds the caller key and the operator-issued IAC. Every tool
//! call is signed fresh (per-call proof, fresh nonce) and POSTed to
//! `/v1/tools/invoke`. The caller audience is per-gate-process, so it is
//! read from the gate's `/health` handoff at startup and re-read once if the
//! gate rejects a proof as unauthenticated (the gate restarted case). A
//! refusal for any other reason is never retried. Writes are never automatically retried.

use crate::config::GateConfig;
use membrane_core::caller::CallerProof;
use membrane_core::iac::IntentAuthorizationCredential;
use membrane_gate::github::ToolInvokeRequest;
use serde::Serialize;
use std::sync::Arc;
use tokio::sync::RwLock;

/// What the gate said, surfaced to the MCP client verbatim. Transport success
/// is not enough: a 200 here can still sit next to a refused decision in the
/// journal, and a non-200 is the gate's answer, not the adapter's.
#[derive(Debug, Clone)]
pub struct GateCall {
    pub status: u16,
    pub body: serde_json::Value,
    /// Receipt evidence headers (`x-membrane-*`), when present.
    pub evidence: Vec<(String, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum GateError {
    #[error("gate unreachable or unhealthy: {0}")]
    Transport(String),
    #[error("caller key or IAC unusable: {0}")]
    Credentials(String),
}

pub struct GateClient {
    http: reqwest::Client,
    base: String,
    gate_pubkey: String,
    iac_b64: String,
    iac: IntentAuthorizationCredential,
    caller_keys: nostr::Keys,
    model: String,
    audience: RwLock<Arc<str>>,
}

/// The request type is the gate's own `ToolInvokeRequest`: the caller proof
/// signs its exact serialization, so a mirror struct could silently drift
/// out of proof alignment.
fn issue_read_request(
    model: &str,
    owner: &str,
    repo: &str,
    issue_number: u64,
) -> ToolInvokeRequest {
    ToolInvokeRequest {
        tool: membrane_gate::github::TOOL_GITHUB_ISSUE_READ.to_string(),
        operation_id: None,
        model: model.to_string(),
        owner: owner.to_string(),
        repo: repo.to_string(),
        issue_number: Some(issue_number),
        pull_number: None,
        body: None,
        commit_title: None,
    }
}

impl GateClient {
    /// Load credentials, verify the IAC against the pinned operator key, and
    /// confirm the gate is up and its live audience belongs to that key.
    /// Fails fast: `serve` must not start against a silent or foreign gate.
    pub async fn connect(cfg: &GateConfig) -> anyhow::Result<Self> {
        let iac_text = std::fs::read_to_string(&cfg.iac_path)?;
        let iac: IntentAuthorizationCredential = serde_json::from_str(&iac_text)?;
        iac.verify_signature(&cfg.pubkey)
            .map_err(|e| anyhow::anyhow!("IAC signature does not match gate.pubkey: {e}"))?;
        let key_text = std::fs::read_to_string(&cfg.caller_key_path)?;
        let caller_keys = nostr::Keys::parse(key_text.trim())
            .map_err(|e| anyhow::anyhow!("caller key unreadable: {e}"))?;
        let bound = iac.caller_pubkey.as_deref().unwrap_or("");
        if bound != caller_keys.public_key().to_hex() {
            anyhow::bail!(
                "caller key does not match the IAC's caller binding; the grant and the key belong together"
            );
        }
        use base64::Engine;
        let client = Self {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .build()?,
            base: cfg.url.trim_end_matches('/').to_string(),
            gate_pubkey: cfg.pubkey.clone(),
            iac_b64: base64::engine::general_purpose::STANDARD.encode(&iac_text),
            iac,
            caller_keys,
            model: cfg.model.clone(),
            audience: RwLock::new(Arc::from("")),
        };
        let audience = client.fetch_audience().await?;
        *client.audience.write().await = audience.into();
        Ok(client)
    }

    /// The live caller audience from the gate's health handoff, pinned to the
    /// configured operator key so a lookalike gate cannot substitute its own.
    async fn fetch_audience(&self) -> Result<String, GateError> {
        let health: serde_json::Value = self
            .http
            .get(format!("{}/health", self.base))
            .send()
            .await
            .map_err(|e| GateError::Transport(e.to_string()))?
            .json()
            .await
            .map_err(|e| GateError::Transport(e.to_string()))?;
        let audience = health["caller_audience"]
            .as_str()
            .ok_or_else(|| GateError::Transport("gate health lacks caller_audience".into()))?;
        if !audience.starts_with(&format!("{}:", self.gate_pubkey)) {
            return Err(GateError::Transport(
                "gate caller audience is not pinned to gate.pubkey".into(),
            ));
        }
        Ok(audience.to_string())
    }

    /// One read of one GitHub issue through the gate.
    pub async fn issue_read(
        &self,
        owner: &str,
        repo: &str,
        issue_number: u64,
    ) -> Result<GateCall, GateError> {
        let req = issue_read_request(&self.model, owner, repo, issue_number);
        let call = self.post(&req).await?;
        if call.status == 403 && is_identity_failure(&call.body) {
            // The gate restarts on its own schedule; its caller audience is
            // per-process. Refresh once and sign again. Refusals for any
            // other reason (tool, repo, grant window) are final.
            let fresh = self.fetch_audience().await?;
            *self.audience.write().await = fresh.into();
            return self.post(&req).await;
        }
        Ok(call)
    }

    pub async fn comment(&self, args: crate::mcp::CommentArgs) -> Result<GateCall, GateError> {
        // Read the pinned process audience before a write, not by retrying a
        // dispatched write. A restart in the gap produces the gate's refusal.
        let audience = self.fetch_audience().await?;
        let req = ToolInvokeRequest {
            tool: membrane_gate::github::TOOL_GITHUB_COMMENT.to_string(),
            operation_id: Some(args.operation_id),
            model: self.model.clone(),
            owner: args.owner,
            repo: args.repo,
            issue_number: Some(args.issue_number),
            pull_number: None,
            body: Some(args.body),
            commit_title: None,
        };
        self.post_with_audience(&req, &audience).await
    }

    async fn post<T: Serialize>(&self, req: &T) -> Result<GateCall, GateError> {
        let audience = self.audience.read().await.clone();
        self.post_with_audience(req, &audience).await
    }

    async fn post_with_audience<T: Serialize>(
        &self,
        req: &T,
        audience: &str,
    ) -> Result<GateCall, GateError> {
        let nonce = hex::encode(rand::random::<[u8; 32]>());
        let proof = CallerProof::sign(
            &self.caller_keys,
            audience,
            "/v1/tools/invoke",
            req,
            &self.iac,
            now_secs(),
            nonce,
        )
        .map_err(|e| GateError::Credentials(e.to_string()))?;
        let response = self
            .http
            .post(format!("{}/v1/tools/invoke", self.base))
            .header("x-membrane-iac", &self.iac_b64)
            .header(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).map_err(|e| GateError::Credentials(e.to_string()))?,
            )
            .json(req)
            .send()
            .await
            .map_err(|e| GateError::Transport(e.to_string()))?;
        let status = response.status().as_u16();
        let evidence = response
            .headers()
            .iter()
            .filter(|(k, _)| k.as_str().starts_with("x-membrane-"))
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|v| (k.as_str().to_string(), v.to_string()))
            })
            .collect();
        let body = response
            .json()
            .await
            .unwrap_or_else(|_| serde_json::json!({"error": "gate returned a non-JSON body"}));
        Ok(GateCall {
            status,
            body,
            evidence,
        })
    }
}

fn is_identity_failure(body: &serde_json::Value) -> bool {
    body["error"]["message"]
        .as_str()
        .map(|e| e.contains("caller authentication failed"))
        .unwrap_or(false)
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
