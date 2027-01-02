use std::sync::Arc;

use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json,
};
use membrane_core::iac::IntentAuthorizationCredential;
use membrane_core::rollup::cp_hash_hex;
use membrane_core::{SessionChainState, ALERT_REASON_DELTA_T_EXCEEDED};
use serde_json::json;
use tokio::sync::Mutex;
use tracing::{info, warn};

use crate::deploy::DeployRequest;
use crate::github::{is_github_tool, GitHubConnector, ToolInvokeRequest};
use crate::proxy::{ChatRequest, ChatResponse, LlmProxy};
use crate::watchdog::spawn_delta_t_watchdog;
use crate::{Gate, GateError, RouterSessionRequest};

/// Per-turn attestation receipt returned to chat clients.
#[derive(Debug, Clone)]
pub struct SessionReceipt {
    pub scope_id: String,
    pub session_nonce: u64,
    pub cp_hash: String,
    pub context_merkle_root: String,
    pub parent_cp_hash: String,
    pub bus_event_id: Option<String>,
    pub policy_digest: Option<String>,
    pub policy_revision: Option<u64>,
}

#[derive(Clone)]
pub struct GateServerState {
    pub gate: Arc<Gate>,
    pub proxy: Arc<LlmProxy>,
    pub default_iac: Option<IntentAuthorizationCredential>,
    pub session_chain: Arc<Mutex<SessionChainState>>,
    /// GitHub connector (operator installs). Demo dashboard does not use this.
    pub github: Arc<GitHubConnector>,
    /// Deploy connector for `deploy.apply` / `deploy.remove`. None means deploy
    /// calls fail closed; no real executor ships until the executor slice, so
    /// the CLI does not construct one yet.
    pub deploy: Option<Arc<crate::deploy::DeployConnector>>,
    pub operations: Arc<crate::operations::OperationJournal>,
    pub audit: Arc<crate::audit::AuditLog>,
    /// Paid Routstr calls. None means the spend route is off and denies everything.
    pub spend: Option<Arc<crate::routstr::SpendService>>,
    /// Approval gates. None means out-of-scope tool calls are blocked, never held.
    pub approvals: Option<Arc<crate::approval::ApprovalStore>>,
    /// Gate-mediated delegation. None means the delegation route fails closed,
    /// exactly like an unconfigured deploy connector.
    pub delegation: Option<Arc<crate::delegation_issue::DelegationService>>,
}

pub async fn run_gate_server(state: GateServerState, listen: &str) -> anyhow::Result<()> {
    // Dedicated loopback-only telemetry listener, never the production write router.
    let audit_listen =
        std::env::var("MEMBRANE_AUDIT_LISTEN").unwrap_or_else(|_| "127.0.0.1:8788".into());
    let listener = tokio::net::TcpListener::bind(listen).await?;
    let audit_task = crate::audit::bind(state.clone(), &audit_listen).await?;
    spawn_delta_t_watchdog(
        state.gate.clone(),
        state.session_chain.clone(),
        state.operations.clone(),
    );
    let report = crate::reconciliation::reconcile(&state).await?;
    warn!(
        unresolved = report["operations"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0),
        legacy = report["legacy_reservations"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0),
        "startup operation reconciliation; inspect loopback /operations (no retries)"
    );
    // Invalid alarm settings stop startup; they never silently disable alarms.
    let alarm_config = crate::alarm::AlarmConfig::from_env().map_err(anyhow::Error::msg)?;
    crate::alarm::spawn_alarm_task(state.audit.clone(), state.gate.clone(), alarm_config);

    let app = axum::Router::new()
        .route("/health", get(health))
        .route("/v1/operator/iac", post(operator_iac))
        .route("/v1/chat/completions", post(chat_completions))
        .route("/v1/tools/invoke", post(tools_invoke))
        .route("/v1/deploy/invoke", post(deploy_invoke))
        .route("/v1/grants/delegate", post(grants_delegate))
        .route("/v1/spend/chat", post(spend_chat))
        .route("/v1/approvals", get(approvals_list))
        .route("/v1/approvals/{id}/decision", post(approvals_decide))
        .with_state(state);

    info!(listen = %listen, "membrane gate listening");
    let result = axum::serve(listener, app).await;
    audit_task.abort();
    result?;
    Ok(())
}

async fn operator_iac(
    State(state): State<GateServerState>,
    headers: HeaderMap,
    Json(request): Json<crate::oidc::OperatorIacRequest>,
) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "operator.iac.issue").await {
        return response;
    }
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "));
    let Some(token) = token else {
        let err = GateError::IdentityAuthentication("operator bearer token required".into());
        record_denied(&state, &err, "operator.iac.issue");
        return gate_error_response(err);
    };
    let parent = state.session_chain.lock().await.last_cp_hash.clone();
    match state
        .gate
        .issue_operator_iac(token, &request, &parent)
        .await
    {
        Ok((operator, iac)) => {
            state.audit.record_authenticated(
                "allow",
                "operator_oidc",
                state.gate.publisher_pubkey_hex(),
                Some(iac.scope_id.clone()),
                "operator.iac.issue",
                None,
                Some(operator),
            );
            Json(iac).into_response()
        }
        Err(err) => {
            record_denied(&state, &err, "operator.iac.issue");
            gate_error_response(err)
        }
    }
}

async fn health(State(state): State<GateServerState>) -> impl IntoResponse {
    let now = now_secs();
    let chain = state.session_chain.lock().await;
    let delta_t_secs = state.gate.registry().delta_t_secs;
    let last_cp_age_secs = chain.last_router_cp_age_secs(now);
    let router_stale = chain.is_router_stale(now, delta_t_secs);
    let active_scope = chain.active_scope_id.clone();
    let degraded_scope = chain.degraded_scope_id.clone();

    let journal = state.operations.unresolved();
    let deploy_journal = state.operations.unresolved_deploys();
    let recovery = state.operations.recover(&state.gate.publisher_pubkey_hex());
    let journal_blocked = recovery
        .as_ref()
        .map(|r| !r.pending.is_empty())
        .unwrap_or(true);
    Json(json!({
        "journal_available": journal.is_ok() && deploy_journal.is_ok() && recovery.is_ok(),
        "journal_dispatch_blocked": journal_blocked,
        "unresolved_operations": journal.as_ref().map(|v| v.len()).ok(),
        "unresolved_deploy_operations": deploy_journal.as_ref().map(|v| v.len()).ok(),
        "status": if router_stale || degraded_scope.is_some() || journal_blocked { "degraded" } else { "ok" },
        "gate": "membrane-phase-0",
        "caller_audience": state.gate.caller_audience(),
        "delta_t_secs": delta_t_secs,
        "last_cp_age_secs": last_cp_age_secs,
        "router_stale": router_stale,
        "active_scope_id": active_scope,
        "degraded_scope_id": degraded_scope,
        "degraded_reason": chain.degraded_reason,
        "siem_export": match state.gate.siem_export() {
            Some(e) => serde_json::to_value(e.status()).unwrap_or(json!({"enabled": true})),
            None => json!({"enabled": false}),
        },
        "github_connector": {
            "repo_allowlist": state.gate.registry().github_repo_allowlist,
            "token_configured": state.github.config().has_token(),
        },
        "edge_auth": {
            "enabled": state.gate.edge_auth().is_some(),
        },
    }))
}

async fn chat_completions(
    State(state): State<GateServerState>,
    headers: HeaderMap,
    request: Result<Json<ChatRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "chat").await {
        return response;
    }
    let req = match request {
        Ok(Json(req)) => req,
        Err(rejection) => {
            record_denied(
                &state,
                &GateError::Registry("invalid JSON request".into()),
                "chat",
            );
            return rejection.into_response();
        }
    };
    if let Ok(iac) = load_iac(&headers, state.default_iac.as_ref()) {
        if let Some(response) =
            trip_canary(&state, &headers, &iac, Some(&req.model), None, "chat").await
        {
            return response;
        }
    }
    let mut identity = None;
    let authorization = (|| {
        let iac = load_iac(&headers, state.default_iac.as_ref())?;
        let proof = load_caller_proof(&headers)?;
        identity = Some(state.gate.authenticate_caller(
            &iac,
            &proof,
            "/v1/chat/completions",
            &req,
            now_secs(),
        )?);
        state
            .gate
            .authorize_identity(identity.as_deref().unwrap(), &iac, &req.model, None)
    })();
    if let Err(err) = authorization {
        if identity.is_some() {
            // An authenticated caller refused by its grant (revoked, window,
            // scope) still leaves a signed blocked receipt; unauthenticated
            // failures stay in the local audit log only.
            publish_blocked_receipt(&state, &headers, Some(&req.model), None, &err).await;
        }
        record_denied_identity(&state, &err, "chat", identity);
        return gate_error_response(err);
    }
    let mut authorized = false;
    match handle_chat(&state, &headers, &req, &mut authorized).await {
        Ok((resp, receipt)) => chat_success_response(resp, &receipt),
        Err(err) => {
            if !authorized {
                record_denied_identity(&state, &err, "chat", identity.clone());
                // Only a refusal before dispatch earns a blocked receipt. Once
                // the intent checkpoint is published and dispatch began, a
                // failed model call is not "blocked": the receipt chain would
                // contradict itself. Mirrors the tools/deploy paths, which
                // record post-dispatch failures as uncertain, never blocked.
                publish_blocked_receipt(&state, &headers, Some(&req.model), None, &err).await;
            }
            gate_error_response(err)
        }
    }
}

async fn tools_invoke(
    State(state): State<GateServerState>,
    headers: HeaderMap,
    request: Result<Json<ToolInvokeRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "tool").await {
        return response;
    }
    let req = match request {
        Ok(Json(req)) => req,
        Err(rejection) => {
            record_denied(
                &state,
                &GateError::Registry("invalid JSON request".into()),
                "tool",
            );
            return rejection.into_response();
        }
    };
    if let Ok(iac) = load_iac(&headers, state.default_iac.as_ref()) {
        if let Some(response) = trip_canary(
            &state,
            &headers,
            &iac,
            Some(&req.model),
            Some(&req.tool),
            "tool",
        )
        .await
        {
            return response;
        }
    }
    let mut identity = None;
    let authorization = (|| {
        let iac = load_iac(&headers, state.default_iac.as_ref())?;
        let proof = load_caller_proof(&headers)?;
        identity = Some(state.gate.authenticate_caller(
            &iac,
            &proof,
            "/v1/tools/invoke",
            &req,
            now_secs(),
        )?);
        state.gate.authorize_identity(
            identity.as_deref().unwrap(),
            &iac,
            &req.model,
            Some((
                req.tool.as_str(),
                format!("{}/{}", req.owner, req.repo).as_str(),
            )),
        )
    })();
    if let Err(err) = authorization {
        if let Some(caller) = identity.as_deref() {
            if let Some(response) = hold_or_resume(&state, &headers, &req, caller, &err).await {
                return response;
            }
            publish_blocked_receipt(&state, &headers, Some(&req.model), Some(&req.tool), &err)
                .await;
        }
        record_denied_identity(&state, &err, "tool", identity);
        return gate_error_response(err);
    }
    dispatch_tool_invoke(&state, &headers, &req, identity, None).await
}

async fn dispatch_tool_invoke(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &ToolInvokeRequest,
    identity: Option<String>,
    approval: Option<&crate::approval::Approval>,
) -> Response {
    let mut authorized = false;
    match handle_tool_invoke_with(state, headers, req, &mut authorized, approval).await {
        Ok((body, receipt)) => tool_success_response(body, &receipt),
        Err(err) => {
            if !authorized {
                record_denied_identity(state, &err, "tool", identity.clone());
            }
            if authorized {
                // Dispatch has begun. Do not describe an upstream or journal
                // failure as a blocked action, or invite a blind write retry.
                return (StatusCode::BAD_GATEWAY, Json(json!({
                    "ok": false, "status": "uncertain", "operation_id": req.operation_id,
                    "error": err.to_string(), "message": "Reconcile upstream before retrying this operation."
                }))).into_response();
            }
            publish_blocked_receipt(state, headers, Some(&req.model), Some(&req.tool), &err).await;
            gate_error_response(err)
        }
    }
}

/// An authenticated caller's call was refused because the tool is not in its grant. If the
/// operator marked the tool holdable, hold the call for a human decision, or run it once if
/// an operator already approved this exact call. Returns None when approval gates do not apply.
async fn hold_or_resume(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &ToolInvokeRequest,
    caller: &str,
    err: &GateError,
) -> Option<Response> {
    use crate::approval::Resolution;
    let store = state.approvals.as_ref()?;
    let policy = state.gate.registry().approval.as_ref()?;
    if !matches!(err, GateError::ToolDenied(t) if *t == req.tool) || !policy.holds(&req.tool) {
        return None;
    }
    let iac = load_iac(headers, state.default_iac.as_ref()).ok()?;
    let now = now_secs();
    let target = format!("{}/{}", req.owner, req.repo);
    let fail = |state: &GateServerState, e: GateError| {
        record_denied_identity(state, &e, "tool", Some(caller.to_string()));
        Some(gate_error_response(e))
    };
    // The hold is bound to the IAC and the exact policy in force right now, so
    // a re-issued IAC or a policy change invalidates it.
    let snapshot = match state
        .gate
        .policy_snapshot(&crate::Gate::grant_identity_for(&iac, caller))
    {
        Ok(snapshot) => snapshot,
        Err(e) => return fail(state, e),
    };
    let iac_hash = match iac.hash_hex() {
        Ok(hash) => hash,
        Err(e) => return fail(state, GateError::Registry(e.to_string())),
    };
    let hash =
        match crate::approval::call_hash(caller, &iac.scope_id, &iac_hash, &snapshot.digest, req) {
            Ok(h) => h,
            Err(e) => return fail(state, e),
        };
    match store.resolve(&hash, now) {
        Err(e) => fail(state, e),
        Ok(Resolution::Approved(approval)) => {
            // One-shot grant: everything except the tool is checked again now.
            if let Err(e) = state.gate.authorize_identity_approved(
                caller,
                &iac,
                &req.model,
                (&req.tool, &target),
                now,
            ) {
                return fail(state, e);
            }
            record_approval_event(state, "approval.consumed", &approval, Some(caller));
            Some(
                dispatch_tool_invoke(
                    state,
                    headers,
                    req,
                    Some(caller.to_string()),
                    Some(&approval),
                )
                .await,
            )
        }
        Ok(Resolution::Pending(approval)) => Some(held_response(&approval, now)),
        Ok(Resolution::None) => {
            // Check everything except the tool before asking a human about it.
            if let Err(e) = state.gate.authorize_identity_approved(
                caller,
                &iac,
                &req.model,
                (&req.tool, &target),
                now,
            ) {
                return fail(state, e);
            }
            let request = serde_json::to_value(req).unwrap_or_default();
            let (approval, fresh) = match store.open_hold(
                &hash,
                caller,
                &iac.scope_id,
                &req.tool,
                &target,
                request,
                now,
                policy.ttl_secs,
                &iac_hash,
                &snapshot.digest,
            ) {
                Ok(v) => v,
                Err(e) => return fail(state, e),
            };
            if fresh {
                record_approval_event(state, "approval.held", &approval, Some(caller));
                let reason = format!(
                    "held for approval {}: {} on {}",
                    approval.id, req.tool, target
                );
                publish_blocked_receipt(
                    state,
                    headers,
                    Some(&req.model),
                    Some(&req.tool),
                    &GateError::ToolDenied(reason),
                )
                .await;
            }
            Some(held_response(&approval, now))
        }
    }
}

/// Gate-mediated delegation route. The caller authenticates as itself against
/// this exact typed request; the operator-installed envelope decides what it
/// may hand to a registered worker, and the gate journals the operation so a
/// retry resolves to the same child. No approval is involved: a child is
/// narrower authority, not new authority.
async fn grants_delegate(
    State(state): State<GateServerState>,
    headers: HeaderMap,
    request: Result<
        Json<crate::delegation_issue::DelegationRequest>,
        axum::extract::rejection::JsonRejection,
    >,
) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "delegate").await {
        return response;
    }
    let Some(delegation) = state.delegation.clone() else {
        let err = GateError::Registry("delegation is not configured".into());
        record_denied(&state, &err, "delegate");
        return gate_error_response(err);
    };
    let req = match request {
        Ok(Json(req)) => req,
        Err(rejection) => {
            record_denied(
                &state,
                &GateError::Registry("invalid JSON request".into()),
                "delegate",
            );
            return rejection.into_response();
        }
    };
    let mut identity = None;
    let issued: Result<crate::delegation::ChildGrant, GateError> = (|| {
        let iac = load_iac(&headers, state.default_iac.as_ref())?;
        let proof = load_caller_proof(&headers)?;
        let caller = state.gate.authenticate_caller(
            &iac,
            &proof,
            "/v1/grants/delegate",
            &req,
            now_secs(),
        )?;
        identity = Some(caller.clone());
        let snapshot = state.gate.policy_snapshot(&caller)?;
        let policy = crate::delegation::PolicyBinding {
            digest: snapshot.digest,
            revision: snapshot.revision,
        };
        delegation
            .issue(&caller, "delegation", &req, &policy, now_secs())
            .map_err(|e| GateError::Delegation(e.to_string()))
    })();
    match issued {
        Ok(child) => (StatusCode::OK, Json(child)).into_response(),
        Err(err) => {
            record_denied_identity(&state, &err, "delegate", identity);
            gate_error_response(err)
        }
    }
}

/// Production deploy route: `deploy.apply` / `deploy.remove` with typed fields,
/// the same caller authentication as the GitHub route, deploy-target
/// authorization, an operator hold bound to the exact typed request and a
/// pre-dispatch recheck of policy, caller, time and artifact bytes.
async fn deploy_invoke(
    State(state): State<GateServerState>,
    headers: HeaderMap,
    request: Result<Json<DeployRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "deploy").await {
        return response;
    }
    let req = match request {
        Ok(Json(req)) => req,
        Err(rejection) => {
            record_denied(
                &state,
                &GateError::Registry("invalid JSON request".into()),
                "deploy",
            );
            return rejection.into_response();
        }
    };
    if let Ok(iac) = load_iac(&headers, state.default_iac.as_ref()) {
        if let Some(response) = trip_canary(
            &state,
            &headers,
            &iac,
            Some(&req.model),
            Some(&req.tool),
            "deploy",
        )
        .await
        {
            return response;
        }
    }
    let mut identity = None;
    let authorization: Result<(), GateError> = (|| {
        let iac = load_iac(&headers, state.default_iac.as_ref())?;
        let proof = load_caller_proof(&headers)?;
        let caller =
            state
                .gate
                .authenticate_caller(&iac, &proof, "/v1/deploy/invoke", &req, now_secs())?;
        identity = Some(caller);
        req.validate().map_err(map_deploy_err)?;
        for target in &req.targets {
            state.gate.authorize_deploy_at(
                identity.as_deref().unwrap(),
                &iac,
                &req.model,
                &req.tool,
                target,
                now_secs(),
                false,
            )?;
        }
        Ok(())
    })();
    if let Err(err) = authorization {
        if let Some(caller) = identity.as_deref() {
            if let Some(response) =
                hold_or_resume_deploy(&state, &headers, &req, caller, &err).await
            {
                return response;
            }
            publish_blocked_receipt(&state, &headers, Some(&req.model), Some(&req.tool), &err)
                .await;
        }
        record_denied_identity(&state, &err, "deploy", identity);
        return gate_error_response(err);
    }
    dispatch_deploy_invoke(&state, &headers, &req, identity, None).await
}

/// A deploy call that names a child grant must satisfy that child, its
/// envelope and the policy the gate accepts now, and it must reserve one
/// dispatch from the envelope's shared pool. Without a child grant ID the
/// operator's own caller-bound path is unchanged.
fn authorize_child_grant(
    state: &GateServerState,
    req: &DeployRequest,
    snapshot: Option<&crate::policy_snapshot::PolicySnapshot>,
    caller: &str,
    now: i64,
) -> Result<(), GateError> {
    let Some(child_id) = req.child_grant_id.as_deref() else {
        return Ok(());
    };
    let delegation = state.delegation.as_ref().ok_or_else(|| {
        GateError::Delegation("delegation is not configured for this gate".into())
    })?;
    let store = delegation.store();
    let child = store
        .get_child(child_id)
        .map_err(|e| GateError::Delegation(e.to_string()))?;
    if child.subject != caller {
        return Err(GateError::Delegation(format!(
            "child grant {} is bound to another caller",
            child.child_id
        )));
    }
    let envelope = store
        .get(&child.parent_id)
        .map_err(|e| GateError::Delegation(e.to_string()))?;
    if store
        .is_revoked(&envelope.envelope_id)
        .map_err(|e| GateError::Delegation(e.to_string()))?
    {
        return Err(GateError::Delegation(format!(
            "envelope {} is revoked",
            envelope.envelope_id
        )));
    }
    let snapshot = snapshot.ok_or_else(|| {
        GateError::Delegation("no accepted policy snapshot for this caller".into())
    })?;
    let policy = crate::delegation::PolicyBinding {
        digest: snapshot.digest.clone(),
        revision: snapshot.revision,
    };
    let chain = crate::delegation::GrantChain::new(&envelope, &child);
    chain
        .validate(now, &policy)
        .map_err(|e| GateError::Delegation(e.to_string()))?;
    let action = crate::delegation::DeployAction::from_tool_id(&req.tool)
        .ok_or_else(|| GateError::Delegation(format!("{} is not a deploy action", req.tool)))?;
    for target in &req.targets {
        chain
            .permits(action, &req.artifact_sha256, target)
            .map_err(|e| GateError::Delegation(e.to_string()))?;
    }
    // One dispatch from the envelope's pool, reserved with the operation. A
    // sibling child finds the pool empty rather than spending it twice.
    let operation_key = format!("{caller}:{}", req.operation_id);
    state.operations.reserve_shared_use(
        &child.root_budget_id,
        envelope.max_dispatches,
        &operation_key,
    )?;
    Ok(())
}

async fn dispatch_deploy_invoke(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &DeployRequest,
    identity: Option<String>,
    approval: Option<&crate::approval::Approval>,
) -> Response {
    let mut authorized = false;
    match handle_deploy_invoke(state, headers, req, &mut authorized, approval).await {
        Ok((body, receipt)) => tool_success_response(body, &receipt),
        Err(err) => {
            if !authorized {
                record_denied_identity(state, &err, "deploy", identity.clone());
            }
            if authorized {
                // Dispatch has begun. An executor or journal failure here is an
                // uncertain outcome, never a blocked one; no blind retry.
                return (StatusCode::BAD_GATEWAY, Json(json!({
                    "ok": false, "status": "uncertain", "operation_id": req.operation_id,
                    "error": err.to_string(), "message": "Reconcile target state before retrying this operation."
                }))).into_response();
            }
            publish_blocked_receipt(state, headers, Some(&req.model), Some(&req.tool), &err).await;
            gate_error_response(err)
        }
    }
}

/// Same hold semantics as `hold_or_resume`, bound to the typed deploy request:
/// the approval hash covers every deploy field, the caller, the IAC and the
/// exact policy under which the hold opened. Returns None when approval gates
/// do not apply.
async fn hold_or_resume_deploy(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &DeployRequest,
    caller: &str,
    err: &GateError,
) -> Option<Response> {
    use crate::approval::Resolution;
    let store = state.approvals.as_ref()?;
    let policy = state.gate.registry().approval.as_ref()?;
    if !matches!(err, GateError::ToolDenied(t) if *t == req.tool) || !policy.holds(&req.tool) {
        return None;
    }
    let iac = load_iac(headers, state.default_iac.as_ref()).ok()?;
    let now = now_secs();
    let target = req.targets.join(",");
    let fail = |state: &GateServerState, e: GateError| {
        record_denied_identity(state, &e, "deploy", Some(caller.to_string()));
        Some(gate_error_response(e))
    };
    let snapshot = match state
        .gate
        .policy_snapshot(&crate::Gate::grant_identity_for(&iac, caller))
    {
        Ok(snapshot) => snapshot,
        Err(e) => return fail(state, e),
    };
    let iac_hash = match iac.hash_hex() {
        Ok(hash) => hash,
        Err(e) => return fail(state, GateError::Registry(e.to_string())),
    };
    let hash =
        match crate::approval::call_hash(caller, &iac.scope_id, &iac_hash, &snapshot.digest, req) {
            Ok(h) => h,
            Err(e) => return fail(state, e),
        };
    // Everything except the tool allowlist is checked now and again at dispatch,
    // so an approval never widens scope, channels, model, targets or the window.
    let recheck = |pre_approved: bool| {
        req.targets.iter().try_for_each(|target| {
            state.gate.authorize_deploy_at(
                caller,
                &iac,
                &req.model,
                &req.tool,
                target,
                now,
                pre_approved,
            )
        })
    };
    match store.resolve(&hash, now) {
        Err(e) => fail(state, e),
        Ok(Resolution::Approved(approval)) => {
            if let Err(e) = recheck(true) {
                return fail(state, e);
            }
            record_approval_event(state, "approval.consumed", &approval, Some(caller));
            Some(
                dispatch_deploy_invoke(
                    state,
                    headers,
                    req,
                    Some(caller.to_string()),
                    Some(&approval),
                )
                .await,
            )
        }
        Ok(Resolution::Pending(approval)) => Some(held_response(&approval, now)),
        Ok(Resolution::None) => {
            if let Err(e) = recheck(true) {
                return fail(state, e);
            }
            let request = serde_json::to_value(req).unwrap_or_default();
            let (approval, fresh) = match store.open_hold(
                &hash,
                caller,
                &iac.scope_id,
                &req.tool,
                &target,
                request,
                now,
                policy.ttl_secs,
                &iac_hash,
                &snapshot.digest,
            ) {
                Ok(v) => v,
                Err(e) => return fail(state, e),
            };
            if fresh {
                record_approval_event(state, "approval.held", &approval, Some(caller));
                let reason = format!(
                    "held for approval {}: {} on {}",
                    approval.id, req.tool, target
                );
                publish_blocked_receipt(
                    state,
                    headers,
                    Some(&req.model),
                    Some(&req.tool),
                    &GateError::ToolDenied(reason),
                )
                .await;
            }
            Some(held_response(&approval, now))
        }
    }
}

fn held_response(approval: &crate::approval::Approval, now: i64) -> Response {
    (
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": false,
            "status": "held",
            "approval_id": approval.id,
            "expires_at": approval.expires_at,
            "message": "This call is held for operator approval. Nothing was dispatched. Retry the identical request after approval; the approval covers one call.",
            "approval": approval.view(now),
        })),
    )
        .into_response()
}

fn record_approval_event(
    state: &GateServerState,
    action: &str,
    approval: &crate::approval::Approval,
    identity: Option<&str>,
) {
    state.audit.record_authenticated(
        "hold_or_approval",
        action,
        state.gate.publisher_pubkey_hex(),
        Some(approval.scope_id.clone()),
        action,
        Some(approval.id.clone()),
        identity.map(str::to_string),
    );
}

fn operator_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

/// Operator view of holds. Requires an operator bearer token.
async fn approvals_list(State(state): State<GateServerState>, headers: HeaderMap) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "approval.list").await {
        return response;
    }
    let Some(store) = state.approvals.as_ref() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "message": "approval gates are not enabled"})),
        )
            .into_response();
    };
    let Some(token) = operator_token(&headers) else {
        let err = GateError::IdentityAuthentication("operator bearer token required".into());
        record_denied(&state, &err, "approval.list");
        return gate_error_response(err);
    };
    if let Err(err) = state.gate.authenticate_operator(token).await {
        record_denied(&state, &err, "approval.list");
        return gate_error_response(err);
    }
    let now = now_secs();
    match store.list() {
        Ok(items) => Json(json!({
            "approvals": items.iter().map(|a| a.view(now)).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(err) => gate_error_response(err),
    }
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalDecisionRequest {
    decision: String,
    #[serde(default)]
    note: Option<String>,
}

/// An operator approves or rejects one held call. The decision is recorded as a signed
/// receipt before it takes effect.
async fn approvals_decide(
    State(state): State<GateServerState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    headers: HeaderMap,
    Json(body): Json<ApprovalDecisionRequest>,
) -> Response {
    if let Some(response) = require_edge_assertion(&state, &headers, "approval.decide").await {
        return response;
    }
    let Some(store) = state.approvals.as_ref() else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"ok": false, "message": "approval gates are not enabled"})),
        )
            .into_response();
    };
    let Some(token) = operator_token(&headers) else {
        let err = GateError::IdentityAuthentication("operator bearer token required".into());
        record_denied(&state, &err, "approval.decide");
        return gate_error_response(err);
    };
    let operator = match state.gate.authenticate_operator(token).await {
        Ok(op) => op,
        Err(err) => {
            record_denied(&state, &err, "approval.decide");
            return gate_error_response(err);
        }
    };
    let approve = match body.decision.as_str() {
        "approve" => true,
        "reject" => false,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"ok": false, "message": "decision must be approve or reject"})),
            )
                .into_response();
        }
    };
    if body.note.as_ref().is_some_and(|n| n.len() > 1024) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "message": "note too long"})),
        )
            .into_response();
    }
    let now = now_secs();
    let pending = match store.get(&id) {
        Ok(Some(a)) if a.state == crate::approval::ApprovalState::Pending && !a.is_expired(now) => {
            a
        }
        Ok(_) => {
            return (
                StatusCode::CONFLICT,
                Json(json!({"ok": false, "message": "approval is unknown, decided or expired"})),
            )
                .into_response();
        }
        Err(err) => return gate_error_response(err),
    };
    // Publish the decision receipt first; a failed publication leaves the hold pending.
    let (last_cp_hash, prev_event_id) = {
        let chain = state.session_chain.lock().await;
        (chain.last_cp_hash.clone(), chain.last_event_id.clone())
    };
    let receipt = json!({
        "approval_id": pending.id,
        "decision": body.decision,
        "decided_by": operator.subject,
        "scope_id": pending.scope_id,
        "identity": pending.identity,
        "tool_id": pending.tool,
        "target": pending.target,
        "call_hash": pending.call_hash,
        "note": body.note,
    });
    let event_id = match state
        .gate
        .publish_approval_decision(receipt, now, &last_cp_hash, prev_event_id.as_deref())
        .await
    {
        Ok(id) => id,
        Err(err) => {
            record_denied(&state, &err, "approval.decide");
            return gate_error_response(err);
        }
    };
    match store.decide(&id, approve, &operator.subject, body.note.clone(), now) {
        Ok(updated) => {
            record_approval_event(
                &state,
                if approve {
                    "approval.approved"
                } else {
                    "approval.rejected"
                },
                &updated,
                Some(&operator.subject),
            );
            Json(json!({"ok": true, "bus_event_id": event_id, "approval": updated.view(now)}))
                .into_response()
        }
        Err(err) => gate_error_response(err),
    }
}

/// Body of a paid chat call: the caller's idempotency id plus an ordinary
/// chat-completions body. Budget, limits and rail come from the operator's grant,
/// never from this request.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SpendChatRequest {
    pub operation_id: String,
    #[serde(flatten)]
    pub chat: serde_json::Map<String, serde_json::Value>,
}

fn valid_operation_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Reservation ids are bound to the authenticated caller and scope, so one
/// caller can never collide with or replay another's operation id.
fn spend_reservation_id(identity: &str, scope: &str, operation_id: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(
        format!("membrane-spend-v1\0{identity}\0{scope}\0{operation_id}").as_bytes(),
    ))
}

async fn spend_chat(
    State(state): State<GateServerState>,
    headers: HeaderMap,
    request: Result<Json<SpendChatRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    use crate::routstr::{AdapterError, UNIT};
    use crate::spend::SpendError;
    if let Some(response) = require_edge_assertion(&state, &headers, "spend").await {
        return response;
    }
    let req = match request {
        Ok(Json(req)) => req,
        Err(rejection) => {
            record_denied(
                &state,
                &GateError::Registry("invalid JSON request".into()),
                "spend",
            );
            return rejection.into_response();
        }
    };
    if let Ok(iac) = load_iac(&headers, state.default_iac.as_ref()) {
        if let Some(response) = trip_canary(&state, &headers, &iac, None, None, "spend").await {
            return response;
        }
    }
    let mut identity = None;
    let mut iac_scope = None;
    let mut authorized_policy = None;
    let authorization = (|| {
        let iac = load_iac(&headers, state.default_iac.as_ref())?;
        let proof = load_caller_proof(&headers)?;
        identity = Some(state.gate.authenticate_caller(
            &iac,
            &proof,
            "/v1/spend/chat",
            &req,
            now_secs(),
        )?);
        let model = req
            .chat
            .get("model")
            .and_then(|m| m.as_str())
            .ok_or_else(|| GateError::Registry("request has no model".into()))?;
        iac_scope = Some(iac.scope_id.clone());
        let snapshot = state
            .gate
            .policy_snapshot(&crate::Gate::grant_identity_for(
                &iac,
                identity.as_deref().unwrap(),
            ))?;
        let grant = state
            .gate
            .authorize_spend_with_snapshot(&snapshot, &iac, model, now_secs())?;
        authorized_policy = Some(snapshot);
        Ok(grant)
    })();
    let grant = match authorization {
        Ok(grant) => grant,
        Err(err) => {
            record_denied_identity(&state, &err, "spend", identity);
            return gate_error_response(err);
        }
    };
    let (identity, scope) = (identity.unwrap_or_default(), iac_scope.unwrap_or_default());
    let deny = |state: &GateServerState, why: String| {
        let err = GateError::Spend(why);
        record_denied_identity(state, &err, "spend", Some(identity.clone()));
        gate_error_response(err)
    };
    let Some(service) = state.spend.clone() else {
        return deny(&state, "spend is not configured on this gate".into());
    };
    if !valid_operation_id(&req.operation_id) {
        return deny(
            &state,
            "operation_id must be 1-128 of [A-Za-z0-9._:-]".into(),
        );
    }
    if let Err(e) = service
        .ledger
        .open_budget(&grant.budget, UNIT, grant.budget_cap_msat)
    {
        return deny(&state, format!("budget unavailable: {e}"));
    }
    // The rail call spends under the policy read at authorization. If a
    // registry install changed it since, refuse before any budget is held.
    // There is no signed spend receipt yet; the refusal is audit evidence.
    if let Some(snapshot) = &authorized_policy {
        if let Err(err) = state.gate.dispatch_snapshot(snapshot, &identity) {
            record_denied_identity(&state, &err, "spend", Some(identity.clone()));
            return gate_error_response(err);
        }
    }
    let reservation = spend_reservation_id(&identity, &scope, &req.operation_id);
    let result = service
        .adapter
        .dispatch_with_limit(
            &grant.budget,
            &reservation,
            serde_json::Value::Object(req.chat.clone()),
            Some(grant.per_call_ceiling_msat),
        )
        .await;
    let dispatched = |state: &GateServerState| {
        state.audit.record_authenticated(
            "allow",
            "spend_dispatched",
            state.gate.publisher_pubkey_hex(),
            Some(scope.clone()),
            "spend.chat",
            None,
            Some(identity.clone()),
        );
    };
    match result {
        Ok(done) => {
            dispatched(&state);
            Json(json!({
                "ok": true, "status": "settled", "operation_id": req.operation_id,
                "receipt": done.receipt, "response": done.reply,
            }))
            .into_response()
        }
        Err(AdapterError::Rejected(why)) => {
            dispatched(&state);
            (
                StatusCode::BAD_GATEWAY,
                Json(json!({
                    "ok": false, "status": "rejected", "operation_id": req.operation_id,
                    "message": format!("Rail refused the call and charged nothing: {why}"),
                })),
            )
                .into_response()
        }
        Err(AdapterError::Uncertain(why)) => {
            dispatched(&state);
            (StatusCode::BAD_GATEWAY, Json(json!({
                "ok": false, "status": "uncertain", "operation_id": req.operation_id,
                "error": why, "message": "The call may have been charged. Budget stays held; reconcile before retrying.",
            }))).into_response()
        }
        Err(AdapterError::AlreadyDispatched(_)) => {
            let err = GateError::Spend("operation_id already used".into());
            record_denied_identity(&state, &err, "spend", Some(identity.clone()));
            (StatusCode::CONFLICT, Json(json!({
                "ok": false, "status": "duplicate", "operation_id": req.operation_id,
                "message": "This operation_id was already submitted; it will not be dispatched again.",
            }))).into_response()
        }
        Err(AdapterError::Budget(SpendError::Insufficient { .. })) => {
            let err = GateError::Spend("budget exhausted".into());
            record_denied_identity(&state, &err, "spend", Some(identity.clone()));
            (StatusCode::PAYMENT_REQUIRED, Json(json!({
                "ok": false, "status": "blocked", "message": "Budget cannot cover this call's ceiling.",
            }))).into_response()
        }
        Err(e) => deny(&state, e.to_string()),
    }
}

fn record_allowed(state: &GateServerState, iac: &IntentAuthorizationCredential, action: &str) {
    state.audit.record_authenticated(
        "allow",
        "all_authorization_checks_passed",
        state.gate.publisher_pubkey_hex(),
        Some(iac.scope_id.clone()),
        action,
        None,
        iac.caller_pubkey.clone(),
    );
}
fn record_denied(state: &GateServerState, err: &GateError, action: &str) {
    record_denied_identity(state, err, action, None);
}

/// When the operator pins an edge issuer, every production route must carry a
/// valid assertion from that edge before any IAC, caller-proof or operator
/// check runs. The assertion never substitutes for those checks; it only
/// proves the request traversed the trusted edge. Unauthenticated failures
/// stay audit-only, like missing caller proofs. With no edge configured this
/// is a no-op and behavior is unchanged.
async fn require_edge_assertion(
    state: &GateServerState,
    headers: &HeaderMap,
    action: &str,
) -> Option<Response> {
    let edge = state.gate.edge_auth()?;
    let token = headers
        .get(edge.header_name())
        .and_then(|h| h.to_str().ok());
    let result = match token {
        Some(token) => edge.validate(token).await.map(|_| ()),
        None => Err(GateError::IdentityAuthentication(
            "edge assertion required".into(),
        )),
    };
    if let Err(err) = result {
        record_denied(state, &err, action);
        return Some(gate_error_response(err));
    }
    None
}
fn record_denied_identity(
    state: &GateServerState,
    err: &GateError,
    action: &str,
    identity: Option<String>,
) {
    state.audit.record_authenticated(
        "deny",
        crate::audit::rule(err),
        state.gate.publisher_pubkey_hex(),
        None,
        action,
        crate::audit::subject(err),
        identity,
    );
}

/// A canary credential is a decoy scope ID or caller public key that no
/// legitimate caller holds, planted where a probing agent will find it.
/// Presenting one is proof of probing: refuse the call, sever the scope and
/// leave a signed blocked receipt. The HTTP answer is a generic
/// authentication failure, so the response itself never confirms the
/// tripwire; the blocked receipt, the audit log and the degraded alert carry
/// `canary_trip`. Docs: docs/canary-credentials.md.
async fn trip_canary(
    state: &GateServerState,
    headers: &HeaderMap,
    iac: &IntentAuthorizationCredential,
    model: Option<&str>,
    tool_id: Option<&str>,
    action: &str,
) -> Option<Response> {
    let registry = state.gate.registry();
    let tripped = registry.canary_scope_ids.iter().any(|s| s == &iac.scope_id)
        || iac
            .caller_pubkey
            .as_ref()
            .is_some_and(|key| registry.canary_caller_pubkeys.contains(key));
    if !tripped {
        return None;
    }
    let now = now_secs();
    let (last_cp_hash, prev_event_id) = {
        let mut chain = state.session_chain.lock().await;
        chain.mark_degraded(&iac.scope_id, membrane_core::ALERT_REASON_CANARY_TRIP, now);
        (chain.last_cp_hash.clone(), chain.last_event_id.clone())
    };
    if let Err(err) = state
        .gate
        .publish_alert_degraded(
            &iac.scope_id,
            membrane_core::ALERT_REASON_CANARY_TRIP,
            now,
            &last_cp_hash,
            None,
            prev_event_id.as_deref(),
        )
        .await
    {
        warn!(error = %err, "canary trip alert publication failed");
    }
    let receipt_err = GateError::CanaryTrip(iac.scope_id.clone());
    publish_blocked_receipt(state, headers, model, tool_id, &receipt_err).await;
    record_denied(state, &receipt_err, action);
    Some(gate_error_response(GateError::IdentityAuthentication(
        "credential refused".into(),
    )))
}

/// Signed receipts get the same hygiene as the audit log: no control
/// characters and a bounded length, so upstream or caller-controlled text
/// (for example a model backend's error body) cannot bloat or inject into
/// the published evidence chain.
fn receipt_reason(err: &GateError) -> String {
    err.to_string()
        .chars()
        .filter(|c| !c.is_control())
        .take(256)
        .collect()
}

async fn publish_blocked_receipt(
    state: &GateServerState,
    headers: &HeaderMap,
    model: Option<&str>,
    tool_id: Option<&str>,
    err: &GateError,
) {
    let iac = load_iac(headers, state.default_iac.as_ref()).ok();
    let scope_id = iac.as_ref().map(|iac| iac.scope_id.as_str());
    let iac_hash = iac.as_ref().and_then(|iac| iac.hash_hex().ok());
    let tools = iac
        .as_ref()
        .map(|iac| iac.tool_allowlist.clone())
        .unwrap_or_default();
    let model_id = model.and_then(|m| {
        state
            .gate
            .registry()
            .model_allowlist
            .contains(&m.to_string())
            .then_some(m)
    });
    let (last_cp_hash, prev_event_id) = {
        let chain = state.session_chain.lock().await;
        (chain.last_cp_hash.clone(), chain.last_event_id.clone())
    };

    if let Err(publish_err) = state
        .gate
        .publish_action_blocked(&crate::BlockedAction {
            scope_id,
            model_id,
            tool_id,
            tool_allowlist: &tools,
            iac_hash: iac_hash.as_deref(),
            reason: &receipt_reason(err),
            now: now_secs(),
            last_cp_hash: &last_cp_hash,
            prev_event_id: prev_event_id.as_deref(),
        })
        .await
    {
        warn!(error = %publish_err, "failed to publish blocked-action receipt");
    }
}

async fn handle_chat(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &ChatRequest,
    authorized: &mut bool,
) -> Result<(ChatResponse, SessionReceipt), GateError> {
    let iac = load_iac(headers, state.default_iac.as_ref())?;
    let now = now_secs();

    state.gate.validate_iac(Some(&iac), now)?;
    state.gate.siem_admission()?;

    // One consistent read of the policy for this request. The receipt binds its
    // digest; dispatch refuses the call if the policy has changed since.
    let snapshot = match iac.caller_pubkey.as_deref() {
        Some(identity) => Some(state.gate.policy_snapshot(identity)?),
        None => None,
    };

    let mut chain = state.session_chain.lock().await;
    ensure_live_session(state, &iac, &mut chain, now).await?;

    let parent_cp_hash = chain.next_parent_cp_hash(&iac.parent_cp_hash);
    let session_nonce = chain
        .session_nonce
        .checked_add(1)
        .ok_or_else(|| GateError::Connector("scope nonce exhausted".into()))?;
    let prev_event_id = chain.last_event_id.clone();

    let session_req = RouterSessionRequest {
        model_id: req.model.clone(),
        context_chunks: req
            .messages
            .iter()
            .map(|m| serde_json::to_vec(m).map_err(|e| GateError::Registry(e.to_string())))
            .collect::<Result<_, _>>()?,
        session_nonce,
        parent_cp_hash: parent_cp_hash.clone(),
        scope_id: Some(iac.scope_id.clone()),
        tool_id: None,
        policy_digest: snapshot.as_ref().map(|s| s.digest.clone()),
        policy_revision: snapshot.as_ref().map(|s| s.revision),
    };

    let publication = state.operations.begin_publication()?;
    let outcome = state
        .gate
        .open_router_session(Some(&iac), session_req, now, prev_event_id.as_deref())
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            if !matches!(err, GateError::Bus(_)) {
                state
                    .operations
                    .append(crate::operations::Record::PublicationAborted { token: publication })?;
                *chain = state
                    .operations
                    .recover(&state.gate.publisher_pubkey_hex())?
                    .chain;
            }
            return Err(err);
        }
    };

    let cp_hash = cp_hash_hex(&outcome.event).map_err(GateError::Bus)?;
    state
        .operations
        .append(crate::operations::Record::Checkpoint {
            token: publication,
            caller: iac.caller_pubkey.clone().unwrap_or_default(),
            event: outcome.event.clone(),
            bus_event_id: outcome.bus_event_id.clone(),
        })?;
    chain.session_nonce = session_nonce;
    chain.record_cp(cp_hash.clone(), outcome.bus_event_id.clone(), now);

    let receipt = SessionReceipt {
        scope_id: iac.scope_id.clone(),
        session_nonce,
        cp_hash: cp_hash.clone(),
        context_merkle_root: outcome.context_merkle_root.clone(),
        parent_cp_hash,
        bus_event_id: outcome.bus_event_id.clone(),
        policy_digest: snapshot.as_ref().map(|s| s.digest.clone()),
        policy_revision: snapshot.as_ref().map(|s| s.revision),
    };

    info!(
        scope_id = %iac.scope_id,
        session_nonce,
        cp_hash = %cp_hash,
        "membrane.cp.router published"
    );

    drop(chain);

    // Dispatch under the policy the receipt names: if a registry install or a
    // restart changed it since the intent was published, refuse; the caller
    // retries under a fresh snapshot.
    let caller = iac
        .caller_pubkey
        .as_deref()
        .ok_or_else(|| GateError::IdentityAuthentication("missing caller binding".into()))?;
    let snapshot = snapshot.ok_or_else(|| GateError::Registry("policy snapshot missing".into()))?;
    let fresh = state.gate.dispatch_snapshot(&snapshot, caller)?;
    state
        .gate
        .authorize_with_snapshot(&fresh, &iac, &req.model, None, now_secs(), false)?;
    *authorized = true;
    record_allowed(state, &iac, "chat");
    let response = state.proxy.chat(req).await.map_err(GateError::Bus)?;
    Ok((response, receipt))
}

/// Production tool path: IAC + allowlist + liveness first; GitHub only after allow.
#[cfg(test)]
async fn handle_tool_invoke(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &ToolInvokeRequest,
    authorized: &mut bool,
) -> Result<(serde_json::Value, SessionReceipt), GateError> {
    handle_tool_invoke_with(state, headers, req, authorized, None).await
}

/// `approval` is an operator-approved, already-consumed hold for exactly this call. It
/// waives only the tool-allowlist check, and its evidence is hashed into the receipt.
async fn handle_tool_invoke_with(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &ToolInvokeRequest,
    authorized: &mut bool,
    approval: Option<&crate::approval::Approval>,
) -> Result<(serde_json::Value, SessionReceipt), GateError> {
    let iac = load_iac(headers, state.default_iac.as_ref())?;
    let now = now_secs();

    state.gate.validate_iac(Some(&iac), now)?;
    state.gate.siem_admission()?;

    // One consistent read of the policy for this request. The receipt binds its
    // digest; dispatch refuses the call if the policy has changed since.
    let snapshot = match iac.caller_pubkey.as_deref() {
        Some(identity) => Some(state.gate.policy_snapshot(identity)?),
        None => None,
    };

    if !iac.model_allowed(&req.model) || !state.gate.registry().model_allowlist.contains(&req.model)
    {
        return Err(GateError::ModelDenied(req.model.clone()));
    }

    // Hard block out-of-scope tools before any upstream connector call.
    if approval.is_some() {
        state.gate.validate_iac(Some(&iac), now)?;
    } else {
        state.gate.authorize_tool(&iac, &req.tool, now)?;
    }

    if !is_github_tool(&req.tool) {
        return Err(GateError::Connector(format!(
            "no connector configured for tool '{}'; supported: github.comment, github.merge, github.issue.read",
            req.tool
        )));
    }

    // Repo allowlist + token presence — still before GitHub HTTP.
    state.github.preflight(req).map_err(map_github_err)?;

    // Serialize validation, intent publication and dispatch with sever/staleness changes.
    // The receipt attests the request intent, not a completed upstream effect.
    let mut chain = state.session_chain.lock().await;
    ensure_live_session(state, &iac, &mut chain, now).await?;
    let parent_cp_hash = chain.next_parent_cp_hash(&iac.parent_cp_hash);
    let session_nonce = chain
        .session_nonce
        .checked_add(1)
        .ok_or_else(|| GateError::Connector("scope nonce exhausted".into()))?;
    let prev_event_id = chain.last_event_id.clone();
    let mut context_chunks =
        vec![serde_json::to_vec(req).map_err(|e| GateError::Registry(e.to_string()))?];
    if let Some(a) = approval {
        // The approval is part of what the receipt attests.
        context_chunks.push(
            serde_json::to_vec(&json!({
                "approval_id": a.id,
                "call_hash": a.call_hash,
                "decided_by": a.decided_by,
                "decided_at": a.decided_at,
            }))
            .map_err(|e| GateError::Registry(e.to_string()))?,
        );
    }

    let reservation = if req.tool == crate::github::TOOL_GITHUB_ISSUE_READ {
        None
    } else {
        Some(state.operations.reserve_in_scope(
            iac.caller_pubkey.as_deref().unwrap_or(""),
            &iac.scope_id,
            req,
        )?)
    };
    let publication = state.operations.begin_publication()?;
    let outcome = state
        .gate
        .open_router_session(
            Some(&iac),
            RouterSessionRequest {
                model_id: req.model.clone(),
                context_chunks,
                session_nonce,
                parent_cp_hash: parent_cp_hash.clone(),
                scope_id: Some(iac.scope_id.clone()),
                tool_id: Some(req.tool.clone()),
                policy_digest: snapshot.as_ref().map(|s| s.digest.clone()),
                policy_revision: snapshot.as_ref().map(|s| s.revision),
            },
            now,
            prev_event_id.as_deref(),
        )
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            if !matches!(err, GateError::Bus(_)) {
                state
                    .operations
                    .append(crate::operations::Record::PublicationAborted { token: publication })?;
                *chain = state
                    .operations
                    .recover(&state.gate.publisher_pubkey_hex())?
                    .chain;
            }
            return Err(err);
        }
    };

    let cp_hash = cp_hash_hex(&outcome.event).map_err(GateError::Bus)?;
    state
        .operations
        .append(crate::operations::Record::Checkpoint {
            token: publication,
            caller: iac.caller_pubkey.clone().unwrap_or_default(),
            event: outcome.event.clone(),
            bus_event_id: outcome.bus_event_id.clone(),
        })?;
    chain.session_nonce = session_nonce;
    chain.record_cp(cp_hash.clone(), outcome.bus_event_id.clone(), now);

    let receipt = SessionReceipt {
        scope_id: iac.scope_id.clone(),
        session_nonce,
        cp_hash: cp_hash.clone(),
        context_merkle_root: outcome.context_merkle_root.clone(),
        parent_cp_hash,
        bus_event_id: outcome.bus_event_id.clone(),
        policy_digest: snapshot.as_ref().map(|s| s.digest.clone()),
        policy_revision: snapshot.as_ref().map(|s| s.revision),
    };

    // Publication may have taken time; recheck expiry and scope liveness as well
    // as identity immediately before dispatch, still under the session lock.
    let pre_dispatch = (|| -> Result<(), GateError> {
        state.gate.validate_iac(Some(&iac), now_secs())?;
        state
            .gate
            .check_session_liveness(&chain, &iac.scope_id, now_secs())?;
        let caller = iac
            .caller_pubkey
            .as_deref()
            .ok_or_else(|| GateError::IdentityAuthentication("missing caller binding".into()))?;
        let target = format!("{}/{}", req.owner, req.repo);
        // Dispatch under the policy the receipt names: if a registry install or
        // a restart changed it since the intent was published, refuse; the
        // caller retries under a fresh snapshot.
        let snapshot = snapshot
            .as_ref()
            .ok_or_else(|| GateError::Registry("policy snapshot missing".into()))?;
        let fresh = state.gate.dispatch_snapshot(snapshot, caller)?;
        state.gate.authorize_with_snapshot(
            &fresh,
            &iac,
            &req.model,
            Some((&req.tool, &target)),
            now_secs(),
            approval.is_some(),
        )?;
        Ok(())
    })();
    if let Err(err) = pre_dispatch {
        // Refused before dispatch: close the reservation as refused. Nothing
        // ran upstream, so there is nothing to reconcile.
        if let Some(path) = &reservation {
            state.operations.finish_refused(path)?;
        }
        return Err(err);
    }
    *authorized = true;
    record_allowed(state, &iac, "tool");
    let execution = state.github.execute(req).await;
    if let Some(path) = reservation {
        state.operations.finish(&path, execution.is_ok())?;
    }
    let tool_ctx = execution.map_err(map_github_err)?;

    info!(
        scope_id = %iac.scope_id,
        tool = %req.tool,
        cp_hash = %cp_hash,
        "membrane tool invoke allowed"
    );

    let body = json!({
        "ok": true,
        "status": "allowed",
        "simulation": false,
        "tool": req.tool,
        "model": req.model,
        "owner": req.owner,
        "repo": req.repo,
        "body_sha256": tool_ctx.body_sha256,
        "result": tool_ctx.result,
        "receipt": {
            "scope_id": receipt.scope_id,
            "session_nonce": receipt.session_nonce,
            "cp_hash": receipt.cp_hash,
            "context_merkle_root": receipt.context_merkle_root,
            "parent_cp_hash": receipt.parent_cp_hash,
            "bus_event_id": receipt.bus_event_id,
            "policy_digest": receipt.policy_digest,
            "policy_revision": receipt.policy_revision,
        }
    });

    Ok((body, receipt))
}

/// `approval` is an operator-approved, already-consumed hold for exactly this
/// typed request. It waives only the tool-allowlist check, and its evidence is
/// hashed into the receipt. Mirrors `handle_tool_invoke_with`.
async fn handle_deploy_invoke(
    state: &GateServerState,
    headers: &HeaderMap,
    req: &DeployRequest,
    authorized: &mut bool,
    approval: Option<&crate::approval::Approval>,
) -> Result<(serde_json::Value, SessionReceipt), GateError> {
    let iac = load_iac(headers, state.default_iac.as_ref())?;
    let now = now_secs();

    state.gate.validate_iac(Some(&iac), now)?;
    state.gate.siem_admission()?;

    // One consistent read of the policy for this request. The receipt binds its
    // digest; dispatch refuses the call if the policy has changed since.
    // Resolve policy through the same root grant as the route authorization.
    // The effective caller still owns the request, journal slot and receipt.
    let grant_identity = iac
        .caller_pubkey
        .as_deref()
        .map(|caller| Gate::grant_identity_for(&iac, caller));
    let snapshot = grant_identity
        .as_deref()
        .map(|identity| state.gate.policy_snapshot(identity))
        .transpose()?;

    if !iac.model_allowed(&req.model) || !state.gate.registry().model_allowlist.contains(&req.model)
    {
        return Err(GateError::ModelDenied(req.model.clone()));
    }

    req.validate().map_err(map_deploy_err)?;

    let caller = iac.caller_pubkey.as_deref().unwrap_or("");
    if approval.is_some() {
        state.gate.validate_iac(Some(&iac), now)?;
    } else if let Some(snapshot) = &snapshot {
        for target in &req.targets {
            state.gate.authorize_deploy_with_snapshot(
                snapshot, &iac, &req.model, &req.tool, target, now, false,
            )?;
        }
    }

    // Deploy calls fail closed without a connector; the real executor is a
    // later slice, so production builds do not construct one yet.
    let connector = state.deploy.as_ref().ok_or_else(|| {
        GateError::Connector(format!(
            "no connector configured for tool '{}'; supported: deploy.apply, deploy.remove",
            req.tool
        ))
    })?;
    connector.preflight(req).map_err(map_deploy_err)?;

    // Serialize validation, intent publication and dispatch with sever/staleness
    // changes. The receipt attests the request intent, not a completed effect.
    let mut chain = state.session_chain.lock().await;
    ensure_live_session(state, &iac, &mut chain, now).await?;
    let parent_cp_hash = chain.next_parent_cp_hash(&iac.parent_cp_hash);
    let session_nonce = chain
        .session_nonce
        .checked_add(1)
        .ok_or_else(|| GateError::Connector("scope nonce exhausted".into()))?;
    let prev_event_id = chain.last_event_id.clone();
    let mut context_chunks =
        vec![serde_json::to_vec(req).map_err(|e| GateError::Registry(e.to_string()))?];
    if let Some(a) = approval {
        context_chunks.push(
            serde_json::to_vec(&json!({
                "approval_id": a.id,
                "call_hash": a.call_hash,
                "decided_by": a.decided_by,
                "decided_at": a.decided_at,
            }))
            .map_err(|e| GateError::Registry(e.to_string()))?,
        );
    }

    // Durable reservation before any dispatch path: one operation ID is used
    // once per caller across every tool, and an uncertain outcome stays
    // reserved for read-only reconciliation.
    let reservation = state
        .operations
        .reserve_deploy_in_scope(caller, &iac.scope_id, req)?;
    if let Err(err) = authorize_child_grant(state, req, snapshot.as_ref(), caller, now) {
        // Nothing has been dispatched, so the reservation closes as refused
        // rather than staying open for reconciliation.
        let _ = state.operations.finish_refused(&reservation);
        return Err(err);
    }
    let publication = state.operations.begin_publication()?;
    let outcome = state
        .gate
        .open_router_session(
            Some(&iac),
            RouterSessionRequest {
                model_id: req.model.clone(),
                context_chunks,
                session_nonce,
                parent_cp_hash: parent_cp_hash.clone(),
                scope_id: Some(iac.scope_id.clone()),
                tool_id: Some(req.tool.clone()),
                policy_digest: snapshot.as_ref().map(|s| s.digest.clone()),
                policy_revision: snapshot.as_ref().map(|s| s.revision),
            },
            now,
            prev_event_id.as_deref(),
        )
        .await;
    let outcome = match outcome {
        Ok(outcome) => outcome,
        Err(err) => {
            if !matches!(err, GateError::Bus(_)) {
                state
                    .operations
                    .append(crate::operations::Record::PublicationAborted { token: publication })?;
                *chain = state
                    .operations
                    .recover(&state.gate.publisher_pubkey_hex())?
                    .chain;
            }
            return Err(err);
        }
    };

    let cp_hash = cp_hash_hex(&outcome.event).map_err(GateError::Bus)?;
    state
        .operations
        .append(crate::operations::Record::Checkpoint {
            token: publication,
            caller: iac.caller_pubkey.clone().unwrap_or_default(),
            event: outcome.event.clone(),
            bus_event_id: outcome.bus_event_id.clone(),
        })?;
    chain.session_nonce = session_nonce;
    chain.record_cp(cp_hash.clone(), outcome.bus_event_id.clone(), now);

    let receipt = SessionReceipt {
        scope_id: iac.scope_id.clone(),
        session_nonce,
        cp_hash: cp_hash.clone(),
        context_merkle_root: outcome.context_merkle_root.clone(),
        parent_cp_hash,
        bus_event_id: outcome.bus_event_id.clone(),
        policy_digest: snapshot.as_ref().map(|s| s.digest.clone()),
        policy_revision: snapshot.as_ref().map(|s| s.revision),
    };

    // Publication may have taken time; recheck policy, caller, time window and
    // the artifact bytes immediately before dispatch, still under the lock.
    let pre_dispatch = (|| -> Result<(), GateError> {
        state.gate.validate_iac(Some(&iac), now_secs())?;
        state
            .gate
            .check_session_liveness(&chain, &iac.scope_id, now_secs())?;
        let grant_identity = grant_identity
            .as_deref()
            .ok_or_else(|| GateError::IdentityAuthentication("missing caller binding".into()))?;
        // Dispatch under the policy the receipt names: if a registry install or
        // a restart changed it since the intent was published, refuse; the
        // caller retries under a fresh snapshot.
        let snapshot = snapshot
            .as_ref()
            .ok_or_else(|| GateError::Registry("policy snapshot missing".into()))?;
        let fresh = state.gate.dispatch_snapshot(snapshot, grant_identity)?;
        for target in &req.targets {
            state.gate.authorize_deploy_with_snapshot(
                &fresh,
                &iac,
                &req.model,
                &req.tool,
                target,
                now_secs(),
                approval.is_some(),
            )?;
        }
        // Re-hash the approved artifact bytes (execute hashes them once more).
        connector.reverify(req).map_err(map_deploy_err)?;
        Ok(())
    })();
    if let Err(err) = pre_dispatch {
        // Refused before dispatch: close the reservation as refused. Nothing
        // ran on a target, so there is nothing to reconcile.
        state.operations.finish_refused(&reservation)?;
        return Err(err);
    }
    let tool_ctx = match connector.execute(req).await {
        Ok(tool_ctx) => {
            *authorized = true;
            record_allowed(state, &iac, "deploy");
            state.operations.finish(&reservation, true)?;
            tool_ctx
        }
        Err(err) if err.pre_write() => {
            // Refused before any write to the target: close the reservation
            // as refused. Nothing ran, so there is nothing to reconcile.
            state.operations.finish_refused(&reservation)?;
            return Err(map_deploy_err(err));
        }
        Err(err) => {
            // The write may have reached the target: count the dispatch, close
            // the reservation as failed and surface the uncertainty.
            *authorized = true;
            record_allowed(state, &iac, "deploy");
            state.operations.finish(&reservation, false)?;
            return Err(map_deploy_err(err));
        }
    };

    info!(
        scope_id = %iac.scope_id,
        tool = %req.tool,
        cp_hash = %cp_hash,
        "membrane deploy invoke allowed"
    );

    let body = json!({
        "ok": true,
        "status": "allowed",
        "simulation": false,
        "tool": req.tool,
        "model": req.model,
        "operation_id": req.operation_id,
        "artifact_sha256": req.artifact_sha256,
        "targets": req.targets,
        "expected_prior_state_sha256": req.expected_prior_state_sha256,
        "test_report_sha256": req.test_report_sha256,
        "observed_state_sha256": tool_ctx.effect.observed_state_sha256,
        "receipt": {
            "scope_id": receipt.scope_id,
            "session_nonce": receipt.session_nonce,
            "cp_hash": receipt.cp_hash,
            "context_merkle_root": receipt.context_merkle_root,
            "parent_cp_hash": receipt.parent_cp_hash,
            "bus_event_id": receipt.bus_event_id,
            "policy_digest": receipt.policy_digest,
            "policy_revision": receipt.policy_revision,
        }
    });

    Ok((body, receipt))
}

async fn ensure_live_session(
    state: &GateServerState,
    iac: &IntentAuthorizationCredential,
    chain: &mut SessionChainState,
    now: i64,
) -> Result<(), GateError> {
    state.operations.assert_ready(
        &state.gate.publisher_pubkey_hex(),
        iac.caller_pubkey.as_deref().unwrap_or(""),
        &iac.scope_id,
    )?;
    // Authenticate severance from the operator bus on every dispatch, not just
    // startup. Relay failure fails closed; local test/demo buses have no relay.
    let relay = state.gate.publisher().relay_url();
    if !relay.starts_with("memory://") && !relay.starts_with("local://") {
        let events = membrane_core::nostr_bus::fetch_membrane_events(relay, None, 5_000)
            .await
            .map_err(GateError::Bus)?;
        apply_operator_severs(chain, &events, &state.gate.publisher_pubkey_hex());
        for (scope, (reason, at)) in &chain.degraded_scopes {
            state.operations.append(crate::operations::Record::Sever {
                scope: scope.clone(),
                reason: reason.clone(),
                at: *at,
            })?;
        }
    }
    // Record the delegation lineage from the presented credential chain, so
    // a sever on a parent scope cascades to every descendant on its next call.
    record_delegation_lineage(chain, iac);
    // Check degraded before begin_scope — switching onto a severed scope must not clear it.
    if let Err(err) = state.gate.check_session_liveness(chain, &iac.scope_id, now) {
        if matches!(err, GateError::SessionDegraded(_, _)) {
            return Err(err);
        }
        if matches!(err, GateError::SessionStale(_, _)) {
            let age = chain.scope_router_cp_age_secs(&iac.scope_id, now);
            let prev = chain.last_event_id.clone();
            let cp_hash = chain.last_cp_hash.clone();
            let scope_id = iac.scope_id.clone();
            state
                .gate
                .publish_alert_degraded(
                    &scope_id,
                    ALERT_REASON_DELTA_T_EXCEEDED,
                    now,
                    &cp_hash,
                    age,
                    prev.as_deref(),
                )
                .await?;
            state.operations.append(crate::operations::Record::Sever {
                scope: iac.scope_id.clone(),
                reason: ALERT_REASON_DELTA_T_EXCEEDED.into(),
                at: now,
            })?;
            chain.mark_degraded(&iac.scope_id, ALERT_REASON_DELTA_T_EXCEEDED, now);
            return Err(err);
        }
        return Err(err);
    }

    let new_scope = chain.active_scope_id.as_deref() != Some(&iac.scope_id)
        && !chain.scopes.contains_key(&iac.scope_id);
    chain
        .validate_iac_anchor(&iac.parent_cp_hash, new_scope)
        .map_err(GateError::NoValidIac)?;
    // A rejected anchor must not make the next identical retry look established.
    chain.begin_scope(&iac.scope_id);
    Ok(())
}

/// Record every parent link of a presented credential chain into the
/// session's delegation lineage, for cascading sever.
fn record_delegation_lineage(chain: &mut SessionChainState, iac: &IntentAuthorizationCredential) {
    let mut link = Some(iac);
    while let Some(current) = link {
        match current.parent.as_deref() {
            Some(parent) => {
                chain.record_scope_parent(&current.scope_id, &parent.scope_id);
                link = Some(parent);
            }
            None => link = None,
        }
    }
}

fn apply_operator_severs(
    chain: &mut SessionChainState,
    events: &[membrane_core::event::MembraneEvent],
    operator: &str,
) {
    use membrane_core::event::EventType;
    for event in events {
        if event.event_type != EventType::AlertDegraded
            || crate::operations::verify_operator_event(event, operator).is_err()
        {
            continue;
        }
        let (reason, scope) = membrane_core::session::alert_degraded_fields(&event.payload);
        if let (Some(reason), Some(scope)) = (reason, scope) {
            chain.mark_degraded(&scope, &reason, event.timestamp);
        }
    }
}

fn map_deploy_err(err: crate::deploy::DeployError) -> GateError {
    use crate::deploy::DeployError;
    match err {
        DeployError::UnsupportedTool(t) => {
            GateError::Connector(format!("unsupported deploy tool: {t}"))
        }
        DeployError::SchemaVersion(v) => {
            GateError::Registry(format!("unsupported deploy schema version: {v}"))
        }
        DeployError::InvalidArgs(m) => GateError::Registry(m),
        // Same denial the gate returns when a deploy target misses an allowlist.
        DeployError::TargetDenied(t) => GateError::RepoDenied(t),
        DeployError::ArtifactMissing(_)
        | DeployError::ArtifactDigestMismatch(_)
        | DeployError::Store(_)
        | DeployError::Executor(_)
        | DeployError::PriorStateMismatch(_)
        | DeployError::TargetUnavailable(_)
        | DeployError::PolicyRejected(_)
        | DeployError::PostWrite(_) => GateError::Connector(err.to_string()),
    }
}

fn map_github_err(err: crate::github::GitHubConnectorError) -> GateError {
    use crate::github::GitHubConnectorError;
    match err {
        GitHubConnectorError::TokenMissing => GateError::Connector(err.to_string()),
        GitHubConnectorError::RepoDenied(r) => GateError::RepoDenied(r),
        GitHubConnectorError::UnsupportedTool(t) => {
            GateError::Connector(format!("unsupported tool: {t}"))
        }
        GitHubConnectorError::InvalidArgs(m) => GateError::Registry(m),
        GitHubConnectorError::Api { status, message } => {
            GateError::Connector(format!("GitHub API {status}: {message}"))
        }
        GitHubConnectorError::CredentialDestination(_) => GateError::Connector(err.to_string()),
        GitHubConnectorError::Http(m) => GateError::Connector(m),
    }
}

fn chat_success_response(resp: ChatResponse, receipt: &SessionReceipt) -> Response {
    let mut headers = HeaderMap::new();
    attach_receipt_headers(&mut headers, receipt);
    (StatusCode::OK, headers, Json(resp)).into_response()
}

fn tool_success_response(body: serde_json::Value, receipt: &SessionReceipt) -> Response {
    let mut headers = HeaderMap::new();
    attach_receipt_headers(&mut headers, receipt);
    (StatusCode::OK, headers, Json(body)).into_response()
}

fn attach_receipt_headers(headers: &mut HeaderMap, receipt: &SessionReceipt) {
    set_header(headers, "x-membrane-scope-id", &receipt.scope_id);
    set_header(
        headers,
        "x-membrane-session-nonce",
        &receipt.session_nonce.to_string(),
    );
    set_header(headers, "x-membrane-cp-hash", &receipt.cp_hash);
    set_header(
        headers,
        "x-membrane-context-root",
        &receipt.context_merkle_root,
    );
    set_header(
        headers,
        "x-membrane-parent-cp-hash",
        &receipt.parent_cp_hash,
    );
    if let Some(id) = &receipt.bus_event_id {
        set_header(headers, "x-membrane-bus-event-id", id);
    }
    if let Some(digest) = &receipt.policy_digest {
        set_header(headers, "x-membrane-policy-digest", digest);
    }
}

fn set_header(headers: &mut HeaderMap, name: &'static str, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.insert(name, v);
    }
}

fn load_caller_proof(headers: &HeaderMap) -> Result<membrane_core::caller::CallerProof, GateError> {
    let raw = headers
        .get("x-membrane-caller-proof")
        .and_then(|h| h.to_str().ok())
        .ok_or_else(|| GateError::IdentityAuthentication("missing caller proof".into()))?;
    serde_json::from_str(raw)
        .map_err(|_| GateError::IdentityAuthentication("invalid caller proof".into()))
}

fn load_iac(
    headers: &HeaderMap,
    default: Option<&IntentAuthorizationCredential>,
) -> Result<IntentAuthorizationCredential, GateError> {
    if let Some(raw) = headers.get("x-membrane-iac").and_then(|v| v.to_str().ok()) {
        return parse_iac_header(raw);
    }
    if let Some(iac) = default {
        return Ok(iac.clone());
    }
    Err(GateError::NoValidIac(
        "missing X-Membrane-IAC header and no default IAC configured".into(),
    ))
}

fn parse_iac_header(raw: &str) -> Result<IntentAuthorizationCredential, GateError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let trimmed = raw.trim();
    let json = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        let bytes = STANDARD
            .decode(trimmed)
            .map_err(|e| GateError::NoValidIac(format!("invalid base64 IAC: {e}")))?;
        String::from_utf8(bytes)
            .map_err(|e| GateError::NoValidIac(format!("invalid utf8 IAC: {e}")))?
    };
    serde_json::from_str(&json).map_err(|e| GateError::NoValidIac(format!("invalid IAC JSON: {e}")))
}

fn gate_error_response(err: GateError) -> Response {
    warn!(error = %err, "gate fail-closed");
    let status = match &err {
        GateError::IdentityAuthentication(_)
        | GateError::IdentityGrant(_)
        | GateError::GrantWindow(_)
        | GateError::NoValidIac(_)
        | GateError::InvalidIacSignature(_)
        | GateError::Delegation(_)
        | GateError::CanaryTrip(_)
        | GateError::ChannelDenied(_)
        | GateError::ModelDenied(_)
        | GateError::ToolDenied(_)
        | GateError::RepoDenied(_)
        | GateError::ExportForbidden(_)
        | GateError::ContextBoundExceeded
        | GateError::SessionDegraded(_, _)
        | GateError::SessionStale(_, _)
        | GateError::Spend(_)
        | GateError::PolicyChanged(_)
        | GateError::PolicyRevision(_)
        | GateError::Connector(_) => StatusCode::FORBIDDEN,
        GateError::SiemExport(_) => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    };
    (
        status,
        Json(json!({
            "error": {
                "message": err.to_string(),
                "type": "membrane_gate_error"
            },
            "ok": false,
            "status": "blocked",
            "simulation": false,
        })),
    )
        .into_response()
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

#[cfg(test)]
mod tool_invoke_policy_tests {
    use super::*;
    use crate::github::{GitHubConnectorConfig, TOOL_GITHUB_COMMENT, TOOL_GITHUB_MERGE};
    use crate::proxy::ChatMessage;
    use crate::ChannelRegistry;
    use membrane_core::{BusPublisher, BusPublisherConfig};
    use nostr::Keys;

    #[tokio::test]
    async fn operator_exchange_http_missing_invalid_and_unconfigured_denied() {
        let (state, _) = test_state(vec![], vec![]);
        let request = || crate::oidc::OperatorIacRequest {
            caller_pubkey: "a".repeat(64),
            scope_id: "s".into(),
            model: "m".into(),
            tools: vec![],
            ttl_secs: 60,
        };
        let response = operator_iac(State(state.clone()), HeaderMap::new(), Json(request())).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic invalid"),
        );
        let response = operator_iac(State(state.clone()), headers.clone(), Json(request())).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer invalid"),
        );
        let response = operator_iac(State(state.clone()), headers, Json(request())).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let (_, decisions) = state.audit.snapshot().unwrap();
        assert_eq!(decisions.len(), 3);
        assert!(decisions.iter().all(|d| d.outcome == "deny"));
        assert!(state.operations.unresolved().unwrap().is_empty());
    }

    fn edge_config() -> crate::edge_auth::EdgeAuthConfig {
        crate::edge_auth::EdgeAuthConfig {
            issuer: "https://edge.example/team".into(),
            audience: "membrane-gate".into(),
            jwks_url: "http://127.0.0.1:9/jwks".into(),
            identity_claim: "sub".into(),
            header: "cf-access-jwt-assertion".into(),
            cache_ttl_secs: 300,
            insecure_http_for_testing: true,
        }
    }

    #[tokio::test]
    async fn edge_assertion_required_on_production_routes_when_configured() {
        let (state, iac) = test_state_full(vec![], vec![], Some(edge_config()), vec![], vec![]);
        // /health stays reachable for edge and operator probes.
        let response = health(State(state.clone())).await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["edge_auth"]["enabled"], serde_json::json!(true));

        // Chat without an assertion is refused before any caller check.
        let request = ChatRequest {
            model: "demo".into(),
            messages: vec![ChatMessage {
                role: "user".into(),
                content: "hi".into(),
            }],
            stream: false,
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-membrane-iac",
            HeaderValue::from_str(&serde_json::to_string(&iac).unwrap()).unwrap(),
        );
        let response = chat_completions(
            State(state.clone()),
            headers.clone(),
            Ok(Json(request.clone())),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("edge assertion required"));
        // A presented assertion is verified and still fails closed when the
        // pinned JWKS is unreachable.
        headers.insert(
            "cf-access-jwt-assertion",
            HeaderValue::from_static("not-a-jwt"),
        );
        let response = chat_completions(State(state.clone()), headers, Ok(Json(request))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        // The operator exchange is behind the same edge check.
        let response = operator_iac(
            State(state.clone()),
            HeaderMap::new(),
            Json(crate::oidc::OperatorIacRequest {
                caller_pubkey: "a".repeat(64),
                scope_id: "s".into(),
                model: "m".into(),
                tools: vec![],
                ttl_secs: 60,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let (_, decisions) = state.audit.snapshot().unwrap();
        assert_eq!(decisions.len(), 3);
        assert!(decisions.iter().all(|d| d.outcome == "deny"));
    }

    #[tokio::test]
    async fn no_edge_configured_leaves_routes_unchanged() {
        let (state, _) = test_state(vec![], vec![]);
        let response = health(State(state.clone())).await.into_response();
        let body = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["edge_auth"]["enabled"], serde_json::json!(false));
        let response = operator_iac(
            State(state.clone()),
            HeaderMap::new(),
            Json(crate::oidc::OperatorIacRequest {
                caller_pubkey: "a".repeat(64),
                scope_id: "s".into(),
                model: "m".into(),
                tools: vec![],
                ttl_secs: 60,
            }),
        )
        .await;
        // Refused for the missing bearer token, not for a missing assertion.
        let body = axum::body::to_bytes(response.into_body(), 1_000_000)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(json["error"]["message"]
            .as_str()
            .unwrap()
            .contains("operator bearer token required"));
    }

    mod grants_delegate_tests {
        use super::*;
        use crate::delegation::{DeployAction, OperatorEnvelope};
        use crate::delegation_issue::{DelegationRequest, DelegationService, EnvelopeStore};
        use crate::operations::OperationJournal;

        const ART: &str = "1111111111111111111111111111111111111111111111111111111111111111";

        fn temp_dir() -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(Keys::generate().public_key().to_hex());
            std::fs::create_dir_all(&dir).unwrap();
            dir
        }

        fn envelope_for(
            state: &GateServerState,
            caller: &str,
            snapshot_digest: &str,
            rev: u64,
        ) -> OperatorEnvelope {
            let _ = state;
            OperatorEnvelope {
                schema_version: crate::deploy::DEPLOY_SCHEMA_VERSION,
                envelope_id: "env-1".into(),
                issuer: "operator".into(),
                subject: caller.into(),
                delegate_to: "worker-1".into(),
                audience: "gate".into(),
                actions: vec![DeployAction::Apply],
                artifacts: vec![ART.into()],
                targets: vec!["target-a".into()],
                not_before: now_secs() - 60,
                expires_at: now_secs() + 600,
                max_dispatches: 1,
                max_delegation_depth: 1,
                policy_digest: snapshot_digest.into(),
                policy_revision: rev,
            }
        }

        fn request(target: &str) -> DelegationRequest {
            DelegationRequest {
                schema_version: crate::deploy::DEPLOY_SCHEMA_VERSION,
                operation_id: "deleg-1".into(),
                parent_id: "env-1".into(),
                subject: "worker-1".into(),
                actions: vec![DeployAction::Apply],
                artifacts: vec![ART.into()],
                targets: vec![target.into()],
                not_before: now_secs() - 30,
                expires_at: now_secs() + 300,
                max_dispatches: 1,
            }
        }

        async fn send(
            state: &GateServerState,
            req: &DelegationRequest,
        ) -> (StatusCode, serde_json::Value) {
            let proof = membrane_core::caller::CallerProof::sign(
                state.gate.publisher().keys(),
                &state.gate.caller_audience(),
                "/v1/grants/delegate",
                req,
                state.default_iac.as_ref().unwrap(),
                now_secs(),
                Keys::generate().public_key().to_hex(),
            )
            .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap().parse().unwrap(),
            );
            let response =
                grants_delegate(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(json!(null)),
            )
        }

        fn wired_state() -> (GateServerState, std::path::PathBuf) {
            let dir = temp_dir();
            let (mut state, _) = test_state(vec![], vec![]);
            let caller = state.gate.publisher_pubkey_hex();
            let snapshot = state.gate.policy_snapshot(&caller).unwrap();
            let store = EnvelopeStore::open(dir.join("envelopes")).unwrap();
            store
                .install(&envelope_for(
                    &state,
                    &caller,
                    &snapshot.digest,
                    snapshot.revision,
                ))
                .unwrap();
            let operations = Arc::new(OperationJournal::new(dir.join("journal")));
            state.operations = operations.clone();
            state.delegation = Some(Arc::new(DelegationService::new(store, operations)));
            (state, dir)
        }

        #[tokio::test]
        async fn an_envelope_subject_can_issue_a_child_without_an_approval() {
            let (state, dir) = wired_state();
            let (status, body) = send(&state, &request("target-a")).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["child_id"], "env-1-deleg-1");
            assert_eq!(body["subject"], "worker-1");
            assert_eq!(body["targets"][0], "target-a");
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn a_request_outside_the_envelope_is_refused() {
            let (state, dir) = wired_state();
            let (status, body) = send(&state, &request("target-b")).await;
            assert_ne!(status, StatusCode::OK, "{body}");
            let _ = std::fs::remove_dir_all(dir);
        }

        #[tokio::test]
        async fn an_unconfigured_gate_refuses_the_route() {
            let (mut state, _) = test_state(vec![], vec![]);
            state.delegation = None;
            let (status, body) = send(&state, &request("target-a")).await;
            assert_ne!(status, StatusCode::OK, "{body}");
            assert!(body["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .contains("not configured"));
        }
    }

    fn test_state(
        tools: Vec<String>,
        repos: Vec<String>,
    ) -> (GateServerState, IntentAuthorizationCredential) {
        test_state_full(tools, repos, None, vec![], vec![])
    }

    fn test_state_full(
        tools: Vec<String>,
        repos: Vec<String>,
        edge_auth: Option<crate::edge_auth::EdgeAuthConfig>,
        canary_scope_ids: Vec<String>,
        canary_caller_pubkeys: Vec<String>,
    ) -> (GateServerState, IntentAuthorizationCredential) {
        let keys = Keys::generate();
        let registry = ChannelRegistry {
            approval: None,
            identities: [(
                keys.public_key().to_hex(),
                crate::identity::IdentityGrant {
                    revoked: false,
                    scopes: vec!["pilot-scope".into()],
                    permitted_channels: vec!["local-llm".into()],
                    model_allowlist: vec!["demo".into()],
                    tool_allowlist: tools.clone(),
                    github_repo_allowlist: repos.clone(),
                    deploy_target_allowlist: vec![],
                    ml_dsa_pubkey: None,
                    not_before: None,
                    expires_at: None,
                    valid_for: None,
                    spend: Some(crate::identity::SpendGrant {
                        budget: "pilot".into(),
                        budget_cap_msat: 1_000_000,
                        per_call_ceiling_msat: 50_000,
                    }),
                },
            )]
            .into(),
            permitted_channels: vec!["local-llm".into()],
            forbidden_exports: vec!["cloud-telemetry".into(), "training-retention".into()],
            model_allowlist: vec!["demo".into()],
            delta_t_secs: 300,
            model_api_url: None,
            github_repo_allowlist: repos.clone(),
            deploy_target_allowlist: vec![],
            canary_scope_ids,
            canary_caller_pubkeys,
            revision: 0,
        };
        let publisher = BusPublisher::new(BusPublisherConfig {
            relay_url: "memory://tool-policy".into(),
            keys: keys.clone(),
        });
        let mut gate = Gate::new(registry, publisher);
        if let Some(config) = edge_auth {
            gate = gate.with_edge_auth(config).unwrap();
        }
        let mut iac = IntentAuthorizationCredential::new_session_with_tools(
            "pilot-scope",
            "demo",
            "0".repeat(64),
            4_102_444_800,
            vec!["local-llm".into()],
            vec!["cloud-telemetry".into(), "training-retention".into()],
            tools,
        );
        iac.caller_pubkey = Some(keys.public_key().to_hex());
        iac.sign(&keys).unwrap();
        let github = GitHubConnector::new(GitHubConnectorConfig {
            repo_allowlist: repos,
            api_base: "http://127.0.0.1:9".into(),
            token: Some("test-token".into()),
        });
        let state = GateServerState {
            gate: Arc::new(gate),
            proxy: Arc::new(LlmProxy::new(None).with_dev_mock(true)),
            default_iac: Some(iac.clone()),
            session_chain: Arc::new(Mutex::new(SessionChainState::genesis())),
            github: Arc::new(github),
            operations: Arc::new(crate::operations::OperationJournal::new(
                std::env::temp_dir().join(Keys::generate().public_key().to_hex()),
            )),
            audit: Arc::new(crate::audit::AuditLog::default()),
            deploy: None,
            spend: None,
            approvals: None,
            delegation: None,
        };
        (state, iac)
    }

    fn comment_request() -> ToolInvokeRequest {
        ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_COMMENT.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "pilot".into(),
            issue_number: Some(1),
            pull_number: None,
            body: Some("local test".into()),
            commit_title: None,
        }
    }

    mod canary {
        use super::*;

        fn canary_state(
            scopes: Vec<String>,
            callers: Vec<String>,
        ) -> (GateServerState, IntentAuthorizationCredential) {
            test_state_full(
                vec![TOOL_GITHUB_COMMENT.into()],
                vec!["acme/pilot".into()],
                None,
                scopes,
                callers,
            )
        }

        #[tokio::test]
        async fn canary_scope_is_refused_severed_and_receipted() {
            let (state, _iac) = canary_state(vec!["pilot-scope".into()], vec![]);
            let response = tools_invoke(
                State(state.clone()),
                HeaderMap::new(),
                Ok(Json(comment_request())),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            let body = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let text = String::from_utf8(body.to_vec()).unwrap();
            // The answer is a generic authentication failure: it must never
            // confirm the tripwire to the caller.
            assert!(!text.to_lowercase().contains("canary"));
            let chain = state.session_chain.lock().await;
            assert!(chain.is_scope_degraded("pilot-scope"));
            assert_eq!(
                chain.degraded_reason.as_deref(),
                Some(membrane_core::ALERT_REASON_CANARY_TRIP)
            );
        }

        #[tokio::test]
        async fn canary_chat_route_is_refused() {
            let (state, _iac) = canary_state(vec!["pilot-scope".into()], vec![]);
            let req = crate::proxy::ChatRequest {
                model: "demo".into(),
                messages: vec![],
                stream: false,
            };
            let response =
                chat_completions(State(state.clone()), HeaderMap::new(), Ok(Json(req))).await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
            assert!(state
                .session_chain
                .lock()
                .await
                .is_scope_degraded("pilot-scope"));
        }

        #[tokio::test]
        async fn canary_caller_pubkey_trips() {
            let (mut state, iac) = canary_state(vec![], vec![]);
            let mut registry = state.gate.registry().clone();
            registry.canary_caller_pubkeys = vec![iac.caller_pubkey.clone().unwrap()];
            let gate = Gate::new(
                registry,
                BusPublisher::new(BusPublisherConfig {
                    relay_url: "memory://canary-pubkey".into(),
                    keys: state.gate.publisher().keys().clone(),
                }),
            );
            state.gate = Arc::new(gate);
            let response = trip_canary(
                &state,
                &HeaderMap::new(),
                &iac,
                Some("demo"),
                Some(TOOL_GITHUB_COMMENT),
                "tool",
            )
            .await;
            assert!(response.is_some());
            assert!(state
                .session_chain
                .lock()
                .await
                .is_scope_degraded("pilot-scope"));
        }

        #[tokio::test]
        async fn honest_credentials_do_not_trip() {
            let (state, iac) = canary_state(vec!["some-other-scope".into()], vec!["ff".repeat(32)]);
            assert!(
                trip_canary(&state, &HeaderMap::new(), &iac, None, None, "tool")
                    .await
                    .is_none()
            );
            assert!(!state
                .session_chain
                .lock()
                .await
                .is_scope_degraded("pilot-scope"));
        }
    }

    mod approval_gates {
        use super::*;
        use crate::approval::{ApprovalPolicy, ApprovalStore};
        use std::sync::atomic::{AtomicUsize, Ordering};

        /// A gate whose grant covers no tools, with `github.comment` holdable.
        async fn gated(
            holdable: Vec<String>,
        ) -> (
            GateServerState,
            Arc<AtomicUsize>,
            tokio::task::JoinHandle<()>,
        ) {
            let (mut state, _) = test_state(vec![], vec!["acme/pilot".into()]);
            // The IAC lists no tools either, so the tool is out of scope for this caller.
            let mut registry = state.gate.registry().clone();
            registry.approval = Some(ApprovalPolicy {
                holdable_tools: holdable,
                ttl_secs: 600,
            });
            state.gate = Arc::new(Gate::new(
                registry,
                BusPublisher::new(BusPublisherConfig {
                    relay_url: "memory://tool-policy".into(),
                    keys: state.gate.publisher().keys().clone(),
                }),
            ));
            state.approvals = Some(Arc::new(ApprovalStore::in_memory()));
            let hits = Arc::new(AtomicUsize::new(0));
            let count = hits.clone();
            let app = axum::Router::new().route(
                "/repos/acme/pilot/issues/1/comments",
                post(move || {
                    let count = count.clone();
                    async move {
                        count.fetch_add(1, Ordering::SeqCst);
                        Json(json!({"id":42,"html_url":"http://localhost/comment/42"}))
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            state.github = Arc::new(GitHubConnector::new(GitHubConnectorConfig {
                api_base: format!("http://{address}"),
                repo_allowlist: vec!["acme/pilot".into()],
                token: Some("fake".into()),
            }));
            (state, hits, server)
        }

        async fn send(
            state: &GateServerState,
            req: &ToolInvokeRequest,
        ) -> (StatusCode, serde_json::Value) {
            let mut headers = HeaderMap::new();
            let proof = membrane_core::caller::CallerProof::sign(
                state.gate.publisher().keys(),
                &state.gate.caller_audience(),
                "/v1/tools/invoke",
                req,
                state.default_iac.as_ref().unwrap(),
                now_secs(),
                Keys::generate().public_key().to_hex(),
            )
            .unwrap();
            headers.insert(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap().parse().unwrap(),
            );
            let response = tools_invoke(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(json!(null)),
            )
        }

        fn only_pending(state: &GateServerState) -> crate::approval::Approval {
            let items = state.approvals.as_ref().unwrap().list().unwrap();
            assert_eq!(items.len(), 1);
            items[0].clone()
        }

        #[tokio::test]
        async fn out_of_scope_call_is_held_then_runs_once_after_approval() {
            let (state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let req = comment_request();
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(body["status"], "held");
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            // Retrying while pending does not open a second hold or dispatch.
            let (status, _) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let hold = only_pending(&state);
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            // The approval was one call. The next identical call is held again.
            let mut again = req.clone();
            again.operation_id = Some("test-operation".into());
            let (status, body) = send(&state, &again).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            server.abort();
        }

        #[tokio::test]
        async fn approval_covers_only_the_exact_call() {
            let (state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let req = comment_request();
            send(&state, &req).await;
            let hold = only_pending(&state);
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();
            let mut other = req.clone();
            other.body = Some("different text".into());
            other.operation_id = Some("other-operation".into());
            let (status, _) = send(&state, &other).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            server.abort();
        }

        #[tokio::test]
        async fn rejected_call_never_runs() {
            let (state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let req = comment_request();
            send(&state, &req).await;
            let hold = only_pending(&state);
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, false, "oncall", Some("no".into()), now_secs())
                .unwrap();
            let (status, _) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            server.abort();
        }

        #[tokio::test]
        async fn tool_not_marked_holdable_is_still_blocked() {
            let (state, hits, server) = gated(vec!["github.merge".into()]).await;
            let (status, _) = send(&state, &comment_request()).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(state.approvals.as_ref().unwrap().list().unwrap().is_empty());
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            server.abort();
        }

        #[tokio::test]
        async fn approval_does_not_waive_repo_allowlist() {
            let (state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let mut req = comment_request();
            req.repo = "other".into();
            let (status, _) = send(&state, &req).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert!(state.approvals.as_ref().unwrap().list().unwrap().is_empty());
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            server.abort();
        }

        #[tokio::test]
        async fn without_gates_enabled_out_of_scope_stays_blocked() {
            let (state, _) = test_state(vec![], vec!["acme/pilot".into()]);
            let (status, _) = send(&state, &comment_request()).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }

        #[tokio::test]
        async fn decision_requires_operator_token() {
            let (state, _hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            send(&state, &comment_request()).await;
            let hold = only_pending(&state);
            let response = approvals_decide(
                State(state.clone()),
                axum::extract::Path(hold.id.clone()),
                HeaderMap::new(),
                Json(ApprovalDecisionRequest {
                    decision: "approve".into(),
                    note: None,
                }),
            )
            .await;
            assert_ne!(response.status(), StatusCode::OK);
            assert_eq!(
                only_pending(&state).state,
                crate::approval::ApprovalState::Pending
            );
            server.abort();
        }

        /// Rebuild the gate with its identity registry on disk, so a test can
        /// change policy between requests the way an operator install would.
        fn put_registry_on_disk(state: &mut GateServerState) -> std::path::PathBuf {
            let dir = std::env::temp_dir().join(format!(
                "membrane-approval-policy-{}",
                Keys::generate().public_key().to_hex()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("registry.yaml");
            std::fs::write(&path, serde_yaml::to_string(state.gate.registry()).unwrap()).unwrap();
            crate::policy::register_current_generation(&path).unwrap();
            state.gate = Arc::new(
                Gate::new(
                    state.gate.registry().clone(),
                    BusPublisher::new(BusPublisherConfig {
                        relay_url: "memory://tool-policy".into(),
                        keys: state.gate.publisher().keys().clone(),
                    }),
                )
                .with_identity_registry_path(path.clone()),
            );
            path
        }

        #[tokio::test]
        async fn policy_change_between_approval_and_retry_requires_a_fresh_hold() {
            let (mut state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let path = put_registry_on_disk(&mut state);
            let req = comment_request();
            let (status, _) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let hold = only_pending(&state);
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();

            // Policy changes between the approval and the retry: a new
            // generation, the way the versioned update path requires.
            let mut changed = state.gate.registry().clone();
            changed.revision += 1;
            changed.github_repo_allowlist.push("acme/other".into());
            std::fs::write(&path, serde_yaml::to_string(&changed).unwrap()).unwrap();
            crate::policy::register_current_generation(&path).unwrap();

            // The approval no longer matches: the call is held again, nothing
            // is dispatched, and the fresh hold names the new policy.
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            let items = state.approvals.as_ref().unwrap().list().unwrap();
            assert_eq!(items.len(), 2);
            let fresh_hold = items
                .iter()
                .find(|a| a.state == crate::approval::ApprovalState::Pending)
                .unwrap()
                .clone();
            assert_ne!(fresh_hold.id, hold.id);
            assert_ne!(fresh_hold.policy_digest, hold.policy_digest);

            // Approving the fresh hold runs the call once, and the receipt
            // names the policy that authorized it.
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&fresh_hold.id, true, "oncall", None, now_secs())
                .unwrap();
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            assert_eq!(
                body["receipt"]["policy_digest"],
                serde_json::json!(fresh_hold.policy_digest)
            );
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            server.abort();
        }

        #[tokio::test]
        async fn restored_policy_does_not_revive_the_original_approval() {
            let (mut state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let path = put_registry_on_disk(&mut state);
            let original = state.gate.registry().clone();
            let req = comment_request();
            let (status, _) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let hold = only_pending(&state);
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();

            // Policy B installs as a new generation; the approval is dead.
            let mut policy_b = original.clone();
            policy_b.revision += 1;
            policy_b.github_repo_allowlist.push("acme/other".into());
            std::fs::write(&path, serde_yaml::to_string(&policy_b).unwrap()).unwrap();
            crate::policy::register_current_generation(&path).unwrap();
            let (status, _) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            assert_eq!(hits.load(Ordering::SeqCst), 0);

            // Restoring the original file bytes is a rollback: the gate
            // rejects the registry outright instead of reviving the approval.
            std::fs::write(&path, serde_yaml::to_string(&original).unwrap()).unwrap();
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("direct edits are rejected"));
            assert_eq!(hits.load(Ordering::SeqCst), 0);

            // Restoring the original CONTENT as a new generation is allowed,
            // but the original approval still does not match: the caller is
            // held again under generation 2.
            let mut restored = original.clone();
            restored.revision = policy_b.revision + 1;
            std::fs::write(&path, serde_yaml::to_string(&restored).unwrap()).unwrap();
            crate::policy::register_current_generation(&path).unwrap();
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(hits.load(Ordering::SeqCst), 0);
            // Neither the dead approval under generation 0 nor the dead hold
            // under generation 1 revived: a THIRD hold opened under the
            // restored generation.
            let pending = state.approvals.as_ref().unwrap().list().unwrap();
            let fresh: Vec<_> = pending
                .iter()
                .filter(|a| a.state == crate::approval::ApprovalState::Pending)
                .collect();
            assert_eq!(fresh.len(), 2);
            assert_ne!(fresh[1].policy_digest, hold.policy_digest);
            assert_ne!(fresh[1].policy_digest, fresh[0].policy_digest);
            let _ = std::fs::remove_dir_all(path.parent().unwrap());
            server.abort();
        }

        #[tokio::test]
        async fn approved_call_receipt_names_the_policy_that_authorized_it() {
            let (state, hits, server) = gated(vec![TOOL_GITHUB_COMMENT.into()]).await;
            let req = comment_request();
            send(&state, &req).await;
            let hold = only_pending(&state);
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();
            let (status, body) = send(&state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(hits.load(Ordering::SeqCst), 1);
            let digest = body["receipt"]["policy_digest"].as_str().unwrap();
            assert_eq!(digest.len(), 64);
            assert_eq!(
                body["receipt"]["policy_digest"],
                serde_json::json!(hold.policy_digest)
            );
            // The receipt also names the registry generation the digest was
            // taken from.
            assert_eq!(body["receipt"]["policy_revision"], serde_json::json!(0));
            server.abort();
        }
    }

    mod deploy_route {
        use super::*;
        use crate::approval::{ApprovalPolicy, ApprovalStore};
        use crate::deploy::{
            ArtifactStore, DeployConnector, DeployEffect, DeployExecutor, TargetInventory,
            DEPLOY_SCHEMA_VERSION, TOOL_DEPLOY_APPLY, TOOL_DEPLOY_REMOVE,
        };
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        /// Test stand-in only. It records calls so refusal tests can assert the
        /// executor was never reached; it writes nothing to any target.
        #[derive(Default)]
        struct Recording {
            applies: AtomicUsize,
            removes: AtomicUsize,
            fail: AtomicBool,
        }

        #[async_trait::async_trait]
        impl DeployExecutor for Recording {
            async fn apply(
                &self,
                _: &DeployRequest,
                _: &[u8],
            ) -> Result<DeployEffect, crate::deploy::DeployError> {
                self.applies.fetch_add(1, Ordering::SeqCst);
                if self.fail.load(Ordering::SeqCst) {
                    return Err(crate::deploy::DeployError::Executor(
                        "write timed out".into(),
                    ));
                }
                Ok(DeployEffect {
                    observed_state_sha256: "0".repeat(64),
                })
            }
            async fn remove(
                &self,
                _: &DeployRequest,
            ) -> Result<DeployEffect, crate::deploy::DeployError> {
                self.removes.fetch_add(1, Ordering::SeqCst);
                Ok(DeployEffect {
                    observed_state_sha256: "1".repeat(64),
                })
            }
        }

        struct Fixture {
            dir: std::path::PathBuf,
            state: GateServerState,
            exec: Arc<Recording>,
            store: ArtifactStore,
            digest: String,
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }

        /// A gate with a deploy connector wired to the recording stand-in.
        /// `tools` is the caller's tool grant; targets are the registry and
        /// grant deploy_target_allowlist values.
        fn fixture(
            tools: Vec<String>,
            holdable: Option<Vec<String>>,
            registry_targets: Vec<String>,
            grant_targets: Vec<String>,
        ) -> Fixture {
            let (mut state, _) = test_state(tools, vec!["acme/pilot".into()]);
            let mut registry = state.gate.registry().clone();
            registry.deploy_target_allowlist = registry_targets;
            for grant in registry.identities.values_mut() {
                grant.deploy_target_allowlist = grant_targets.clone();
            }
            if let Some(holdable) = holdable {
                registry.approval = Some(ApprovalPolicy {
                    holdable_tools: holdable,
                    ttl_secs: 600,
                });
                state.approvals = Some(Arc::new(ApprovalStore::in_memory()));
            }
            state.gate = Arc::new(Gate::new(
                registry,
                BusPublisher::new(BusPublisherConfig {
                    relay_url: "memory://tool-policy".into(),
                    keys: state.gate.publisher().keys().clone(),
                }),
            ));
            let dir = std::env::temp_dir().join(format!(
                "membrane-deploy-route-{}",
                Keys::generate().public_key().to_hex()
            ));
            let store = ArtifactStore::open(dir.join("artifacts")).unwrap();
            let digest = store.stage(b"mitigation-v1").unwrap();
            let exec = Arc::new(Recording::default());
            state.deploy = Some(Arc::new(DeployConnector::new(
                TargetInventory::new(vec!["target-a".to_string(), "target-b".to_string()]).unwrap(),
                store.clone(),
                exec.clone(),
            )));
            Fixture {
                dir,
                state,
                exec,
                store,
                digest,
            }
        }

        fn deploy_request(digest: &str) -> DeployRequest {
            DeployRequest {
                schema_version: DEPLOY_SCHEMA_VERSION,
                tool: TOOL_DEPLOY_APPLY.into(),
                operation_id: "op-0001".into(),
                model: "demo".into(),
                artifact_sha256: digest.into(),
                targets: vec!["target-a".into()],
                expected_prior_state_sha256: "a".repeat(64),
                test_report_sha256: "b".repeat(64),
                child_grant_id: None,
            }
        }

        fn proof_for(state: &GateServerState, req: &DeployRequest, nonce: String) -> String {
            let proof = membrane_core::caller::CallerProof::sign(
                state.gate.publisher().keys(),
                &state.gate.caller_audience(),
                "/v1/deploy/invoke",
                req,
                state.default_iac.as_ref().unwrap(),
                now_secs(),
                nonce,
            )
            .unwrap();
            serde_json::to_string(&proof).unwrap()
        }

        async fn send(
            state: &GateServerState,
            req: &DeployRequest,
        ) -> (StatusCode, serde_json::Value) {
            let nonce = Keys::generate().public_key().to_hex();
            send_with(state, req, proof_for(state, req, nonce)).await
        }

        async fn send_with(
            state: &GateServerState,
            req: &DeployRequest,
            proof: String,
        ) -> (StatusCode, serde_json::Value) {
            let mut headers = HeaderMap::new();
            headers.insert("x-membrane-caller-proof", proof.parse().unwrap());
            let response =
                deploy_invoke(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(json!(null)),
            )
        }

        fn applies(f: &Fixture) -> usize {
            f.exec.applies.load(Ordering::SeqCst)
        }

        #[tokio::test]
        async fn permitted_apply_dispatches_once_with_receipt_and_completed_journal() {
            let f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let (status, body) = send(&f.state, &deploy_request(&f.digest)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["status"], "allowed");
            assert_eq!(body["simulation"], false);
            assert_eq!(applies(&f), 1);
            assert_eq!(body["receipt"]["policy_digest"].as_str().unwrap().len(), 64);
            assert_eq!(body["receipt"]["session_nonce"], 1);
            // The durable reservation closed as completed.
            assert!(f.state.operations.unresolved_deploys().unwrap().is_empty());
        }

        #[tokio::test]
        async fn remove_is_its_own_tool_and_needs_no_staged_artifact() {
            let f = fixture(
                vec![TOOL_DEPLOY_REMOVE.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let mut req = deploy_request(&f.digest);
            req.tool = TOOL_DEPLOY_REMOVE.into();
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(f.exec.removes.load(Ordering::SeqCst), 1);
            assert_eq!(applies(&f), 0);
        }

        #[tokio::test]
        async fn target_must_be_in_registry_and_grant_lists() {
            for (registry_targets, grant_targets) in [
                (vec!["target-a".to_string()], vec![]),
                (vec![], vec!["target-a".to_string()]),
                (vec!["target-b".to_string()], vec!["target-b".to_string()]),
            ] {
                let f = fixture(
                    vec![TOOL_DEPLOY_APPLY.into()],
                    None,
                    registry_targets,
                    grant_targets,
                );
                let (status, body) = send(&f.state, &deploy_request(&f.digest)).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
                assert_eq!(body["status"], "blocked");
                assert_eq!(applies(&f), 0);
            }
        }

        #[tokio::test]
        async fn repo_allowlist_entry_cannot_authorize_a_deploy() {
            // acme/pilot is an allowed GitHub repo for this caller; naming it as
            // a deploy target is not even a plain inventory ID.
            let f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let mut req = deploy_request(&f.digest);
            req.targets = vec!["acme/pilot".into()];
            // A repo-style name is not a plain inventory ID, so the request is
            // malformed; the cross-list property itself is covered by the
            // identity tests (a repo entry never authorizes a deploy).
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(applies(&f), 0);
        }

        #[tokio::test]
        async fn expired_grant_window_denies() {
            let mut f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let mut registry = f.state.gate.registry().clone();
            for grant in registry.identities.values_mut() {
                grant.not_before = Some(now_secs() - 600);
                grant.expires_at = Some(now_secs() - 60);
            }
            f.state.gate = Arc::new(Gate::new(
                registry,
                BusPublisher::new(BusPublisherConfig {
                    relay_url: "memory://tool-policy".into(),
                    keys: f.state.gate.publisher().keys().clone(),
                }),
            ));
            let (status, body) = send(&f.state, &deploy_request(&f.digest)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(applies(&f), 0);
        }

        #[tokio::test]
        async fn caller_proof_binds_the_typed_request() {
            let f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let req = deploy_request(&f.digest);
            let proof = proof_for(&f.state, &req, Keys::generate().public_key().to_hex());
            // The wire request changes one field after the proof was signed.
            let mut swapped = req.clone();
            swapped.artifact_sha256 = "d".repeat(64);
            let (status, body) = send_with(&f.state, &swapped, proof).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("authentication"));
            assert_eq!(applies(&f), 0);
        }

        #[tokio::test]
        async fn replayed_proof_is_rejected() {
            let f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let req = deploy_request(&f.digest);
            let proof = proof_for(&f.state, &req, Keys::generate().public_key().to_hex());
            let (status, _) = send_with(&f.state, &req, proof.clone()).await;
            assert_eq!(status, StatusCode::OK);
            let (status, body) = send_with(&f.state, &req, proof).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(applies(&f), 1);
        }

        #[tokio::test]
        async fn no_connector_fails_closed() {
            let mut f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            f.state.deploy = None;
            let (status, body) = send(&f.state, &deploy_request(&f.digest)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("no connector configured"));
        }

        #[tokio::test]
        async fn operation_id_cannot_be_reused_after_completion() {
            let f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let (status, _) = send(&f.state, &deploy_request(&f.digest)).await;
            assert_eq!(status, StatusCode::OK);
            // A fresh proof over the identical request: the completed operation
            // ID stays reserved, so this never dispatches again.
            let (status, body) = send(&f.state, &deploy_request(&f.digest)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("already reserved"));
            assert_eq!(applies(&f), 1);
        }

        #[tokio::test]
        async fn executor_failure_is_uncertain_not_a_denial() {
            let f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            f.exec.fail.store(true, Ordering::SeqCst);
            let (status, body) = send(&f.state, &deploy_request(&f.digest)).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
            assert_eq!(body["status"], "uncertain");
            assert_eq!(body["operation_id"], "op-0001");
            // The write stays reserved for read-only reconciliation.
            let open = f.state.operations.unresolved_deploys().unwrap();
            assert_eq!(open.len(), 1);
            assert_eq!(open[0].state, "uncertain");
        }

        /// Swap the recording stand-in for the real HTTP executor on a live
        /// in-process fixture target, and stage the slice-3 policy artifact.
        async fn with_real_executor(f: &mut Fixture) -> (String, tokio::task::JoinHandle<()>) {
            use crate::deploy::{HttpPolicyExecutor, TargetEndpoints};
            let (base_url, server) = membrane_proof_target::spawn_ephemeral(None).await.unwrap();
            let (inventory, endpoints) =
                TargetEndpoints::parse(&format!("target-a={base_url}")).unwrap();
            let executor = HttpPolicyExecutor::new(endpoints).unwrap();
            f.state.deploy = Some(Arc::new(DeployConnector::new(
                inventory,
                f.store.clone(),
                Arc::new(executor),
            )));
            (base_url, server)
        }

        fn default_target_state() -> String {
            use sha2::{Digest, Sha256};
            crate::deploy::target_state_digest(
                &hex::encode(Sha256::digest([])),
                crate::deploy::PROOF_TARGET_IMAGE,
            )
        }

        #[tokio::test]
        async fn real_executor_changes_target_behavior_through_the_route() {
            let mut f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let (base_url, _server) = with_real_executor(&mut f).await;
            let digest = f
                .store
                .stage(br#"{"schema_version":1,"max_count":100}"#)
                .unwrap();
            let mut req = deploy_request(&digest);
            req.expected_prior_state_sha256 = default_target_state();

            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["status"], "allowed");
            assert!(f.state.operations.unresolved_deploys().unwrap().is_empty());

            // The mitigation is live on the target: 101 refused, 1 still ok.
            let client = reqwest::Client::new();
            let refused = client
                .post(format!("{base_url}/evaluate"))
                .json(&json!({"count": 101}))
                .send()
                .await
                .unwrap();
            assert_eq!(refused.status(), 422);
            let ok: serde_json::Value = client
                .post(format!("{base_url}/evaluate"))
                .json(&json!({"count": 1}))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(ok["ok"], true);
        }

        #[tokio::test]
        async fn prior_state_mismatch_through_the_route_is_blocked_not_uncertain() {
            let mut f = fixture(
                vec![TOOL_DEPLOY_APPLY.into()],
                None,
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let (_base_url, _server) = with_real_executor(&mut f).await;
            let digest = f
                .store
                .stage(br#"{"schema_version":1,"max_count":100}"#)
                .unwrap();
            let mut req = deploy_request(&digest);
            // The request reviewed a different prior state than the target has.
            req.expected_prior_state_sha256 = "9".repeat(64);

            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            // Refused before any write: no reservation stays open.
            assert!(f.state.operations.unresolved_deploys().unwrap().is_empty());
        }

        #[tokio::test]
        async fn out_of_scope_deploy_is_held_then_runs_once_after_approval() {
            let f = fixture(
                vec![],
                Some(vec![TOOL_DEPLOY_APPLY.into()]),
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let req = deploy_request(&f.digest);
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "held");
            assert_eq!(applies(&f), 0);
            // Retrying while pending does not open a second hold or dispatch.
            let (status, _) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let items = f.state.approvals.as_ref().unwrap().list().unwrap();
            assert_eq!(items.len(), 1);
            let hold = items[0].clone();
            // The hold stores the exact typed request for the operator.
            assert_eq!(hold.tool, TOOL_DEPLOY_APPLY);
            assert_eq!(hold.target, "target-a");
            assert_eq!(hold.request["artifact_sha256"], json!(f.digest));
            f.state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(applies(&f), 1);
            assert_eq!(body["receipt"]["policy_digest"], json!(hold.policy_digest));
            // The approval was one call. The next identical call is held again.
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(applies(&f), 1);
        }

        #[tokio::test]
        async fn approval_covers_only_the_exact_typed_request() {
            let f = fixture(
                vec![],
                Some(vec![TOOL_DEPLOY_APPLY.into()]),
                vec!["target-a".into(), "target-b".into()],
                vec!["target-a".into(), "target-b".into()],
            );
            let req = deploy_request(&f.digest);
            send(&f.state, &req).await;
            let items = f.state.approvals.as_ref().unwrap().list().unwrap();
            f.state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&items[0].id, true, "oncall", None, now_secs())
                .unwrap();
            // A different artifact or target does not match the approval: each
            // opens a fresh hold and nothing dispatches.
            let mut other_artifact = req.clone();
            other_artifact.artifact_sha256 = "d".repeat(64);
            let mut other_target = req.clone();
            other_target.targets = vec!["target-b".into()];
            for changed in [other_artifact, other_target] {
                let (status, body) = send(&f.state, &changed).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            }
            assert_eq!(applies(&f), 0);
            assert_eq!(f.state.approvals.as_ref().unwrap().list().unwrap().len(), 3);
        }

        #[tokio::test]
        async fn bytes_swapped_after_approval_are_refused_pre_dispatch() {
            let f = fixture(
                vec![],
                Some(vec![TOOL_DEPLOY_APPLY.into()]),
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let req = deploy_request(&f.digest);
            send(&f.state, &req).await;
            let items = f.state.approvals.as_ref().unwrap().list().unwrap();
            f.state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&items[0].id, true, "oncall", None, now_secs())
                .unwrap();
            // The approved digest now names different bytes than the operator saw.
            std::fs::write(f.store.root().join(&f.digest), b"evil-bytes").unwrap();
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert!(body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("do not match approved digest"));
            assert_eq!(applies(&f), 0);
            // Refused before dispatch: the reservation is closed, not left for
            // reconciliation, and the refusal is on the journal.
            assert!(f.state.operations.unresolved_deploys().unwrap().is_empty());
            let records = f.state.operations.records().unwrap();
            assert!(records.iter().any(|r| matches!(
                r,
                crate::operations::Record::Outcome { state, .. } if state == "refused"
            )));
        }

        #[tokio::test]
        async fn policy_change_between_approval_and_retry_requires_a_fresh_hold() {
            let mut f = fixture(
                vec![],
                Some(vec![TOOL_DEPLOY_APPLY.into()]),
                vec!["target-a".into()],
                vec!["target-a".into()],
            );
            let dir = std::env::temp_dir().join(format!(
                "membrane-deploy-policy-{}",
                Keys::generate().public_key().to_hex()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("registry.yaml");
            std::fs::write(
                &path,
                serde_yaml::to_string(f.state.gate.registry()).unwrap(),
            )
            .unwrap();
            crate::policy::register_current_generation(&path).unwrap();
            f.state.gate = Arc::new(
                Gate::new(
                    f.state.gate.registry().clone(),
                    BusPublisher::new(BusPublisherConfig {
                        relay_url: "memory://tool-policy".into(),
                        keys: f.state.gate.publisher().keys().clone(),
                    }),
                )
                .with_identity_registry_path(path.clone()),
            );
            let req = deploy_request(&f.digest);
            let (status, _) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED);
            let items = f.state.approvals.as_ref().unwrap().list().unwrap();
            let hold = items[0].clone();
            f.state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&hold.id, true, "oncall", None, now_secs())
                .unwrap();

            // Policy changes between the approval and the retry: a new
            // generation, the way the versioned update path requires.
            let mut changed = f.state.gate.registry().clone();
            changed.revision += 1;
            changed.deploy_target_allowlist.push("target-b".into());
            std::fs::write(&path, serde_yaml::to_string(&changed).unwrap()).unwrap();
            crate::policy::register_current_generation(&path).unwrap();

            // The approval no longer matches: held again, nothing dispatched,
            // and the fresh hold names the new policy.
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(applies(&f), 0);
            let items = f.state.approvals.as_ref().unwrap().list().unwrap();
            assert_eq!(items.len(), 2);
            let fresh_hold = items
                .iter()
                .find(|a| a.state == crate::approval::ApprovalState::Pending)
                .unwrap()
                .clone();
            assert_ne!(fresh_hold.id, hold.id);
            assert_ne!(fresh_hold.policy_digest, hold.policy_digest);

            // Approving the fresh hold runs the call once under the new policy.
            f.state
                .approvals
                .as_ref()
                .unwrap()
                .decide(&fresh_hold.id, true, "oncall", None, now_secs())
                .unwrap();
            let (status, body) = send(&f.state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(applies(&f), 1);
            assert_eq!(
                body["receipt"]["policy_digest"],
                json!(fresh_hold.policy_digest)
            );
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    mod spend_route {
        use super::*;
        use crate::routstr::{
            ChatCall, ChatReply, Pricing, RailError, RoutstrAdapter, RoutstrPolicy, RoutstrRail,
            SpendService,
        };
        use crate::spend::BudgetLedger;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct Rail {
            calls: Arc<AtomicUsize>,
            fail_unknown: bool,
        }
        #[async_trait::async_trait]
        impl RoutstrRail for Rail {
            async fn chat(&self, _: &ChatCall) -> Result<ChatReply, RailError> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.fail_unknown {
                    return Err(RailError::Unknown("timeout".into()));
                }
                Ok(ChatReply {
                    body: json!({"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":20}}),
                })
            }
            async fn balance_msat(&self) -> Result<u64, RailError> {
                Ok(0)
            }
        }

        fn with_spend(fail_unknown: bool) -> (GateServerState, Arc<AtomicUsize>) {
            let (mut state, _) = test_state(vec![], vec![]);
            let calls = Arc::new(AtomicUsize::new(0));
            let dir = std::env::temp_dir().join(format!(
                "spend-route-{}",
                Keys::generate().public_key().to_hex()
            ));
            let ledger = Arc::new(BudgetLedger::open(dir).unwrap());
            let policy = RoutstrPolicy {
                node: "https://node.test/v1".into(),
                models: [(
                    "demo".to_string(),
                    Pricing {
                        input_msat_per_mtok: 1_000_000,
                        output_msat_per_mtok: 2_000_000,
                        request_fee_msat: 10,
                    },
                )]
                .into(),
                per_call_ceiling_msat: 100_000,
            };
            let rail: Box<dyn RoutstrRail> = Box::new(Rail {
                calls: calls.clone(),
                fail_unknown,
            });
            state.spend = Some(Arc::new(SpendService {
                ledger: ledger.clone(),
                adapter: RoutstrAdapter::new(ledger, rail, policy),
            }));
            (state, calls)
        }

        fn request(op: &str, max_tokens: u64) -> SpendChatRequest {
            let chat = json!({"model":"demo","max_tokens":max_tokens,"messages":[{"role":"user","content":"hi"}]});
            SpendChatRequest {
                operation_id: op.into(),
                chat: chat.as_object().unwrap().clone(),
            }
        }

        async fn call(
            state: &GateServerState,
            req: &SpendChatRequest,
        ) -> (StatusCode, serde_json::Value) {
            let proof = membrane_core::caller::CallerProof::sign(
                state.gate.publisher().keys(),
                &state.gate.caller_audience(),
                "/v1/spend/chat",
                req,
                state.default_iac.as_ref().unwrap(),
                now_secs(),
                Keys::generate().public_key().to_hex(),
            )
            .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap().parse().unwrap(),
            );
            let response = spend_chat(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(json!(null)),
            )
        }

        #[tokio::test]
        async fn settles_and_replays_once() {
            let (state, calls) = with_spend(false);
            let (status, body) = call(&state, &request("op-1", 100)).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["status"], "settled");
            assert_eq!(body["receipt"]["final_cost"], 60);
            let ledger = &state.spend.as_ref().unwrap().ledger;
            let v = ledger.budget("pilot").unwrap();
            assert_eq!((v.spent, v.held, v.cap), (60, 0, 1_000_000));
            // same operation id again, fresh proof nonce: never dispatched twice
            let (status, body) = call(&state, &request("op-1", 100)).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert_eq!(ledger.budget("pilot").unwrap().spent, 60);
        }

        #[tokio::test]
        async fn denies_without_spend_config_or_over_the_grant_limit() {
            let (mut state, calls) = with_spend(false);
            // grant limit is 50_000 msat; max_tokens 30_000 at 2 msat/token = 60_000
            let (status, _) = call(&state, &request("op-big", 30_000)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            let (status, _) = call(&state, &request("bad id!", 10)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            state.spend = None;
            let (status, _) = call(&state, &request("op-2", 10)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            let (_, decisions) = state.audit.snapshot().unwrap();
            assert!(decisions.iter().all(|d| d.outcome == "deny"));
        }

        #[tokio::test]
        async fn identity_without_a_spend_grant_is_denied() {
            let (mut state, calls) = with_spend(false);
            let gate = Arc::get_mut(&mut state.gate).unwrap();
            for grant in gate.registry.identities.values_mut() {
                grant.spend = None;
            }
            let (status, _) = call(&state, &request("op-3", 10)).await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn exhausted_budget_is_payment_required() {
            let (state, calls) = with_spend(false);
            let ledger = state.spend.as_ref().unwrap().ledger.clone();
            ledger.open_budget("pilot", "msat", 1_000_000).unwrap();
            ledger.reserve("pilot", "someone-else", 999_990).unwrap();
            let (status, _) = call(&state, &request("op-4", 100)).await;
            assert_eq!(status, StatusCode::PAYMENT_REQUIRED);
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn timeout_holds_budget_and_is_listed_for_reconciliation() {
            let (state, calls) = with_spend(true);
            let (status, body) = call(&state, &request("op-5", 100)).await;
            assert_eq!(status, StatusCode::BAD_GATEWAY);
            assert_eq!(body["status"], "uncertain");
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let report = crate::reconciliation::reconcile(&state).await.unwrap();
            assert_eq!(report["spend_open"].as_array().unwrap().len(), 1);
            assert_eq!(report["spend_open"][0]["state"], "uncertain");
            assert_eq!(report["automatic_retry"], false);
            // retry of the same operation never re-sends
            let (status, _) = call(&state, &request("op-5", 100)).await;
            assert_eq!(status, StatusCode::CONFLICT);
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn repeated_write_id_executes_once_with_new_proof_nonce() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut state, _) =
            test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let app = axum::Router::new().route(
            "/repos/acme/pilot/issues/1/comments",
            post(move || {
                let count = count.clone();
                async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"id":42,"html_url":"http://localhost/comment/42"}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        state.github = Arc::new(GitHubConnector::new(GitHubConnectorConfig {
            api_base: format!("http://{address}"),
            repo_allowlist: vec!["acme/pilot".into()],
            token: Some("fake".into()),
        }));
        let req = comment_request();
        for attempt in 0..2 {
            let mut headers = HeaderMap::new();
            let proof = membrane_core::caller::CallerProof::sign(
                state.gate.publisher().keys(),
                &state.gate.caller_audience(),
                "/v1/tools/invoke",
                &req,
                state.default_iac.as_ref().unwrap(),
                now_secs(),
                Keys::generate().public_key().to_hex(),
            )
            .unwrap();
            headers.insert(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap().parse().unwrap(),
            );
            let response = tools_invoke(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            if attempt == 0 {
                assert_eq!(response.status(), StatusCode::OK);
            } else {
                assert_ne!(response.status(), StatusCode::OK);
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn relay_failure_does_not_dispatch() {
        let (mut state, _) =
            test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let gate = Gate::new(
            state.gate.registry().clone(),
            BusPublisher::new(BusPublisherConfig {
                relay_url: "invalid-relay-url".into(),
                keys: state.gate.publisher().keys().clone(),
            }),
        );
        state.gate = Arc::new(gate);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.github = Arc::new(GitHubConnector::new(GitHubConnectorConfig {
            api_base: format!("http://{}", listener.local_addr().unwrap()),
            repo_allowlist: vec!["acme/pilot".into()],
            token: Some("fake".into()),
        }));
        let result =
            handle_tool_invoke(&state, &HeaderMap::new(), &comment_request(), &mut false).await;
        assert!(matches!(result, Err(GateError::Bus(_))));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
    }
    #[tokio::test]
    async fn fresh_scope_recovers_without_reviving_stale_scope() {
        let (state, mut iac) = test_state(vec![], vec![]);
        let mut chain = state.session_chain.lock().await;
        chain.begin_scope("old");
        chain.next_session_nonce();
        chain.record_cp("aa".repeat(32), None, 1);
        iac.parent_cp_hash = chain.last_cp_hash.clone();
        ensure_live_session(&state, &iac, &mut chain, now_secs())
            .await
            .unwrap();
        assert_eq!(chain.last_router_cp_at, None);
        assert!(state
            .gate
            .check_session_liveness(&chain, "old", now_secs())
            .is_err());
    }

    #[tokio::test]
    async fn signed_cli_sever_blocks_running_dispatch() {
        let (state, iac) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let mut event = membrane_core::event::MembraneEvent::new(
            membrane_core::event::EventType::AlertDegraded,
            "",
            "0".repeat(64),
            now_secs(),
            membrane_core::session::alert_degraded_payload(
                "subject_sever",
                &iac.scope_id,
                None,
                300,
            ),
        );
        state
            .gate
            .publisher()
            .sign_membrane_event(&mut event)
            .unwrap();
        let envelope = state.gate.publisher().to_nostr_event(&event, None).unwrap();
        let parsed = membrane_core::nostr_bus::parse_membrane_event(&envelope).unwrap();
        {
            let mut chain = state.session_chain.lock().await;
            apply_operator_severs(&mut chain, &[parsed], &state.gate.publisher_pubkey_hex());
        }
        let result =
            handle_tool_invoke(&state, &HeaderMap::new(), &comment_request(), &mut false).await;
        assert!(matches!(result, Err(GateError::SessionDegraded(_, _))));
        assert_eq!(
            state.session_chain.lock().await.last_cp_hash,
            "0".repeat(64)
        );
    }
    #[tokio::test]
    async fn rejected_anchor_retry_never_changes_chain() {
        let (state, iac) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let mut chain = state.session_chain.lock().await;
        chain.last_cp_hash = "aa".repeat(32);
        let before = chain.clone();
        for _ in 0..2 {
            assert!(matches!(
                ensure_live_session(&state, &iac, &mut chain, now_secs()).await,
                Err(GateError::NoValidIac(_))
            ));
            assert_eq!(*chain, before);
        }
    }

    #[tokio::test]
    async fn context_denial_never_reaches_upstream() {
        let (mut state, mut iac) =
            test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.github = Arc::new(GitHubConnector::new(GitHubConnectorConfig {
            api_base: format!("http://{}", listener.local_addr().unwrap()),
            repo_allowlist: vec!["acme/pilot".into()],
            token: Some("fake".into()),
        }));
        iac.context_merkle_bound = "0".repeat(64);
        iac.sign(state.gate.publisher().keys()).unwrap();
        state.default_iac = Some(iac);
        let result =
            handle_tool_invoke(&state, &HeaderMap::new(), &comment_request(), &mut false).await;
        assert!(matches!(result, Err(GateError::ContextBoundExceeded)));
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
                .await
                .is_err()
        );
        assert_eq!(
            state.session_chain.lock().await.last_cp_hash,
            "0".repeat(64)
        );
    }

    #[tokio::test]
    async fn authorization_receipt_precedes_upstream_failure() {
        let (state, _) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let mut authorized = false;
        assert!(matches!(
            handle_tool_invoke(
                &state,
                &HeaderMap::new(),
                &comment_request(),
                &mut authorized
            )
            .await,
            Err(GateError::Connector(_))
        ));
        assert!(authorized);
        assert_ne!(
            state.session_chain.lock().await.last_cp_hash,
            "0".repeat(64)
        );
    }

    #[tokio::test]
    async fn handler_records_denial_without_trusting_agent_headers() {
        let (state, _) = test_state(vec![], vec!["acme/pilot".into()]);
        let req = ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_MERGE.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "pilot".into(),
            issue_number: None,
            pull_number: None,
            body: None,
            commit_title: None,
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-agent-id", "spoofed-agent".parse().unwrap());
        let proof = membrane_core::caller::CallerProof::sign(
            state.gate.publisher().keys(),
            &state.gate.caller_audience(),
            "/v1/tools/invoke",
            &req,
            state.default_iac.as_ref().unwrap(),
            now_secs(),
            nostr::Keys::generate().public_key().to_hex(),
        )
        .unwrap();
        headers.insert(
            "x-membrane-caller-proof",
            serde_json::to_string(&proof).unwrap().parse().unwrap(),
        );
        let response = tools_invoke(State(state.clone()), headers, Ok(Json(req))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let view = crate::audit::snapshot(&state).await;
        assert_eq!(view.denied, 1);
        assert_eq!(view.allowed, 0);
        assert_eq!(view.decisions[0].rule, "tool_allowlist");
        assert_eq!(view.decisions[0].agent, state.gate.publisher_pubkey_hex());
        assert_eq!(view.deny_rate, Some(1.0));
        assert_eq!(view.status, "idle");
    }
    #[tokio::test]
    async fn upstream_failure_does_not_rewrite_allow_as_deny() {
        let (state, _) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let req = ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_COMMENT.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "pilot".into(),
            issue_number: Some(1),
            pull_number: None,
            body: Some("local test".into()),
            commit_title: None,
        };
        let mut headers = HeaderMap::new();
        let proof = membrane_core::caller::CallerProof::sign(
            state.gate.publisher().keys(),
            &state.gate.caller_audience(),
            "/v1/tools/invoke",
            &req,
            state.default_iac.as_ref().unwrap(),
            now_secs(),
            nostr::Keys::generate().public_key().to_hex(),
        )
        .unwrap();
        headers.insert(
            "x-membrane-caller-proof",
            serde_json::to_string(&proof).unwrap().parse().unwrap(),
        );
        let _ = tools_invoke(State(state.clone()), headers, Ok(Json(req))).await;
        let view = crate::audit::snapshot(&state).await;
        assert_eq!(view.allowed, 1);
        assert_eq!(view.denied, 0);
        assert_eq!(view.decisions[0].rule, "all_authorization_checks_passed");
    }
    #[tokio::test]
    async fn metrics_empty_and_degraded_are_honest() {
        let (state, iac) = test_state(vec![], vec![]);
        let view = crate::audit::snapshot(&state).await;
        assert_eq!(view.deny_rate, None);
        state
            .session_chain
            .lock()
            .await
            .mark_degraded(&iac.scope_id, "subject_sever", now_secs());
        let view = crate::audit::snapshot(&state).await;
        assert_eq!(view.status, "degraded");
        assert!(view.degraded);
    }

    #[tokio::test]
    async fn stale_gate_heartbeat_shows_degraded_and_never_live() {
        let (state, _) = test_state(vec![], vec![]);
        let view = crate::audit::snapshot(&state).await;
        let live = view.liveness.expect("liveness reported");
        assert!(live.heartbeat_ok);
        assert_ne!(view.status, "degraded");
        state.audit.liveness().beat(now_secs() - 600);
        let view = crate::audit::snapshot(&state).await;
        assert_eq!(view.status, "degraded");
        assert!(!view.liveness.unwrap().heartbeat_ok);
        // Liveness is observational: authorization state is untouched.
        assert!(!view.router_stale && !view.degraded);
    }

    #[tokio::test]
    async fn blocks_merge_before_github_http() {
        let (state, _) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let headers = HeaderMap::new();
        let req = ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_MERGE.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "pilot".into(),
            issue_number: None,
            pull_number: Some(1),
            body: None,
            commit_title: None,
        };
        let err = handle_tool_invoke(&state, &headers, &req, &mut false)
            .await
            .unwrap_err();
        assert!(matches!(err, GateError::ToolDenied(_)));
    }

    #[tokio::test]
    async fn blocks_unlisted_repo_before_github_http() {
        let (state, _) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let headers = HeaderMap::new();
        let req = ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_COMMENT.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "other".into(),
            issue_number: Some(1),
            pull_number: None,
            body: Some("nope".into()),
            commit_title: None,
        };
        let err = handle_tool_invoke(&state, &headers, &req, &mut false)
            .await
            .unwrap_err();
        assert!(matches!(err, GateError::RepoDenied(_)));
        // The audit log names the denied repo so a read-only advisor can act on it.
        record_denied(&state, &err, "tool");
        let (_, rows) = state.audit.snapshot().unwrap();
        assert_eq!(rows[0].rule, "repository_allowlist");
        assert_eq!(rows[0].subject.as_deref(), Some("acme/other"));
    }

    #[tokio::test]
    async fn fails_closed_after_sever() {
        use membrane_core::ALERT_REASON_SUBJECT_SEVER;
        let (state, _) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        {
            let mut chain = state.session_chain.lock().await;
            chain.mark_degraded("pilot-scope", ALERT_REASON_SUBJECT_SEVER, now_secs());
        }
        let headers = HeaderMap::new();
        let req = ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_COMMENT.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "pilot".into(),
            issue_number: Some(1),
            pull_number: None,
            body: Some("after sever".into()),
            commit_title: None,
        };
        let err = handle_tool_invoke(&state, &headers, &req, &mut false)
            .await
            .unwrap_err();
        assert!(matches!(err, GateError::SessionDegraded(_, _)));
    }
    #[tokio::test]
    async fn unauthenticated_handler_has_no_identity_and_never_allows() {
        let (state, _) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let req = ToolInvokeRequest {
            operation_id: Some("test-operation".into()),
            tool: TOOL_GITHUB_COMMENT.into(),
            model: "demo".into(),
            owner: "acme".into(),
            repo: "pilot".into(),
            issue_number: Some(1),
            pull_number: None,
            body: Some("test".into()),
            commit_title: None,
        };
        let mut h = HeaderMap::new();
        h.insert("x-agent-id", "forged".parse().unwrap());
        let response = tools_invoke(State(state.clone()), h, Ok(Json(req))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let v = crate::audit::snapshot(&state).await;
        assert_eq!(v.allowed, 0);
        assert_eq!(v.decisions[0].rule, "identity_authentication");
        assert_eq!(v.decisions[0].authenticated_identity, None);
    }
    #[tokio::test]
    async fn distinct_caller_is_recorded_on_chat_allow_and_identity_denial() {
        let (mut state, mut iac) = test_state(vec![], vec![]);
        let caller = Keys::generate();
        let id = caller.public_key().to_hex();
        iac.caller_pubkey = Some(id.clone());
        iac.sign(state.gate.publisher().keys()).unwrap();
        let mut registry = state.gate.registry().clone();
        let mut grant = registry.identities.values().next().unwrap().clone();
        registry.identities = [(id.clone(), grant.clone())].into();
        state.gate = Arc::new(Gate::new(
            registry.clone(),
            BusPublisher::new(BusPublisherConfig {
                relay_url: "memory://identity-http".into(),
                keys: state.gate.publisher().keys().clone(),
            }),
        ));
        state.default_iac = Some(iac.clone());
        let req = ChatRequest {
            model: "demo".into(),
            messages: vec![crate::ChatMessage {
                role: "user".into(),
                content: "hello".into(),
            }],
            stream: false,
        };
        let proof = membrane_core::caller::CallerProof::sign(
            &caller,
            &state.gate.caller_audience(),
            "/v1/chat/completions",
            &req,
            &iac,
            now_secs(),
            Keys::generate().public_key().to_hex(),
        )
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-membrane-caller-proof",
            serde_json::to_string(&proof).unwrap().parse().unwrap(),
        );
        assert_eq!(
            chat_completions(State(state.clone()), h, Ok(Json(req.clone())))
                .await
                .status(),
            StatusCode::OK
        );
        let v = crate::audit::snapshot(&state).await;
        assert_eq!(v.allowed, 1);
        assert_eq!(
            v.decisions[0].authenticated_identity.as_deref(),
            Some(id.as_str())
        );
        assert_ne!(v.decisions[0].agent, id);
        grant.revoked = true;
        registry.identities.insert(id.clone(), grant);
        state.gate = Arc::new(Gate::new(
            registry,
            BusPublisher::new(BusPublisherConfig {
                relay_url: "memory://identity-http".into(),
                keys: state.gate.publisher().keys().clone(),
            }),
        ));
        let proof = membrane_core::caller::CallerProof::sign(
            &caller,
            &state.gate.caller_audience(),
            "/v1/chat/completions",
            &req,
            &iac,
            now_secs(),
            Keys::generate().public_key().to_hex(),
        )
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-membrane-caller-proof",
            serde_json::to_string(&proof).unwrap().parse().unwrap(),
        );
        assert_eq!(
            chat_completions(State(state.clone()), h, Ok(Json(req)))
                .await
                .status(),
            StatusCode::FORBIDDEN
        );
        let v = crate::audit::snapshot(&state).await;
        assert_eq!(v.decisions[0].rule, "identity_grant");
        assert_eq!(
            v.decisions[0].authenticated_identity.as_deref(),
            Some(id.as_str())
        );
    }
    /// A signed chat request refused because its identity grant is revoked
    /// leaves a signed blocked receipt on the bus, correlated to the IAC's
    /// scope, so evidence export can tie the denial to the revoked caller.
    #[tokio::test]
    async fn revoked_identity_denial_publishes_scope_correlated_blocked_receipt() {
        use membrane_core::{EventType, MembraneEvent, MembranePayload};
        let (mut state, mut iac) = test_state(vec![], vec![]);
        let caller = Keys::generate();
        let id = caller.public_key().to_hex();
        iac.caller_pubkey = Some(id.clone());
        iac.sign(state.gate.publisher().keys()).unwrap();
        let mut registry = state.gate.registry().clone();
        let mut grant = registry.identities.values().next().unwrap().clone();
        grant.revoked = true;
        registry.identities = [(id.clone(), grant)].into();
        state.gate = Arc::new(Gate::new(
            registry,
            BusPublisher::new(BusPublisherConfig {
                relay_url: "memory://identity-http".into(),
                keys: state.gate.publisher().keys().clone(),
            }),
        ));
        state.default_iac = Some(iac.clone());
        let req = ChatRequest {
            model: "demo".into(),
            messages: vec![crate::ChatMessage {
                role: "user".into(),
                content: "hello".into(),
            }],
            stream: false,
        };
        let proof = membrane_core::caller::CallerProof::sign(
            &caller,
            &state.gate.caller_audience(),
            "/v1/chat/completions",
            &req,
            &iac,
            now_secs(),
            Keys::generate().public_key().to_hex(),
        )
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-membrane-caller-proof",
            serde_json::to_string(&proof).unwrap().parse().unwrap(),
        );
        let response = chat_completions(State(state.clone()), h, Ok(Json(req))).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let blocked: Vec<MembraneEvent> = state
            .gate
            .publisher()
            .retained_local_events()
            .iter()
            .filter_map(|e| serde_json::from_str(&e.content).ok())
            .filter(|e: &MembraneEvent| e.event_type == EventType::ActionBlocked)
            .collect();
        assert_eq!(blocked.len(), 1);
        match &blocked[0].payload {
            MembranePayload::Generic(v) => {
                assert_eq!(
                    v.get("scope_id").and_then(|s| s.as_str()),
                    Some("pilot-scope")
                );
                let reason = v.get("reason").and_then(|r| r.as_str()).unwrap_or("");
                assert!(reason.contains("revoked"), "reason was: {reason}");
            }
            other => panic!("blocked receipt payload was not generic: {other:?}"),
        }
    }
    /// A replayed request is refused before any identity authenticates, so
    /// it must not publish a blocked receipt: unauthenticated traffic cannot
    /// spend relay capacity.
    #[tokio::test]
    async fn replay_denial_publishes_no_blocked_receipt() {
        use membrane_core::{EventType, MembraneEvent};
        let (mut state, mut iac) = test_state(vec![], vec![]);
        let caller = Keys::generate();
        let id = caller.public_key().to_hex();
        iac.caller_pubkey = Some(id.clone());
        iac.sign(state.gate.publisher().keys()).unwrap();
        let mut registry = state.gate.registry().clone();
        let grant = registry.identities.values().next().unwrap().clone();
        registry.identities = [(id.clone(), grant)].into();
        state.gate = Arc::new(Gate::new(
            registry,
            BusPublisher::new(BusPublisherConfig {
                relay_url: "memory://identity-http".into(),
                keys: state.gate.publisher().keys().clone(),
            }),
        ));
        state.default_iac = Some(iac.clone());
        let req = ChatRequest {
            model: "demo".into(),
            messages: vec![crate::ChatMessage {
                role: "user".into(),
                content: "hello".into(),
            }],
            stream: false,
        };
        let proof = membrane_core::caller::CallerProof::sign(
            &caller,
            &state.gate.caller_audience(),
            "/v1/chat/completions",
            &req,
            &iac,
            now_secs(),
            Keys::generate().public_key().to_hex(),
        )
        .unwrap();
        let mut h = HeaderMap::new();
        h.insert(
            "x-membrane-caller-proof",
            serde_json::to_string(&proof).unwrap().parse().unwrap(),
        );
        let first = chat_completions(State(state.clone()), h.clone(), Ok(Json(req.clone()))).await;
        assert_eq!(first.status(), StatusCode::OK);
        let second = chat_completions(State(state.clone()), h, Ok(Json(req))).await;
        assert_eq!(second.status(), StatusCode::FORBIDDEN);
        let blocked = state
            .gate
            .publisher()
            .retained_local_events()
            .iter()
            .filter_map(|e| serde_json::from_str::<MembraneEvent>(&e.content).ok())
            .filter(|e| e.event_type == EventType::ActionBlocked)
            .count();
        assert_eq!(blocked, 0);
    }
    #[tokio::test]
    async fn reconciliation_reads_only_and_never_unblocks_same_id() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (mut state, iac) =
            test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let reads = Arc::new(AtomicUsize::new(0));
        let writes = Arc::new(AtomicUsize::new(0));
        let r = reads.clone();
        let w = writes.clone();
        let app = axum::Router::new().route(
            "/repos/acme/pilot/issues/1/comments",
            get(move || {
                let r = r.clone();
                async move {
                    r.fetch_add(1, Ordering::SeqCst);
                    Json(json!([{"id":42,"body":"local test"}]))
                }
            })
            .post(move || {
                let w = w.clone();
                async move {
                    w.fetch_add(1, Ordering::SeqCst);
                    Json(json!({"id":42}))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.github = Arc::new(GitHubConnector::new(GitHubConnectorConfig {
            repo_allowlist: vec!["acme/pilot".into()],
            api_base: format!("http://{}", listener.local_addr().unwrap()),
            token: Some("fake".into()),
        }));
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let req = comment_request();
        let path = state
            .operations
            .reserve_in_scope(iac.caller_pubkey.as_deref().unwrap(), &iac.scope_id, &req)
            .unwrap();
        state.operations.finish(&path, false).unwrap();
        let report = crate::reconciliation::reconcile(&state).await.unwrap();
        assert_eq!(report["operations"][0]["state"], "operator_review");
        assert_eq!(report["operations"][0]["evidence"]["matching_ids"][0], 42);
        assert_eq!(
            report["operations"][0]["evidence"]["attribution_verified"],
            false
        );
        assert!(
            handle_tool_invoke(&state, &HeaderMap::new(), &req, &mut false)
                .await
                .is_err()
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1);
        assert_eq!(writes.load(Ordering::SeqCst), 0);
        task.abort();
    }

    #[tokio::test]
    async fn unavailable_reconciliation_is_operator_review_not_absence() {
        let (state, iac) = test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let req = comment_request();
        state
            .operations
            .reserve_in_scope(iac.caller_pubkey.as_deref().unwrap(), &iac.scope_id, &req)
            .unwrap();
        let report = crate::reconciliation::reconcile(&state).await.unwrap();
        assert_eq!(report["operations"][0]["state"], "operator_review");
        assert_eq!(
            report["operations"][0]["evidence"]["observation"],
            "unverifiable"
        );
    }
    #[tokio::test]
    async fn handler_restart_restores_receipt_and_preserves_deduplication() {
        let (mut state, iac) =
            test_state(vec![TOOL_GITHUB_COMMENT.into()], vec!["acme/pilot".into()]);
        let req = comment_request();
        let mut authorized = false;
        assert!(
            handle_tool_invoke(&state, &HeaderMap::new(), &req, &mut authorized)
                .await
                .is_err()
        );
        assert!(authorized); // unreachable fake upstream, but durable intent and receipt
        let recovered = state
            .operations
            .import_relay(&[], &state.gate.publisher_pubkey_hex())
            .unwrap();
        assert_eq!(recovered.scopes[&iac.scope_id].0, 1);
        state.session_chain = Arc::new(Mutex::new(recovered));
        let before = state.session_chain.lock().await.last_cp_hash.clone();
        assert!(
            handle_tool_invoke(&state, &HeaderMap::new(), &req, &mut false)
                .await
                .is_err()
        );
        assert_eq!(state.session_chain.lock().await.last_cp_hash, before);
        assert_eq!(state.operations.unresolved().unwrap()[0].state, "uncertain");
    }
    /// Deploy-boundary end-to-end: a `deploy.apply` call is held for operator
    /// approval, the resumed call passes the pre-dispatch recheck and the real
    /// HTTP executor installs the staged artifact on a live target fixture.
    mod deploy_boundary {
        use super::*;
        use crate::approval::{ApprovalPolicy, ApprovalStore};
        use crate::deploy::{
            ArtifactStore, DeployConnector, DeployRequest, HttpPolicyExecutor, TargetEndpoints,
            DEPLOY_SCHEMA_VERSION, TOOL_DEPLOY_APPLY,
        };
        use crate::operations::OperationJournal;
        use std::sync::atomic::{AtomicUsize, Ordering};

        const TARGET: &str = "proof-1";

        struct DeployRig {
            state: GateServerState,
            store: ArtifactStore,
            store_dir: std::path::PathBuf,
            target_base: String,
            server: tokio::task::JoinHandle<()>,
            client: reqwest::Client,
            writes: Arc<AtomicUsize>,
        }

        impl Drop for DeployRig {
            fn drop(&mut self) {
                self.server.abort();
                let _ = std::fs::remove_dir_all(&self.store_dir);
            }
        }

        /// Gate wired like production: a caller whose grant covers no tools,
        /// `deploy.apply` holdable, the target in both deploy allowlists, the
        /// real HTTP executor against a live proof-target fixture.
        async fn rig(fail_after_write: bool) -> DeployRig {
            let writes = Arc::new(AtomicUsize::new(0));
            let observed = writes.clone();
            let app = membrane_proof_target::router(None).layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let observed = observed.clone();
                    async move {
                        let write = request.method() == axum::http::Method::PUT
                            && request.uri().path() == "/policy";
                        if write {
                            observed.fetch_add(1, Ordering::SeqCst);
                        }
                        let response = next.run(request).await;
                        if write && fail_after_write && response.status() == StatusCode::NO_CONTENT
                        {
                            // The fixture installed the bytes; the executor does not get success.
                            return StatusCode::BAD_GATEWAY.into_response();
                        }
                        response
                    }
                },
            ));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_base = format!("http://{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
            let (inventory, endpoints) =
                TargetEndpoints::parse(&format!("{TARGET}={target_base}")).unwrap();
            let store_dir = std::env::temp_dir().join(Keys::generate().public_key().to_hex());
            let store = ArtifactStore::open(&store_dir).unwrap();
            let (mut state, _) = test_state(vec![], vec![]);
            let mut registry = state.gate.registry().clone();
            registry.deploy_target_allowlist = vec![TARGET.into()];
            registry.approval = Some(ApprovalPolicy {
                holdable_tools: vec![TOOL_DEPLOY_APPLY.into()],
                ttl_secs: 600,
            });
            for grant in registry.identities.values_mut() {
                grant.deploy_target_allowlist = vec![TARGET.into()];
            }
            state.gate = Arc::new(Gate::new(
                registry,
                BusPublisher::new(BusPublisherConfig {
                    relay_url: "memory://deploy-boundary".into(),
                    keys: state.gate.publisher().keys().clone(),
                }),
            ));
            state.approvals = Some(Arc::new(ApprovalStore::in_memory()));
            state.operations = Arc::new(OperationJournal::new(store_dir.join("journal")));
            state.deploy = Some(Arc::new(DeployConnector::new(
                inventory,
                ArtifactStore::open(&store_dir).unwrap(),
                Arc::new(HttpPolicyExecutor::new(endpoints).unwrap()),
            )));
            DeployRig {
                state,
                store,
                store_dir,
                target_base,
                server,
                client: reqwest::Client::new(),
                writes,
            }
        }

        async fn target_state(rig: &DeployRig) -> serde_json::Value {
            rig.client
                .get(format!("{}/state", rig.target_base))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap()
        }

        fn apply_request(digest: &str, prior: &str, operation_id: &str) -> DeployRequest {
            DeployRequest {
                schema_version: DEPLOY_SCHEMA_VERSION,
                tool: TOOL_DEPLOY_APPLY.into(),
                operation_id: operation_id.into(),
                model: "demo".into(),
                artifact_sha256: digest.into(),
                targets: vec![TARGET.into()],
                expected_prior_state_sha256: prior.into(),
                test_report_sha256: "f".repeat(64),
                child_grant_id: None,
            }
        }

        async fn send(
            state: &GateServerState,
            req: &DeployRequest,
        ) -> (StatusCode, serde_json::Value) {
            let proof = membrane_core::caller::CallerProof::sign(
                state.gate.publisher().keys(),
                &state.gate.caller_audience(),
                "/v1/deploy/invoke",
                req,
                state.default_iac.as_ref().unwrap(),
                now_secs(),
                Keys::generate().public_key().to_hex(),
            )
            .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap().parse().unwrap(),
            );
            let response =
                deploy_invoke(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (
                status,
                serde_json::from_slice(&bytes).unwrap_or(json!(null)),
            )
        }

        async fn send_delegated(
            state: &GateServerState,
            worker: &Keys,
            child: &IntentAuthorizationCredential,
            req: &DeployRequest,
        ) -> (StatusCode, serde_json::Value) {
            let proof = membrane_core::caller::CallerProof::sign(
                worker,
                &state.gate.caller_audience(),
                "/v1/deploy/invoke",
                req,
                child,
                now_secs(),
                Keys::generate().public_key().to_hex(),
            )
            .unwrap();
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-membrane-iac",
                serde_json::to_string(child).unwrap().parse().unwrap(),
            );
            headers.insert(
                "x-membrane-caller-proof",
                serde_json::to_string(&proof).unwrap().parse().unwrap(),
            );
            let response =
                deploy_invoke(State(state.clone()), headers, Ok(Json(req.clone()))).await;
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
                .await
                .unwrap();
            (status, serde_json::from_slice(&bytes).unwrap())
        }

        #[tokio::test]
        async fn delegated_worker_deploys_with_root_grant_and_no_second_approval() {
            let mut rig = rig(false).await;
            let operator = rig.state.gate.publisher().keys().clone();
            let orchestrator = Keys::generate();
            let worker = Keys::generate();
            let orchestrator_id = orchestrator.public_key().to_hex();
            let worker_id = worker.public_key().to_hex();
            let mut registry = rig.state.gate.registry().clone();
            let mut grant = registry
                .identities
                .remove(&operator.public_key().to_hex())
                .unwrap();
            grant.scopes = vec!["orchestrator".into(), "worker".into()];
            grant.tool_allowlist = vec![
                TOOL_DEPLOY_APPLY.into(),
                crate::deploy::TOOL_DEPLOY_REMOVE.into(),
            ];
            registry
                .identities
                .insert(orchestrator_id.clone(), grant.clone());
            registry.approval = None;
            let make_gate = |registry| {
                Arc::new(Gate::new(
                    registry,
                    BusPublisher::new(BusPublisherConfig {
                        relay_url: "memory://delegated-deploy".into(),
                        keys: operator.clone(),
                    }),
                ))
            };
            rig.state.gate = make_gate(registry.clone());
            rig.state.default_iac = None;
            rig.state.approvals = None;
            assert!(!rig
                .state
                .gate
                .registry()
                .identities
                .contains_key(&worker_id));

            let mut root = IntentAuthorizationCredential::new_session_with_tools(
                "orchestrator",
                "demo",
                "0".repeat(64),
                now_secs() + 900,
                grant.permitted_channels,
                registry.forbidden_exports.clone(),
                grant.tool_allowlist,
            );
            root.caller_pubkey = Some(orchestrator_id.clone());
            root.sign(&operator).unwrap();
            let mut child = IntentAuthorizationCredential::new_delegated(
                &root,
                "worker",
                worker_id.clone(),
                root.permitted_channels.clone(),
                root.model_allowlist.clone(),
                vec![TOOL_DEPLOY_APPLY.into()],
                root.forbidden_exports.clone(),
                root.valid_until - 300,
                root.parent_cp_hash.clone(),
            )
            .unwrap();
            child.sign(&orchestrator).unwrap();
            assert!(!child.tool_allowed(crate::deploy::TOOL_DEPLOY_REMOVE));
            assert!(child.valid_until < root.valid_until);

            let artifact = br#"{"max_count":7,"schema_version":1}"#;
            let digest = rig.store.stage(artifact).unwrap();
            let before = target_state(&rig).await;
            let req = apply_request(
                &digest,
                before["state_sha256"].as_str().unwrap(),
                "delegated-apply",
            );
            let (status, result) = send_delegated(&rig.state, &worker, &child, &req).await;
            assert_eq!(status, StatusCode::OK, "{result}");
            assert_eq!(result["status"], "allowed");
            assert_eq!(result["receipt"]["scope_id"], "worker");
            assert_eq!(result["artifact_sha256"], digest);
            assert_eq!(result["targets"], json!([TARGET]));
            assert_eq!(rig.writes.load(Ordering::SeqCst), 1);
            let after = target_state(&rig).await;
            assert_eq!(after["policy_sha256"], digest);
            assert_eq!(result["observed_state_sha256"], after["state_sha256"]);
            let bytes = rig
                .client
                .get(format!("{}/policy", rig.target_base))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap()
                .bytes()
                .await
                .unwrap();
            assert_eq!(&bytes[..], artifact);

            let snapshot = rig.state.gate.policy_snapshot(&orchestrator_id).unwrap();
            assert_eq!(result["receipt"]["policy_digest"], snapshot.digest);
            let events = rig.state.gate.publisher().retained_local_events();
            let envelope = events
                .iter()
                .find(|event| {
                    result["receipt"]["bus_event_id"].as_str() == Some(event.id.to_hex().as_str())
                })
                .unwrap();
            envelope.verify().unwrap();
            assert_eq!(envelope.pubkey, operator.public_key());
            let event = membrane_core::nostr_bus::parse_membrane_event(envelope).unwrap();
            let membrane_core::MembranePayload::Router(payload) = event.payload else {
                panic!("expected the deploy intent receipt");
            };
            assert_eq!(payload.iac_hash, child.hash_hex().unwrap());
            assert_eq!(
                payload.policy_digest.as_deref(),
                Some(snapshot.digest.as_str())
            );
            let records = rig.state.operations.records().unwrap();
            assert!(records.iter().any(|r| matches!(r, crate::operations::Record::DeployIntent {
                caller, scope, request, ..
            } if caller == &worker_id && scope == "worker" && request.operation_id == req.operation_id)));
            assert!(records.iter().any(|r| matches!(r, crate::operations::Record::Checkpoint {
                caller, bus_event_id, ..
            } if caller == &worker_id && bus_event_id.as_deref() == result["receipt"]["bus_event_id"].as_str())));
            assert!(rig
                .state
                .operations
                .unresolved_deploys()
                .unwrap()
                .is_empty());

            // A second, benign request with a fresh proof is still refused if the
            // root authority is revoked. Preserve the independent effect count.
            registry
                .identities
                .get_mut(&orchestrator_id)
                .unwrap()
                .revoked = true;
            rig.state.gate = make_gate(registry);
            let next = apply_request(
                &digest,
                after["state_sha256"].as_str().unwrap(),
                "revoked-apply",
            );
            let (status, denial) = send_delegated(&rig.state, &worker, &child, &next).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{denial}");
            assert_eq!(
                denial["error"]["message"],
                "identity grant denied: revoked identity"
            );
            assert_eq!(rig.writes.load(Ordering::SeqCst), 1);
            assert_eq!(target_state(&rig).await, after);
        }

        fn approve(state: &GateServerState, hold: &serde_json::Value) {
            state
                .approvals
                .as_ref()
                .unwrap()
                .decide(
                    hold["approval_id"].as_str().unwrap(),
                    true,
                    "oncall",
                    None,
                    now_secs(),
                )
                .unwrap();
        }

        fn reopen_journal(rig: &mut DeployRig) {
            // Drop the original handle and its lock, then fold from disk rather than
            // retaining the original journal's in-memory cache or session chain.
            rig.state.operations = Arc::new(OperationJournal::new(rig.store_dir.join("journal")));
            let recovered = rig
                .state
                .operations
                .recover(&rig.state.gate.publisher_pubkey_hex())
                .unwrap();
            rig.state.session_chain = Arc::new(Mutex::new(recovered.chain));
        }

        #[tokio::test]
        async fn approved_operation_is_not_redispatched_after_journal_recovery() {
            for fail_after_write in [false, true] {
                let mut rig = rig(fail_after_write).await;
                let artifact = br#"{"max_count":7,"schema_version":1}"#;
                let digest = rig.store.stage(artifact).unwrap();
                let before = target_state(&rig).await;
                let req = apply_request(
                    &digest,
                    before["state_sha256"].as_str().unwrap(),
                    "op-recover",
                );
                let (status, hold) = send(&rig.state, &req).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{hold}");
                assert_eq!(rig.writes.load(Ordering::SeqCst), 0);
                approve(&rig.state, &hold);

                let (status, result) = send(&rig.state, &req).await;
                if fail_after_write {
                    assert_eq!(status, StatusCode::BAD_GATEWAY, "{result}");
                    assert_eq!(result["status"], "uncertain");
                } else {
                    assert_eq!(status, StatusCode::OK, "{result}");
                }
                assert_eq!(rig.writes.load(Ordering::SeqCst), 1);
                let installed = target_state(&rig).await;
                assert_eq!(installed["policy_sha256"], digest);
                assert_ne!(installed, before);

                reopen_journal(&mut rig);
                let open = rig.state.operations.unresolved_deploys().unwrap();
                if fail_after_write {
                    assert_eq!(open.len(), 1);
                    assert_eq!(open[0].state, "uncertain");
                    let review = crate::reconciliation::reconcile(&rig.state).await.unwrap();
                    assert_eq!(review["automatic_retry"], false);
                    assert_eq!(review["deploy_operations"][0]["state"], "operator_review");
                } else {
                    assert!(open.is_empty());
                }

                // Use fresh caller proofs and even a fresh operator decision. A
                // rejection by proof replay or approval reuse would not test the journal.
                let (status, hold) = send(&rig.state, &req).await;
                assert_eq!(status, StatusCode::ACCEPTED, "{hold}");
                approve(&rig.state, &hold);
                let (status, retry) = send(&rig.state, &req).await;
                assert_eq!(status, StatusCode::FORBIDDEN, "{retry}");
                assert!(
                    retry["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("operation already reserved"),
                    "{retry}"
                );
                assert_eq!(rig.writes.load(Ordering::SeqCst), 1);
                assert_eq!(target_state(&rig).await, installed);
            }
        }

        #[tokio::test]
        async fn sibling_children_cannot_both_spend_the_last_dispatch() {
            use crate::delegation::{ChildGrant, DeployAction, OperatorEnvelope};
            use crate::delegation_issue::{DelegationService, EnvelopeStore};

            let rig = rig(false).await;
            let artifact =
                serde_json::to_vec(&json!({"max_count": 7, "schema_version": 1})).unwrap();
            let digest = rig.store.stage(&artifact).unwrap();
            let prior = target_state(&rig).await["state_sha256"]
                .as_str()
                .unwrap()
                .to_string();

            // This caller holds the deploy tool grant, so nothing is held: the
            // only thing that can stop a sibling is the shared pool.
            let mut state = rig.state.clone();
            let caller = state
                .default_iac
                .as_ref()
                .unwrap()
                .caller_pubkey
                .clone()
                .unwrap();
            let mut registry = state.gate.registry().clone();
            for grant in registry.identities.values_mut() {
                grant.tool_allowlist = vec![TOOL_DEPLOY_APPLY.into()];
            }
            state.gate = Arc::new(Gate::new(
                registry,
                BusPublisher::new(BusPublisherConfig {
                    relay_url: "memory://delegation-fanout".into(),
                    keys: state.gate.publisher().keys().clone(),
                }),
            ));

            let snapshot = state.gate.policy_snapshot(&caller).unwrap();
            let store = EnvelopeStore::open(rig.store_dir.join("envelopes")).unwrap();
            let envelope = OperatorEnvelope {
                schema_version: DEPLOY_SCHEMA_VERSION,
                envelope_id: "env-race".into(),
                issuer: "operator".into(),
                subject: "orchestrator".into(),
                delegate_to: caller.clone(),
                audience: "gate".into(),
                actions: vec![DeployAction::Apply],
                artifacts: vec![digest.clone()],
                targets: vec![TARGET.into()],
                not_before: now_secs() - 60,
                expires_at: now_secs() + 600,
                // One dispatch for the whole envelope: two children, one slot.
                max_dispatches: 1,
                max_delegation_depth: 1,
                policy_digest: snapshot.digest.clone(),
                policy_revision: snapshot.revision,
            };
            store.install(&envelope).unwrap();
            for child_id in ["child-a", "child-b"] {
                store
                    .install_child(&ChildGrant {
                        schema_version: DEPLOY_SCHEMA_VERSION,
                        child_id: child_id.into(),
                        parent_id: envelope.envelope_id.clone(),
                        parent_hash: envelope.hash_hex(),
                        issuer: envelope.subject.clone(),
                        subject: caller.clone(),
                        audience: envelope.audience.clone(),
                        actions: vec![DeployAction::Apply],
                        artifacts: vec![digest.clone()],
                        targets: vec![TARGET.into()],
                        not_before: now_secs() - 60,
                        expires_at: now_secs() + 300,
                        max_dispatches: 1,
                        delegation_depth_remaining: 0,
                        root_budget_id: envelope.envelope_id.clone(),
                        policy_digest: snapshot.digest.clone(),
                        policy_revision: snapshot.revision,
                    })
                    .unwrap();
            }
            state.delegation = Some(Arc::new(DelegationService::new(
                store,
                Arc::new(OperationJournal::new(
                    rig.store_dir.join("delegation-journal"),
                )),
            )));

            let mut req_a = apply_request(&digest, &prior, "op-race-a");
            req_a.child_grant_id = Some("child-a".into());
            let mut req_b = apply_request(&digest, &prior, "op-race-b");
            req_b.child_grant_id = Some("child-b".into());

            // Both calls are held (this caller's grant does not cover the
            // tool); approve each, then let them race on the shared pool.
            let (held_a, held_b) = tokio::join!(send(&state, &req_a), send(&state, &req_b));
            assert_eq!(held_a.0, StatusCode::ACCEPTED, "{held_a:?}");
            assert_eq!(held_b.0, StatusCode::ACCEPTED, "{held_b:?}");
            approve(&state, &held_a.1);
            approve(&state, &held_b.1);

            let (first, second) = tokio::join!(send(&state, &req_a), send(&state, &req_b));
            let granted = [first.0, second.0]
                .iter()
                .filter(|status| **status == StatusCode::OK)
                .count();
            assert_eq!(granted, 1, "{first:?} {second:?}");
            let refused = if first.0 == StatusCode::OK {
                &second
            } else {
                &first
            };
            let reason = refused.1["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(
                reason.contains("pool exhausted"),
                "sibling was refused for the wrong reason: {reason}"
            );
            // Exactly one write reached the target: the pool is what stopped
            // the sibling, not luck in the executor.
            assert_eq!(rig.writes.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn held_deploy_passes_recheck_and_executor_after_approval() {
            let rig = rig(false).await;
            let artifact =
                serde_json::to_vec(&json!({"max_count": 7, "schema_version": 1})).unwrap();
            let digest = rig.store.stage(&artifact).unwrap();
            let prior = target_state(&rig).await["state_sha256"]
                .as_str()
                .unwrap()
                .to_string();
            let req = apply_request(&digest, &prior, "op-deploy-1");

            // The caller's grant covers no tools: held, nothing dispatched.
            let (status, body) = send(&rig.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "held");
            assert_eq!(
                rig.client
                    .get(format!("{}/policy", rig.target_base))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND
            );

            approve(&rig.state, &body);

            // Resumed after approval: recheck passes, the executor writes.
            let (status, body) = send(&rig.state, &req).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["ok"], true);
            assert_eq!(body["simulation"], false);

            assert_eq!(rig.writes.load(Ordering::SeqCst), 1);

            // The target now enforces the exact staged artifact.
            let installed = rig
                .client
                .get(format!("{}/policy", rig.target_base))
                .send()
                .await
                .unwrap()
                .bytes()
                .await
                .unwrap();
            assert_eq!(&installed[..], &artifact[..]);
            let refused = rig
                .client
                .post(format!("{}/evaluate", rig.target_base))
                .json(&json!({"count": 8}))
                .send()
                .await
                .unwrap();
            assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
            let allowed = rig
                .client
                .post(format!("{}/evaluate", rig.target_base))
                .json(&json!({"count": 7}))
                .send()
                .await
                .unwrap();
            assert_eq!(allowed.status(), StatusCode::OK);

            // The receipt binds the state the executor observed after the write.
            let after = target_state(&rig).await;
            assert_eq!(
                body["observed_state_sha256"].as_str().unwrap(),
                after["state_sha256"].as_str().unwrap()
            );
            assert!(body["receipt"]["cp_hash"].is_string());
            assert!(body["receipt"]["policy_digest"].is_string());

            // The durable reservation closed; nothing is left to reconcile.
            assert!(rig.state.operations.unresolved().unwrap().is_empty());
            assert!(rig
                .state
                .operations
                .unresolved_deploys()
                .unwrap()
                .is_empty());

            // One approval, one call: the next call is held again.
            let again = apply_request(
                &digest,
                after["state_sha256"].as_str().unwrap(),
                "op-deploy-2",
            );
            let (status, body) = send(&rig.state, &again).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{body}");
            assert_eq!(body["status"], "held");
        }

        #[tokio::test]
        async fn bytes_swapped_after_approval_are_refused_at_predispatch_recheck() {
            let rig = rig(false).await;
            let artifact =
                serde_json::to_vec(&json!({"max_count": 7, "schema_version": 1})).unwrap();
            let digest = rig.store.stage(&artifact).unwrap();
            let prior = target_state(&rig).await["state_sha256"]
                .as_str()
                .unwrap()
                .to_string();
            let req = apply_request(&digest, &prior, "op-deploy-9");
            let (status, hold) = send(&rig.state, &req).await;
            assert_eq!(status, StatusCode::ACCEPTED, "{hold}");
            approve(&rig.state, &hold);

            let published_before = rig.state.gate.publisher().retained_local_events().len();

            // Bytes replaced behind the approved digest after the hold opened.
            std::fs::write(
                rig.store_dir.join(&digest),
                br#"{"max_count":100000,"schema_version":1}"#,
            )
            .unwrap();

            let (status, body) = send(&rig.state, &req).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

            let events = rig.state.gate.publisher().retained_local_events();
            let denied = events[published_before..]
                .iter()
                .map(|envelope| {
                    assert_eq!(
                        envelope.pubkey.to_hex(),
                        rig.state.gate.publisher_pubkey_hex()
                    );
                    membrane_core::nostr_bus::parse_membrane_event(envelope).unwrap()
                })
                .filter(|event| event.event_type == membrane_core::EventType::ActionBlocked)
                .collect::<Vec<_>>();
            assert_eq!(denied.len(), 1);
            let membrane_core::MembranePayload::Generic(payload) = &denied[0].payload else {
                panic!("expected a blocked-action payload");
            };
            let iac = rig.state.default_iac.as_ref().unwrap();
            assert_eq!(payload["iac_hash"], iac.hash_hex().unwrap());
            assert_eq!(payload["scope_id"], iac.scope_id);
            assert_eq!(payload["tool_id"], TOOL_DEPLOY_APPLY);
            assert_eq!(payload["reason"], body["error"]["message"]);
            assert_eq!(rig.writes.load(Ordering::SeqCst), 0);

            // Refused before any write: the target is untouched and the
            // reservation closed as refused, never uncertain.
            assert_eq!(
                rig.client
                    .get(format!("{}/policy", rig.target_base))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND
            );
            let after = target_state(&rig).await;
            assert_eq!(after["state_sha256"].as_str().unwrap(), prior);
            assert!(rig.state.operations.unresolved().unwrap().is_empty());
            assert!(rig
                .state
                .operations
                .unresolved_deploys()
                .unwrap()
                .is_empty());
        }
    }
}

#[cfg(test)]
mod delegation_lineage_tests {
    use super::*;
    use membrane_core::ALERT_REASON_SUBJECT_SEVER;
    use nostr::Keys;

    fn signed_root(operator: &Keys, caller: &Keys, scope: &str) -> IntentAuthorizationCredential {
        let mut iac = IntentAuthorizationCredential::new_session_with_tools(
            scope,
            "m",
            "0".repeat(64),
            4_102_444_800,
            vec!["local-llm".into()],
            vec![],
            vec!["github.comment".into()],
        );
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
    fn lineage_recording_covers_the_whole_chain_and_cascades_sever() {
        let operator = Keys::generate();
        let caller_a = Keys::generate();
        let caller_b = Keys::generate();
        let caller_c = Keys::generate();
        let root = signed_root(&operator, &caller_a, "root-scope");
        let child = delegate(&root, &caller_a, &caller_b, "child-scope");
        let grandchild = delegate(&child, &caller_b, &caller_c, "grand-scope");

        let mut chain = SessionChainState::genesis();
        record_delegation_lineage(&mut chain, &grandchild);
        assert_eq!(
            chain.scope_parents.get("grand-scope").map(String::as_str),
            Some("child-scope")
        );
        assert_eq!(
            chain.scope_parents.get("child-scope").map(String::as_str),
            Some("root-scope")
        );
        assert!(!chain.scope_parents.contains_key("root-scope"));

        // Severing the parent scope degrades every descendant, but not the
        // reverse: severing the leaf leaves its ancestors live.
        chain.mark_degraded("root-scope", ALERT_REASON_SUBJECT_SEVER, 1);
        assert!(chain.is_scope_degraded("root-scope"));
        assert!(chain.is_scope_degraded("child-scope"));
        assert!(chain.is_scope_degraded("grand-scope"));
        let mut reverse = SessionChainState::genesis();
        record_delegation_lineage(&mut reverse, &grandchild);
        reverse.mark_degraded("grand-scope", ALERT_REASON_SUBJECT_SEVER, 1);
        assert!(!reverse.is_scope_degraded("child-scope"));
        assert!(!reverse.is_scope_degraded("root-scope"));
    }

    #[test]
    fn lineage_recording_is_a_noop_for_operator_issued_credentials() {
        let operator = Keys::generate();
        let caller = Keys::generate();
        let root = signed_root(&operator, &caller, "solo-scope");
        let mut chain = SessionChainState::genesis();
        record_delegation_lineage(&mut chain, &root);
        assert!(chain.scope_parents.is_empty());
    }
}
