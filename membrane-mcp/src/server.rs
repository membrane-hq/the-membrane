//! HTTP surface: OAuth discovery metadata, bearer auth, and the MCP endpoint.

use crate::config::AdapterConfig;
use crate::gate::GateClient;
use crate::mcp::{self, Incoming};
use crate::oauth::TokenValidator;
use axum::{
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::sync::Arc;

pub struct AdapterState {
    pub config: AdapterConfig,
    pub validator: TokenValidator,
    pub gate: GateClient,
}

pub fn router(state: Arc<AdapterState>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata).post(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(protected_resource_metadata).post(protected_resource_metadata),
        )
        .route("/mcp", post(mcp_endpoint).get(mcp_get_unsupported))
        .route("/health", get(health))
        .with_state(state)
}

async fn health() -> Json<Value> {
    Json(json!({"status": "ok"}))
}

/// RFC 9728 protected-resource metadata. Unauthenticated by design: this is
/// how a client discovers where to get a token.
async fn protected_resource_metadata(State(state): State<Arc<AdapterState>>) -> Json<Value> {
    let oauth = &state.config.oauth;
    Json(json!({
        "resource": oauth.resource,
        "authorization_servers": [oauth.issuer],
        "scopes_supported": [oauth.scope],
        "bearer_methods_supported": ["header"],
        "resource_name": state.config.mcp.server_name,
        "resource_documentation": "https://themembrane.org",
    }))
}

/// The transport spec lets a server refuse the listening stream when it has
/// nothing to push.
async fn mcp_get_unsupported() -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(axum::http::header::ALLOW, "POST")],
        "this MCP server does not open a standalone event stream; POST JSON-RPC requests\n",
    )
        .into_response()
}

fn unauthorized(state: &AdapterState, error: Option<&str>) -> Response {
    let mut challenge = format!(
        "Bearer realm=\"mcp\", resource_metadata=\"{}/.well-known/oauth-protected-resource\"",
        state.config.public_base_url
    );
    if let Some(error) = error {
        challenge.push_str(&format!(", error=\"{error}\""));
    }
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            HeaderValue::from_str(&challenge)
                .unwrap_or_else(|_| HeaderValue::from_static("Bearer")),
        )],
        "a valid bearer token is required\n",
    )
        .into_response()
}

async fn mcp_endpoint(
    State(state): State<Arc<AdapterState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(token) = token else {
        return unauthorized(&state, None);
    };
    if state.validator.validate(token).is_err() {
        return unauthorized(&state, Some("invalid_token"));
    }

    let mut responses = Vec::new();
    for incoming in mcp::parse(&body) {
        match incoming {
            Incoming::Notification => {}
            Incoming::Malformed(id) => {
                responses.push(mcp::JsonRpcResponse::error(
                    id,
                    -32600,
                    "invalid JSON-RPC request",
                ));
            }
            Incoming::Request(req) => {
                let id = req.id.clone().unwrap_or(Value::Null);
                responses.push(dispatch(&state, req, id).await);
            }
        }
    }
    if responses.is_empty() {
        return StatusCode::ACCEPTED.into_response();
    }
    let payload = if responses.len() == 1 {
        serde_json::to_value(&responses[0])
    } else {
        serde_json::to_value(&responses)
    }
    .unwrap_or(Value::Null);
    // One SSE `message` event carries the JSON-RPC response, per the
    // streamable-HTTP transport.
    let sse = format!(
        "event: message\ndata: {}\n\n",
        serde_json::to_string(&payload).unwrap_or_else(|_| "null".into())
    );
    (
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
        sse,
    )
        .into_response()
}

async fn dispatch(
    state: &Arc<AdapterState>,
    req: mcp::JsonRpcRequest,
    id: Value,
) -> mcp::JsonRpcResponse {
    match req.method.as_str() {
        "initialize" => mcp::JsonRpcResponse::result(
            id,
            mcp::initialize_result(
                &state.config.mcp.server_name,
                req.params["protocolVersion"].as_str(),
            ),
        ),
        "ping" => mcp::JsonRpcResponse::result(id, json!({})),
        "tools/list" => mcp::JsonRpcResponse::result(id, mcp::tools_list(&state.config.tools)),
        "tools/call" => tool_call(state, &req, id).await,
        other => mcp::JsonRpcResponse::error(id, -32601, format!("unknown method '{other}'")),
    }
}

async fn tool_call(
    state: &Arc<AdapterState>,
    req: &mcp::JsonRpcRequest,
    id: Value,
) -> mcp::JsonRpcResponse {
    let name = req.params["name"].as_str().unwrap_or("");
    if !state.config.tools.iter().any(|t| t == name) {
        return mcp::JsonRpcResponse::error(id, -32602, format!("unknown tool '{name}'"));
    }
    let call = match name {
        "github_issue_read" => match mcp::parse_issue_read_args(&req.params) {
            Ok(args) => {
                state
                    .gate
                    .issue_read(&args.owner, &args.repo, args.issue_number)
                    .await
            }
            Err(e) => return mcp::JsonRpcResponse::error(id, -32602, e),
        },
        "github_comment" => match mcp::parse_comment_args(&req.params) {
            Ok(args) => state.gate.comment(args).await,
            Err(e) => return mcp::JsonRpcResponse::error(id, -32602, e),
        },
        _ => return mcp::JsonRpcResponse::error(id, -32602, format!("unknown tool '{name}'")),
    };
    match call {
        Ok(call) => {
            let evidence: Value = call
                .evidence
                .iter()
                .map(|(k, v)| (k.clone(), json!(v)))
                .collect::<serde_json::Map<String, Value>>()
                .into();
            let is_error = call.status != 200;
            mcp::JsonRpcResponse::result(
                id,
                mcp::tool_result(
                    call.status,
                    json!({ "gate": call.body, "evidence": evidence }),
                    is_error,
                ),
            )
        }
        Err(e) => mcp::JsonRpcResponse::result(
            id,
            mcp::tool_result(
                0,
                json!({ "error": e.to_string(), "message": "The gate could not be reached. Do not retry blindly; reconcile with the operator first." }),
                true,
            ),
        ),
    }
}
